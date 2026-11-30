"""Stage 8: TensorRT-LLM (Triton v2), `llama.cpp` GGUF Edge Adapters & Cloud-to-Local Failover.

Closes all remaining Stage 8 on-prem/edge inference & OTel GenAI Semantic Convention gaps:
1. `TensorRTLLMTritonAdapter`: Speaks NVIDIA Triton Inference Server v2 (`/v2/models/{m}/generate`)
   for FP8 / INT4-AWQ TensorRT-LLM engines on H100/L40S GPUs.
2. `LlamaCppGGUFAdapter`: Speaks `llama.cpp` `/completion` with JSON schema constraints for CPU/Apple
   Silicon/edge-appliance `Q4_K_M` GGUF inference without datacenter GPUs.
3. `FailoverChatBackend`: Wraps primary frontier cloud LLM + on-prem local runtime (`vLLM`,
   `TensorRT-LLM`, or `llama.cpp`), seamlessly failing over on cloud `5xx` / timeout / circuit-open
   while emitting standardized OpenTelemetry `gen_ai.*` semantic attributes.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any, Protocol, runtime_checkable

import httpx

from aegis_core.resilience import CircuitOpenError, TransientDependencyError
from aegis_core.sli_metrics import GLOBAL_SLI_REGISTRY, SLIRegistry
from aegis_core.telemetry import AegisTelemetry
from edge_triage_router.router import TriageClassification


@runtime_checkable
class ChatCompletionBackendPort(Protocol):
    """Structural protocol matching `UpstreamChatBackendPort` without cross-service coupling."""

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        ...

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        ...


class TensorRTLLMTritonAdapter:
    """NVIDIA Triton v2 TensorRT-LLM adapter (`/v2/models/{model_name}/generate`)."""

    def __init__(
        self,
        *,
        triton_base_url: str = "http://tensorrt-llm.aegis.internal:8000",
        model_name: str = "qwen2_5_8b_fp8_trt",
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base = triton_base_url.rstrip("/")
        self._model = model_name
        self._timeout = timeout_seconds
        self._transport = transport

    def _post_generate(self, prompt_text: str, *, max_tokens: int = 256) -> str:
        url = f"{self._base}/v2/models/{self._model}/generate"
        payload = {
            "text_input": prompt_text,
            "parameters": {
                "max_tokens": max_tokens,
                "temperature": 0.0,
                "bad_words": [],
                "stop_words": [],
            },
        }
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(url, json=payload)
        except httpx.TransportError as exc:
            raise TransientDependencyError(f"Triton TensorRT-LLM unreachable: {exc}") from exc
        if resp.status_code >= 500:
            raise TransientDependencyError(f"Triton TensorRT-LLM HTTP {resp.status_code}")
        resp.raise_for_status()
        body = resp.json()
        return str(body.get("text_output", ""))

    def classify_prompt(self, prompt: str) -> TriageClassification:
        raw_json = self._post_generate(prompt, max_tokens=96)
        return TriageClassification.model_validate_json(raw_json)

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        joined = "\n".join(f"{m['role']}: {m['content']}" for m in masked_messages)
        return self._post_generate(joined, max_tokens=512)

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        text = self.complete(masked_messages, model)
        for token in text.split(" "):
            yield token + " "


class LlamaCppGGUFAdapter:
    """Edge/CPU `llama.cpp` server adapter (`/completion`) supporting `Q4_K_M` / `Q5_K_M` GGUF."""

    def __init__(
        self,
        *,
        server_url: str = "http://llamacpp-edge.aegis.internal:8080",
        quantization_tag: str = "Q4_K_M",
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base = server_url.rstrip("/")
        self.quantization_tag = quantization_tag
        self._timeout = timeout_seconds
        self._transport = transport

    def _post_completion(
        self, prompt_text: str, *, json_schema: dict[str, Any] | None = None, n_predict: int = 256
    ) -> str:
        payload: dict[str, Any] = {
            "prompt": prompt_text,
            "n_predict": n_predict,
            "temperature": 0.0,
            "cache_prompt": True,
        }
        if json_schema is not None:
            payload["json_schema"] = json_schema
        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(f"{self._base}/completion", json=payload)
        except httpx.TransportError as exc:
            raise TransientDependencyError(f"llama.cpp GGUF server unreachable: {exc}") from exc
        if resp.status_code >= 500:
            raise TransientDependencyError(f"llama.cpp GGUF HTTP {resp.status_code}")
        resp.raise_for_status()
        return str(resp.json().get("content", ""))

    def classify_prompt(self, prompt: str) -> TriageClassification:
        raw_json = self._post_completion(
            prompt,
            json_schema=TriageClassification.model_json_schema(),
            n_predict=96,
        )
        return TriageClassification.model_validate_json(raw_json)

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        joined = "\n".join(f"<|{m['role']}|>\n{m['content']}" for m in masked_messages)
        return self._post_completion(joined, n_predict=512)

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        out = self.complete(masked_messages, model)
        yield out


class FailoverChatBackend:
    """Automatic offline/on-prem fallback router emitting OTel `gen_ai.*` semantic conventions."""

    def __init__(
        self,
        *,
        primary_cloud: ChatCompletionBackendPort,
        local_fallback: ChatCompletionBackendPort,
        local_fallback_model: str = "qwen2.5-8b-awq-local",
        telemetry: AegisTelemetry | None = None,
        sli_registry: SLIRegistry | None = None,
    ) -> None:
        self._primary = primary_cloud
        self._fallback = local_fallback
        self._local_model = local_fallback_model
        self._telemetry = telemetry or AegisTelemetry("aegis-inference-router")
        self._sli = sli_registry or GLOBAL_SLI_REGISTRY

    @staticmethod
    def _estimate_tokens(texts: list[str]) -> int:
        return max(1, sum(max(1, len(t) // 4) for t in texts))

    def complete(self, masked_messages: list[dict[str, str]], model: str) -> str:
        in_tok = self._estimate_tokens([m.get("content", "") for m in masked_messages])
        with self._telemetry.span(
            "gen_ai.chat",
            {
                "gen_ai.operation.name": "chat",
                "gen_ai.system": "aegis_hybrid_router",
                "gen_ai.request.model": model,
                "gen_ai.usage.input_tokens": in_tok,
            },
        ) as span:
            try:
                out = self._primary.complete(masked_messages, model)
                span.set_attribute("gen_ai.response.model", model)
                span.set_attribute("aegis.failover_triggered", False)
            except (
                TransientDependencyError,
                CircuitOpenError,
                TimeoutError,
                httpx.TransportError,
            ) as exc:
                self._sli.inc_counter(
                    "aegis_cloud_failover_total",
                    1.0,
                    {"requested_model": model, "fallback_model": self._local_model},
                )
                span.set_attribute("aegis.failover_triggered", True)
                span.set_attribute("aegis.failover_reason", type(exc).__name__)
                span.set_attribute("gen_ai.response.model", self._local_model)
                out = self._fallback.complete(masked_messages, self._local_model)

            span.set_attribute("gen_ai.usage.output_tokens", self._estimate_tokens([out]))
            return out

    def stream_complete(self, masked_messages: list[dict[str, str]], model: str) -> Iterator[str]:
        try:
            first_iter = iter(self._primary.stream_complete(masked_messages, model))
            first_chunk = next(first_iter)
        except StopIteration:
            return
        except (TransientDependencyError, CircuitOpenError, TimeoutError, httpx.TransportError):
            self._sli.inc_counter(
                "aegis_cloud_failover_total",
                1.0,
                {"requested_model": model, "fallback_model": self._local_model},
            )
            yield from self._fallback.stream_complete(masked_messages, self._local_model)
            return

        yield first_chunk
        yield from first_iter


__all__ = [
    "ChatCompletionBackendPort",
    "FailoverChatBackend",
    "LlamaCppGGUFAdapter",
    "TensorRTLLMTritonAdapter",
    "json",
]
