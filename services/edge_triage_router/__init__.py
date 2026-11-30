"""Project 8: Local Quantized AWQ 8B Sensitivity Triage & Fail-Closed Cloud Router."""

from edge_triage_router.local_runtimes import (
    FailoverChatBackend,
    LlamaCppGGUFAdapter,
    TensorRTLLMTritonAdapter,
)
from edge_triage_router.router import (
    DataTemperature,
    DeterministicOnPremClassifierAdapter,
    EdgeTriageOverloadError,
    LocalQuantizedTriageRouter,
    TriageClassification,
    TriageRoutingResult,
    VLLMGuidedJSONClassifierAdapter,
    create_edge_triage_app,
)

__all__ = [
    "DataTemperature",
    "DeterministicOnPremClassifierAdapter",
    "EdgeTriageOverloadError",
    "FailoverChatBackend",
    "LlamaCppGGUFAdapter",
    "LocalQuantizedTriageRouter",
    "TensorRTLLMTritonAdapter",
    "TriageClassification",
    "TriageRoutingResult",
    "VLLMGuidedJSONClassifierAdapter",
    "create_edge_triage_app",
]
