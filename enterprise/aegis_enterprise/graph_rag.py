"""Enterprise V3 Stage 4: RLS-Authorized Multi-Hop GraphRAG & Calibrated Abstention Engine.

Governed by `enterprise/LICENSE.ENTERPRISE`. Requires a valid offline `aegis-entitlement+jwt`
token with `feature="graph_rag"`.
"""

from __future__ import annotations

from collections import deque

from pydantic import BaseModel, ConfigDict, Field

from aegis_core.edition import EnterpriseLicenseVerifier
from aegis_core.models import AuditEventType, ScoredChunk
from aegis_core.ports import AuditLedgerPort, RetrievalStorePort, TokenVerifierPort


class KnowledgeGraphEdge(BaseModel):
    """Directed knowledge-graph relation anchored to an RLS-governed `provenance_document_id`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    source_entity: str = Field(min_length=1)
    relation: str = Field(min_length=1)
    target_entity: str = Field(min_length=1)
    provenance_document_id: str = Field(min_length=1)


class GraphHopPath(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    hop_depth: int
    source_entity: str
    relation: str
    target_entity: str
    provenance_document_id: str


class GraphRAGQueryResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    query: str
    seed_entity: str
    abstained: bool
    abstention_reason: str | None
    max_evidence_score: float
    authorized_chunks: list[ScoredChunk]
    traversed_paths: list[GraphHopPath]
    audit_entry_hash: str


class EnterpriseGraphRAGEngine:
    """Executes zero-leakage multi-hop entity traversal & relevance-calibrated RAG abstention.

    Security Invariant: Every `KnowledgeGraphEdge` is filtered strictly by the caller's
    PostgreSQL `FORCE ROW LEVEL SECURITY` authorized `document_id` set BEFORE BFS traversal
    (`O(V + E)`), guaranteeing restricted M&A / MNPI bridge edges never leak across clearances.
    """

    def __init__(
        self,
        *,
        license_verifier: EnterpriseLicenseVerifier,
        broker: TokenVerifierPort,
        retrieval_store: RetrievalStorePort,
        audit_ledger: AuditLedgerPort,
        min_evidence_score: float = 0.015,
        max_hops: int = 3,
    ) -> None:
        if not (1 <= max_hops <= 4):
            raise ValueError("max_hops must be between 1 and 4")
        self._license = license_verifier
        self._broker = broker
        self._store = retrieval_store
        self._audit = audit_ledger
        self._min_score = min_evidence_score
        self._max_hops = max_hops
        self._edges: list[KnowledgeGraphEdge] = []

    def index_edges(self, edges: list[KnowledgeGraphEdge]) -> int:
        self._edges.extend(edges)
        return len(edges)

    def query_with_graph_and_abstention(
        self,
        *,
        license_jwt: str | None,
        bearer_token: str,
        query: str,
        seed_entity: str,
        top_k: int = 10,
    ) -> GraphRAGQueryResponse:
        claims = self._broker.verify_and_check_revocation(bearer_token, required_scope="rag:read")
        self._license.require_feature(
            license_jwt,
            feature="graph_rag",
            tenant_id=claims.tenant_id,
        )

        # 1. Execute kernel-enforced RLS retrieval to obtain authorized chunks & document IDs
        chunks, db_role, rls_forced = self._store.retrieve_authorized(
            claims=claims,
            query=query,
            top_k=max(top_k, 20),
        )
        auth_doc_ids = {c.document_id for c in chunks}
        max_score = max(
            ((c.rerank_score if c.rerank_score is not None else c.rrf_score) for c in chunks),
            default=0.0,
        )

        # 2. Calibrated Abstention Gate: refuse to synthesize when authorized evidence is weak/empty
        if not chunks or max_score < self._min_score:
            reason = (
                "zero_authorized_documents"
                if not chunks
                else f"evidence_below_threshold:{max_score:.4f}<{self._min_score:.4f}"
            )
            rec = self._audit.append(
                tenant_id=claims.tenant_id,
                event_type=AuditEventType.RAG_RETRIEVAL_EXECUTED,
                human_subject=claims.sub,
                actor_id=claims.act.sub,
                jti=claims.jti,
                decision="ALLOW",
                detail={
                    "mode": "enterprise_graph_rag",
                    "abstained": True,
                    "abstention_reason": reason,
                    "db_role": db_role,
                    "rls_forced": rls_forced,
                },
            )
            return GraphRAGQueryResponse(
                query=query,
                seed_entity=seed_entity,
                abstained=True,
                abstention_reason=reason,
                max_evidence_score=round(max_score, 6),
                authorized_chunks=[],
                traversed_paths=[],
                audit_entry_hash=rec.entry_hash,
            )

        # 3. Prune graph adjacency strictly to caller's RLS-authorized documents, then run bounded BFS
        adj: dict[str, list[KnowledgeGraphEdge]] = {}
        for edge in self._edges:
            if edge.tenant_id == claims.tenant_id and edge.provenance_document_id in auth_doc_ids:
                adj.setdefault(edge.source_entity.lower(), []).append(edge)

        visited_entities: set[str] = {seed_entity.lower()}
        bfs_queue: deque[tuple[str, int]] = deque([(seed_entity.lower(), 1)])
        paths: list[GraphHopPath] = []

        while bfs_queue:
            curr_norm, depth = bfs_queue.popleft()
            if depth > self._max_hops:
                continue
            for edge in adj.get(curr_norm, []):
                paths.append(
                    GraphHopPath(
                        hop_depth=depth,
                        source_entity=edge.source_entity,
                        relation=edge.relation,
                        target_entity=edge.target_entity,
                        provenance_document_id=edge.provenance_document_id,
                    )
                )
                nxt_norm = edge.target_entity.lower()
                if nxt_norm not in visited_entities and depth < self._max_hops:
                    visited_entities.add(nxt_norm)
                    bfs_queue.append((nxt_norm, depth + 1))

        rec = self._audit.append(
            tenant_id=claims.tenant_id,
            event_type=AuditEventType.RAG_RETRIEVAL_EXECUTED,
            human_subject=claims.sub,
            actor_id=claims.act.sub,
            jti=claims.jti,
            decision="ALLOW",
            detail={
                "mode": "enterprise_graph_rag",
                "abstained": False,
                "traversed_edges": len(paths),
                "db_role": db_role,
                "rls_forced": rls_forced,
            },
        )
        return GraphRAGQueryResponse(
            query=query,
            seed_entity=seed_entity,
            abstained=False,
            abstention_reason=None,
            max_evidence_score=round(max_score, 6),
            authorized_chunks=chunks[:top_k],
            traversed_paths=paths,
            audit_entry_hash=rec.entry_hash,
        )
