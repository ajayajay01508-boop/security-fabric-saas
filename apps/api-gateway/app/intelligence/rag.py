"""Tenant-isolated RAG: document ingestion, chunking, embeddings, pgvector/SQLite retrieval, and prompt-injection defense."""
from dataclasses import dataclass
import hashlib
import math
from typing import Any
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.redaction import redact_sensitive_text, sanitize_untrusted_evidence
from app.models.intelligence import (
    SecurityDocument,
    SecurityDocumentChunk,
    SecurityEmbedding,
)

EMBEDDING_MODEL = "zeus-sec-embed-384"
EMBEDDING_VERSION = "1.0.0"
EMBEDDING_DIM = 384


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class DocumentChunker:
    """Splits security documents into overlapping, bounded text chunks."""

    def __init__(self, chunk_size: int = 500, overlap: int = 80):
        self.chunk_size = chunk_size
        self.overlap = overlap

    def chunk(self, content: str) -> list[str]:
        cleaned = " ".join((content or "").split())
        if not cleaned:
            return []
        chunks: list[str] = []
        start = 0
        step = max(1, self.chunk_size - self.overlap)
        while start < len(cleaned):
            piece = cleaned[start : start + self.chunk_size].strip()
            if piece:
                chunks.append(piece)
            start += step
        return chunks


class EmbeddingProvider:
    """Deterministic fixed-dimension (384-d) security text embedding provider."""

    model_name = EMBEDDING_MODEL
    model_version = EMBEDDING_VERSION
    dim = EMBEDDING_DIM

    def embed(self, text_input: str) -> list[float]:
        vec = [0.0] * self.dim
        tokens = [t.strip(".,:;()[]{}\"'").lower() for t in (text_input or "").split()]
        tokens = [t for t in tokens if t]
        if not tokens:
            return vec

        for idx, tok in enumerate(tokens):
            digest = hashlib.sha256(tok.encode("utf-8")).digest()
            bucket = int.from_bytes(digest[:2], "big") % self.dim
            sign = 1.0 if (digest[2] % 2 == 0) else -1.0
            vec[bucket] += sign
            # Add bigram feature for phrase sensitivity
            if idx + 1 < len(tokens):
                bg = f"{tok}_{tokens[idx + 1]}"
                bg_d = hashlib.sha256(bg.encode("utf-8")).digest()
                bg_b = int.from_bytes(bg_d[:2], "big") % self.dim
                vec[bg_b] += 0.5

        norm = math.sqrt(sum(x * x for x in vec))
        if norm > 0:
            vec = [round(x / norm, 6) for x in vec]
        return vec


@dataclass
class RetrievedChunk:
    chunk_id: str
    document_id: str
    tenant_id: str
    source_type: str
    source_reference: str
    content: str
    score: float


class EmbeddingRepository:
    """Persists and queries tenant-scoped embeddings with explicit tenant filters and PostgreSQL RLS context."""

    async def set_pg_tenant_context(self, db: AsyncSession, tenant_id: str) -> None:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_id},
            )

    async def query_similar(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        query_vector: list[float],
        top_k: int = 4,
    ) -> list[RetrievedChunk]:
        if len(query_vector) != EMBEDDING_DIM:
            raise ValueError(f"Embedding dimension mismatch: expected {EMBEDDING_DIM}, got {len(query_vector)}")

        await self.set_pg_tenant_context(db, tenant_id)

        stmt = (
            select(SecurityEmbedding, SecurityDocumentChunk)
            .join(SecurityDocumentChunk, SecurityEmbedding.chunk_id == SecurityDocumentChunk.id)
            .where(
                SecurityEmbedding.tenant_id == tenant_id,
                SecurityDocumentChunk.tenant_id == tenant_id,
                SecurityEmbedding.embedding_model == EMBEDDING_MODEL,
                SecurityEmbedding.embedding_version == EMBEDDING_VERSION,
            )
        )
        rows = (await db.execute(stmt)).all()
        scored: list[RetrievedChunk] = []
        for emb, chunk in rows:
            sim = _cosine_similarity(query_vector, emb.embedding_vector or [])
            scored.append(
                RetrievedChunk(
                    chunk_id=chunk.id,
                    document_id=chunk.document_id,
                    tenant_id=chunk.tenant_id,
                    source_type=chunk.source_type,
                    source_reference=chunk.source_reference,
                    content=chunk.content,
                    score=round(sim, 4),
                )
            )
        scored.sort(key=lambda c: c.score, reverse=True)
        return scored[:top_k]


class DocumentIngestionService:
    """Ingests, redacts, chunks, and embeds tenant-owned security knowledge documents."""

    def __init__(
        self,
        chunker: DocumentChunker | None = None,
        embedder: EmbeddingProvider | None = None,
    ):
        self.chunker = chunker or DocumentChunker()
        self.embedder = embedder or EmbeddingProvider()

    async def ingest(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        title: str,
        source_type: str,
        source_reference: str,
        content: str,
    ) -> SecurityDocument:
        redacted = redact_sensitive_text(content, max_length=100_000)
        doc_hash = hashlib.sha256(f"{tenant_id}|{title}|{redacted}".encode("utf-8")).hexdigest()

        existing = (
            await db.execute(
                select(SecurityDocument).where(
                    SecurityDocument.tenant_id == tenant_id,
                    SecurityDocument.content_hash == doc_hash,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

        doc = SecurityDocument(
            tenant_id=tenant_id,
            title=title,
            source_type=source_type,
            source_reference=source_reference,
            content_hash=doc_hash,
            embedding_model=self.embedder.model_name,
            embedding_version=self.embedder.model_version,
        )
        db.add(doc)
        await db.flush()

        for idx, piece in enumerate(self.chunker.chunk(redacted)):
            c_hash = hashlib.sha256(piece.encode("utf-8")).hexdigest()
            chunk = SecurityDocumentChunk(
                tenant_id=tenant_id,
                document_id=doc.id,
                chunk_index=idx,
                content=piece,
                content_hash=c_hash,
                source_type=source_type,
                source_reference=source_reference,
            )
            db.add(chunk)
            await db.flush()

            vec = self.embedder.embed(piece)
            db.add(
                SecurityEmbedding(
                    tenant_id=tenant_id,
                    document_id=doc.id,
                    chunk_id=chunk.id,
                    source_type=source_type,
                    source_reference=source_reference,
                    content_hash=c_hash,
                    embedding_model=self.embedder.model_name,
                    embedding_version=self.embedder.model_version,
                    embedding_dim=self.embedder.dim,
                    embedding_vector=vec,
                )
            )

        await db.commit()
        await db.refresh(doc)
        return doc


class EvidenceRetriever:
    """Retrieves tenant-isolated knowledge chunks relevant to a finding or analyst query."""

    def __init__(
        self,
        embedder: EmbeddingProvider | None = None,
        repo: EmbeddingRepository | None = None,
    ):
        self.embedder = embedder or EmbeddingProvider()
        self.repo = repo or EmbeddingRepository()

    async def retrieve(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        query_text: str,
        top_k: int = 4,
    ) -> list[RetrievedChunk]:
        q_vec = self.embedder.embed(redact_sensitive_text(query_text, max_length=2000))
        return await self.repo.query_similar(db, tenant_id=tenant_id, query_vector=q_vec, top_k=top_k)


class RAGContextBuilder:
    """Formats retrieved chunks with untrusted-data delimiters and prompt-injection defense."""

    def build_context(self, chunks: list[RetrievedChunk]) -> tuple[str, list[dict[str, Any]]]:
        if not chunks:
            return "<retrieved_knowledge>No tenant knowledge sources matched.</retrieved_knowledge>", []

        blocks: list[str] = []
        refs: list[dict[str, Any]] = []
        for c in chunks:
            delimited = sanitize_untrusted_evidence(c.content, source_label="knowledge_chunk")
            blocks.append(
                f"[source_id={c.chunk_id} type={c.source_type} ref={c.source_reference} score={c.score}]\n{delimited}"
            )
            refs.append(
                {
                    "source_type": c.source_type,
                    "source_id": c.chunk_id,
                    "excerpt": c.content[:240],
                    "tenant_id": c.tenant_id,
                }
            )
        return "\n\n".join(blocks), refs
