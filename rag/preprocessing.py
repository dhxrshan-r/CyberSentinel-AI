"""Document chunking, metadata sanitization, and content hashing for Agentic RAG."""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List

from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter


def compute_content_hash(text: str, doc_id: str = "") -> str:
    payload = f"{doc_id}::{text.strip()}".encode("utf-8", errors="ignore")
    return hashlib.sha256(payload).hexdigest()


def sanitize_metadata(meta: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure all ChromaDB metadata values are scalar primitives (no None or lists)."""
    clean: Dict[str, Any] = {}
    for k, v in meta.items():
        if v is None:
            clean[k] = ""
        elif isinstance(v, (str, int, float, bool)):
            clean[k] = v
        elif isinstance(v, list):
            clean[k] = ", ".join(str(x) for x in v[:10])
        else:
            clean[k] = str(v)
    return clean


def build_text_splitter(chunk_size_tokens: int = 700, chunk_overlap_tokens: int = 100) -> RecursiveCharacterTextSplitter:
    """Create a token-aware recursive splitter (falls back cleanly to char-approximation if tiktoken unavailable)."""
    try:
        return RecursiveCharacterTextSplitter.from_tiktoken_encoder(
            encoding_name="cl100k_base",
            chunk_size=chunk_size_tokens,
            chunk_overlap=chunk_overlap_tokens,
        )
    except Exception:
        return RecursiveCharacterTextSplitter(
            chunk_size=chunk_size_tokens * 4,
            chunk_overlap=chunk_overlap_tokens * 4,
            separators=["\n## ", "\n### ", "\n\n", "\n", ". ", " "],
        )


def chunk_long_document(
    text: str,
    base_metadata: Dict[str, Any],
    chunk_size_tokens: int = 700,
    chunk_overlap_tokens: int = 100,
) -> List[Document]:
    """Split long textual documents (OWASP, NIST) into overlapping semantic chunks with full metadata."""
    splitter = build_text_splitter(chunk_size_tokens, chunk_overlap_tokens)
    chunks = splitter.split_text(text.strip())
    docs: List[Document] = []
    base_id = str(base_metadata.get("document_id", "doc"))
    for idx, chunk in enumerate(chunks):
        if not chunk.strip():
            continue
        doc_id = f"{base_id}::chunk_{idx}"
        meta = sanitize_metadata(
            {
                **base_metadata,
                "document_id": doc_id,
                "chunk_index": idx,
                "total_chunks": len(chunks),
                "content_hash": compute_content_hash(chunk, doc_id),
            }
        )
        docs.append(Document(page_content=chunk, metadata=meta))
    return docs
