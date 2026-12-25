"""Embedding model loader using HuggingFace sentence-transformers/all-MiniLM-L6-v2."""

from __future__ import annotations

import os
import threading
from functools import lru_cache
from pathlib import Path

import yaml
from dotenv import load_dotenv
from langchain_huggingface import HuggingFaceEmbeddings

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
AGENT_CFG_PATH = ROOT / "config" / "agent_config.yaml"
_EMBED_LOCK = threading.Lock()
_EMBED_CACHE: dict[str, HuggingFaceEmbeddings] = {}


def get_embedding_model_name() -> str:
    env_val = os.getenv("EMBEDDING_MODEL", "").strip()
    if env_val:
        return env_val
    with open(AGENT_CFG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)["rag"]["embedding_model"]


def get_embeddings(model_name: str | None = None) -> HuggingFaceEmbeddings:
    """Return cached thread-safe CPU-friendly HuggingFaceEmbeddings instance."""
    target = model_name or get_embedding_model_name()
    if target in _EMBED_CACHE:
        return _EMBED_CACHE[target]
    with _EMBED_LOCK:
        if target in _EMBED_CACHE:
            return _EMBED_CACHE[target]
        try:
            emb = HuggingFaceEmbeddings(
                model_name=target,
                model_kwargs={"device": "cpu", "local_files_only": True},
                encode_kwargs={"normalize_embeddings": True, "batch_size": 64},
            )
        except Exception:
            emb = HuggingFaceEmbeddings(
                model_name=target,
                model_kwargs={"device": "cpu"},
                encode_kwargs={"normalize_embeddings": True, "batch_size": 64},
            )
        _EMBED_CACHE[target] = emb
        return emb
