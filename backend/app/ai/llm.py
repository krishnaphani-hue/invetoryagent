"""Chat model and embeddings, built from the same AI_RESOLVER_* settings as the other AI features."""
import hashlib
import math
import re

from langchain_core.embeddings import Embeddings

from app.config import settings


def model_configured() -> bool:
    return bool(settings.ai_resolver_url and settings.ai_resolver_model)


def get_chat_model():
    """An OpenAI-compatible chat model (OpenAI, Azure gateway, local Ollama/vLLM). Raises if none is configured."""
    if not model_configured():
        raise RuntimeError("No language model configured (set AI_RESOLVER_URL and AI_RESOLVER_MODEL).")
    from langchain_openai import ChatOpenAI

    return ChatOpenAI(
        base_url=settings.ai_resolver_url, model=settings.ai_resolver_model,
        api_key=settings.ai_resolver_api_key or "not-needed",
        timeout=settings.ai_resolver_timeout_seconds, temperature=0, max_retries=1,
    )


class HashEmbeddings(Embeddings):
    """Offline embedding: hashed word and word-pair counts in a fixed number of dimensions, length-normalised.

    Not as good as a trained model, but deterministic, free and private, which is enough to find the right doc
    section or machine by shared words. Replaced by a real model when AI_EMBEDDING_MODEL is set.
    """

    def __init__(self, dims: int = 512):
        self.dims = dims

    def _vec(self, text: str) -> list[float]:
        words = re.findall(r"[a-z0-9_.+-]+", (text or "").lower())
        v = [0.0] * self.dims
        for tok in words + [f"{a} {b}" for a, b in zip(words, words[1:])]:
            h = int.from_bytes(hashlib.blake2b(tok.encode(), digest_size=8).digest(), "big")
            v[h % self.dims] += 1.0  # plain counts: sign hashing would cancel shared words
        norm = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / norm for x in v]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


def get_embeddings() -> Embeddings:
    if settings.ai_embedding_model and settings.ai_resolver_url:
        from langchain_openai import OpenAIEmbeddings

        return OpenAIEmbeddings(
            base_url=settings.ai_resolver_url, model=settings.ai_embedding_model,
            api_key=settings.ai_resolver_api_key or "not-needed", check_embedding_ctx_length=False,
        )
    return HashEmbeddings()
