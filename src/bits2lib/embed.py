"""本地 embedding 服务客户端（OpenAI 兼容 /embeddings）。

适配任何 OpenAI 兼容端点：MLX server、Ollama、llama.cpp server、vLLM 等。
未配置时整个库以 lexical-only 模式工作，不依赖网络。
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class EmbedConfig:
    base_url: str
    model: str = "default"
    api_key: str = "local"
    timeout: float = 120.0

    @classmethod
    def from_env(cls) -> "EmbedConfig | None":
        base = os.environ.get("B2L_EMBED_BASE_URL", "").strip()
        if not base:
            return None
        return cls(
            base_url=base.rstrip("/"),
            model=os.environ.get("B2L_EMBED_MODEL", "").strip() or "default",
            api_key=os.environ.get("B2L_EMBED_API_KEY", "local"),
        )

    def endpoint(self) -> str:
        return self.base_url if self.base_url.endswith("/embeddings") else self.base_url + "/embeddings"


def embed_texts(cfg: EmbedConfig, texts: list[str]) -> list[list[float]]:
    if not texts:
        return []
    resp = httpx.post(
        cfg.endpoint(),
        json={"model": cfg.model, "input": texts},
        headers={"Authorization": f"Bearer {cfg.api_key}"},
        timeout=cfg.timeout,
    )
    resp.raise_for_status()
    data = resp.json()
    items = sorted(data.get("data", []), key=lambda d: d.get("index", 0))
    vecs = [it["embedding"] for it in items]
    if len(vecs) != len(texts):
        raise RuntimeError(f"embedding 返回数量不符: 期望 {len(texts)}，实际 {len(vecs)}")
    return vecs
