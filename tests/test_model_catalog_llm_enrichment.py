# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""ModelCatalog's LLM enrichment asks the gateway for one chat completion on
the inference surface (`/v1/*`), with this container's service key as the
bearer. `/api/inference` takes a user or an exchanged token, not a service key.

The gateway here is an httpx transport that admits a service key as
`gateway-rust/src/auth.rs` does: on `/v1/*` and `/api/external/*` only."""
from __future__ import annotations

import json

import httpx
import pytest

import noomesh.pipeline.llm as llm
from noomesh.cluster.model_catalog import ModelCatalog

KEY = "test-service-key"
GATEWAY = "https://gw.test:8080"


@pytest.fixture
def gateway(monkeypatch):
    seen: list[httpx.Request] = []
    answer = [{"id": "org/m1", "tool_parser": "hermes", "tool_calling": True,
               "reasoning": True, "agentic_quality": "good"}]

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        on_surface = request.url.path.startswith(("/v1/", "/api/external/"))
        if not on_surface or request.headers.get("authorization") != f"Bearer {KEY}":
            return httpx.Response(401, json={"code": "unauthenticated"})
        content = "Here it is:\n" + json.dumps(answer)
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": content}}]})

    real = httpx.AsyncClient
    monkeypatch.setattr(llm.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handle), timeout=kw.get("timeout")))
    monkeypatch.delenv("NOO_GATEWAY_KEY_FILE", raising=False)
    monkeypatch.setenv("NOO_GATEWAY_KEY", KEY)
    return seen


async def test_enrichment_presents_the_service_key_on_the_inference_surface(gateway, tmp_path):
    cat = ModelCatalog(cache_file=tmp_path / "model_cache.json")
    models = await cat._llm_enrich_batch([{"id": "org/m1"}, {"id": "org/m2"}], GATEWAY)

    assert len(gateway) == 1
    req = gateway[0]
    assert (req.method, str(req.url)) == ("POST", f"{GATEWAY}/v1/chat/completions")
    assert req.headers["authorization"] == f"Bearer {KEY}"
    assert "org/m1" in json.loads(req.content)["messages"][-1]["content"]
    assert models[0] == {"id": "org/m1", "tool_parser": "hermes", "tool_calling": True,
                         "reasoning": True, "agentic_quality": "good"}
    assert models[1] == {"id": "org/m2"}, "a model the answer does not name is unchanged"


async def test_a_refused_call_leaves_the_models_unchanged(gateway, monkeypatch, tmp_path):
    monkeypatch.setenv("NOO_GATEWAY_KEY", "another-key")
    cat = ModelCatalog(cache_file=tmp_path / "model_cache.json")
    assert await cat._llm_enrich_batch([{"id": "org/m1"}], GATEWAY) == [{"id": "org/m1"}]
    assert len(gateway) == 1


async def test_llm_call_uses_the_containers_gateway_unless_one_is_named(gateway, monkeypatch):
    monkeypatch.delenv("PIPELINE_GATEWAY_URL", raising=False)
    monkeypatch.setenv("NOO_GATEWAY_URL", "https://own.test:8080/")
    await llm.llm_call("hi")
    await llm.llm_call("hi", gateway_url=GATEWAY + "/")
    assert [str(r.url) for r in gateway] == [
        "https://own.test:8080/v1/chat/completions", f"{GATEWAY}/v1/chat/completions"]
