import json

import httpx
import pytest
from aegis.providers.anthropic import AnthropicAdapter
from aegis.providers.base import ProviderError
from aegis.providers.gemini import GeminiAdapter
from aegis.providers.openai_compat import OpenAICompatibleAdapter


def test_openai_compat_chat_and_headers():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "gpt-test",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "hello"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
            },
        )

    adapter = OpenAICompatibleAdapter(
        name="openai",
        base_url="https://api.example.com/v1",
        api_key="test-key-value",
        transport=httpx.MockTransport(handler),
    )

    response = __import__("asyncio").run(adapter.chat({"model": "gpt-test", "messages": [{"role": "user", "content": "hi"}]}))
    assert captured["url"] == "https://api.example.com/v1/chat/completions"
    assert captured["auth"] == "Bearer test-key-value"
    assert captured["body"]["stream"] is False
    assert response["choices"][0]["message"]["content"] == "hello"


def test_openai_compat_stream():
    sse = (
        b'data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}\n\n'
        b'data: {"id":"c1","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}\n\n'
        b'data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
        b"data: [DONE]\n\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=sse, headers={"content-type": "text/event-stream"})

    adapter = OpenAICompatibleAdapter(
        name="local",
        base_url="http://localhost:11434/v1",
        api_key="ollama",
        transport=httpx.MockTransport(handler),
    )

    async def collect():
        return [chunk async for chunk in adapter.stream_chat({"model": "llama3", "messages": []})]

    chunks = __import__("asyncio").run(collect())
    assert len(chunks) == 3
    assert chunks[1]["choices"][0]["delta"]["content"] == "hi"
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"


def test_anthropic_chat_and_stream():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        if captured["body"].get("stream"):
            sse = (
                b'data: {"type":"message_start","message":{"model":"claude-test"}}\n\n'
                b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hi "}}\n\n'
                b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"there"}}\n\n'
                b'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":4,"output_tokens":2}}\n\n'
                b'data: {"type":"message_stop"}\n\n'
            )
            return httpx.Response(200, content=sse)
        return httpx.Response(
            200,
            json={
                "id": "msg_1",
                "model": "claude-test",
                "content": [{"type": "text", "text": "Hello"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 5},
            },
        )

    adapter = AnthropicAdapter(
        name="anthropic",
        base_url="https://api.anthropic.com",
        api_key="test-key-value",
        transport=httpx.MockTransport(handler),
    )

    response = __import__("asyncio").run(
        adapter.chat(
            {
                "model": "claude-test",
                "messages": [
                    {"role": "system", "content": "be brief"},
                    {"role": "user", "content": "hi"},
                ],
            }
        )
    )
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    assert captured["headers"]["x-api-key"] == "test-key-value"
    assert captured["body"]["system"] == "be brief"
    assert response["choices"][0]["message"]["content"] == "Hello"
    assert response["usage"]["total_tokens"] == 15

    async def collect():
        return [chunk async for chunk in adapter.stream_chat({"model": "claude-test", "messages": [{"role": "user", "content": "hi"}]})]

    chunks = __import__("asyncio").run(collect())
    content = "".join(c["choices"][0]["delta"].get("content", "") for c in chunks)
    assert content == "Hi there"
    assert any(c["choices"][0]["finish_reason"] == "stop" for c in chunks)


def test_gemini_chat():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["key"] = request.headers.get("x-goog-api-key")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "responseId": "gem-1",
                "candidates": [{"content": {"parts": [{"text": "Hey"}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 2, "totalTokenCount": 7},
            },
        )

    adapter = GeminiAdapter(
        name="gemini",
        base_url="https://generativelanguage.googleapis.com",
        api_key="test-key-value",
        transport=httpx.MockTransport(handler),
    )
    response = __import__("asyncio").run(
        adapter.chat(
            {
                "model": "gemini-2.5-flash",
                "messages": [
                    {"role": "system", "content": "sys"},
                    {"role": "user", "content": "hello"},
                ],
                "max_tokens": 64,
            }
        )
    )
    assert captured["url"].endswith("/v1beta/models/gemini-2.5-flash:generateContent")
    assert captured["key"] == "test-key-value"
    assert captured["body"]["systemInstruction"]["parts"][0]["text"] == "sys"
    assert response["choices"][0]["message"]["content"] == "Hey"
    assert response["usage"]["total_tokens"] == 7


def test_provider_error_on_http_401():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "bad key"}})

    adapter = OpenAICompatibleAdapter(
        name="openai",
        base_url="https://api.example.com/v1",
        api_key="bad",
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(ProviderError) as exc:
        __import__("asyncio").run(adapter.chat({"model": "m", "messages": []}))
    assert exc.value.status_code == 401
    assert "bad key" in exc.value.message


def test_provider_router_resolution(monkeypatch):
    import asyncio

    from aegis import db
    from aegis.providers.router import ProviderRouter
    from aegis.security import encrypt_value

    async def run():
        await db.init_db()
        factory = db.get_session_factory()
        async with factory() as session:
            session.add(db.Tenant(id="router-tenant", name="Router", slug="router-tenant"))
            session.add_all(
                [
                    db.Provider(
                        id="p-openai",
                        tenant_id="router-tenant",
                        name="OpenAI",
                        kind="openai_compatible",
                        base_url="https://api.openai.com/v1",
                        api_key_encrypted=encrypt_value("test-key-value", purpose="provider", tenant_id="router-tenant"),
                        default_model="gpt-4o-mini",
                        models=["gpt-4o-mini"],
                        priority=10,
                        enabled=True,
                    ),
                    db.Provider(
                        id="p-local",
                        tenant_id="router-tenant",
                        name="Local",
                        kind="openai_compatible",
                        base_url="http://localhost:11434/v1",
                        default_model="llama3.1",
                        models=["llama3.1"],
                        priority=20,
                        enabled=True,
                    ),
                ]
            )
            await session.commit()
            router = ProviderRouter(session, "router-tenant")
            candidates = await router.candidate_rows("llama3.1")
            assert candidates[0][0].name == "Local"
            assert candidates[0][1] == "llama3.1"
            assert len(candidates) == 2
            candidates = await router.candidate_rows("OpenAI/gpt-4o-mini")
            assert candidates[0][0].name == "OpenAI"
            models = await router.list_models()
            assert {"id": "Local/llama3.1", "provider": "Local", "model": "llama3.1"}.items() <= next(
                m for m in models if m["id"] == "Local/llama3.1"
            ).items()

            class FakeAdapter:
                async def chat(self, payload):
                    return {"choices": [{"message": {"content": payload["model"]}}]}

            def fake_adapter_from_row(row, tenant_id=None):
                return FakeAdapter()

            monkeypatch.setattr("aegis.providers.router.adapter_from_row", fake_adapter_from_row)
            response, provider_name, model = await router.chat({"model": "llama3.1", "messages": []})
            assert provider_name == "Local"
            assert model == "llama3.1"
            assert response["choices"][0]["message"]["content"] == "llama3.1"

    asyncio.run(run())
