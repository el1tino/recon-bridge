"""Both front-ends, the MCP server and the OpenAI bridge, offer the same tools
and pass a refusal on to the model."""

import json
import sys
import types

import anyio
import pytest
from mcp import Client

from recon_bridge import bridge_openai, server
from recon_bridge.context import Context
from recon_bridge.tools import REGISTRY

SCOPE = """
    expires: "2099-01-01"
    allow:
      hosts: [app.acme.example]
"""


def test_the_server_offers_every_tool_with_the_same_arguments():
    async def list_tools():
        async with Client(server.build_server()) as client:
            return (await client.list_tools()).tools

    offered = {t.name: set(t.input_schema.get("properties", {})) for t in anyio.run(list_tools)}

    assert offered == {spec.name: set(spec.parameters.get("properties", {})) for spec in REGISTRY}


def test_the_server_reports_a_refusal(bench, monkeypatch):
    monkeypatch.setattr(server, "_ctx", bench(SCOPE).ctx)

    async def call():
        async with Client(server.build_server()) as client:
            return await client.call_tool("dns_lookup", {"host": "elsewhere.example"})

    assert anyio.run(call).content[0].text.startswith("REFUSED:")


def test_the_server_explains_a_bad_scope_file(tmp_path, monkeypatch):
    (tmp_path / "scope.yaml").write_text("allow:\n  hosts: '*.acme.example'\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("RECON_BRIDGE_SCOPE", raising=False)
    monkeypatch.setattr(server, "_ctx", None)
    monkeypatch.setattr(sys, "argv", ["server", "--check"])

    with pytest.raises(SystemExit) as stop:
        server.main()

    assert "allow.hosts must be a list" in str(stop.value)


@pytest.fixture
def openai_api(bench, monkeypatch):
    """A made-up OpenAI: it asks for one tool, then answers. Returns the requests."""
    requests = []

    def create(**request):
        requests.append(json.loads(json.dumps(request)))
        call = types.SimpleNamespace(
            id="1",
            function=types.SimpleNamespace(name="dns_lookup", arguments='{"host": "elsewhere.example"}'),
        )
        first = len(requests) == 1
        message = types.SimpleNamespace(content="done", tool_calls=[call] if first else None)
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=message)])

    completions = types.SimpleNamespace(create=create)
    client = types.SimpleNamespace(chat=types.SimpleNamespace(completions=completions))
    monkeypatch.setitem(sys.modules, "openai", types.SimpleNamespace(OpenAI=lambda: client))
    monkeypatch.setattr(Context, "bootstrap", lambda: bench(SCOPE).ctx)
    monkeypatch.delenv("RECON_BRIDGE_OPENAI_MODEL", raising=False)
    return requests


def test_the_bridge_passes_a_refusal_to_the_model(openai_api):
    assert bridge_openai.run("look it up") == "done"
    assert openai_api[1]["messages"][-1]["content"].startswith("REFUSED:")


def test_the_bridge_uses_a_model_that_is_not_being_shut_down(openai_api):
    # OpenAI shuts gpt-4o down on 14 January 2027 and names gpt-6-luna as the
    # replacement. That model only accepts tools with reasoning_effort "none".
    bridge_openai.run("look it up")
    assert openai_api[0]["model"] == "gpt-6-luna"
    assert openai_api[0]["reasoning_effort"] == "none"


def test_another_model_can_be_chosen(openai_api, monkeypatch):
    monkeypatch.setenv("RECON_BRIDGE_OPENAI_MODEL", "my-local-model")
    bridge_openai.run("look it up")
    assert openai_api[0]["model"] == "my-local-model"
    assert "reasoning_effort" not in openai_api[0]  # other servers may not know it
