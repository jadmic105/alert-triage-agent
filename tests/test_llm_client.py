"""OpenAICompatibleClient against a local fake chat-completions server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from triage.llm import LLMError, OpenAICompatibleClient


class _Handler(BaseHTTPRequestHandler):
    captured: dict = {}

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Handler.captured = {"path": self.path, "api_key": self.headers.get("api-key"), "body": body}
        reply = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {"id": "c1", "type": "function", "function": {"name": "get_ip_reputation", "arguments": '{"ip": "192.0.2.1"}'}},
                            {"id": "c2", "type": "function", "function": {"name": "get_asset", "arguments": "not json"}},
                        ],
                    }
                }
            ]
        }
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://localhost:{srv.server_port}/v1"
    srv.shutdown()


def test_parses_tool_calls_and_sends_auth(server):
    client = OpenAICompatibleClient(base_url=server, api_key="k", model="m", auth_header="api-key")
    reply = client.chat([{"role": "user", "content": "hi"}], tools=[])
    assert _Handler.captured["path"] == "/v1/chat/completions"
    assert _Handler.captured["api_key"] == "k"
    assert _Handler.captured["body"]["temperature"] == 0
    assert reply.tool_calls[0].arguments == {"ip": "192.0.2.1"}
    assert "__unparseable__" in reply.tool_calls[1].arguments


def test_refuses_plain_http_to_remote_hosts():
    with pytest.raises(LLMError, match="https"):
        OpenAICompatibleClient(base_url="http://example.com/v1", api_key="k", model="m")
