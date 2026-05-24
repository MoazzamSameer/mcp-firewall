from fastapi.testclient import TestClient

from mcp_firewall.server import app


def test_evaluate_requires_credentials():
    client = TestClient(app)

    response = client.post("/v1/evaluate", json={
        "agent_id": "agent-dev",
        "session_id": "s1",
        "tool_name": "http.get",
        "arguments": {"url": "https://example.com"},
    })

    assert response.status_code == 401


def test_evaluate_with_dev_key_allows_safe_call():
    client = TestClient(app)

    response = client.post(
        "/v1/evaluate",
        headers={"x-api-key": "mcpf_dev_local"},
        json={
            "agent_id": "agent-dev",
            "session_id": "s1",
            "tool_name": "http.get",
            "arguments": {"url": "https://example.com"},
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "allow"

