from fastapi.testclient import TestClient

from mcp_firewall.server import app


def test_oauth_authorize_returns_dev_callback_url():
    client = TestClient(app)

    response = client.get("/v1/auth/oauth/authorize?tenant_id=tenant-dev")

    assert response.status_code == 200
    payload = response.json()
    assert "authorization_url" in payload
    assert "state=" in payload["authorization_url"]


def test_oauth_callback_issues_token_and_supports_bearer_evaluate():
    client = TestClient(app)
    authorize = client.get("/v1/auth/oauth/authorize?tenant_id=tenant-dev").json()
    callback_url = authorize["authorization_url"].replace("http://127.0.0.1:8080", "")

    callback = client.get(callback_url)

    assert callback.status_code == 200
    token = callback.json()["access_token"]
    evaluate = client.post(
        "/v1/evaluate",
        headers={"authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent-dev",
            "session_id": "oauth-test",
            "tool_name": "http.get",
            "arguments": {"url": "https://example.com/status"},
        },
    )
    assert evaluate.status_code == 200
    assert evaluate.json()["decision"] == "allow"


def test_oauth_callback_rejects_invalid_state():
    client = TestClient(app)

    response = client.get("/v1/auth/oauth/callback?code=bad&state=invalid")

    assert response.status_code == 400
