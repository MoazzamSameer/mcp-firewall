from fastapi.testclient import TestClient

from mcp_firewall.server import app


def test_login_issues_jwt_and_evaluate_accepts_bearer_token():
    client = TestClient(app)

    login_response = client.post("/v1/auth/login", json={
        "tenant_id": "tenant-dev",
        "email": "security@example.com",
        "password": "mcpf-dev-password",
    })

    assert login_response.status_code == 200
    token = login_response.json()["access_token"]

    evaluate_response = client.post(
        "/v1/evaluate",
        headers={"authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent-dev",
            "session_id": "jwt-test",
            "tool_name": "http.get",
            "arguments": {"url": "https://example.com/status"},
        },
    )

    assert evaluate_response.status_code == 200
    assert evaluate_response.json()["decision"] == "allow"


def test_login_rejects_bad_password():
    client = TestClient(app)

    response = client.post("/v1/auth/login", json={
        "tenant_id": "tenant-dev",
        "email": "security@example.com",
        "password": "wrong",
    })

    assert response.status_code == 401
