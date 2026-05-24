from fastapi import FastAPI
from fastapi.testclient import TestClient

from mcp_firewall.config import Settings
from mcp_firewall.observability import configure_observability, record_firewall_decision


def test_metrics_endpoint_exposes_custom_metrics():
    app = FastAPI()
    configure_observability(app, Settings(metrics_enabled=True))
    record_firewall_decision("http.get", "allow", 7)
    client = TestClient(app)

    response = client.get("/metrics")

    assert response.status_code == 200
    assert "mcp_firewall_decisions_total" in response.text
    assert "http.get" in response.text
