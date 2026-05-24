from __future__ import annotations

from pathlib import Path

import yaml


def main() -> int:
    paths = [
        *Path("k8s").glob("*.yaml"),
        Path("docker-compose.yml"),
        Path("observability/prometheus/prometheus.yml"),
        Path("observability/prometheus/rules/mcp-firewall-alerts.yml"),
        Path("observability/grafana/provisioning/datasources/prometheus.yml"),
        Path("observability/grafana/provisioning/dashboards/dashboards.yml"),
    ]
    for path in sorted(paths):
        documents = list(yaml.safe_load_all(path.read_text()))
        if not documents or any(document is None for document in documents):
            raise ValueError(f"{path} has an empty YAML document")
        print(f"ok {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
