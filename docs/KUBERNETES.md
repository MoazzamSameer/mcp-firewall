# Kubernetes Deployment

## Included Manifests

- `k8s/namespace.yaml`: isolated namespace with restricted pod security labels.
- `k8s/configmap.yaml`: non-secret gateway configuration.
- `k8s/secret.example.yaml`: example secret values that must be replaced before deployment.
- `k8s/api.yaml`: FastAPI gateway service account, service, and deployment.
- `k8s/postgres.yaml`: local StatefulSet for development or small test clusters.
- `k8s/redis.yaml`: Redis deployment and service for distributed rate limiting.
- `k8s/ingress.yaml`: NGINX ingress example.
- `k8s/hpa.yaml`: horizontal autoscaling for gateway pods.
- `k8s/network-policy.yaml`: default-deny network posture with explicit API, Postgres, Redis, DNS, and HTTPS rules.
- `k8s/prometheus-rules.yaml`: Prometheus alert rule ConfigMap for cluster overlays.
- `k8s/kustomization.yaml`: single entrypoint for `kubectl apply -k`.

## Deploy

```bash
kubectl apply -k k8s
```

## Production Checklist

- Replace `secret.example.yaml` with a sealed secret, external secret, or cloud KMS integration.
- Replace `mcp-firewall-api:local` with a signed registry image.
- Use managed Postgres and Redis for production instead of in-cluster single-replica services.
- Remove `MCP_FIREWALL_BOOTSTRAP_API_KEY` from production secrets.
- Set a real ingress hostname and TLS secret.
- Tune HPA targets from live latency and saturation metrics.
- Confirm your CNI enforces `NetworkPolicy`.
- Add PodDisruptionBudgets once rollout and maintenance windows are defined.

## Image Override

```bash
kubectl set image deployment/mcp-firewall-api api=registry.example.com/mcp-firewall-api:2026.05.24 -n mcp-firewall
```

## Health Check

```bash
kubectl -n mcp-firewall port-forward service/mcp-firewall-api 8080:8080
curl -s http://127.0.0.1:8080/health
```
