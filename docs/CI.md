# CI Pipeline

The GitHub Actions workflow lives at:

```text
.github/workflows/ci.yml
```

## Jobs

- Backend tests: installs Python dependencies and runs `pytest`.
- Dashboard build: installs Node dependencies and runs the Next.js production build.
- Configuration validation: parses Kubernetes, Compose, Prometheus, and Grafana provisioning YAML, then validates the Grafana dashboard JSON.
- Docker image build: builds the API container image.
- Secret scan: runs Gitleaks against the repository.

## Local CI

Run the same core checks locally:

```bash
sh scripts/ci-local.sh
```

## Notes

- The workflow assumes the project is pushed to a GitHub repository.
- Docker is required only for the Docker image build job.
- The local environment here does not currently include Docker, so Docker image validation runs in GitHub Actions.
- Replace demo secrets before enabling deployments from CI.
