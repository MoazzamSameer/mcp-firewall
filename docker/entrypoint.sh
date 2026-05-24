#!/usr/bin/env sh
set -eu

if [ -n "${MCP_FIREWALL_DATABASE_URL:-}" ]; then
  echo "MCP Firewall starting with SQL persistence enabled."
else
  echo "MCP Firewall starting with local JSONL persistence."
fi

exec "$@"
