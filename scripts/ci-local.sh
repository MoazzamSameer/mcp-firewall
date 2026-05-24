#!/usr/bin/env sh
set -eu

python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
python scripts/validate_yaml.py

cd dashboard
npm ci
npm run build
