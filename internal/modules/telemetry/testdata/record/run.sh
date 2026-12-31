#!/bin/sh
# Records the fixtures again. Then update recordedAt in otlp_sdk_test.go.
set -eu
cd "$(dirname "$0")"
out=$(cd .. && pwd)
docker run --rm -v "$PWD:/sdk:ro" -v "$out:/out" python:3.12-slim-bookworm sh -c '
  pip install --quiet --disable-pip-version-check --no-cache-dir --root-user-action=ignore opentelemetry-sdk==1.38.0 opentelemetry-exporter-otlp-proto-http==1.38.0 &&
  pip list 2>/dev/null | grep opentelemetry-sdk && python /sdk/python.py && chown '"$(id -u):$(id -g)"' /out/python-*' &
docker run --rm -v "$PWD:/sdk:ro" -v "$out:/out" node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f sh -c '
  mkdir /app && cd /app && cp /sdk/node.js . && npm init -y >/dev/null &&
  npm install --legacy-peer-deps --no-audit --no-fund --loglevel=error @opentelemetry/api @opentelemetry/sdk-trace-node @opentelemetry/sdk-logs @opentelemetry/resources \
    @opentelemetry/exporter-trace-otlp-http @opentelemetry/exporter-logs-otlp-http &&
  npm ls --depth=0 && node node.js && chown '"$(id -u):$(id -g)"' /out/node-*' &
wait
