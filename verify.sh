#!/usr/bin/env bash
set -euo pipefail
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off
cd "$(dirname "$0")"

echo "[1/3] Checking shell syntax and Go formatting..."
bash -n pack.sh verify.sh
test -z "$(gofmt -l .)"

echo "[2/3] Running go vet (host + linux/amd64 + linux/arm64) and -race tests..."
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...

echo "[3/3] zteplus-plugin-box runtime unit verification OK."
