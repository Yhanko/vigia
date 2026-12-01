set -eu
export GOTOOLCHAIN=local GOFLAGS=-mod=mod
mkdir -p /app && cd /app && cp /sdk/main.go.txt main.go
go mod init matrix >/dev/null 2>&1
go get "github.com/getsentry/sentry-go@v${SDK_VERSION}" >/dev/null 2>&1
go run .
