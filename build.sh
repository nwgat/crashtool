#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="crashtool"
OUT_EXE="CrashTool.exe"

cd "$PROJECT_DIR"

echo "Fetching dependencies..."
go mod tidy

echo "Generating Windows resource (.syso)..."
go run github.com/tc-hib/go-winres@latest make --in winres.json --arch amd64

echo "Building $OUT_EXE..."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -H windowsgui" -o "../$OUT_EXE" .

cd ..
echo "Done! Built $(pwd)/$OUT_EXE"
