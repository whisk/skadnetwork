#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

GOROOT=$(go env GOROOT)
if [ -f "$GOROOT/lib/wasm/wasm_exec.js" ]; then
	cp "$GOROOT/lib/wasm/wasm_exec.js" "$SCRIPT_DIR/wasm_exec.js"
elif [ -f "$GOROOT/misc/wasm/wasm_exec.js" ]; then
	cp "$GOROOT/misc/wasm/wasm_exec.js" "$SCRIPT_DIR/wasm_exec.js"
else
	echo "wasm_exec.js not found in GOROOT ($GOROOT)" >&2
	exit 1
fi

cd "$REPO_ROOT"
GOOS=js GOARCH=wasm go build -ldflags="-s -w" -o "$SCRIPT_DIR/skadnetwork.wasm" ./internal/wasm/cmd
echo "Built playground/skadnetwork.wasm and copied playground/wasm_exec.js"
