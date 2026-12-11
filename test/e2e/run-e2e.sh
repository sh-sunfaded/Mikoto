#!/usr/bin/env bash
# run-e2e.sh — e2e 雛形。実機 devhost で DEVHOST.md と併せて使う。
# 使い方: sudo ./test/e2e/run-e2e.sh <mikoto-binary> <leaky-binary>
set -euo pipefail

MIKOTO="${1:?mikoto バイナリのパス}"
LEAKY="${2:?leaky バイナリのパス}"

DUR="${DURATION:-10}"

"$LEAKY" &
LPID=$!
trap 'kill $LPID 2>/dev/null || true' EXIT
sleep 2

echo "== probe =="
"$MIKOTO" probe || true
echo "== trend (${DUR}s) =="
"$MIKOTO" trend --pid "$LPID" --duration "$DUR" || rc=$?
echo "trend exit code: ${rc:-0}"
echo "== scan =="
"$MIKOTO" scan --pid "$LPID" || rc2=$?
echo "scan exit code: ${rc2:-0}"
