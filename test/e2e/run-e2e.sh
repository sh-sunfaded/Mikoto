#!/usr/bin/env bash
# run-e2e.sh — e2e 正本ランナー (devhost実機専用。NixOSでは非特権userns無効なので内部でsudoを使う)
# 使い方: bash test/e2e/run-e2e.sh <mikoto-binary> <leaky-binary>   (nix shell 内で実行すると bpftrace も検出される)
set -euo pipefail

MIKOTO="${1:?mikoto バイナリのパス}"
LEAKY="${2:?leaky バイナリのパス}"
DUR="${DURATION:-10}"

echo "mikoto=$MIKOTO leaky=$LEAKY dur=${DUR}s"

cleanup() { sudo pkill -x "$(basename "$LEAKY")" 2>/dev/null || true; }
trap cleanup EXIT

# 仮想環境 (PID名前空間) で故意リークプロセスを起動
sudo unshare --fork --pid --mount-proc "$LEAKY" &
sleep 2
# pgrep -x は comm完全一致、-f はコマンドライン部分一致のフォールバック
LPID=$(pgrep -n -x "$(basename "$LEAKY")" 2>/dev/null || pgrep -n -f "$LEAKY" 2>/dev/null || true)
if [ -z "${LPID:-}" ]; then
  echo "ERROR: leaky プロセスが見つかりません"
  exit 1
fi
echo "leaky pid=$LPID"

echo "== probe =="
"$MIKOTO" probe || true

echo "== trend (${DUR}s) =="
# sudo は secure_path で PATH を落とすので env 経由で PATH を渡す (bpftrace検出のため)
sudo env PATH="$PATH" "$MIKOTO" trend --pid "$LPID" --duration "$DUR" || echo "trend exit=$?"

echo "== scan =="
sudo env PATH="$PATH" "$MIKOTO" scan --pid "$LPID" || echo "scan exit=$?"
