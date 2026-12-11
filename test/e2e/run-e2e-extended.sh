#!/usr/bin/env bash
# run-e2e-extended.sh — Mikoto 拡張 e2e テストスイート (devhost 実機専用、sudo 必須)。
#
# 使い方: bash test/e2e/run-e2e-extended.sh <mikoto-binary>
#
# 6ケース:
#   A) malloc リーカー (leaky)        : scan exit=1, stack に leaky.c 含む, libbpf 直叩き確認 ("Attached 2 probes" 無し)
#   B) クリーンプロセス (clean)       : scan exit=0, verdict Clean
#   C) calloc リーカー (leaky_calloc)   : scan exit=1, stack に leaky_calloc.c 含む
#   D) pid フィルタ (leaky 1MiB/s + leaky_fast 2MiB/s 同時起動し slow 側だけ scan)
#        : sizeBytes が 3MiB〜8MiB なら pid フィルタ OK (漏れると約15MiB)
#   E) 存在しない pid 99999999          : クラッシュせず exit 0 (Clean)
#   F) sudo 無しで probe                 : capsEff [] で exit 0
#
# 終了コード: FAIL が 1件でもあれば 1、全 PASS なら 0。
set -uo pipefail

MIKOTO="${1:?usage: run-e2e-extended.sh <mikoto-binary>}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FIX="$ROOT/test/fixtures"
WORK=/tmp/mikoto-ext
mkdir -p "$WORK"

# sudo 認証を最初に一度だけ通しておく (初回パスワード確認で後続の sudo が詰まらないように)
sudo -v

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS: $1"; }
ng() { FAIL=$((FAIL + 1)); echo "FAIL: $1"; }

clang -O0 -g -o "$WORK/leaky"        "$FIX/leaky.c"
clang -O0 -g -o "$WORK/clean"        "$FIX/clean.c"
clang -O0 -g -o "$WORK/leaky_calloc" "$FIX/leaky_calloc.c"
clang -O0 -g -o "$WORK/leaky_fast"   "$FIX/leaky_fast.c"

start_bg() { # start_bg <binary> -> 最新 pid を返す (見つかるまで最大10秒待つ)
    sudo unshare --fork --pid --mount-proc "$1" >/dev/null 2>&1 &
    local name pid="" tries=0
    name="$(basename "$1")"
    while [ $tries -lt 10 ]; do
        sleep 1
        pid="$(pgrep -n -x "$name" || true)"
        [ -n "$pid" ] && break
        tries=$((tries + 1))
    done
    echo "$pid"
}

stop_all() {
    for b in leaky clean leaky_calloc leaky_fast; do
        sudo pkill -x "$b" 2>/dev/null || true
    done
}
trap stop_all EXIT

scan_pid() { # scan_pid <pid> : 標準出力+stderr を返す (exit code は $?)
    sudo env PATH="$PATH" "$MIKOTO" scan --pid "$1" 2>&1
}

size_bytes_of() { # size_bytes_of <scan-output> : 最初の sizeBytes を抽出
    printf '%s' "$1" | grep -o '"sizeBytes": *[0-9]*' | head -1 | grep -o '[0-9]*$'
}

echo "== case A: malloc leaker (libbpf 直叩き確認) =="
PA=$(start_bg "$WORK/leaky")
if [ -z "$PA" ]; then
    ng "A0 leaky の pid を取得できず"
else
OUTA=$(scan_pid "$PA"); RCA=$?
printf '%s\n' "$OUTA" | tail -20
{ [ "$RCA" -eq 1 ] && printf '%s' "$OUTA" | grep -q '"verdict"'; } && ok "A1 scan exit=1 かつレポート出力あり" || ng "A1 scan exit=$RCA (期待 1、かつクラッシュでないこと)"
printf '%s' "$OUTA" | grep -q 'leaky\.c:' && ok "A2 stack に leaky.c 含む" || ng "A2 stack に leaky.c 無し"
if printf '%s' "$OUTA" | grep -q 'Attached 2 probes'; then
    ng "A3 bpftrace フォールバックに落ちている (libbpf 直叩きでない)"
else
    ok "A3 libbpf 直叩きで動作 (bpftrace フォールバック無し)"
fi
fi
stop_all

echo "== case B: clean process =="
PB=$(start_bg "$WORK/clean")
if [ -z "$PB" ]; then ng "B0 clean の pid を取得できず"; else
OUTB=$(scan_pid "$PB"); RCB=$?
printf '%s\n' "$OUTB" | tail -5
[ "$RCB" -eq 0 ] && ok "B1 scan exit=0" || ng "B1 scan exit=$RCB (期待 0)"
printf '%s' "$OUTB" | grep -q '"verdict": "Clean"' && ok "B2 verdict=Clean" || ng "B2 verdict が Clean でない"
fi
stop_all

echo "== case C: calloc leaker =="
PC=$(start_bg "$WORK/leaky_calloc")
if [ -z "$PC" ]; then ng "C0 leaky_calloc の pid を取得できず"; else
OUTC=$(scan_pid "$PC"); RCC=$?
printf '%s\n' "$OUTC" | tail -20
[ "$RCC" -eq 1 ] && ok "C1 scan exit=1" || ng "C1 scan exit=$RCC (期待 1)"
printf '%s' "$OUTC" | grep -q 'leaky_calloc\.c:' && ok "C2 stack に leaky_calloc.c 含む" || ng "C2 stack に leaky_calloc.c 無し"
fi
stop_all

echo "== case D: pid filter (slow 1MiB/s + fast 2MiB/s 同時起動) =="
PS=$(start_bg "$WORK/leaky")
PF=$(start_bg "$WORK/leaky_fast")
if [ -z "$PS" ] || [ -z "$PF" ]; then ng "D0 leaky/leaky_fast の pid を取得できず (slow=${PS:-none} fast=${PF:-none})"; else
sleep 2
OUTD=$(scan_pid "$PS"); RCD=$?
printf '%s\n' "$OUTD" | tail -8
SB=$(size_bytes_of "$OUTD")
echo "slow pid=$PS fast pid=$PF sizeBytes=$SB"
[ "$RCD" -eq 1 ] && ok "D1 scan exit=1" || ng "D1 scan exit=$RCD (期待 1)"
if [ -n "$SB" ] && [ "$SB" -gt 3000000 ] && [ "$SB" -lt 8000000 ]; then
    ok "D2 sizeBytes=$SB は slow 側のみ (pid フィルタ OK)"
else
    ng "D2 sizeBytes=${SB:-none} が 3MiB〜8MiB の範囲外 (pid フィルタ漏れの疑い)"
fi
fi
stop_all

echo "== case E: 存在しない pid =="
OUTE=$(scan_pid 99999999); RCE=$?
printf '%s\n' "$OUTE" | tail -3
if [ "$RCE" -eq 0 ] || [ "$RCE" -eq 2 ]; then
    ok "E1 クラッシュせず exit=$RCE"
else
    ng "E1 exit=$RCE (クラッシュしていないこと)"
fi
printf '%s' "$OUTE" | grep -q '総合判定' && ok "E2 レポート出力あり" || ng "E2 レポート出力が無い"

echo "== case F: sudo 無し probe =="
OUTF=$("$MIKOTO" probe 2>&1); RCF=$?
printf '%s\n' "$OUTF" | head -3
[ "$RCF" -eq 0 ] && ok "F1 probe exit=0" || ng "F1 probe exit=$RCF (期待 0)"
printf '%s' "$OUTF" | grep -q '"capsEff": *\[\]' && ok "F2 capsEff 空 (非特権)" || ng "F2 capsEff が空でない"

echo "== case G: scan all processes (--pid 無し、leaky 実行中) =="
PG=$(start_bg "$WORK/leaky")
if [ -z "$PG" ]; then
    ng "G0 leaky の pid を取得できず"
else
    OUTG=$(sudo env PATH="$PATH" "$MIKOTO" scan 2>&1); RCG=$?
    printf '%s\n' "$OUTG" | grep -E '総合判定|"verdict"' | head -2
    [ "$RCG" -eq 1 ] && ok "G1 scan-all exit=1" || ng "G1 scan-all exit=$RCG (期待 1)"
    printf '%s' "$OUTG" | grep -q 'leaky\.c:' && ok "G2 全プロセススキャンで leaky.c を検出" || ng "G2 leaky.c が出ない"
fi
stop_all

echo
echo "================ 結果: PASS=$PASS FAIL=$FAIL ================"
[ "$FAIL" -eq 0 ]
