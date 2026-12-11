# e2e 実機検収手順書 (devhost = NixOS 26.11, kernel 7.3.4)

このサンドボックス環境 (Debian コンテナ、JVM/clang 無、ネット隔離) ではビルドも仮想環境も不可。
以下はすべて **実機 devhost** で実施する。2026-12-11 本人指示: 「テストは実機で仮想環境をたてて、
わざとメモリリークをおこさせ、それをチェックするかたち」が正本。

## 0. 前提ツール (nix shell で一時導入)

    nix shell nixpkgs#jdk17 nixpkgs#sbt nixpkgs#clang nixpkgs#libbpf nixpkgs#bpftrace nixpkgs#elfutils nixpkgs#zlib nixpkgs#zstd nixpkgs#boehmgc nixpkgs#binutils

# ※binutils は scan の caller-PC 還元で使う addr2line 用。これが無いとスタックは
#   "exe+0xOFFSET (unsymbolized)"止まりになる (leaky.c:行 までは還元されない)

boehm GC はシステムの libgc (bdwgc) を要求する (gc/gc.h と -lgc)。
`nix shell` は NIX_CFLAGS_COMPILE / NIX_LDFLAGS を設定しないことがあるため、unwrapped clang はそれらを読まない。
確実にするため store パスを `nix build --print-out-paths` で直接取り、CPATH / LIBRARY_PATH に入れる
(これを忘れると 'gc/gc.h' not found や -lbpf not found になる):

    # ヘッダ: boehmgc の dev output (gc/gc.h を含む)
    GC_DEV=$(nix build 'nixpkgs#boehmgc^dev' --no-link --print-out-paths)
    export CPATH="$GC_DEV/include${CPATH:+:$CPATH}"
    # ライブラリ: リンク対象すべての out output の lib
    # ※libbpf 等は .so シンボリックリンクが dev output 側にあるので dev の lib も LIBRARY_PATH に入れる
    #   (out だけだと -lbpf が undefined reference になる)
    for p in boehmgc libbpf elfutils zlib zstd; do
      out=$(nix build "nixpkgs#$p^out" --no-link --print-out-paths)
      export LIBRARY_PATH="$out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
      export NIX_LDFLAGS="-L$out/lib${NIX_LDFLAGS:+ $NIX_LDFLAGS}"   # wrapped clang は NIX_LDFLAGS を link に足す
      dev=$(nix build "nixpkgs#$p^dev" --no-link --print-out-paths 2>/dev/null || true)
      if [ -n "$dev" ] && [ -d "$dev/lib" ]; then export LIBRARY_PATH="$dev/lib:$LIBRARY_PATH"; export NIX_LDFLAGS="-L$dev/lib${NIX_LDFLAGS:+ $NIX_LDFLAGS}"; fi
    done

## 1. mikoto のビルド

    cd /path/to/Mikoto
    rm -rf target           # 【重要】sbt 2.x はタスク結果をディスクキャッシュする。linkingOptions 追加前の
                            # 古い nativeConfig がキャッシュから復元されると -lbpf が link に乗らず
                            # undefined reference になるので、nativeConfig 変更後は必ず target を消す
    sbt shutdown || true    # 【重要】sbt 2.x はバックグラウンドサーバを使い回す。
                            # 古いサーバは起動時の環境変数 (CPATH/LIBRARY_PATH) を引きずるので
                            # 必ず shutdown してから起動し直す (でないと gc/gc.h not found が消えない)
    sbt nativeLink          # -> target/out/native0.5/scala-3.9.0/mikoto/mikoto (単一ネイティブバイナリ)
                            # ※sourceGenerators が clang -target bpf で memleak.bpf.c を .o 化して埋め込むので nix shell の clang が必須
                            # ※nix の wrapped clang が --target bpf を拒否する場合は nixpkgs#llvmPackages.clang-unwrapped を追加 (build.sbt は clang → clang-unwrapped の順に試す)
                            # (sbt 2 + SN 0.5 系の出力パス。面倒なら: BIN=$(find target -type f -perm -u+x -not -path '*classes*' -not -name '*.o' | head -1)   #リンク済み実行ファイルを直接特定 (名前は sbt 'show Compile/nativeLink' でも確認可))

## 2. 故意リークプロセスの準備

    clang -O0 -g -o /tmp/leaky test/fixtures/leaky.c

## 3. 仮想環境 (名前空間隔離) で leaky を起動

unshare 方式 (手軽。NixOS は非特権ユーザ名前空間がデフォルト無効なので sudo 必須):

    sudo unshare --fork --pid --mount-proc /tmp/leaky &
    # ※PID名前空間内のPIDではなくホスト側PIDを取るなら pgrep leaky

または systemd-nspawn 方式 (本格): ブート可能な最小ツリーを用意して nspawn で起動。

## 4. mikoto で検査 — まずは正本ランナーで一括実行

    BIN=$(find target -type f -perm -u+x -not -path '*classes*' -not -name '*.o' | head -1)
    clang -O0 -g -o /tmp/leaky test/fixtures/leaky.c
    bash test/e2e/run-e2e.sh "$BIN" /tmp/leaky   # 実行ビット無くても動くよう bash 経由で。中で sudo unshare 起動〜probe/trend/scan〜片付けまでやる

手動でやる場合 (sudo は secure_path で PATH を落とすので `sudo env PATH="$PATH"` で回す):

    "$BIN" probe
    sudo env PATH="$PATH" "$BIN" trend --pid $(pgrep -n leaky) --duration 10
    sudo env PATH="$PATH" "$BIN" scan  --pid $(pgrep -n leaky)

# ※bpftrace を検出させたい場合はこの nix shell 内で e2e を実行する (probe の externalTools に載る)

## 5. 検収基準 (SPEC.md §9 と同じ)

- trend: verdict が DefinitelySuspect、RssAnon 傾きが正
- scan (eBPF有効環境): verdict が DefinitelySuspect、stack に leaky.c の malloc 行が出る
- 終了コードが 1 (疑いあり)

### scan の eBPF フォールバック方式 (2026-12-11 変更)

- ustack を map キーにする方式は廃止 (カーネルのスタック写像の都合で map_update_elem が
  E2BIG "Argument list too long" になる環境があるため)。
- 現在は `uprobe:libc:malloc { $c = *((int64 *)reg("sp")); @[$c] = sum(arg0); }` で
  呼び出し元リターンアドレスごとの要求バイト合計だけを取り、/proc/<pid>/maps の exe ベースから
  vaddr を計算して addr2line にかけ、leaky.c:行 に還元している

## 6.片付け

    sudo pkill -x leaky; unshare の残プロセスがいれば sudo kill   # leaky は sudo unshare 配下で root 起動のため sudo 必須

## 7. 拡張 e2e テストスイート (2026-12-12 追加)

`test/e2e/run-e2e-extended.sh` は 6ケースを自動判定する (PASS/FAIL 集計つき、FAIL>0 なら exit 1):

- A) malloc リーカー: scan exit=1、stack に leaky.c、libbpf 直叩き確認 (bpftrace の "Attached 2 probes" が出ない)
- B) クリーンプロセス (clean.c): scan exit=0、verdict Clean
- C) calloc リーカー (leaky_calloc.c): scan exit=1、stack に leaky_calloc.c
- D) pid フィルタ検証: leaky (1MiB/s) と leaky_fast (2MiB/s) を同時起動し slow 側だけ scan。
     sizeBytes が 3MiB〜8MiB なら pid フィルタ OK (フィルタ漏れなら約15MiB になる)
- E) 存在しない pid 99999999: クラッシュせず exit 0
- F) sudo 無し probe: capsEff [] で exit 0

BPF は malloc/calloc/realloc の 3uprobe 対応に拡張済み (on_malloc/on_calloc/on_realloc、
要求バイトはそれぞれ arg0 / arg0*arg1 / arg1)。実行:

    BIN=$(find target -type f -perm -u+x -not -path '*classes*' -not -name '*.o' | head -1)
    bash test/e2e/run-e2e-extended.sh "$BIN"

期待: `結果: PASS=13 FAIL=0` (A:3, B:2, C:2, D:2, E:2, F:2)

## 8. 未開放 (outstanding) 方式への改訂 (2026-12-12)

実機の非リークプロセス (niri) で「要求バイト総和 (gross)」方式が 12.4MB/5s の誤検出を出したため、
リーク判定を「現時点で未開放のアロケーション」に改訂した。

- BPF: malloc/calloc/realloc の entry uprobe で {size, caller} を pending (key=pid_tgid) へ保存、
  uretprobe で返り値 ptr が非0なら allocs (key=ptr, value={size, caller, oldptr}) へ記録。
  free の uprobe と realloc の旧 ptr で allocs から delete。残ったものだけがリーク候補
- Scala: entry/uretprobe を各シンボルで attach (uretprobe は attach_uprobe の retprobe=1、
  UprobeOpts では _4 が retprobe フラグ、_3 は offset)、allocs の value は struct alloc_info なので
  先頭16バイトだけ読む。stack には ptr=0x… も付く
- bpftrace フォールバックも同じ outstanding 方式 (@a[ptr]=size, @ac[ptr]=caller, freeでdelete)

検証 (devhost):

    # 拡張e2eは従来どおり (leaky は free しないので outstanding ≈ gross で 5MiB 前後のまま PASS=13 想定)
    bash test/e2e/run-e2e-extended.sh "$BIN"

    # 実機の非リークプロセス (niri) は今度は Clean か、あってもごく小さい findings のはず
    sudo env PATH="$PATH" "$BIN" scan --pid "$(pgrep -n -x niri)"

## 9. 全プロセス一括スキャン (2026-12-12 追加)

`scan` に `--pid` を付けないと全プロセス対象になる (内部は config pid=0 = フィルタ無効)。
スタック還元は `/proc/*/maps` を走査して caller を含むマッピングを探す方式 (出力に pid= が付く)。

    sudo env PATH="$PATH" "$BIN" scan > /tmp/scan-all.txt 2>&1; echo "exit=$?"
    grep -E "総合判定|pid=|sizeBytes" /tmp/scan-all.txt | head -20

拡張e2e にも case G (scan-all で leaky 検出) を追加済み。期待: 結果 PASS=15 FAIL=0。
