# e2e 実機検収手順書 (devhost = NixOS 26.11, kernel 7.3.4)

このサンドボックス環境 (Debian コンテナ、JVM/clang 無、ネット隔離) ではビルドも仮想環境も不可。
以下はすべて **実機 devhost** で実施する。2026-12-11 本人指示: 「テストは実機で仮想環境をたてて、
わざとメモリリークをおこさせ、それをチェックするかたち」が正本。

## 0. 前提ツール (nix shell で一時導入)

    nix shell nixpkgs#jdk17 nixpkgs#sbt nixpkgs#clang nixpkgs#libbpf nixpkgs#bpftrace nixpkgs#elfutils nixpkgs#zlib nixpkgs#zstd nixpkgs#boehmgc

boehm GC はシステムの libgc (bdwgc) を要求する (gc/gc.h と -lgc)。
さらに `nix shell` が設定する NIX_CFLAGS_COMPILE / NIX_LDFLAGS は unwrapped clang が読まないため、
CPATH / LIBRARY_PATH に変換しておく (これを忘れると 'gc/gc.h' not found や -lbpf not found になる):

    # NIX_CFLAGS_COMPILE の -isystem <path> 群を CPATH に変換
    export CPATH="$(printf '%s\n' $NIX_CFLAGS_COMPILE | awk '$1=="-isystem"{getline; printf "%s:", $1}')${CPATH:-}"
    # NIX_LDFLAGS の -L <path> 群を LIBRARY_PATH に変換
    export LIBRARY_PATH="$(printf '%s\n' $NIX_LDFLAGS | awk '$1=="-L"{getline; printf "%s:", $1}')${LIBRARY_PATH:-}"

## 1. mikoto のビルド

    cd /path/to/Mikoto
    sbt nativeLink          # -> target/scala-3.9.x/mikoto-out (単一ネイティブバイナリ)

## 2. 故意リークプロセスの準備

    clang -O0 -g -o /tmp/leaky test/fixtures/leaky.c

## 3. 仮想環境 (名前空間隔離) で leaky を起動

unshare 方式 (手軽):

    unshare --fork --pid --mount-proc /tmp/leaky &
    # ※PID名前空間内のPIDではなくホスト側PIDを取るなら pgrep leaky

または systemd-nspawn 方式 (本格): ブート可能な最小ツリーを用意して nspawn で起動。

## 4. ホスト側から mikoto で検査

    ./mikoto-out probe
    sudo ./mikoto-out trend --pid $(pgrep -n leaky) --duration 10
    sudo ./mikoto-out scan  --pid $(pgrep -n leaky)

(sudo または AmbientCapability=CAP_BPF CAP_PERFMON 付きで実行)

## 5. 検収基準 (SPEC.md §9 と同じ)

- trend: verdict が DefinitelySuspect、RssAnon 傾きが正
- scan (eBPF有効環境): verdict が DefinitelySuspect、stack に leaky.c の malloc 行が出る
- 終了コードが 1 (疑いあり)

## 6.片付け

    pkill leaky; unshare の残プロセスがいれば kill
