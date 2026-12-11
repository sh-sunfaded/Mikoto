# e2e 実機検収手順書 (devhost = NixOS 26.11, kernel 7.3.4)

このサンドボックス環境 (Debian コンテナ、JVM/clang 無、ネット隔離) ではビルドも仮想環境も不可。
以下はすべて **実機 devhost** で実施する。2026-12-11 本人指示: 「テストは実機で仮想環境をたてて、
わざとメモリリークをおこさせ、それをチェックするかたち」が正本。

## 0. 前提ツール (nix shell で一時導入)

    nix shell nixpkgs#jdk17 nixpkgs#sbt nixpkgs#clang nixpkgs#libbpf nixpkgs#bpftrace nixpkgs#elfutils nixpkgs#zlib nixpkgs#zstd

## 1. mikoto のビルド

    cd /path/to/Mikoto
    sbt nativeLink          # -> target/scala-3.9.x/mikoto-out (単一ネイティブバイナリ)

## 2. 故意リークプロセスの準備

    clang -O0 -g -o /tmp/leaky test/fixtures/leaky.c

## 3. 仮想環境 (名前空間隔離) で leaky を起動

unshare 方式 (手軽):

    unshare --fork --pid --mount-proc /tmp/leaky &
    LEAKY_PID=$!   # ※PID名前空間内のPIDではなくホスト側PIDを取るなら pgrep leaky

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
