# Mikoto

[English](README.md) | 日本語

「実行するだけで、現場のPC上の不自然なメモリ解放漏れをチェックする」ワンショット診断CLI。

Linux のメモリリークを、環境に合わせて自動でフォールバックしながら検出し、1枚のレポートにまとめる。
単一ネイティブバイナリで配布する (Scala Native 製)。

## 使い方

```sh
mikoto probe                          # この環境で何が使えるか (capability receipt)
mikoto scan --pid 1234                # 指定PIDの未開放アロケーション (リーク候補) をスキャン
mikoto scan                          # --pid 無しで全プロセス一括スキャン
mikoto trend --pid 1234 --duration 60 # 60秒間サンプリングして RssAnon 傾き判定
mikoto report                         # 直近の統合レポートを出力
mikoto version
```

レポートは Markdown と JSON の両方で出る。終了コードは 0=リークなし、1=リーク疑いあり、2=実行エラー。

## 検出チェーン

eBPF memleak (libbpf 直叩き優先、bpftrace 子プロセスはフォールバック) → kmemleak → smaps_rollup 傾き。
どれが使えるかは `mikoto probe` が環境 (カーネルフラグ/BTF/権限/debugfs) から自動判定する。

### eBPF memleak の方式 (未開放 outstanding 方式、2026-12-12改訂)

libc の `malloc` / `calloc` / `realloc` に entry uprobe と uretprobe を、`free` に uprobe を張る。

- entry で要求サイズと呼び出し元リターンアドレスと pidtgid を pending に保存し、uretprobe で返り値 ptr が非0なら `allocs[ptr] = {size, caller, oldptr, pidtgid}` に記録
- `free` (と realloc の旧 ptr) で `allocs` から削除
- スキャン窓 (5秒) の最後に残ったものだけが「未開放 = リーク候補」。caller ごとに集約し、64KiB 未満は in-flight ノイズとして捨てる

以前の「呼び出し元ごとの要求バイト総和 (gross)」方式は、実プロセス (niri) で alloc/free が高速に回るため 12MB/5s の誤検出を出したので廃止。

レポートのスタックには `addr2line` で還元した `ファイル:行 (関数)` と `ptr=0x…` が付く。

## 権限

eBPF を使うには CAP_BPF (+ CAP_PERFMON) が必要。非特権環境では自動でフォールバックまたは Clean 扱いになる (`probe` で確認できる)。systemd unit なら:

```ini
[Service]
AmbientCapability=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
```

## ビルド

Scala 3.9 LTS + Scala Native 0.5.13、sbt 2.1.2。詳細は [SPEC.md](SPEC.md) を参照。
ビルド時に `memleak.bpf.c` を `clang -target bpf` で .o 化してバイナリに埋め込む (BPF バックエンド付き clang が必要)。

### NixOS / nix でのインストール

```sh
nix build github:sh-sunfaded/Mikoto#mikoto
./result/bin/mikoto probe
```

コマンドとして常設するならプロファイルに入れます (2026-12-12 実機検証済み)。ローカルのクローンから入れる場合:

```sh
cd ~/Mikoto
nix profile add .#mikoto
mikoto probe
```

github から直接入れる場合は lock file が書けないため `--no-write-lock-file` が必要です:

```sh
nix profile add --no-write-lock-file github:sh-sunfaded/Mikoto#mikoto
mikoto probe
```

パッケージは単一ネイティブバイナリを `result/bin/mikoto` に配置する (flake.nix の `packages`、autoPatchelfHook で libbpf/elfutils/zlib/zstd/boehmgc を自動解決)。
sbt の依存は fixed-output derivation でオフライン取得する方式。初回ビルド時は依存ハッシュが未設定のため `hash mismatch` エラーに実ハッシュが表示されるので、表示された値を flake.nix の `sbtDeps.outputHash` に転記して再ビルドする。

## テスト

CI ではなく **実機 (devhost, NixOS) で仮想環境を立てて、わざとメモリリークを起こさせて検出する** 形を正本とする。
手順は [test/e2e/DEVHOST.md](test/e2e/DEVHOST.md) を参照。

- `test/e2e/run-e2e.sh` — 正本ランナー (probe/trend/scan の一括検収)
- `test/e2e/run-e2e-extended.sh` — 拡張スイート 7ケース15チェック (malloc/calloc リーク検出、clean、pid フィルタ、存在しない pid、非特権 probe、全プロセス一括 scan)。2026-12-12 時点 **PASS=15 FAIL=0** で devhost (NixOS) と Fedora 45 (fc45) の両方で検収済み
- 実機 (名前空間なし) でも検証済み: 非リークの niri は Clean exit=0、リークするプロセスは `leaky.c:18` を指して DefinitelySuspect exit=1

## 全プロセス一括スキャン

`scan` に `--pid` を付けないと全プロセスを対象にする。内部では config の pid を 0 (フィルタ無効) にし、
uprobe は libc ファイルに張るだけなので全プロセスに効く。スタック還元は alloc レコードに記録した pidtgid から
還元元プロセスを特定し (`/proc/<pid>/maps` のマッピング + ELF のベース vaddr を織り込んだ vaddr 計算)、
`addr2line` にかける (pid 付きで出力される)。

## ライセンス

LGPL-3.0-only ([LICENSE](LICENSE))。MPL 表記は誤りであり採用しない。
