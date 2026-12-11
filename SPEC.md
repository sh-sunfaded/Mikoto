# Mikoto 仕様書 v0.1

- 版: v0.1 (2026-12-11 初版)
- 正本: このファイル (repo直下の SPEC.md)
- 関連: 分析レポートは別途 (memleak-tool-gap-analysis キャンバス)

## 1. 目的

「実行するだけで、現場のPC上の不自然なメモリ解放漏れがないかをチェックする」ワンショット診断CLI。
単一ネイティブバイナリとして配布し、環境に合わせて検出方式を自動でフォールバックし、結果を1枚のレポートにまとめる。

## 2. スコープ

### 2.1 スコープ内

- ユーザランドプロセスのヒープリーク検出 (eBPF memleak 系: libbpf 直叩き優先、bpftrace 子プロセスはフォールバック)
- カーネル空間リーク検出 (kmemleak、使える環境のみ)
- 傾向監視 (smaps_rollup の RssAnon 時系列 + PSI、Theil-Sen 傾きでリーク判定)
- 環境プローブ (capability receipt: カーネルコンパイルフラグ/BTF/権限/debugfs/外部コマンド有無)
- 統合レポート出力 (Markdown + JSON)

### 2.2 スコープ外

- 常駐監視 (Netdata 等に任せる)
- ビルド時計測 (ASan/LSan、Valgrind は別ツール)
- GUI
- リーク箇所の自動修正

## 3. 技術スタック

- Scala 3.9 LTS + Scala Native 0.5.13 (0.5.14 は SNAPSHOT のため不採用)
- sbt 2.1.2 (ビルドツールは scala-cli との二択だが未決、現状 sbt)
- GC: boehm 固定 (`SCALANATIVE_GC` / `nativeConfig.withGC("boehm")`。Immix/Commix のマルチスレッド heap corruption 回避)
- C ライブラリ (本人許可済み 2026-12-11): libbpf をリンクして @extern で直叩き。`-lbpf -lelf -lz -lzstd`
- JSON: 自前ミニ出力から開始 (ujson/upickle は後で差し替え可、未決)
- テストフレームワーク: MUnit/ScalaCheck (ユニット)、実機 e2e は後述

### 3.1 Scala Native 固有の罠 (実装時の注意)

- `Files.readAllBytes` は /proc で空を返し /sys で返らないことがある (scala-native #5238) → /proc・/sys は posix open/read の read ループで読む
- `Channels.newReader` の read が EOF で -1 を返さないバグあり (#5355) → ストリーム系も信用せず read ループ
- 子プロセスは posixlib の posix_spawn (0.5.10 で Issue 8 準拠) + waitpid。ProcessBuilder は不採用
- bpftrace の `-f json` は stdout に非JSON警告が混ざることあり (#5375) → stderr 捨てて `{` で始まる行だけパース

## 4. 全体構造

```
cli (main: probe / scan --pid / trend --pid --duration / report / version)
 └─ judge/   Theil-Sen 傾き on RssAnon、anon/private 切り分け、reachability verdict
 └─ detect/  Detector trait 背後に eBPF / kmemleak / smaps-trend を束ねるフォールバックチェーン
 └─ probe/   capability receipt (Env 構造体)
 └─ posix/   FFI 層。OS への唯一の入口。posixlib 優先 + 不足分のみ自前 @extern
```

依存はこの順 (cli が judge に依存し、最終的に posix に依存)。実行順は probe が最初。

### 4.1 Detector インターフェース (設計の核)

```scala
enum Verdict:
  case DefinitelySuspect, IndirectlySuspect, PossiblySuspect, Reachable, Clean

final case class Finding(
  detector: String,          // "ebpf-memleak" | "kmemleak" | "smaps-trend"
  kind: String,              // "alloc-stack" | "kernel-object" | "trend"
  sizeBytes: Long,
  stack: Vector[String],
  verdict: Verdict,
  confidence: Double,        // 0.0-1.0
  sampledAtEpochMs: Long
)

final case class Env(
  kernel: String,
  hasBtf: Boolean,
  capsEff: Set[String],
  kmemleakAvailable: Boolean,
  unprivilegedBpfDisabled: Int,
  externalTools: Set[String] // PATH 走査で見つかったコマンド (bpftrace 等)
)

trait Detector:
  def name: String
  def available(env: Env): Boolean   // probe の結果だけで判定
  def run(env: Env, target: Target): List[Finding]

object Chain: // フォールバックチェーン = 優先度つき Detector リスト
  def run(env: Env, t: Target, ds: List[Detector]): List[Finding] =
    ds.filter(_.available(env)).flatMap(_.run(env, t))
```

judge 層は Detector に依存せず Finding の列だけを食う。検出器の追加・順序変更が容易。

### 4.2 judge 層の判定方針 (既存ツールからの示唆)

- reachability 分類 (Valgrind の definitely/indirectly/possibly/still reachable) を verdict に流用
- 確認スキャン (kmemleak 2026年式: 2回観測して初めてリーク候補) の発想で、trend は最低2サンプル間隔を空ける
- heaptrack の3カウンタ (総量/残差/churn) の発想で、trend は「総増分」「残差(リーク候補)」「一時増分(churn)」に分けて出す

## 5. サブコマンド仕様

| コマンド | 動作 | 終了コード |
|---|---|---|
| `mikoto probe` | capability receipt を JSON で出力 | 0 |
| `mikoto scan --pid N` | 有効な Detector を走らせ Finding 一覧を出力 | 0=リークなし 1=疑いあり 2=エラー |
| `mikoto trend --pid N --duration T` | T秒間 smaps_rollup/PSI をサンプリングし Theil-Sen 傾きを判定 | 同上 |
| `mikoto report` | 直近の結果を Markdown+JSON で統合レポート出力 | 0 |
| `mikoto version` | 版を出力 | 0 |

## 6. 権限設計

- eBPF は CAP_BPF + CAP_PERFMON のみ必要。`kernel.unprivileged_bpf_disabled=2` 環境でも動くことを前提
- バイナリへの setcap は非推奨 (no_new_privs で破棄される・改変で壊れる)。systemd unit に `AmbientCapability=CAP_BPF CAP_PERFMON` + `CapabilityBoundingSet=` で絞る、または `setpriv --ambient-caps` で起動
- eBPF が使えない環境では probe が検知し、kmemleak/smaps 系へフォールバック

## 7. 配布

- 単一ネイティブバイナリ (起動 ms オーダー、「1コマンド実行」に合致)
- devhost (NixOS) 向け: nix derivation + autoPatchelfHook (buildInputs: libbpf, elfutils, zlib, zstd)
- FHS系ディストロ向け: 動的リンクバイナリをそのまま
- 静的 musl 版は未決 (SCALANATIVE_LINKING_OPTIONS で詰める)

## 8. ライセンス

- **LGPL-3.0-only** (LICENSE ファイル全文)。scala-linear / ai-terminal-mcp と統一
- 2026-12-11 本人指示「MPLになってるのは間違い」→ MPL は採用しない。repo作成時にMPL-2.0が勝手についてくる場合はLGPL-3.0-onlyで差し替える (scala-linearと同じ運用)
- リンクするCライブラリのライセンス: libbpf=BSD-2-Clause側、zstd=BSD-3-Clause側、elfutils=LGPL-3.0+側、zlib=zlibライセンス。NOTICE同梱はリリース前の未決

## 9. テスト戦略 (2026-12-11 本人指示: 実機で仮想環境を立てて故意リークを検出する形が正本)

- ユニット: MUnit/ScalaCheck (-Xfatal-warnings、sealed/enum網羅性)
- **e2e (正本)**: 実機 devhost (NixOS) 上で仮想環境 (systemd-nspawn または unshare で名前空間隔離) を立て、その中で故意にメモリリークするテストプロセス (`test/fixtures/leaky.c` を clang でビルド) を走らせ、ホスト側から `mikoto scan/trend` を実行して検出できることを実機検収する
- 検収基準: レポートの verdict が DefinitelySuspect 以上、stack に leaky.c の malloc 行が出ること
- 手順書: `test/e2e/DEVHOST.md`、雛形スクリプト: `test/e2e/run-e2e.sh`
- このサンドボックス環境 (Debianコンテナ、JVM/clang無、ネット隔離) ではビルドも仮想環境も不可のため、ビルドとe2eは devhost で実施する

## 10. 未決

1. ビルドツール: sbt 2.1.2 (現状) vs scala-cli
2. JSON: 自前ミニ出力 (現状) vs ujson (upickle)
3. 公式配布: 動的 (nix/FHS) vs 静的 musl
4. ライセンス NOTICE 同梱の最終確認
5. trend サンプルの judge への受け渡し (Finding埋め込み vs 別チャネル)
6. CLIコマンド名の最終形 (`mikoto` で確定か)

## 11. 実装状況 (2026-12-11)

- e2e 検収合格 (trend/scan ともに DefinitelySuspect + exit 1、stack に leaky.c の malloc 行)
- libbpf 直叩き本実装完了: memleak.bpf.c をビルド時に clang -target bpf で .o 化し単一バイナリへ埋め込み (build.sbt の compileBpfObj)、uprobe は caller-PC ごとの sum 集計 + config map の pid フィルタ。bpftrace はフォールバック
- 残: kmemleak は debugfs 未マウント環境では不検出のまま


### 2026-12-12 更新: libbpf 直叩き e2e 検収完了 (6d0b101)
- devhost 実機 e2e で scan が libbpf 直叩きパスで leaky.c:18 (main) を検出 (DefinitelySuspect, exit=1)。bpftrace フォールバックには落ちていない
- 罠の記録: helper 109 は send_signal (probe_read_user は 112、GPL-only のため BPF LICENSE=GPL)、bpf_object__open_buffer は nixpkgs libbpf で削除済み (open_mem 使用)、attach_uprobe 第3引数は pid (0だと自プロセス)、nm -D は @@VERSION 付き、sbt 2.x は nativeConfig をディスクキャッシュするので最特定スコープ設定+rm -rf target が必要