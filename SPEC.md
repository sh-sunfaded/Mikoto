# Mikoto 仕様書 v0.1

- 版: v0.1 (2026-12-11 初版、2026-12-12 大改訂あり §11 参照)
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
- JSON: ujson (upickle 4.4.3、MIT、Scala Native 0.5 対応) でレポート出力。2026-12-12 に自前ミニ出力から差し替え済み (pretty print は indent=2 で維持。e2e の grep 形式と整合)
- テストフレームワーク: MUnit/ScalaCheck (ユニット)、実機 e2e は後述

### 3.1 Scala Native 固有の罠 (実装時の注意)

- `Files.readAllBytes` は /proc で空を返し /sys で返らないことがある (scala-native #5238) → /proc・/sys は posix open/read の read ループで読む
- `Channels.newReader` の read が EOF で -1 を返さないバグあり (#5355) → ストリーム系も信用せず read ループ
- 子プロセスは posixlib の posix_spawn (0.5.10 で Issue 8 準拠) + waitpid。ProcessBuilder は不採用
- bpftrace の `-f json` は stdout に非JSON警告が混ざることあり (#5375) → stderr 捨てて `{` で始まる行だけパース
- **埋め込みバイト列の 64KB 罠**: 生成ソースの単一 `Array[Byte](...)` リテラルは `<clinit>` が 64KB メソッド制限を超えて `Method too large` になる。build.sbt の compileBpfObj は 8192バイトごとのチャンクメソッドに分割してから連結する
- **Scala のブロックコメント内に `*/` を含む文字列は書けない**: `/proc/*/maps` 等を doc コメントに書くと unclosed comment になる (`//` 行コメントなら可)

## 4. 全体構造

```
cli (main: probe / scan [--pid] / trend --pid --duration / report / version)
 └─ judge/   Theil-Sen 傾き on RssAnon、reachability verdict
 └─ detect/  Detector trait 背後に eBPF / kmemleak / smaps-trend を束ねるフォールバックチェーン
 └─ probe/   capability receipt (Env 構造体)
 └─ posix/   FFI 層。OS への唯の入口。posixlib優先 + 不足分のみ自前 @extern
```

依存はこの順 (cli が judge に依存し、最終的に posix に依存)。実行順は probe が最初。

### 4.1 Detector インターフェース (設計の核)

```scala
enum Verdict:
  case DefinitelySuspect, IndirectlySuspect, PossiblySuspect, StillReachable, Clean

final case class Finding(
  detector: String,          // "ebpf-memleak" | "kmemleak" | "smaps-trend"
  kind: String,              // "outstanding-alloc" | "kernel-object" | "trend"
  sizeBytes: Long,
  stack: Vector[String],
  verdict: Verdict,
  confidence: Double,        // 0.0-1.0
  sampledAtEpochMs: Long
)

enum Target:
  case Pid(n: Int)
  case AllProcesses          // scan --pid 無し。config pid=0 = フィルタ無効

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
| `mikoto scan --pid N` | 指定プロセスをスキャン | 0=リークなし 1=疑いあり 2=エラー |
| `mikoto scan` | **全プロセス一括スキャン** (--pid 無し) | 同上 |
| `mikoto trend --pid N --duration T` | T秒間 smaps_rollup/PSI をサンプリングし Theil-Sen 傾きを判定 | 同上 |
| `mikoto report` | 直近の結果を Markdown+JSON で統合レポート出力 | 0 |
| `mikoto version` | 版を出力 | 0 |

### 5.1 eBPF memleak 検出方式 (未開放 outstanding 方式、2026-12-12 改訂)

- libc の `malloc`/`calloc`/`realloc` に entry uprobe + uretprobe、`free` に uprobe を attach (libbpf 直叩き。uretprobe は `bpf_program__attach_uprobe` の retprobe=1、または UprobeOpts の `_4` フラグ)
- entry で要求サイズと呼び出し元リターンアドレス ([sp] の値、helper 112 = `bpf_probe_read_user`) と pidtgid を pending map (key=pid_tgid) へ保存
- uretprobe で返り値 ptr (ax) が非0なら allocs map (key=ptr, value=`struct alloc_info {size, caller, oldptr, pidtgid}`) へ記録。realloc は旧 ptr も削除
- `free` で allocs から delete。スキャン窓 (5秒) 後に残ったもの = 未開放 = リーク候補
- ユーザランド側は allocs を読み、caller ごとに size を集約し、64KiB 未満は in-flight ノイズとして捨てる (ノイズ床。niri 実機検証で決定)
- 旧「呼び出し元ごとの要求バイト総和 (gross)」方式は実プロセスで誤検出 (niri で 12.4MB/5s) したため廃止
- pid フィルタ: config map の pid (0 = 全プロセス)。uprobe attach は pid=-1 (全プロセス) 固定で、BPF 側で絞る
- シンボル還元: pid 指定時も全プロセス時も、caller を含むマッピング (path, start, offset) を探して **vaddr = vaddr0 + offset + (caller-1 - start)** を addr2line へ (exe のマッピングなら `/proc/<pid>/exe` を優先)、(deleted) 対策。vaddr0 は対象 ELF の先頭 PT_LOAD (p_offset==0) の p_vaddr を phdr から自前で読む (elfBaseVaddr、Posix.readAllBytesLoop でバイナリ read)
- 【罠】シンボル還元で「maps の offset 0 行の start = PIE の exe ベース」とみなすと非PIE では崩壊する。非PIE バイナリ (Fedora 45 の clang デフォルト等) では vaddr0 = 0x400000 であり、vaddr0 無しの vaddr = caller-start+offset-1 だけでは 0x400000 ずれて addr2line が ??:0 を返す。Fedora 45 実機検証 (2026-12-12) で e2b6b57 の offset 方式でも非PIE が仍然 ??:0 なことを確認し、vaddr0 を ELF phdr から読む方式へ再修正。PIE (vaddr0=0) では従来計算と一致するため回帰なし
- 【罠】全プロセスモード (symbolizeStackAny) で「caller を含むマッピングが最初に見つかった pid」を採用すると、非PIE の低アドレス (0x4011ec 等) は leaky 以外の非PIE プロセスにもマッチし、別プロセスを還元して ??:0 になる (Fedora 実機 e2e G2 FAIL、2026-12-12)。対策: 全候補 pid を試し、addr2line が有効 (?? でない) を返した最初の pid を採用する
- libc パス解決: maps の「ファイル名が libc で始まる行」だけを採用 (nix store のディレクトリ名 `glibc-2.44-57` に釣られて libpthread を誤認する罠あり、2026-12-12 修正)

## 6. 権限設計

- eBPF は CAP_BPF + CAP_PERFMON のみ必要。`kernel.unprivileged_bpf_disabled=2` 環境でも動くことを前提
- バイナリへの setcap は非推奨 (no_new_privs で破棄される・改変で壊れる)。systemd unit に `AmbientCapability=CAP_BPF CAP_PERFMON` + `CapabilityBoundingSet=` で絞る、または `setpriv --ambient-caps` で起動
- eBPF が使えない環境では probe が検知し、kmemleak/smaps 系へフォールバック

## 7. 配布

- 単一ネイティブバイナリ (起動 ms オーダー、「1コマンド実行」に合致)
- 開発環境: flake.nix の devShell (`nix develop`) にビルド依存一式 (jdk17/sbt/clang/libbpf/bpftrace/elfutils/zlib/zstd/boehmgc/binutils + boehmgc ヘッダの CPATH とライブラリパス)
- NixOS 向けパッケージ: `nix build .#mikoto` (flake.nix の packages)。sbt 依存は FOD (sbtDeps) で事前取得し本番はオフラインビルド、autoPatchelfHook (buildInputs: libbpf, elfutils, zlib, zstd, boehmgc) で単一バイナリを result/bin/mikoto に配置。初回は outputHash が fakeSha256 なので hash mismatch に出る実ハッシュを転記して再ビルド (2026-12-12 実装)
- FHS系ディストロ向け: 動的リンクバイナリをそのまま
- 静的 musl 版は未決 (SCALANATIVE_LINKING_OPTIONS で詰める)

## 8. ライセンス

- **LGPL-3.0-only** (LICENSE ファイル全文)。scala-linear / ai-terminal-mcp と統一
- 2026-12-11 本人指示「MPLになってるのは間違い」→ MPL は採用しない。repo作成時にMPL-2.0が勝手についてくる場合はLGPL-3.0-onlyで差し替える (scala-linearと同じ運用)
- リンクするCライブラリのライセンス: libbpf=BSD-2-Clause側、zstd=BSD-3-Clause側、elfutils=LGPL-3.0+側、zlib=zlibライセンス、Boehm GC=MIT類似。**NOTICE同梱は決定 (v0.1.0 で NOTICE.md 同梱、2026-12-12)**
- BPF オブジェクトの LICENSE は `GPL` (probe_read_user が gpl_only のため。バイナリ全体の LGPL とは別物)

## 9. テスト戦略 (2026-12-11 本人指示: 実機で仮想環境を立てて故意リークを検出する形が正本)

- ユニット: MUnit/ScalaCheck (-Xfatal-warnings、sealed/enum網羅性)
- **e2e (正本)**: 実機 devhost (NixOS) 上で仮想環境 (unshare で名前空間隔離) を立て、その中で故意にメモリリークするテストプロセス (`test/fixtures/*.c` を clang でビルド) を走らせ、ホスト側から `mikoto scan/trend` を実行して検出できることを実機検収する
- 検収基準: レポートの verdict が DefinitelySuspect 以上、stack に leaky.c の malloc 行が出ること、exit=1
- 手順書: `test/e2e/DEVHOST.md`、正本ランナー: `test/e2e/run-e2e.sh`、拡張スイート: `test/e2e/run-e2e-extended.sh` (7ケース15チェック: malloc/calloc リーク、clean、pid フィルタ、存在しない pid、非特権 probe、全プロセス一括 scan。2026-12-12 時点 PASS=15 FAIL=0)
- 実機 (名前空間なし) でも検証済み: 非リークの niri は Clean exit=0、leaky は leaky.c:18 を指して DefinitelySuspect exit=1、scan-all は pid 付きで検出
- このサンドボックス環境 (Debianコンテナ、JVM/clang無、ネット隔離) ではビルドも仮想環境も不可のため、ビルドとe2eは devhost で実施する

## 10. 未決

1. ビルドツール: sbt 2.1.2 (現状) vs scala-cli
2. JSON 出力: **自前ミニ実装に固定**。ujson (upickle) は `%%%` 演算子が sbt 2.1.2 で解決できずビルド不可 (nix sbt と coursier 版 sbt の両方で確認、2026-12-12)。3257cd4 は撤回し v0.1.0 の自前実装に戻した
3. 公式配布: 動的 (nix/FHS) vs 静的 musl
4. ~~ライセンス NOTICE 同梱の最終確認~~ → **決定済み**: NOTICE.md を同梱 (v0.1.0、2026-12-12)
5. trend サンプルの judge への受け渡し (Finding埋め込み vs 別チャネル)
6. CLIコマンド名の最終形 (`mikoto` で確定か)

## 11. 実装状況

- 2026-12-11: e2e 検収合格 (trend/scan ともに DefinitelySuspect + exit 1、stack に leaky.c の malloc 行)
- 2026-12-12: libbpf 直叩き本実装 e2e 完了 (6d0b101)。罠: helper 109 は send_signal (probe_read_user は 112、GPL-only → BPF LICENSE=GPL)、bpf_object__open_buffer は nixpkgs libbpf で削除済み (open_mem)、attach_uprobe 第3引数は pid (0だと自プロセス、-1で全プロセス)、nm -D は @@VERSION 付き (@以降 strip)、sbt 2.x は nativeConfig をディスクキャッシュするので最特定スコープ設定 + rm -rf target が必要
- 2026-12-12: **未開放 (outstanding) 方式へ全面改訂** (c426137〜3da59b3): entry/uretprobe で ptr 記録、free で削除、caller 集約 + 64KiB ノイズ床。gross 方式は実機 niri で 12.4MB/5s の誤検出が出たため廃止。実機検証: niri=Clean exit=0、leaky=DefinitelySuspect exit=1 (sizeBytes=5242880, leaky.c:18)
- 2026-12-12: **全プロセス一括スキャン実装** (67fec76〜b79bf52): `scan` に --pid 無しで Target.AllProcesses (config pid=0)、シンボル還元は全 pid の maps 走査 + /proc/<pid>/exe 優先。拡張e2e PASS=15 FAIL=0、実機 scan-all で pid 付き検出を確認
- 2026-12-12: 罠追加 — 埋め込み .o 肥大で単一 Array リテラルが 64KB <clinit> 制限に引っかかる → 8192B チャンク分割メソッド方式 (9f4fcd4)。doc コメント内の `/proc/*/maps` が `*/` で unclosed comment (b79bf52 で修正)。libc 誤認 (glibc ディレクトリ名に釣られ libpthread 採用) はファイル名ベース判定で修正 (74d1e91)
- 2026-12-12: **リリース準備** (v0.1.0): NOTICE.md 同梱決定、CHANGELOG.md 追加、flake.nix (devShell) 追加、SPEC §7/§8/§10 更新。tag `v0.1.0` + GitHub Release + バイナリ添付を完了、リリースバイナリで拡張e2e PASS=15 FAIL=0 を検収
- 2026-12-12: **Fedora 45 実機検証** で非PIE起因のシンボル還元失敗を発見 (e2e PASS=12 FAIL=3、すべて ??:0)。e2b6b57 で offset 織り込み方式にしたが非PIE では仍然 ??:0 (vaddr0 欠落)。最終修正: vaddr = vaddr0 + offset + (caller-1-start)、vaddr0 は exe の ELF phdr 先頭 PT_LOAD の p_vaddr から読む (elfBaseVaddr)。Fedora では trend/scan ともに検出自体は正常 (DefinitelySuspect、sizeBytes=5242880)
- 2026-12-12: **Fedora でのビルド罠**: dnf に java/sbt パッケージ無し (トランザクションごと中止される)。coursier は `.gz` 付き URL (cs-x86_64-pc-linux-static.gz) が正解で、cs setup --yes で JVM+sbt が入る。sbt 2.1.2 + `%%%` の upickle 依存 (3257cd4) は coursier 版 sbt で `value %%% is not a member of String` エラー → v0.1.0 タグ (7ea125c) + fix の cherry-pick で回避。git identity 未設定だと cherry-pick の commit が失敗するがワーキングツリーには残る (ビルドはできるが履歴に残らない) ので `git config --global user.email/user.name` を先に設定すること
- 2026-12-12: JSON 出力を自前ミニ実装から ujson (upickle 4.4.3、MIT) へ差し替え (Report.toJson、build.sbt に依存追加、NOTICE.md に upickle 追記)。ujson.write(indent=2) で e2e の `"key": value` 形式と整合維持。devhost で再ビルドして拡張e2e PASS=15 を回すのが残
- 2026-12-12: Fedora 45 で vaddr0方式 (eb0a276) を v0.1.0 (7ea125c) に適用して再検証 → 拡張e2e PASS=14 FAIL=1。pid指定 (A/C/D) は leaky.c:18 (main) を還元成功。残り G2 (全プロセス scan-all) のみ失敗 → symbolizeStackAny を「callerを含むマッピングを持つ全候補 pid で addr2line を試し、有効 (?? でない) を返した最初の pid を採用」する方式へ修正 (非PIE低アドレス 0x4011ec が leaky 以外の非PIEプロセスにもマッチしていた罠)
- 2026-12-12: 複数候補方式でも G2 が解決しないことが判明 (別の非PIEプロセスでも 0x4011eb に有効シンボルがあり得る)。正攻法として BPF 側の alloc_info に pidtgid を追加し、ユーザランドはその pid に対して symbolizeStackPid で還元する方式へ変更 (bpftrace フォールバックも @ap[ptr]=pid を追加)。全プロセススキャンでも還元元プロセスが一意に定まる
- 2026-12-12: **upickle (%%%) 撤回** — nix sbt でも Fedora の coursier 版 sbt 2.1.2 でも `value %%% is not a member of String` でビルド不可が確定したため、3257cd4 を撤回し Report.scala は v0.1.0 の自前ミニ JSON 出力に戻した。%%% は sbt-scala-native の autoImport 由来のはずだが sbt 2.1.2 環境では解決されない
- 2026-12-12: **nix パッケージ実装** (195b202): flake.nix に packages.mikoto (FOD で sbt 依存をオフライン化 + autoPatchelfHook)。初回は sbtDeps.outputHash が fakeSha256 なので hash mismatch の実ハッシュを転記して再ビルド
- 2026-12-12: nix FOD の罠 — sbt 2.x は server socket を global base 配下に作るが nix store パスだと AF_UNIX 108B 制限で「socket file absolute path too long」になる。SBT_GLOBAL_SERVER_DIR を $TMPDIR の短いパスに向けて回避 (FOD と本番の両 buildPhase)
- 2026-12-12: nix FOD の罠2 — FOD は出力が再現可能でなければならないが、sbt 2.x が書く server socket / *.lock / *.log は実行ごとに内容が変わり hash mismatch の got が毎回変わる。buildPhase 後にそれらを削除して正規化する (rm -rf $out/sbt-global/server + find -name '*.lock' 等を delete)
- 2026-12-12: nix FOD の罠3 — sbt 2.x のプロセスキャッシュ `sbt-global/cache/v2/proc/*.json` も実行ごとに変わる (ファイルハッシュdiffで特定)。rm -rf $out/sbt-global/cache で正規化
- 2026-12-12: sbtDeps の実ハッシュ確定: 正規化後に got が2回一致した `sha256-TiiM2Xud1y/1Ya6mtX/9itWMUvDwpmAaAx9PIz2VgCU=` を outputHash に設定済み (flake.nix)
- 2026-12-12: nix 本番ビルドの罠 — sbt 2.x はデフォルト coursier のため FOD 出力に ivy ディレクトリが存在せず `cp -r ${sbtDeps}/ivy` が失敗する。本番 buildPhase のコピーを存在チェック付きループに変更 (FOD 側を触るとハッシュが変わるので本番側でガード)
- 2026-12-12: nix 本番ビルドの罠2 — sandbox の stdenv には `which` が無いため scala-native の Discover が「Cannot run program \"which\"」で死ぬ → nativeBuildInputs に pkgs.which 追加。また `clang -target bpf` は wrapped clang が拒否するため pkgs.llvmPackages.clang-unwrapped も追加 (build.sbt が PATH から clang-unwrapped を探す)
- 2026-12-12: nix 本番ビルドの罠3 — nixpkgs stdenv の hardening 既定値 `-fzero-call-used-regs=used-gpr` が `clang -target bpf` では「unsupported option ... for target 'bpf'」で error になる (wrapped clang が PATH で先に拾われる)。本番 derivation に `hardeningDisable = [ "all" ];` を追加して回避 (BPF obj は wrapped clang で十分)
- 2026-12-12: scan-all (Target.AllProcesses) の罠 — uprobe は「libc ファイル + offset」単位で張るため、自プロセス (nix glibc) の libc だけに張るとシステム glibc 側のプロセスの malloc に発火しない (devhost 実機 G2 FAIL)。全プロセスの /proc/*/maps から libc パス集合を取り distinct してそれぞれに attach する方式に修正 (EbpfMemleak.scala の runLibbpf/libbpfSession/attachAndCollect を libcs: List[String] 化)
- 残: kmemleak は debugfs 未マウント環境では不検出のまま
