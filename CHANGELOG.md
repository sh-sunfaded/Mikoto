# Changelog

## Unreleased

### 変更

- JSON レポート出力は自前ミニ実装のまま (2026-12-12)。ujson (upickle) は sbt 2.1.2 で %%% が解決できずビルド不可のため見送り。pretty print (indent=2) は従来どおりで e2e の grep と整合
- nix パッケージ追加: `nix build .#mikoto` (FOD で sbt 依存をオフライン化、単一ネイティブバイナリを result/bin/mikoto に配置)
- Fedora 45 (fc45) 実機検証でも拡張e2e PASS=15 FAIL=0 (非PIE対応の vaddr0 方式 + pidtgid 記録による還元元特定)

## v0.1.0 (2026-12-12)

初回リリース。単一ネイティブバイナリの Linux メモリリーク ワンショット診断 CLI。

### 機能

- `mikoto scan --pid N` — 指定プロセスのヒープリーク検出
- `mikoto scan` — 全プロセス一括スキャン (pid フィルタ無効、結果に pid 付き)
- `mikoto probe` — 環境プローブ (カーネル/BTF/capability/kmemleak/unprivileged_bpf)
- 未開放 (outstanding) 方式: libc の malloc/calloc/realloc に entry uprobe + uretprobe、
  free に uprobe を attach し、ptr ごとの未開放を追跡。caller ごとに集約し
  64KiB 未満はノイズとして捨てる
- eBPF は libbpf 直叩きで実装 (bpftrace 子プロセスはフォールバック)
- シンボル還元は addr2line。全プロセス時は全 pid の maps を走査し、
  /proc/<pid>/exe を優先して (deleted) バイナリにも対応
- レポートは Markdown + JSON。終了コード: 0 = リークなし、1 = 疑いあり、2 = エラー

### 検証 (devhost 実機、NixOS、2026-12-12)

- 拡張 e2e スイート `test/e2e/run-e2e-extended.sh`: **PASS=15 FAIL=0**
  (malloc リーク検出 + libbpf 直叩き確認、clean プロセス、calloc リーク、
  pid フィルタ、存在しない pid、非特権 probe、全プロセス一括 scan)
- 非リークの niri を実機スキャン: **Clean, exit=0**
- 故意リークプロセス (test/fixtures/leaky.c) を実機スキャン:
  **DefinitelySuspect, exit=1**、sizeBytes=5242880、stack に `leaky.c:18 (main)`

### ライセンス

- LGPL-3.0-only (LICENSE)。リンクする第三者ライブラリのライセンスは NOTICE.md を参照
