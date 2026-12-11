# Mikoto

「実行するだけで、現場のPC上の不自然なメモリ解放漏れをチェックする」ワンショット診断CLI。

Linux のメモリリークを、環境に合わせて自動でフォールバックしながら検出し、1枚のレポートにまとめる。
単一ネイティブバイナリで配布する (Scala Native 製)。

## 使い方

```sh
mikoto probe                          # この環境で何が使えるか (capability receipt)
mikoto scan --pid 1234                # 指定PIDのリーク候補をスキャン
mikoto trend --pid 1234 --duration 60 # 60秒間サンプリングして傾き判定
mikoto report                         # 直近の統合レポートを出力
```

レポートは Markdown と JSON の両方で出る。終了コードは 0=リークなし、1=リーク疑いあり、2=実行エラー。

## 検出チェーン

eBPF memleak (libbpf 直叩き優先、bpftrace 子プロセスはフォールバック) → kmemleak → smaps_rollup/PSI 傾き。
どれが使えるかは `mikoto probe` が環境 (カーネルフラグ/BTF/権限/debugfs) から自動判定する。

## 権限

eBPF を使うには CAP_BPF + CAP_PERFMON が必要。systemd unit なら:

```ini
[Service]
AmbientCapability=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
```

## ビルド

Scala 3.9 LTS + Scala Native 0.5.13、sbt 2.1.2。詳細は [SPEC.md](SPEC.md) を参照。

## テスト

CI ではなく **実機 (devhost, NixOS) で仮想環境を立てて、わざとメモリリークを起こさせて検出する** 形を正本とする。
手順は [test/e2e/DEVHOST.md](test/e2e/DEVHOST.md) を参照。

## ライセンス

LGPL-3.0-only ([LICENSE](LICENSE))。MPL 表記は誤りであり採用しない。
