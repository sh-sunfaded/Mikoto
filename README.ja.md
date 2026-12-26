# Mikoto

[English](README.md) | 日本語

動いているLinuxのプロセスを調べ、メモリの解放漏れ(リーク)の疑いを報告するコマンドです。対象のプログラムを作り直したり、再起動したりする必要はありません。

## 使い方

```sh
mikoto probe                           # この環境で使える検出方法を調べる
mikoto scan --pid 1234                 # 1つのプロセスを調べる
mikoto scan                            # 全プロセスを調べる
mikoto trend --pid 1234 --duration 60  # 60秒間、メモリの増え方を見る
mikoto report                          # 直近の結果を表示する
```

結果はMarkdownとJSONで出ます。疑わしいメモリを確保したソースのファイル名と行番号も、分かる場合は表示します。

| 終了コード | 意味 |
|---|---|
| 0 | リークは見つからなかった |
| 1 | リークの疑いがある |
| 2 | 実行エラー |

## インストール

Nixを使います。

```sh
nix profile add --no-write-lock-file github:sh-sunfaded/Mikoto#mikoto
mikoto probe
```

## 結果の読み方

`scan` は5秒間に確保されたメモリのうち、その間に解放されなかったものを、呼び出し元ごとに集計します。合計が64KiB未満のものは報告しません。

- 長く使うためのメモリも候補に出ることがあります。`trend` で増え続けるかを確かめてください。
- 5秒間に起きなかったリークは見つかりません。

## 権限

`scan` の主な検出方法(eBPF)には、`CAP_BPF` と `CAP_PERFMON` が必要です。`sudo "$(command -v mikoto)" scan` のように実行してください。権限がないと別の方法に切り替わるか、「リークなし」と報告することがあります。先に `mikoto probe` で確認してください。

## 開発

Scala 3.9とScala Native 0.5で書いています。設計は[SPEC.md](SPEC.md)、実機でのテスト手順は[test/e2e/DEVHOST.md](test/e2e/DEVHOST.md)にあります。

## ライセンス

[LGPL-3.0-only](LICENSE)。第三者のライセンスは[NOTICE.md](NOTICE.md)にあります。
