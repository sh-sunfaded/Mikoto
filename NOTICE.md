# NOTICE

Mikoto 本体は LGPL-3.0-only で配布されます (LICENSE 参照)。

このバイナリはビルド時に以下の第三者ライブラリをリンクします。
それぞれのライセンスは Mikoto 本体の LGPL-3.0-only とは独立して適用されます。

| ライブラリ | ライセンス | 用途 |
|---|---|---|
| libbpf | BSD 2-Clause ("Simplified BSD License") | eBPF オブジェクトのロードと uprobe attach を直叩き |
| elfutils (libelf) | LGPL-3.0-or-later | ELF シンボル解決 |
| zlib | zlib License | 圧縮 ELF セクションの展開 |
| zstd | BSD 3-Clause License | zstd 圧縮セクションの展開 |
| Boehm GC (libgc) | MIT 類似のパーミッシブライセンス | Scala Native ランタイムの GC |
| upickle (ujson) | MIT | JSON レポートのシリアライズ (Scala ライブラリとして組み込み、2026-12-12 追加) |

各ライブラリのライセンス全文は upstream を参照してください:

- libbpf: https://github.com/libbpf/libbpf (LICENSE = BSD-2-Clause, LICENSE.BSD-2-Clause)
- elfutils: https://sourceware.org/elfutils/ (libelf は LGPL-3.0-or-later)
- zlib: https://github.com/madler/zlib/blob/master/LICENSE
- zstd: https://github.com/facebook/zstd/blob/dev/LICENSE
- Boehm GC: https://github.com/ivmai/bdwgc/blob/master/README.QUICK
- upickle: https://github.com/com-lihaoyi/upickle (LICENSE = MIT)

補足: 埋め込まれている eBPF オブジェクト (memleak.bpf.o) のカーネル側ライセンスは
GPL です (bpf_probe_read_user が GPL-only のため)。これはユーザランドバイナリの
LGPL-3.0-only とは別物で、カーネルにロードされるオブジェクトにのみ適用されます。
