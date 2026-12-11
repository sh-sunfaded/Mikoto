# Mikoto 開発シェル (devhost / NixOS 向け)
#
# 使い方:
#   nix develop --command bash -c 'sbt nativeLink'
#
# パッケージ版 (nix derivation + autoPatchelfHook) は未実装です。
# sbt の依存取得がネットワーク前提のため、現時点は devShell でビルド環境を
# 揃える形に留めます。バイナリのビルド手順の正本は test/e2e/DEVHOST.md です。
{
  description = "Mikoto - Linux memory-leak one-shot diagnostic CLI (dev shell)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      pkgs = import nixpkgs { system = "x86_64-linux"; };
    in
    {
      devShells.x86_64-linux.default = pkgs.mkShell {
        packages = with pkgs; [
          jdk17
          sbt
          clang
          libbpf
          bpftrace
          elfutils
          zlib
          zstd
          boehmgc
          binutils
        ];
        # Scala Native (boehm GC) 用のヘッダとリンクパス
        CPATH = "${pkgs.boehmgc.dev}/include";
        LIBRARY_PATH = pkgs.lib.makeLibraryPath [
          pkgs.boehmgc
          pkgs.libbpf
          pkgs.elfutils
          pkgs.zlib
          pkgs.zstd
        ];
      };
    };
}
