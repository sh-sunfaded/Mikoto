# Mikoto — NixOS / nix 向け flake
#
# 使い方:
#   nix develop --command bash -c 'sbt nativeLink'   # 開発シェル (従来どおり)
#   nix build github:sh-sunfaded/Mikoto#mikoto     # パッケージ (単一ネイティブバイナリ)
#   ./result/bin/mikoto probe
#
# パッケージ版の仕組み:
#   sbt の依存取得はネットワーク前提なので、依存キャッシュ (coursier cache / sbt boot /
#   sbt global base / ivy home) を fixed-output derivation (FOD) で事前取得し、
#   本番ビルドはそれを読み取り専用の nix store から HOME 配下にコピーしてオフラインで回す。
#   初回は sbtDeps の outputHash が lib.fakeSha256 なので hash mismatch エラーに「実ハッシュ」が
#   表示される。それを下の outputHash に書き換えて再ビルドすること。
{
  description = "Mikoto - Linux memory-leak one-shot diagnostic CLI (dev shell + package)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      pkgs = import nixpkgs { system = "x86_64-linux"; };

      # Scala Native (boehm GC) + libbpf 直叩きに必要なヘッダ/リンクパス (devShell と共通)
      nativeEnv = {
        CPATH = "${pkgs.boehmgc.dev}/include";
        LIBRARY_PATH = pkgs.lib.makeLibraryPath [
          pkgs.boehmgc
          pkgs.libbpf
          pkgs.elfutils
          pkgs.zlib
          pkgs.zstd
        ];
      };

      # sbt 依存キャッシュの FOD。buildPhase で `sbt update` を回して $out に集める。
      sbtDeps = pkgs.stdenvNoCC.mkDerivation {
        pname = "mikoto-sbt-deps";
        version = "0.1.0";
        src = ./.;
        nativeBuildInputs = [
          pkgs.sbt
          pkgs.jdk17
        ];
        buildPhase = ''
          runHook preBuild
          export HOME=$TMPDIR
          mkdir -p $out
          export COURSIER_CACHE=$out/coursier
          # 【罠】sbt 2.x は server socket を global base 配下に作るが、nix store のパスは
          # AF_UNIX の 108B 制限を超えて "socket file absolute path too long" で死ぬ。
          # 短いパスへ逃がす (2026-12-12 実機発覚)
          export SBT_GLOBAL_SERVER_DIR=$TMPDIR/sbtsrv
          sbt -batch \
            -Dsbt.boot.directory=$out/sbt-boot \
            -Dsbt.global.base=$out/sbt-global \
            -Dsbt.ivy.home=$out/ivy \
            update
          # 【罠】FOD は出力が実行ごとに再現可能でなければならない (hash mismatch)。
          # sbt 2.x が書く server socket / lock / log は実行ごとに内容が変わるので除去する
          # (2026-12-12 実機: hash mismatch の got が2回で相違した)
          rm -rf $out/sbt-global/server
          # 【罠】sbt 2.x のプロセスキャッシュ (sbt-global/cache/v2/proc/*.json) は実行ごとに
          # 内容が変わり FOD のハッシュを不安定にする (2026-12-12 実機: ファイルハッシュdiffで特定)
          rm -rf $out/sbt-global/cache
          find $out \( -name '*.lock' -o -name '*.log' -o -name 'sock' -o -name '*.tmp' \) -delete
          # デバッグ: 各ファイルのハッシュを全ログ出力 (nix build -L で見て2回比較し、どのファイルが
          # 実行ごとに変わるか特定する。特定できたら正規化対象に追加してこの行は消してよい)
          echo "== mikoto-deps-filehash-begin =="
          find $out -type f -print0 | sort -z | xargs -0 sha256sum
          echo "== mikoto-deps-filehash-end =="
          runHook postBuild
        '';
        dontInstall = true;
        outputHashMode = "recursive";
        outputHashAlgo = "sha256";
        # 2026-12-12 実測ハッシュ (正規化後に2回一致を確認済み: TiiM2Xud1y/…)
        outputHash = "sha256-TiiM2Xud1y/1Ya6mtX/9itWMUvDwpmAaAx9PIz2VgCU=";
      };

      mikoto = pkgs.stdenv.mkDerivation (
        {
          pname = "mikoto";
          version = "0.1.0";
          src = ./.;
          # 【罠】nixpkgs stdenv の hardening 既定値 (-fzero-call-used-regs=used-gpr 等) は
          # clang -target bpf では unsupported option で error になる (2026-12-12 実機発覚)。
          # BPF obj は wrapped clang で十分なので hardening を全無効化する
          hardeningDisable = [ "all" ];
          nativeBuildInputs = [
            pkgs.sbt
            pkgs.jdk17
            pkgs.clang
            # 【罠】nix sandbox の stdenv には which が無いため scala-native の Discover が
            # 「Cannot run program \"which\"」で死ぬ。また BPF target には unwrapped clang が必要
            # (wrapped clang は -target bpf を拒否する) (2026-12-12 実機発覚)
            pkgs.which
            pkgs.llvmPackages.clang-unwrapped
            pkgs.autoPatchelfHook
          ];
          buildInputs = [
            pkgs.libbpf
            pkgs.elfutils
            pkgs.zlib
            pkgs.zstd
            pkgs.boehmgc
          ];
          buildPhase = ''
            runHook preBuild
            export HOME=$TMPDIR
            # 【罠】sbt 2.x server socket のパス長制限 (上の FOD と同じ)
            export SBT_GLOBAL_SERVER_DIR=$TMPDIR/sbtsrv
            # FOD で集めた依存キャッシュを書き込み可能な HOME 配下へコピーして使う
            # (nix store は読み取り専用なので sbt/coursier の書き込みに耐えられない)
            export COURSIER_CACHE=$HOME/coursier
            # 【罠】sbt 2.x はデフォルトで coursier を使うため ivy home には何も入らずディレクトリ自体が
            # 無いことがある («cp: cannot stat .../ivy»)。各ディレクトリを存在チェック付きでコピーする
            # (FOD 側を mkdir すると確定済みの outputHash が変わるので本番側でガードする)
            for d in coursier sbt-boot sbt-global ivy; do
              if [ -d "${sbtDeps}/$d" ]; then
                cp -r "${sbtDeps}/$d" "$HOME/$d"
                chmod -R u+w "$HOME/$d"
              fi
            done
            sbt -batch \
              -Dsbt.boot.directory=$HOME/sbt-boot \
              -Dsbt.global.base=$HOME/sbt-global \
              -Dsbt.ivy.home=$HOME/ivy \
              nativeLink
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            bin=$(find target -type f -perm -u+x -not -path "*classes*" -not -name "*.o" | head -1)
            install -Dm755 "$bin" "$out/bin/mikoto"
            runHook postInstall
          '';
          meta = with pkgs.lib; {
            description = "Linux memory-leak one-shot diagnostic CLI (single native binary)";
            license = licenses.lgpl3Only;
            mainProgram = "mikoto";
            platforms = platforms.linux;
          };
        }
        // nativeEnv
      );
    in
    {
      devShells.x86_64-linux.default = pkgs.mkShell (
        {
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
        }
        // nativeEnv
      );

      packages.x86_64-linux = {
        inherit mikoto;
        default = mikoto;
      };
    };
}
