// Mikoto: Linuxメモリリーク ワンショット診断CLI (単一ネイティブバイナリ)
// Scala 3.9 LTS + Scala Native 0.5.13 / sbt 2.1.2
// 注意: 初回コンパイル検証は devhost (NixOS) 側で実施する (このサンドボックスにはJVM/clangが無い)

import scala.scalanative.build.GC

ThisBuild / version      := "0.1.0-SNAPSHOT"
ThisBuild / scalaVersion := "3.9.0"

lazy val root = (project in file("."))
  .enablePlugins(ScalaNativePlugin)
  .settings(
    name := "mikoto",
    // GC は boehm 固定 (Immix/Commix のマルチスレッド heap corruption 回避、ai-terminal-mcp と統一)
    // boehm はシステムの libgc (bdwgc) が必要: ヘッダ gc/gc.h と -lgc
    // (nix shell の unwrapped clang は NIX_CFLAGS_COMPILE/NIX_LDFLAGS を読まないので
    //  DEVHOST.md の手順で CPATH/LIBRARY_PATH に変換してからビルドすること)
    // libbpf 直叩き用: -lbpf -lelf -lz -lzstd
    nativeConfig ~= { c =>
      c.withGC(GC.boehm)
       .withLinkingOptions(Seq("-lgc", "-lbpf", "-lelf", "-lz", "-lzstd"))
    },
    // -Xfatal-warnings は deprecated alias なので -Werror を使う
    scalacOptions ++= Seq("-Werror", "-deprecation", "-feature", "-unchecked")
    // テストは実機devhostで仮想環境を立てて行う (test/e2e/DEVHOST.md が正本)。CIは補助。
  )
