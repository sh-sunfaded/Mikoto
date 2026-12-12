// Mikoto: Linuxメモリリーク ワンショット診断CLI (単一ネイティブバイナリ)
// Scala 3.9 LTS + Scala Native 0.5.13 / sbt 2.1.2
// 注意: 初回コンパイル検証は devhost (NixOS) 側で実施する (このサンドボックスにはJVM/clangが無い)

import scala.sys.process.{Process, ProcessLogger}
import scala.scalanative.build.GC

ThisBuild / version      := "0.1.0-SNAPSHOT"
ThisBuild / scalaVersion := "3.9.0"

// memleak.bpf.c を clang -target bpf で .o にコンパイルし、バイト配列として生成 Scala ソースに埋め込む
// (単一バイナリ配布のため .o はリソースファイルとして配るのではなくバイナリ内に埋め込む)。
// 実行には BPF バックエンド付き clang が必要 (nix shell の clang でよい)
val compileBpfObj = taskKey[Seq[File]]("Compile memleak.bpf.c to a BPF object and embed it as a Scala source")

// link 時に追加するオプション: LIBRARY_PATH を -L に翻訳し、libbpf 直叩きに必要な -l を足す
val bpfLinkOpts: Seq[String] = {
  val libDirs = sys.env.get("LIBRARY_PATH").toSeq.flatMap(_.split(":").toSeq).filter(_.nonEmpty).distinct
  libDirs.map(d => s"-L$d") ++ Seq("-lgc", "-lbpf", "-lelf", "-lz", "-lzstd")
}
lazy val root = (project in file("."))
  .enablePlugins(ScalaNativePlugin)
  .settings(
    name := "mikoto",
    // JSON レポート出力は ujson (upickle) で行う。MIT ライセンス、Scala Native 0.5 対応 (2026-12-12 自前ミニ出力から差し替え)
    libraryDependencies += "com.lihaoyi" %%% "upickle" % "4.4.3",
    compileBpfObj := Def.uncached { // sbt 2.x はキャッシュ付きタスクの出力に File を許さないので uncached で囲む
      val log = streams.value.log
      val bpfSrc = (Compile / resourceDirectory).value / "bpf" / "memleak.bpf.c" // sourceDirectory は既に src/main なので resourceDirectory を使う
      val outDir = target.value / "bpf"
      outDir.mkdirs()
      val obj = outDir / "memleak.bpf.o"
      log.info(s"compiling BPF object: $bpfSrc -> $obj")
      val args = Seq("-target", "bpf", "-O2", "-g", "-c", bpfSrc.getAbsolutePath, "-o", obj.getAbsolutePath)
      def run1(cc: String): Int =
        try Process(Seq(cc) ++ args).run(ProcessLogger(log.info(_), log.error(_))).exitValue()
        catch { case _: Exception => -1 }
      // nix の wrapped clang は --target bpf を警告するので unwrapped も候補にする
      val rc = Seq("clang", "clang-unwrapped").map(run1).find(_ == 0).getOrElse(-1)
      if (rc != 0) sys.error("clang -target bpf failed for memleak.bpf.c (unwrapped clang with BPF backend required: e.g. nix shell nixpkgs#llvmPackages.clang-unwrapped)")
      val bytes = java.nio.file.Files.readAllBytes(obj.toPath)
      // 【重要】全バイトを単一の Array[Byte](...) リテラルにすると <clinit> が 64KB メソッド制限を超え
      // "Method too large" になる (3uprobe化で .o が肥大したため 2026-12-12 に発覚)。
      // そのためチャンクごとに別メソッド (chunkN(): Array[Byte]) へ分割し、
      // memleakBpfO はそれらを System.arraycopy で連結して組み立てる。
      val Chunk = 8192
      val nChunks = (bytes.length + Chunk - 1) / Chunk
      val sb = new java.lang.StringBuilder
      sb.append("package mikoto.detect\n\n/** 自動生成: memleak.bpf.c を clang -target bpf で .o 化したバイト列 (チャンク分割)。 */\nobject EmbeddedBpf:\n")
      var c = 0
      while (c < nChunks) {
        val from = c * Chunk
        val to = math.min(bytes.length, from + Chunk)
        sb.append(s"  private def chunk$c(): Array[Byte] = Array[Byte](")
        var i = from
        while (i < to) {
          if (i > from) sb.append(',')
          sb.append(bytes(i).toInt)
          i += 1
        }
        sb.append(")\n")
        c += 1
      }
      sb.append(s"  val memleakBpfO: Array[Byte] = {\n    val out = new Array[Byte](${bytes.length})\n    var off = 0\n")
      c = 0
      while (c < nChunks) {
        sb.append(s"    val a$c = chunk$c(); System.arraycopy(a$c, 0, out, off, a$c.length); off += a$c.length\n")
        c += 1
      }
      sb.append("    out\n  }\n")
      val genDir = (Compile / sourceManaged).value / "mikoto" / "detect"
      genDir.mkdirs()
      val f = genDir / "EmbeddedBpf.scala"
      java.nio.file.Files.write(f.toPath, sb.toString.getBytes("UTF-8"))
      Seq(f)
    },
    Compile / sourceGenerators += compileBpfObj.taskValue,
    // GC は boehm 固定 (Immix/Commix のマルチスレッド heap corruption 回避、ai-terminal-mcp と統一)
    // boehm はシステムの libgc (bdwgc) が必要: ヘッダ gc/gc.h と -lgc
    // (nix shell の unwrapped clang は NIX_CFLAGS_COMPILE/NIX_LDFLAGS を読まないので
    //  DEVHOST.md の手順で CPATH/LIBRARY_PATH に変換してからビルドすること)
    // libbpf 直叩き用: -lbpf -lelf -lz -lzstd
    // sbt 2.x はタスク結果をディスクキャッシュするため、linkingOptions 追加前の古い
    // nativeConfig がキャッシュから復元されることがある (その場合 -lbpf が link に乗らず
    // undefined reference になる)。最も特定なスコープ (Compile / nativeLink / nativeConfig) にも
    // 設定し、LIBRARY_PATH を -L オプションに翻訳して渡す (wrapped clang は NIX_LDFLAGS も
    // 解釈するので DEVHOST.md 側でも NIX_LDFLAGS に -L を入れてある)
    // linkingOptions を確実に link へ届けるため、委譲経路に乗るスコープすべてに設定する
    // (project → Compile → Compile/nativeLink)。LIBRARY_PATH は -L に翻訳して渡す
    nativeConfig ~= { c => c.withGC(GC.boehm).withLinkingOptions(c.linkingOptions ++ bpfLinkOpts) },
    Compile / nativeConfig ~= { c => c.withGC(GC.boehm).withLinkingOptions(c.linkingOptions ++ bpfLinkOpts) },
    Compile / nativeLink / nativeConfig ~= { c => c.withGC(GC.boehm).withLinkingOptions(c.linkingOptions ++ bpfLinkOpts) },
    // -Xfatal-warnings は deprecated alias なので -Werror を使う
    scalacOptions ++= Seq("-Werror", "-deprecation", "-feature", "-unchecked")
    // テストは実機devhostで仮想環境を立てて行う (test/e2e/DEVHOST.md が正本)。CIは補助。
  )
