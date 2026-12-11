package mikoto.detect

import mikoto.posix.Posix
import mikoto.probe.Env

/** カーネル空間リーク検出。kmemleak が使える環境のみ。 */
object Kmemleak extends Detector:
  def name = "kmemleak"

  def available(env: Env) = env.kmemleakAvailable

  /** debugfs に scan を書き込み、/sys/kernel/debug/kmemleak を読む簡易版。 */
  def run(env: Env, target: Target): List[Finding] =
    val km = "/sys/kernel/debug/kmemleak"
    // スキャンを発火 (root/CAP_SYS_ADMIN が必要な環境では失敗しても続行)
    val wfd = Posix.openForWrite(km)
    wfd.foreach { fd =>
      Posix.writeAll(fd, "scan")
      Posix.closeFd(fd)
    }
    Thread.sleep(2000)
    val text = Posix.readAllLoop(km).getOrElse("")
    val blocks = text.linesIterator.filter(_.contains("unreferenced object")).toVector
    if blocks.isEmpty then Nil
    else
      List(Finding(
        detector = name, kind = "kernel-object",
        sizeBytes = blocks.size.toLong * 4096,
        stack = blocks.take(20),
        verdict = Verdict.DefinitelySuspect,
        confidence = 0.9,
        sampledAtEpochMs = System.currentTimeMillis()
      ))
