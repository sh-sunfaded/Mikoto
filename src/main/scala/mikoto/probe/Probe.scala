package mikoto.probe

import mikoto.posix.Posix

/** capability receipt: 環境が何を持っているかの棚卸し。 */
final case class Env(
    kernel: String,
    hasBtf: Boolean,
    capsEff: Set[String],
    kmemleakAvailable: Boolean,
    unprivilegedBpfDisabled: Int,
    externalTools: Set[String],
    procRoot: String = "/proc",
    sysRoot: String = "/sys"
)

object Probe:
  private def readFirstLine(path: String): Option[String] =
    Posix.readAllLoop(path).flatMap(_.linesIterator.take(1).toList.headOption)

  private def parseCaps(hexLine: String): Set[String] =
    val known = Map(
      21 -> "CAP_SYS_ADMIN", 19 -> "CAP_SYS_PTRACE", 39 -> "CAP_BPF",
      38 -> "CAP_PERFMON", 8 -> "CAP_SETPCAP", 1 -> "CAP_DAC_OVERRIDE"
    )
    val v = BigInt(hexLine.trim.stripPrefix("0x"), 16)
    known.collect { case (bit, name) if (v >> bit & 1) == 1 => name }.toSet

  def run(): Env =
    val kernel = readFirstLine("/proc/sys/kernel/osrelease").getOrElse("unknown")
    val hasBtf = Posix.fileExists("/sys/kernel/btf/vmlinux")
    val capsLine = Posix.readAllLoop("/proc/self/status")
      .toVector.flatMap(_.linesIterator.filter(_.startsWith("CapEff")).toVector)
    val capsEff = capsLine.headOption.map(_.split("\\s+").last).map(parseCaps).getOrElse(Set.empty)
    val kmemleak = Posix.fileExists("/sys/kernel/debug/kmemleak")
    val ubd = readFirstLine("/proc/sys/kernel/unprivileged_bpf_disabled")
      .map(_.trim.toInt).getOrElse(-1)
    val candidates = Vector("bpftrace", "bcc", "memleak.py", "kmemleak", "valgrind", "heaptrack")
    val tools = candidates.filter { t =>
      Posix.runCaptureStdout(Vector("sh", "-c", "command -v " + t + " >/dev/null 2>&1 && echo yes"))._2.trim == "yes"
    }.toSet
    Env(kernel, hasBtf, capsEff, kmemleakAvailable = kmemleak, unprivilegedBpfDisabled = ubd, tools)
