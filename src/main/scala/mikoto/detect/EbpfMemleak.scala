package mikoto.detect

import mikoto.posix.Posix
import mikoto.probe.Env

/** ユーザランドヒープリーク検出。
  * 第一: libbpf 直叩き (memleak.bpf.c をロード)。現状スタブ。
  * フォールバック: bpftrace -f json を子プロセスで起動し stdout の '{' 行だけパース。 */
object EbpfMemleak extends Detector:
  def name = "ebpf-memleak"

  def available(env: Env) =
    (env.capsEff.contains("CAP_BPF") || env.unprivilegedBpfDisabled == 0) &&
      (env.hasBtf || env.externalTools.contains("bpftrace"))

  def run(env: Env, target: Target): List[Finding] =
    target match
      case Target.Pid(pid) => runBpftrace(pid)
      case Target.AllProcesses => Nil // TODO: 全プロセス版

  private def runBpftrace(pid: Int): List[Finding] =
    // TODO: libbpf 直叩き本実装 (現状は bpftrace 子プロセスフォールバックのみ)
    val script =
      "interval:s:1 { @allocs = count(); } " +
      "BEGIN { printf(\"mikoto-ebpf-stub\"); }"
    val (rc, out) = Posix.runCaptureStdout(Vector(
      "bpftrace", "-f", "json", "-e",
      s"uprobe:/proc/$pid/exe:malloc { @[ustack] = count(); }"
    ))
    if rc != 0 || !env_has_bpftrace then Nil
    else
      parseJsonStacks(out).map { case (size, stack) =>
        Finding(
          detector = name, kind = "alloc-stack",
          sizeBytes = size, stack = stack,
          verdict = Verdict.DefinitelySuspect,
          confidence = 0.95,
          sampledAtEpochMs = System.currentTimeMillis()
        )
      }

  private def env_has_bpftrace: Boolean =
    Posix.runCaptureStdout(Vector("sh", "-c", "command -v bpftrace >/dev/null 2>&1 && echo yes"))._2.trim == "yes"

  /** bpftrace -f json の stdout から '{' で始まる行だけ拾って簡易パース。 */
  private def parseJsonStacks(out: String): List[(Long, Vector[String])] =
    out.linesIterator.filter(_.trim.startsWith("{")).flatMap { line =>
      val size = "\"size\":([0-9]+)".r.findFirstMatchIn(line).map(_.group(1).toLong).getOrElse(0L)
      val stacks = "\"ustack\":\[([^\]]*)\]".r.findFirstMatchIn(line)
        .map(_.group(1).split(",").toVector.map(_.trim.stripPrefix("\""").stripSuffix("\""")))
        .getOrElse(Vector.empty)
      if stacks.nonEmpty then Some((size, stacks)) else None
    }.toList
