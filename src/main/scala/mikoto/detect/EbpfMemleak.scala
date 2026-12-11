package mikoto.detect

import mikoto.posix.Posix
import mikoto.probe.Env

/** ユーザランドヒープリーク検出。
  * 第一: libbpf 直叩き (memleak.bpf.c をロード)。現状スタブ。
  * フォールバック: bpftrace -f json を子プロセスで起動し stdout の '{' 行だけパース。
  * uprobe 先は /proc/<pid>/exe ではなく libc (malloc は libc 側) — /proc/<pid>/maps から解決する。 */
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
    if !hasBpftrace then Nil
    else
      libcPathOf(pid) match
        case None => Nil
        case Some(libc) =>
          // 5秒で exit するので runCaptureStdout が戻る
          val script =
            "uprobe:" + libc + ":malloc { @[ustack] = count(); } " +
            "interval:s:5 { exit(); }"
          val (rc, out) = Posix.runCaptureStdout(Vector("bpftrace", "-f", "json", "-e", script))
          if rc != 0 then Nil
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

  /** /proc/<pid>/maps から libc のパスを解決する (NixOS は /nix/store 経由でパスが一定しないため)。 */
  private def libcPathOf(pid: Int): Option[String] =
    Posix.readAllLoop("/proc/" + pid + "/maps")
      .flatMap(_.linesIterator.map(_.trim.split("\\s+").last).find(p => p.contains("libc")))

  private def hasBpftrace: Boolean =
    Posix.runCaptureStdout(Vector("sh", "-c", "command -v bpftrace >/dev/null 2>&1 && echo yes"))._2.trim == "yes"

  /** bpftrace -f json の stdout から '{' で始まる行だけ拾って簡易パース (手スキャン)。 */
  private def parseJsonStacks(out: String): List[(Long, Vector[String])] =
    out.linesIterator.filter(_.trim.startsWith("{")).flatMap { line =>
      for
        size <- extractLong(line, "\"size\"").orElse(extractLong(line, "\"count\"")).orElse(extractTrailingNumber(line))
        stacks <- extractStringArray(line, "\"ustack\"")
        if stacks.nonEmpty
      yield (size, stacks)
    }.toList

  private def extractLong(s: String, key: String): Option[Long] =
    val i = s.indexOf(key)
    if i < 0 then None
    else
      val rest = s.substring(i + key.length).dropWhile(c => c == ':' || c == ' ')
      val digits = rest.takeWhile(_.isDigit)
      if digits.isEmpty then None else Some(digits.toLong)

  private def extractTrailingNumber(s: String): Option[Long] =
    val t = s.reverse.dropWhile(!_.isDigit).takeWhile(_.isDigit).reverse
    if t.isEmpty then None else Some(t.toLong)

  private def extractStringArray(s: String, key: String): Option[Vector[String]] =
    val i = s.indexOf(key)
    if i < 0 then None
    else
      val open = s.indexOf('[', i)
      val close = s.indexOf(']', open)
      if open < 0 || close < 0 then None
      else
        val body = s.substring(open + 1, close)
        val items = body.split(",").toVector
          .map(_.trim.stripPrefix("\"").stripSuffix("\""))
          .filter(_.nonEmpty)
        Some(items)
