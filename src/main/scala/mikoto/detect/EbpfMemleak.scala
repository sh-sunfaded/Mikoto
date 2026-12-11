package mikoto.detect

import mikoto.posix.Posix
import mikoto.probe.Env

/** ユーザランドヒープリーク検出。
  * 第一: libbpf 直叩き (memleak.bpf.c をロード)。現状スタブ。
  * フォールバック: bpftrace 子プロセスで malloc の「呼び出し元リターンアドレス」だけをキーに
  *   sum(arg0) を集計し、/proc/<pid>/maps の exe ベース + addr2line でファイル:行に還元する。
  *   スタック全体 (ustack) を map キーにすると、カーネルのスタック写像の都合で
  *   map_update_elem が E2BIG ("Argument list too long") になる環境があるため不使用。
  * uprobe 先は /proc/<pid>/exe ではなく libc (malloc は libc 側) — /proc/<pid>/maps から解決する。
  * uprobe には pid フィルタを付け、対象プロセスの malloc だけを集計する (全プロセスだと無関係なキーだらけになる)。 */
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
    (Posix.which("bpftrace"), Posix.which("timeout"), libcPathOf(pid), exeInfoOf(pid)) match
      case (Some(bp), Some(to), Some(libc), exeInfo) =>
        // malloc 先頭では [sp] がリターンアドレス。これだけをキーに sum(arg0) を集計する。
        // pid == <pid> で対象プロセスのみに絞る (uprobe は 기본全プロセス対象のため)。
        // interval で5秒後に exit するが、暴走対策に timeout 8 でも包む
        val script =
          "uprobe:" + libc + ":malloc /pid == " + pid + "/ { $c = *((int64 *)reg(\"sp\")); @[$c] = sum(arg0); } " +
          "interval:s:5 { exit(); }"
        val (rc, out) = Posix.runCaptureStdout(Vector(to, "8", bp, "-e", script))
        if rc != 0 then Nil
        else
          parseCallerSums(out).flatMap { case (callerPc, bytes) =>
            if bytes <= 0 then None
            else
              Some(Finding(
                detector = name, kind = "alloc-caller",
                sizeBytes = bytes, stack = symbolizeStack(exeInfo, callerPc),
                verdict = Verdict.DefinitelySuspect,
                confidence = 0.95,
                sampledAtEpochMs = System.currentTimeMillis()
              ))
          }.sortBy(f => -f.sizeBytes)
      case _ => Nil

  /** /proc/<pid>/maps から libc のパスを解決する (NixOS は /nix/store 経由でパスが一定しないため)。 */
  private def libcPathOf(pid: Int): Option[String] =
    Posix.readAllLoop("/proc/" + pid + "/maps")
      .flatMap(_.linesIterator.map(_.trim.split("\\s+").last).find(p => p.contains("libc")))

  /** /proc/<pid>/maps で最初のファイル付き行 (offset 0) = PIE の exe ベース。パスとベースを返す。 */
  private def exeInfoOf(pid: Int): Option[(String, Long)] =
    Posix.readAllLoop("/proc/" + pid + "/maps").flatMap { s =>
      s.linesIterator.map(_.trim).filter(_.contains("/")).find { l =>
        val f = l.split("\\s+")
        f.length >= 6 && f(2) == "00000000"
      }.map { l =>
        val f = l.split("\\s+")
        val base = java.lang.Long.parseUnsignedLong(f(0).split("-")(0), 16)
        (f.drop(5).mkString(" "), base)
      }
    }

  /** bpftrace テキスト出力から "@[<callerPc>]: <sum>" 行を拾う (手スキャン)。 */
  private def parseCallerSums(out: String): List[(Long, Long)] =
    val re = "@\\[(0x[0-9a-fA-F]+|-?[0-9]+)\\]\\s*:\\s*(-?[0-9]+)".r
    out.linesIterator.flatMap { line =>
      re.findFirstMatchIn(line).map { m =>
        val pc =
          if m.group(1).startsWith("0x") then java.lang.Long.parseUnsignedLong(m.group(1).substring(2), 16)
          else m.group(1).toLong
        (pc, m.group(2).toLong)
      }
    }.toList

  /** リターンアドレスを exe ベースで引いて addr2line にかけ、stack 文字列に還元する。 */
  private def symbolizeStack(exeInfo: Option[(String, Long)], callerPc: Long): Vector[String] =
    exeInfo match
      case Some((exe, base)) =>
        val vaddr = callerPc - base - 1L // call 命令そのものに乗せるため -1
        if vaddr < 0 then Vector("caller=0x" + callerPc.toHexString + " (outside exe)")
        else
          symbolize(exe, vaddr) match
            case Some((func, fileLine)) =>
              Vector(fileLine + " (" + func + ")", "at " + exe + "+0x" + vaddr.toHexString + " caller=0x" + callerPc.toHexString)
            case None =>
              Vector(exe + "+0x" + vaddr.toHexString + " (unsymbolized)", "caller=0x" + callerPc.toHexString)
      case None =>
        Vector("caller=0x" + callerPc.toHexString + " (exe base unknown)")

  /** addr2line 優先、無ければ llvm-symbolizer。どちらも無ければ None。 */
  private def symbolize(exe: String, vaddr: Long): Option[(String, String)] =
    val hex = "0x" + vaddr.toHexString
    Posix.which("addr2line") match
      case Some(a2l) =>
        val (rc, out) = Posix.runCaptureStdout(Vector(a2l, "-f", "-C", "-e", exe, hex))
        if rc == 0 then
          val ls = out.linesIterator.toVector
          if ls.size >= 2 then Some((ls(0).trim, ls(1).trim)) else None
        else None
      case None =>
        Posix.which("llvm-symbolizer") match
          case Some(ls) =>
            val (rc, out) = Posix.runCaptureStdout(Vector(ls, "--obj=" + exe, hex))
            if rc == 0 then
              val ls2 = out.linesIterator.toVector
              if ls2.size >= 2 then Some((ls2(0).trim, ls2(1).trim)) else None
            else None
          case None => None
