package mikoto.detect

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*
import mikoto.posix.{Posix, Libbpf, UprobeOpts}
import mikoto.probe.Env

/** ユーザランドヒープリーク検出。
  * 第一: libbpf 直叩き。ビルド時に単一バイナリへ埋め込んだ memleak.bpf.o を bpf_object__open_mem で開き、
  *   uprobe を libc の malloc/calloc/realloc に attach する。BPF 側で「呼び出し元リターンアドレスごとの sum(要求バイト)」を
  *   HASH map に集計させ、スキャン窓の最後にユーザランドから map を読み出す。対象 pid は config map 経由で渡す。
  * フォールバック: bpftrace 子プロセス (同じ caller-PC 集計を bpftrace にやらせる)。
  *   スタック全体 (ustack) を map キーにすると map_update_elem が E2BIG になる環境があるため不使用。
  * uprobe 先は libc (malloc 系は libc 側) — /proc/<pid>/maps から解決する。 */
object EbpfMemleak extends Detector:
  def name = "ebpf-memleak"

  /** uprobe 対象シンボル (BPF 側プログラム名は on_<sym>)。 */
  private val UprobeSymbols = Vector("malloc", "calloc", "realloc")

  /** libbpf経由のスキャン窓 (bpftrace フォールバックの interval:s:5 と同じ長さ)。 */
  private val ScanWindowMs = 5000L

  def available(env: Env) =
    (env.capsEff.contains("CAP_BPF") || env.unprivilegedBpfDisabled == 0) &&
      (env.hasBtf || env.externalTools.contains("bpftrace"))

  def run(env: Env, target: Target): List[Finding] =
    target match
      case Target.Pid(pid) =>
        val lib = runLibbpf(pid, env)
        if lib.nonEmpty then lib else runBpftrace(pid)
      case Target.AllProcesses => Nil // TODO: 全プロセス版

  // ---- libbpf 直叩き ----

  private def runLibbpf(pid: Int, env: Env): List[Finding] =
    val can = (env.capsEff.contains("CAP_BPF") || env.unprivilegedBpfDisabled == 0) && env.hasBtf
    if !can then Nil
    else
      (libcPathOf(pid), exeInfoOf(pid)) match
        case (Some(libc), exeInfo) => Zone.acquire { implicit z => libbpfSession(pid, libc, exeInfo) }
        case _ => Nil

  private def libbpfSession(pid: Int, libc: String, exeInfo: Option[(String, Long)]): List[Finding] = Zone.acquire { implicit z =>
    val obj = openEmbedded()
    if obj == null then Nil
    else
      try
        if Libbpf.bpf_object__load(obj) != 0 then Nil
        else attachAndCollect(pid, libc, exeInfo, obj)
      finally
        Libbpf.bpf_object__close(obj)
  }

  private def openEmbedded(): Ptr[Byte] = Zone.acquire { implicit z =>
    val bytes = EmbeddedBpf.memleakBpfO
    val buf = alloc[Byte](bytes.length)
    var i = 0
    while i < bytes.length do
      buf(i) = bytes(i)
      i += 1
    val obj = Libbpf.bpf_object__open_mem(buf, bytes.length.toUSize, null) // open_buffer は nixpkgs libbpf で削除済み
    if obj == null || Libbpf.libbpf_get_error(obj) != 0 then null
    else obj
  }

  private def attachAndCollect(pid: Int, libc: String, exeInfo: Option[(String, Long)], obj: Ptr[Byte]): List[Finding] = Zone.acquire { implicit z =>
    val configMap = Libbpf.bpf_object__find_map_by_name(obj, toCString("config"))
    val allocsMap = Libbpf.bpf_object__find_map_by_name(obj, toCString("allocs"))
    if configMap == null || allocsMap == null then Nil
    else
      // config[0] = 対象 pid (BPF 側の pid フィルタで使う)
      val cfgKey = alloc[Int](1)
      cfgKey(0) = 0
      val cfgVal = alloc[Long](1)
      cfgVal(0) = pid.toLong
      Libbpf.bpf_map_update_elem(Libbpf.bpf_map__fd(configMap), cfgKey.asInstanceOf[Ptr[Byte]], cfgVal.asInstanceOf[Ptr[Byte]], 0.toULong)
      // 全シンボル分の uprobe を attach (on_malloc / on_calloc / on_realloc)
      val links = UprobeSymbols.flatMap { sym =>
        val prog = Libbpf.bpf_object__find_program_by_name(obj, toCString("on_" + sym))
        if prog == null then None
        else
          val l = attachUprobe(prog, libc, sym)
          if l == null then None else Some((sym, l))
      }
      if links.isEmpty then Nil
      else
        try
          Thread.sleep(ScanWindowMs)
          readAllocs(Libbpf.bpf_map__fd(allocsMap)).flatMap { case (callerPc, bytes) =>
            if bytes <= 0 then None
            else Some(Finding(name, "alloc-caller", bytes, symbolizeStack(exeInfo, callerPc), Verdict.DefinitelySuspect, 0.95, System.currentTimeMillis()))
          }.sortBy(f => -f.sizeBytes)
        finally
          links.foreach { case (_, l) => Libbpf.bpf_link__destroy(l) }
  }

  /** uprobe attach。まず nm -D で解いたシンボルのオフセット + attach_uprobe(pid=-1) を試す。
    * func_name 指定の attach_uprobe_opts は nix glibc (strip 済み) で offset 解決が 0x0 になり
    * -EINVAL になるため従来通りフォールバック扱い。pid=0 は「自プロセス」に張られるので使わない。 */
  private def attachUprobe(prog: Ptr[Byte], libc: String, sym: String): Ptr[Byte] = Zone.acquire { implicit z =>
    def ok(l: Ptr[Byte]) = l != null && Libbpf.libbpf_get_error(l) == 0
    def byFuncName: Ptr[Byte] =
      val opts = alloc[UprobeOpts](1)
      opts._1 = sizeof[UprobeOpts]
      opts._2 = toCString(sym)
      val l = Libbpf.bpf_program__attach_uprobe_opts(prog, 0, toCString(libc), 0.toULong, opts)
      if ok(l) then l else null
    symbolOffsetOf(libc, sym) match
      case Some(off) =>
        val l = Libbpf.bpf_program__attach_uprobe(prog, 0, -1, toCString(libc), off.toULong)
        if ok(l) then l
        else
          Console.err.println(s"mikoto: attach_uprobe($sym offset=0x${off.toHexString}) failed, trying func_name")
          byFuncName
      case None => byFuncName
  }

  /** nm -D で libc 内のシンボルのオフセットを解決する (__libc_ 接頭辞の別名も拾う)。 */
  private def symbolOffsetOf(libc: String, sym: String): Option[Long] =
    Posix.which("nm") match
      case Some(nm) =>
        val (rc, out) = Posix.runCaptureStdout(Vector(nm, "-D", "--defined-only", libc))
        if rc != 0 then
          Console.err.println(s"mikoto: nm rc=$rc out=${out.take(200)}")
          None
        else
          val names = Set(sym, "__libc_" + sym)
          val r = out.linesIterator.map(_.trim.split("\\s+")).collectFirst {
            // nm -D は "malloc@@GLIBC_2.2.5" のように version suffix 付きで出るので @ 以降を落とす
            case f if f.length >= 3 && names(f(2).takeWhile(_ != '@')) => java.lang.Long.parseUnsignedLong(f(0), 16)
          }
          if r.isEmpty then Console.err.println(s"mikoto: nm -D に $sym 無し。先頭5行: " + out.linesIterator.take(5).mkString(" | "))
          r
      case None =>
        Console.err.println("mikoto: nm が PATH に無い")
        None


  /** allocs HASH map を総なめして (callerPc -> sumBytes) の一覧を読む。 */
  private def readAllocs(fd: CInt): List[(Long, Long)] = Zone.acquire { implicit z =>
    if fd < 0 then Nil
    else
      val key = alloc[Long](1)
      val next = alloc[Long](1)
      val value = alloc[Long](1)
      var acc = List.empty[(Long, Long)]
      var rc = Libbpf.bpf_map_get_next_key(fd, null, next.asInstanceOf[Ptr[Byte]])
      while rc == 0 do
        key(0) = next(0)
        if Libbpf.bpf_map_lookup_elem(fd, key.asInstanceOf[Ptr[Byte]], value.asInstanceOf[Ptr[Byte]]) == 0 then
          acc = (key(0), value(0)) :: acc
        rc = Libbpf.bpf_map_get_next_key(fd, key.asInstanceOf[Ptr[Byte]], next.asInstanceOf[Ptr[Byte]])
      acc
  }

  // ---- bpftrace フォールバック ----

  private def runBpftrace(pid: Int): List[Finding] =
    (Posix.which("bpftrace"), Posix.which("timeout"), libcPathOf(pid), exeInfoOf(pid)) match
      case (Some(bp), Some(to), Some(libc), exeInfo) =>
        // 各関数先頭では [sp] がリターンアドレス。これだけをキーに sum(要求バイト) を集計する。
        //   malloc: arg0 / calloc: arg0*arg1 / realloc: arg1
        // pid == <pid> で対象プロセスのみに絞る。interval で5秒後に exit、暴走対策に timeout 8 でも包む
        val sizeExpr = Map("malloc" -> "arg0", "calloc" -> "(arg0 * arg1)", "realloc" -> "arg1")
        val probes = UprobeSymbols.map { sym =>
          s"uprobe:$libc:$sym /pid == $pid/ { $$c = *((int64 *)reg(\"sp\")); @[$$c] = sum(${sizeExpr(sym)}); }"
        }.mkString(" ")
        val script = probes + " interval:s:5 { exit(); }"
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

  /** /proc/<pid>/maps から libc のパスを解決する (NixOS は /nix/store 経由でパスが一定しないため)。
    * 【罠】パス文字列の contains("libc") だと nix store のディレクトリ名 "...-glibc-2.44-57/lib/libpthread.so.0"
    * にもマッチして libpthread を誤って libc と誤認する (実機 pid 1948 で 2026-12-12 に発覚)。
    * そのため「ファイル名 (最後の / 以降) が libc で始まる」ことだけを条件にする。 */
  private def libcPathOf(pid: Int): Option[String] =
    Posix.readAllLoop("/proc/" + pid + "/maps")
      .flatMap(_.linesIterator.map(_.trim.split("\\s+").last).find { p =>
        val base = p.substring(p.lastIndexOf('/') + 1)
        base.startsWith("libc.so") || base.startsWith("libc-") || base.startsWith("libc.musl")
      })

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
