package mikoto.detect

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*
import mikoto.posix.{Posix, Libbpf, UprobeOpts}
import mikoto.probe.Env

/** ユーザランドヒープリーク検出 (未開放outstanding方式、2026-12-12改訂)。
  * 第一: libbpf 直叩き。ビルド時に単一バイナリへ埋め込んだ memleak.bpf.o を bpf_object__open_mem で開き、
  *   libc の malloc/calloc/realloc に entry uprobe + uretprobe、free に uprobe を attach する。
  *   BPF 側で「返り値 ptr -> {要求サイズ, 呼び出し元リターンアドレス}」を allocs HASH に記録し、
  *   free / realloc(旧ptr) で delete する。スキャン窓の最後に残った allocs = 未開放 = リーク候補。
  *   (旧方式の「呼び出し元ごとの要求バイト総和」は実プロセスで誤検出したため廃止)
  *   対象 pid は config map 経由で渡す (0 = 全プロセス)。
  * フォールバック: bpftrace 子プロセス (同じ outstanding 集計を bpftrace にやらせる)。
  * uprobe 先は libc — /proc/<pid>/maps からファイル名が libc で始まる行を解決する。 */
object EbpfMemleak extends Detector:
  def name = "ebpf-memleak"

  /** uprobe 対象シンボル (BPF 側プログラム名は entry=on_<sym>, ret=on_<sym>_ret)。 */
  private val UprobeSymbols = Vector("malloc", "calloc", "realloc")

  /** libbpf経由のスキャン窓 (bpftrace フォールバックの interval:s:5 と同じ長さ)。 */
  private val ScanWindowMs = 5000L

  /** このバイト数未満の caller 集約は in-flight ノイズとして捨てる (niri 実機で 1200B 程度の未開放が散見されたため)。 */
  private val NoiseFloorBytes = 64L * 1024L

  def available(env: Env) =
    (env.capsEff.contains("CAP_BPF") || env.unprivilegedBpfDisabled == 0) &&
      (env.hasBtf || env.externalTools.contains("bpftrace"))

  def run(env: Env, target: Target): List[Finding] =
    target match
      case Target.Pid(pid) =>
        val lib = runLibbpf(pid, env)
        if lib.nonEmpty then lib else runBpftrace(pid)
      case Target.AllProcesses => Nil // TODO: 全プロセス版 (config pid=0 でも可)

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
      // 各シンボルの entry/uretprobe + free の uprobe を attach
      val progs = UprobeSymbols.flatMap(sym => Vector(("on_" + sym, sym, false), ("on_" + sym + "_ret", sym, true))) :+ (("on_free", "free", false))
      val links = progs.flatMap { case (progName, sym, retprobe) =>
        val prog = Libbpf.bpf_object__find_program_by_name(obj, toCString(progName))
        if prog == null then None
        else
          val l = attachUprobe(prog, libc, sym, retprobe)
          if l == null then None else Some((progName, l))
      }
      if links.isEmpty then Nil
      else
        try
          Thread.sleep(ScanWindowMs)
          aggregate(readAllocs(Libbpf.bpf_map__fd(allocsMap))).map { case (callerPc, size, ptr) =>
            Finding(name, "outstanding-alloc", size, symbolizeStack(exeInfo, callerPc) :+ ("ptr=0x" + ptr.toHexString), Verdict.DefinitelySuspect, 0.95, System.currentTimeMillis())
          }
        finally
          links.foreach { case (_, l) => Libbpf.bpf_link__destroy(l) }
  }

  /** uprobe attach。まず nm -D で解いたシンボルのオフセット + attach_uprobe(pid=-1) を試す。
    * retprobe=true なら uretprobe として張る。func_name 指定の attach_uprobe_opts は
    * nix glibc (strip 済み) で offset 解決が 0x0 になり -EINVAL になるため従来通りフォールバック扱い。
    * pid=0 は「自プロセス」に張られるので使わない。 */
  private def attachUprobe(prog: Ptr[Byte], libc: String, sym: String, retprobe: Boolean): Ptr[Byte] = Zone.acquire { implicit z =>
    def ok(l: Ptr[Byte]) = l != null && Libbpf.libbpf_get_error(l) == 0
    def byFuncName: Ptr[Byte] =
      val opts = alloc[UprobeOpts](1)
      opts._1 = sizeof[UprobeOpts]
      opts._2 = toCString(sym)
      if retprobe then opts._4 = 1.toByte else opts._4 = 0.toByte // _3 は offset、_4 が retprobe
      val l = Libbpf.bpf_program__attach_uprobe_opts(prog, if retprobe then 1 else 0, toCString(libc), 0.toULong, opts)
      if ok(l) then l else null
    symbolOffsetOf(libc, sym) match
      case Some(off) =>
        val l = Libbpf.bpf_program__attach_uprobe(prog, if retprobe then 1 else 0, -1, toCString(libc), off.toULong)
        if ok(l) then l
        else
          Console.err.println(s"mikoto: attach_uprobe($sym ${if retprobe then "ret" else "entry"} offset=0x${off.toHexString}) failed, trying func_name")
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


  /** allocs HASH map を総なめして (ptr -> size, callerPc) の一覧を読む。value は struct alloc_info (u64 x3) の先頭16バイト。 */
  private def readAllocs(fd: CInt): List[(Long, Long, Long)] = Zone.acquire { implicit z =>
    if fd < 0 then Nil
    else
      val key = alloc[Long](1)
      val next = alloc[Long](1)
      val value = alloc[Long](2) // struct alloc_info { size, caller, oldptr } のうち先頭2つだけ読む
      var acc = List.empty[(Long, Long, Long)]
      var rc = Libbpf.bpf_map_get_next_key(fd, null, next.asInstanceOf[Ptr[Byte]])
      while rc == 0 do
        key(0) = next(0)
        if Libbpf.bpf_map_lookup_elem(fd, key.asInstanceOf[Ptr[Byte]], value.asInstanceOf[Ptr[Byte]]) == 0 then
          acc = (key(0), value(0), value(1)) :: acc // (ptr, size, caller)
        rc = Libbpf.bpf_map_get_next_key(fd, key.asInstanceOf[Ptr[Byte]], next.asInstanceOf[Ptr[Byte]])
      acc
  }

  // ---- bpftrace フォールバック (outstanding方式) ----

  private def runBpftrace(pid: Int): List[Finding] =
    (Posix.which("bpftrace"), Posix.which("timeout"), libcPathOf(pid), exeInfoOf(pid)) match
      case (Some(bp), Some(to), Some(libc), exeInfo) =>
        // 未開放追跡: entry で @s[tid]=size, @c[tid]=caller を保存し、uretprobe で返り値 ptr が非0なら
        // @a[ptr]=size, @ac[ptr]=caller に記録。free で delete。realloc は旧 ptr も delete。
        // pid == <pid> で対象プロセスのみに絞る。interval で5秒後に exit、暴走対策に timeout 8 でも包む
        def entry(sym: String, sizeExpr: String) =
          s"uprobe:$libc:$sym /pid == $pid/ { @s[tid] = $sizeExpr; @c[tid] = *((int64 *)reg(\"sp\")); ${if (sym == "realloc") "@o[tid] = arg0;" else ""} }"
        def ret(sym: String) =
          s"uretprobe:$libc:$sym /pid == $pid/ { if (retval != 0) { @a[retval] = @s[tid]; @ac[retval] = @c[tid]; ${if (sym == "realloc") "if (@o[tid] != 0) { delete(@a[@o[tid]]); delete(@ac[@o[tid]]); }" else ""}} delete(@s[tid]); delete(@c[tid]); ${if (sym == "realloc") "delete(@o[tid]);" else ""} }"
        val script = (UprobeSymbols.map(s => entry(s, Map("malloc" -> "arg0", "calloc" -> "(arg0 * arg1)", "realloc" -> "arg1")(s)) + " " + ret(s)) :+
          s"uprobe:$libc:free /pid == $pid/ { delete(@a[arg0]); delete(@ac[arg0]); }").mkString(" ") + " interval:s:5 { exit(); }"
        val (rc, out) = Posix.runCaptureStdout(Vector(to, "8", bp, "-e", script))
        if rc != 0 then Nil
        else
          aggregate(parseOutstanding(out)).map { case (callerPc, size, ptr) =>
            Finding(
              detector = name, kind = "outstanding-alloc",
              sizeBytes = size, stack = symbolizeStack(exeInfo, callerPc) :+ ("ptr=0x" + ptr.toHexString),
              verdict = Verdict.DefinitelySuspect,
              confidence = 0.95,
              sampledAtEpochMs = System.currentTimeMillis()
            )
          }
      case _ => Nil

  /** (ptr, size, caller) の生行を caller ごとに集約して (caller, size合計, 代表ptr) にし、
    * ノイズ床未満を捨ててサイズ降順にする。 */
  private def aggregate(rows: List[(Long, Long, Long)]): List[(Long, Long, Long)] =
    rows.groupBy(_._3).toList
      .map { case (caller, xs) => (caller, xs.map(_._2).sum, xs.head._1) }
      .filter(_._2 >= NoiseFloorBytes)
      .sortBy(r => -r._2)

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

  private def parseNum(s: String): Long =
    if s.startsWith("0x") || s.startsWith("0X") then java.lang.Long.parseUnsignedLong(s.substring(2), 16)
    else s.toLong

  /** bpftrace 出力から @a[ptr]: size と @ac[ptr]: caller を拾い、ptr で結合して (ptr, size, caller) にする。 */
  private def parseOutstanding(out: String): List[(Long, Long, Long)] =
    val sizeRe = "@a\\[(0x[0-9a-fA-F]+|-?[0-9]+)\\]\\s*:\\s*(-?[0-9]+)".r
    val callerRe = "@ac\\[(0x[0-9a-fA-F]+|-?[0-9]+)\\]\\s*:\\s*(-?[0-9]+)".r
    def parse(re: scala.util.matching.Regex): Map[Long, Long] =
      out.linesIterator.flatMap { line =>
        re.findFirstMatchIn(line).map(m => (parseNum(m.group(1)), m.group(2).toLong))
      }.toMap
    val sizes = parse(sizeRe)
    val callers = parse(callerRe)
    sizes.flatMap { case (ptr, size) => callers.get(ptr).map(c => (ptr, size, c)) }.toList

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
