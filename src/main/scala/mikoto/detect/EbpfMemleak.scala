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
        val lib = runLibbpf(pid.toLong, libcPathOf(pid).toList, Some(pid), env)
        if lib.nonEmpty then lib else runBpftrace(Some(pid))
      case Target.AllProcesses =>
        // config pid=0 = 全プロセス (BPF 側 target_pid_ok が 0 をフィルタ無効と解釈する)。
        // 【罠】uprobe は「libc ファイル + offset」で張るので、自プロセス (nix glibc) の libc だけに
        // uprobe を張ると、システム glibc をマップした別プロセスの malloc には発火しない
        // (devhost 実機 G2 FAIL、2026-12-12)。全プロセスの maps から libc パスの集合を取り、
        // それぞれの libc に uprobe を張る。シンボル還元は pidtgid 由来の pid 指定還元でよい。
        val libcs = (listPids().flatMap(p => libcPathOf(p)) ++ libcPathOfSelf.toVector).distinct.toList
        val lib = runLibbpf(0L, libcs, None, env)
        if lib.nonEmpty then lib else runBpftrace(None)

  // ---- libbpf 直叩き ----

  /** @param configPid config map に書く pid (0 = 全プロセス)
    * @param symPid シンボル還元に使う pid (Some) か、全プロセス走査 (None) */
  /** @param configPid config map に書く pid (0 = 全プロセス)
    * @param libcs uprobe を張る libc パスの集合 (全プロセススキャンでは複数)
    * @param symPid シンボル還元に使う pid (Some) か、全プロセス走査 (None) */
  private def runLibbpf(configPid: Long, libcs: List[String], symPid: Option[Int], env: Env): List[Finding] =
    val can = (env.capsEff.contains("CAP_BPF") || env.unprivilegedBpfDisabled == 0) && env.hasBtf
    if !can || libcs.isEmpty then Nil
    else Zone.acquire { implicit z => libbpfSession(configPid, libcs, symPid) }

  private def libbpfSession(configPid: Long, libcs: List[String], symPid: Option[Int]): List[Finding] = Zone.acquire { implicit z =>
    val obj = openEmbedded()
    if obj == null then Nil
    else
      try
        if Libbpf.bpf_object__load(obj) != 0 then Nil
        else attachAndCollect(configPid, libcs, symPid, obj)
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

  private def attachAndCollect(configPid: Long, libcs: List[String], symPid: Option[Int], obj: Ptr[Byte]): List[Finding] = Zone.acquire { implicit z =>
    val configMap = Libbpf.bpf_object__find_map_by_name(obj, toCString("config"))
    val allocsMap = Libbpf.bpf_object__find_map_by_name(obj, toCString("allocs"))
    if configMap == null || allocsMap == null then Nil
    else
      // config[0] = 対象 pid (0 = 全プロセス。BPF 側の pid フィルタで使う)
      val cfgKey = alloc[Int](1)
      cfgKey(0) = 0
      val cfgVal = alloc[Long](1)
      cfgVal(0) = configPid
      Libbpf.bpf_map_update_elem(Libbpf.bpf_map__fd(configMap), cfgKey.asInstanceOf[Ptr[Byte]], cfgVal.asInstanceOf[Ptr[Byte]], 0.toULong)
      // 各シンボルの entry/uretprobe + free の uprobe を「libc ごとに」attach する
      // (uprobe は libc ファイル単位なので別 libc のプロセスには別ファイルへの attach が要る)
      val progs = UprobeSymbols.flatMap(sym => Vector(("on_" + sym, sym, false), ("on_" + sym + "_ret", sym, true))) :+ (("on_free", "free", false))
      val links = progs.flatMap { case (progName, sym, retprobe) =>
        val prog = Libbpf.bpf_object__find_program_by_name(obj, toCString(progName))
        if prog == null then Nil
        else
          libcs.flatMap { l =>
            val link = attachUprobe(prog, l, sym, retprobe)
            if link == null then Nil else List((progName + "@" + l, link))
          }
      }
      if links.isEmpty then Nil
      else
        val symbolize: Long => Vector[String] = symPid match
          case Some(p) => callerPc => symbolizeStackPid(p, callerPc)
          case None => symbolizeStackAny
        try
          Thread.sleep(ScanWindowMs)
          aggregate(readAllocs(Libbpf.bpf_map__fd(allocsMap))).map { case (callerPc, size, ptr, pidtgid) =>
            Finding(name, "outstanding-alloc", size, symbolizeWithPid(pidtgid, callerPc, symbolize) :+ ("ptr=0x" + ptr.toHexString), Verdict.DefinitelySuspect, 0.95, System.currentTimeMillis())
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


  /** allocs HASH map を総なめして (ptr -> size, callerPc, pidtgid) の一覧を読む。value は struct alloc_info (u64 x4)。 */
  private def readAllocs(fd: CInt): List[(Long, Long, Long, Long)] = Zone.acquire { implicit z =>
    if fd < 0 then Nil
    else
      val key = alloc[Long](1)
      val next = alloc[Long](1)
      val value = alloc[Long](3) // struct alloc_info { size, caller, oldptr, pidtgid } の先頭3つを読む
      var acc = List.empty[(Long, Long, Long, Long)]
      var rc = Libbpf.bpf_map_get_next_key(fd, null, next.asInstanceOf[Ptr[Byte]])
      while rc == 0 do
        key(0) = next(0)
        if Libbpf.bpf_map_lookup_elem(fd, key.asInstanceOf[Ptr[Byte]], value.asInstanceOf[Ptr[Byte]]) == 0 then
          acc = (key(0), value(0), value(1), value(3)) :: acc // (ptr, size, caller, pidtgid)
        rc = Libbpf.bpf_map_get_next_key(fd, key.asInstanceOf[Ptr[Byte]], next.asInstanceOf[Ptr[Byte]])
      acc
  }

  // ---- bpftrace フォールバック (outstanding方式) ----

  private def runBpftrace(pidFilter: Option[Int]): List[Finding] =
    // pidFilter = Some(pid) なら /pid == pid/ で絞る。None = 全プロセス (libc は自プロセスのものを使う)
    val libcOpt = pidFilter match
      case Some(p) => libcPathOf(p)
      case None => libcPathOfSelf
    (Posix.which("bpftrace"), Posix.which("timeout"), libcOpt) match
      case (Some(bp), Some(to), Some(libc)) =>
        // 未開放追跡: entry で @s[tid]=size, @c[tid]=caller を保存し、uretprobe で返り値 ptr が非0なら
        // @a[ptr]=size, @ac[ptr]=caller に記録。free で delete。realloc は旧 ptr も delete。
        // interval で5秒後に exit、暴走対策に timeout 8 でも包む
        val pred = pidFilter.map(p => s"/pid == $p/").getOrElse("")
        def entry(sym: String, sizeExpr: String) =
          s"uprobe:$libc:$sym $pred{ @s[tid] = $sizeExpr; @c[tid] = *((int64 *)reg(\"sp\")); @p[tid] = pid; ${if (sym == "realloc") "@o[tid] = arg0;" else ""} }"
        def ret(sym: String) =
          s"uretprobe:$libc:$sym $pred{ if (retval != 0) { @a[retval] = @s[tid]; @ac[retval] = @c[tid]; @ap[retval] = @p[tid]; ${if (sym == "realloc") "if (@o[tid] != 0) { delete(@a[@o[tid]]); delete(@ac[@o[tid]]); delete(@ap[@o[tid]]); }" else ""}} delete(@s[tid]); delete(@c[tid]); delete(@p[tid]); ${if (sym == "realloc") "delete(@o[tid]);" else ""} }"
        val script = (UprobeSymbols.map(s => entry(s, Map("malloc" -> "arg0", "calloc" -> "(arg0 * arg1)", "realloc" -> "arg1")(s)) + " " + ret(s)) :+
          s"uprobe:$libc:free $pred{ delete(@a[arg0]); delete(@ac[arg0]); delete(@ap[arg0]); }").mkString(" ") + " interval:s:5 { exit(); }"
        val (rc, out) = Posix.runCaptureStdout(Vector(to, "8", bp, "-e", script))
        if rc != 0 then Nil
        else
          val symbolize: Long => Vector[String] = pidFilter match
            case Some(p) => callerPc => symbolizeStackPid(p, callerPc)
            case None => symbolizeStackAny
          aggregate(parseOutstanding(out)).map { case (callerPc, size, ptr, pidtgid) =>
            Finding(
              detector = name, kind = "outstanding-alloc",
              sizeBytes = size, stack = symbolizeWithPid(pidtgid, callerPc, symbolize) :+ ("ptr=0x" + ptr.toHexString),
              verdict = Verdict.DefinitelySuspect,
              confidence = 0.95,
              sampledAtEpochMs = System.currentTimeMillis()
            )
          }
      case _ => Nil

  /** (ptr, size, caller, pidtgid) の生行を caller ごとに集約して (caller, size合計, 代表ptr, 代表pidtgid) にし、
    * ノイズ床未満を捨ててサイズ降順にする。pidtgid は全プロセススキャン時のシンボル還元 (どの pid か) に使う。 */
  private def aggregate(rows: List[(Long, Long, Long, Long)]): List[(Long, Long, Long, Long)] =
    rows.groupBy(_._3).toList
      .map { case (caller, xs) => (caller, xs.map(_._2).sum, xs.head._1, xs.head._4) }
      .filter(_._2 >= NoiseFloorBytes)
      .sortBy(r => -r._2)

  /** alloc の pidtgid から還元する。pid が取れれば pid 指定還元 (正確)、取れなければ全プロセス走査。 */
  private def symbolizeWithPid(pidtgid: Long, callerPc: Long, fallback: Long => Vector[String]): Vector[String] =
    val pid = (pidtgid >> 32).toInt
    if pid > 0 then symbolizeStackPid(pid, callerPc) else fallback(callerPc)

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

  /** 自プロセスの libc パス (/proc/self/maps)。全プロセススキャンで uprobe 先を決めるのに使う。 */
  private def libcPathOfSelf: Option[String] = libcPathOfSelfImpl
  private def libcPathOfSelfImpl: Option[String] =
    Posix.readAllLoop("/proc/self/maps")
      .flatMap(_.linesIterator.map(_.trim.split("\\s+").last).find { p =>
        val base = p.substring(p.lastIndexOf('/') + 1)
        base.startsWith("libc.so") || base.startsWith("libc-") || base.startsWith("libc.musl")
      })

  /** /proc の数字ディレクトリ = 生存 pid 一覧。 */
  private def listPids(): Vector[Int] =
    val (rc, out) = Posix.runCaptureStdout(Vector("ls", "/proc"))
    if rc != 0 then Vector.empty
    else out.linesIterator.filter(_.nonEmpty).filter(_.forall(_.isDigit)).map(_.toInt).toVector

  /** addr を含むファイル付きマッピングを pid の maps から探し (path, start, offset) を返す。 */
  private def findMapping(pid: Int, addr: Long): Option[(String, Long, Long)] =
    Posix.readAllLoop("/proc/" + pid + "/maps").flatMap { s =>
      s.linesIterator.map(_.trim).filter(_.contains("/")).map { l =>
        val f = l.split("\\s+")
        (java.lang.Long.parseUnsignedLong(f(0).split("-")(0), 16),
         java.lang.Long.parseUnsignedLong(f(0).split("-")(1), 16),
         java.lang.Long.parseUnsignedLong(f(2), 16),
         f.drop(5).mkString(" "))
      }.find { case (st, en, _, _) => st <= addr && addr < en }
        .map { case (st, _, off, path) => (path, st, off) }
    }

  /** ELF64 の最初の PT_LOAD (p_offset==0) の p_vaddr を読む。PIEなら0、非PIEなら0x400000等。
    * maps の (start, offset) から ELF vaddr への正しい変換は vaddr = vaddr0 + offset + (addr - start)。
    * vaddr0 無しの変換は非PIEで狂う (Fedora実機 2026-12-12)。 */
  private def elfBaseVaddr(exePath: String): Long =
    Posix.readAllBytesLoop(exePath) match
      case None => 0L
      case Some(bytes) =>
        if bytes.length < 64 || bytes(0) != 0x7f.toByte || bytes(1) != 'E'.toByte || bytes(2) != 'L'.toByte || bytes(3) != 'F'.toByte then 0L
        else
          def u16(o: Int): Long = (bytes(o) & 0xffL) | ((bytes(o + 1) & 0xffL) << 8)
          def u32(o: Int): Long = u16(o) | (u16(o + 2) << 16)
          def u64(o: Int): Long = u32(o) | (u32(o + 4) << 32)
          val phoff = u64(0x20).toInt
          val phentsize = u16(0x36).toInt
          val phnum = u16(0x38).toInt
          var vaddr0 = 0L
          var i = 0
          while i < phnum do
            val p = phoff + i * phentsize
            if u32(p) == 1L && u64(p + 8) == 0L then vaddr0 = u64(p + 16) // PT_LOAD かつ p_offset==0
            i += 1
          vaddr0

  /** 全プロセスモードのシンボル還元: callerPc を含むマッピングを全 pid の maps から探して addr2line にかける。
    * 【罠】非PIE の低アドレス (0x4011ec 等) は leaky 以外の非PIE プロセスのマッピングにもマッチするため
    * 「最初に見つかった pid」を無条件採用すると別プロセスを還元して ??:0 になる (Fedora 実機 G2 FAIL、2026-12-12)。
    * そのため全候補を試し、addr2line が有効 (?? でない) を返した最初の pid を採用する。 */
  private def symbolizeStackAny(callerPc: Long): Vector[String] =
    val cands = listPids().iterator
      .flatMap(p => findMapping(p, callerPc - 1L).map(m => (p, m)))
      .map { case (pid, (path, start, off)) =>
        // exe が削除/上書きされていると maps の "(deleted)" パスでは addr2line が読めないため
        // /proc/<pid>/exe を優先して使う (dangling symlink だがカーネルが開いてくれる)
        val symPath = if Posix.fileExists("/proc/" + pid + "/exe") then "/proc/" + pid + "/exe" else path
        // vaddr = vaddr0 + offset + (caller-1 - start)。vaddr0 は exe の ELF phdr から読む (PIE=0, 非PIE=0x400000)
        val vaddr = elfBaseVaddr(symPath) + off + (callerPc - 1L - start)
        (pid, symPath, vaddr)
      }
      .toVector
    cands.collectFirst {
      case (pid, symPath, vaddr) =>
        symbolize(symPath, vaddr) match
          case Some((func, fileLine)) if fileLine != "??:0" && func != "??" =>
            Some(Vector(fileLine + " (" + func + ")", s"pid=$pid at $symPath+0x${vaddr.toHexString} caller=0x${callerPc.toHexString}"))
          case _ => None
    }.flatten.getOrElse {
      cands.headOption.map { case (pid, symPath, vaddr) =>
        Vector(s"$symPath+0x${vaddr.toHexString} (unsymbolized, pid=$pid)", "caller=0x" + callerPc.toHexString)
      }.getOrElse(Vector("caller=0x" + callerPc.toHexString + " (no mapping found)"))
    }

  /** /proc/<pid>/maps で最初のファイル付き行 (offset 0) のパス = exe パスを返す。 */
  private def exePathOf(pid: Int): Option[String] =
    Posix.readAllLoop("/proc/" + pid + "/maps").flatMap { s =>
      s.linesIterator.map(_.trim).filter(_.contains("/")).find { l =>
        val f = l.split("\\s+")
        f.length >= 6 && f(2) == "00000000"
      }.map { l => l.split("\\s+").drop(5).mkString(" ") }
    }

  private def parseNum(s: String): Long =
    if s.startsWith("0x") || s.startsWith("0X") then java.lang.Long.parseUnsignedLong(s.substring(2), 16)
    else s.toLong

  /** bpftrace 出力から @a[ptr]: size と @ac[ptr]: caller と @ap[ptr]: pid を拾い、ptr で結合して (ptr, size, caller, pid) にする。 */
  private def parseOutstanding(out: String): List[(Long, Long, Long, Long)] =
    val sizeRe = "@a\\[(0x[0-9a-fA-F]+|-?[0-9]+)\\]\\s*:\\s*(-?[0-9]+)".r
    val callerRe = "@ac\\[(0x[0-9a-fA-F]+|-?[0-9]+)\\]\\s*:\\s*(-?[0-9]+)".r
    val pidRe = "@ap\\[(0x[0-9a-fA-F]+|-?[0-9]+)\\]\\s*:\\s*(-?[0-9]+)".r
    def parse(re: scala.util.matching.Regex): Map[Long, Long] =
      out.linesIterator.flatMap { line =>
        re.findFirstMatchIn(line).map(m => (parseNum(m.group(1)), m.group(2).toLong))
      }.toMap
    val sizes = parse(sizeRe)
    val callers = parse(callerRe)
    val pids = parse(pidRe)
    sizes.flatMap { case (ptr, size) =>
      for { c <- callers.get(ptr); p <- pids.get(ptr) } yield (ptr, size, c, p)
    }.toList

  /** pid 指定モードのシンボル還元。caller を含むマッピングを maps から探し、
    * vaddr = vaddr0 + offset + (caller-1 - start) で addr2line にかける。
    * 【罠】「offset 0 の行の start = PIE の exe ベース」という前提は非PIE では崩壊する (Fedora 実機検証 2026-12-12)。
    * 非PIE (Fedora の clang デフォルト等) では vaddr0 = 0x400000 であり、これを知らず vaddr = caller-start+offset-1
    * だけで計算すると 0x400000 だけずれて addr2line が ??:0 を返す。vaddr0 は exe の ELF phdr (最初の PT_LOAD の
    * p_vaddr) から読む (elfBaseVaddr)。この方式なら PIE (vaddr0=0) / 非PIE 両対応。 */
  private def symbolizeStackPid(pid: Int, callerPc: Long): Vector[String] =
    findMapping(pid, callerPc - 1L) match
      case Some((path, start, off)) =>
        // exe のマッピングなら /proc/<pid>/exe を優先して使う (deleted 対策)
        val symPath =
          if exePathOf(pid).exists(e => path == e || path == e + " (deleted)") && Posix.fileExists("/proc/" + pid + "/exe")
          then "/proc/" + pid + "/exe"
          else path
        val vaddr = elfBaseVaddr(symPath) + off + (callerPc - 1L - start)
        symbolize(symPath, vaddr) match
          case Some((func, fileLine)) =>
            Vector(fileLine + " (" + func + ")", s"at $symPath+0x${vaddr.toHexString} caller=0x${callerPc.toHexString}")
          case None =>
            Vector(s"$symPath+0x${vaddr.toHexString} (unsymbolized)", "caller=0x" + callerPc.toHexString)
      case None =>
        Vector("caller=0x" + callerPc.toHexString + " (no mapping found)")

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
