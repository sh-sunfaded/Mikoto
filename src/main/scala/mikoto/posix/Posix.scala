package mikoto.posix

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

/** OSへの唯一の入口。posixlib優先、不足分のみ自前@extern。
  * /proc・/sysは必ず readAllLoop で読む (Files.readAllBytes は信用できない)。 */
object Posix:
  // ---- libc @extern ----
  @extern private object C:
    @name("posix_openpt") def openpt(flags: CInt): CInt = extern
    @name("posix_grantpt") def grantpt(fd: CInt): CInt = extern
    @name("posix_unlockpt") def unlockpt(fd: CInt): CInt = extern
    @name("posix_ptsname") def ptsname(fd: CInt): CString = extern
    def open(path: CString, flags: CInt, mode: CInt): CInt = extern
    def read(fd: CInt, buf: Ptr[Byte], count: CSize): CSSize = extern
    def write(fd: CInt, buf: Ptr[Byte], count: CSize): CSSize = extern
    def close(fd: CInt): CInt = extern
    def pipe(fds: Ptr[CInt]): CInt = extern
    def dup2(oldfd: CInt, newfd: CInt): CInt = extern
    def posix_spawn(
        pid: Ptr[PosixPid], path: CString,
        fileActions: Ptr[Byte], attrp: Ptr[Byte],
        argv: Ptr[CString], envp: Ptr[CString]
    ): CInt = extern
    def waitpid(pid: PosixPid, status: Ptr[CInt], options: CInt): PosixPid = extern
    def kill(pid: PosixPid, sig: CInt): CInt = extern
    def getpid(): PosixPid = extern
    def getppid(): PosixPid = extern
    def access(path: CString, mode: CInt): CInt = extern
    def strerror(errnum: CInt): CString = extern

  type PosixPid = CInt
  private val O_RDONLY = 0
  private val O_WRONLY = 1
  private val O_RDWR   = 2
  private val F_OK = 0

  /** /proc・/sysなど「readがEOFで0を返す」系をreadループで読む。 */
  def readAllLoop(path: String): Option[String] =
    val cpath = toCString(path)
    val fd = C.open(cpath, O_RDONLY, 0.toUInt)
    if fd < 0 then None
    else
      val sb = new java.lang.StringBuilder
      val buf = alloc[Byte](8192)
      try
        var n = C.read(fd, buf, 8192.toUSize)
        while n > 0 do
          val arr = new Array[Byte](n.toInt)
          var i = 0
          while i < n.toInt do
            arr(i) = !(buf + i)
            i += 1
          sb.append(new String(arr, "UTF-8"))
          n = C.read(fd, buf, 8192.toUSize)
        if n < 0 then None else Some(sb.toString)
      finally
        C.close(fd)
        dealloc(buf)

  def fileExists(path: String): Boolean =
    C.access(toCString(path), F_OK) == 0

  /** 子プロセスをposix_spawnで起動し、stdoutを全部取って返す。stderrは捨てる。
    * bpftrace -f json の「stdoutに非JSON警告が混ざる」対策は呼び出し側で。 */
  def runCaptureStdout(argv: Vector[String], envExtra: Map[String, String] = Map.empty): (Int, String) =
    require(argv.nonEmpty)
    val argvArr = alloc[CString](argv.size + 1)
    var i = 0
    while i < argv.size do
      set(argvArr + i, toCString(argv(i)))
      i += 1
    set(argvArr + argv.size, null)
    val env0 = java.lang.System.getenv()
    val envPairs = (env0.asScala.toMap ++ envExtra).toVector
    val envArr = alloc[CString](envPairs.size + 1)
    i = 0
    while i < envPairs.size do
      set(envArr + i, toCString(envPairs(i)._1 + "=" + envPairs(i)._2))
      i += 1
    set(envArr + envPairs.size, null)
    val fds = alloc[CInt](2)
    if C.pipe(fds) != 0 then return (-1, "")
    val readFd = !(fds + 0)
    val writeFd = !(fds + 1)
    val pid = alloc[PosixPid](1)
    val rc = C.posix_spawn(pid, toCString(argv.head), null, null, argvArr, envArr)
    C.close(writeFd)
    if rc != 0 then
      C.close(readFd)
      return (-1, "")
    val sb = new java.lang.StringBuilder
    val buf = alloc[Byte](8192)
    var n = C.read(readFd, buf, 8192.toUSize)
    while n > 0 do
      val arr = new Array[Byte](n.toInt)
      var j = 0
      while j < n.toInt do
        arr(j) = !(buf + j)
        j += 1
      sb.append(new String(arr, "UTF-8"))
      n = C.read(readFd, buf, 8192.toUSize)
    C.close(readFd)
    dealloc(buf)
    val status = alloc[CInt](1)
    C.waitpid(!pid, status, 0)
    dealloc(fds); dealloc(pid); dealloc(argvArr); dealloc(envArr); dealloc(status)
    (if C.WIFEXITED(!status) then C.WEXITSTATUS(!status) else -1, sb.toString)

  extension (p: PosixPid) def raw: CInt = p
