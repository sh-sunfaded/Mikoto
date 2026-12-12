package mikoto.posix

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

/** OSへの唯一の入口。posixlib優先、不足分のみ自前@extern。
  * /proc・/sysは必ず readAllLoop で読む (Files.readAllBytes は信用できない。
  * scala-native #5238: /procで空、/sysで例外のことあり)。
  * alloc/toCString は implicit Zone が必要なので全メソッドを zone で囲む (dealloc不要)。 */
object Posix:
  @extern private object C:
    def open(path: CString, flags: CInt, mode: CInt): CInt = extern
    def read(fd: CInt, buf: Ptr[Byte], count: CSize): CSSize = extern
    def write(fd: CInt, buf: Ptr[Byte], count: CSize): CSSize = extern
    def close(fd: CInt): CInt = extern
    def pipe(fds: Ptr[CInt]): CInt = extern
    def dup2(oldfd: CInt, newfd: CInt): CInt = extern
    def posix_spawn_file_actions_init(actions: Ptr[Byte]): CInt = extern
    def posix_spawn_file_actions_adddup2(actions: Ptr[Byte], fd: CInt, newfd: CInt): CInt = extern
    def posix_spawn_file_actions_destroy(actions: Ptr[Byte]): CInt = extern
    def posix_spawn(
        pid: Ptr[CInt], path: CString,
        fileActions: Ptr[Byte], attrp: Ptr[Byte],
        argv: Ptr[CString], envp: Ptr[CString]
    ): CInt = extern
    def waitpid(pid: CInt, status: Ptr[CInt], options: CInt): CInt = extern
    def access(path: CString, mode: CInt): CInt = extern

  private val O_RDONLY = 0
  private val X_OK = 1
  private val O_WRONLY = 1
  private val F_OK = 0

  /** /proc・/sysなど「readがEOFで0を返す」系をreadループで読む。 */
  def readAllLoop(path: String): Option[String] = Zone.acquire { implicit z =>
    val fd = C.open(toCString(path), O_RDONLY, 0)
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
  }

  /** readAllLoop のバイト版 (ELFヘッダ読みなどバイナリを読む場合)。 */
  def readAllBytesLoop(path: String): Option[Array[Byte]] = Zone.acquire { implicit z =>
    val fd = C.open(toCString(path), O_RDONLY, 0)
    if fd < 0 then None
    else
      val baos = new java.io.ByteArrayOutputStream
      val buf = alloc[Byte](8192)
      try
        var n = C.read(fd, buf, 8192.toUSize)
        while n > 0 do
          var i = 0
          while i < n.toInt do
            baos.write(!(buf + i))
            i += 1
          n = C.read(fd, buf, 8192.toUSize)
        if n < 0 then None else Some(baos.toByteArray)
      finally
        C.close(fd)
  }

  def fileExists(path: String): Boolean = Zone.acquire { implicit z =>
    C.access(toCString(path), F_OK) == 0
  }

  def executable(path: String): Boolean = Zone.acquire { implicit z =>
    C.access(toCString(path), X_OK) == 0
  }

  /** PATH から実行ファイルの絶対パスを解決 (posix_spawn に相対名を渡すと PATH 探索されない環境があるため)。 */
  def which(prog: String): Option[String] =
    if prog.contains("/") then if executable(prog) then Some(prog) else None
    else
      val pathEnv = environPairs().find(_.startsWith("PATH=")).map(_.stripPrefix("PATH=")).getOrElse("")
      pathEnv.split(":").toVector.filter(_.nonEmpty).map(d => d + "/" + prog).find(executable)

  def openForWrite(path: String): Option[Int] = Zone.acquire { implicit z =>
    val fd = C.open(toCString(path), O_WRONLY, 0)
    if fd < 0 then None else Some(fd)
  }

  def writeAll(fd: Int, s: String): Unit = Zone.acquire { implicit z =>
    val bytes = s.getBytes("UTF-8")
    val buf = alloc[Byte](bytes.length)
    var i = 0
    while i < bytes.length do
      !(buf + i) = bytes(i)
      i += 1
    C.write(fd, buf, bytes.length.toUSize)
  }

  def closeFd(fd: Int): Unit = C.close(fd)

  /** waitpid の status を自前デコード (WIFEXITED/WEXITSTATUS はマクロなので extern 不可)。 */
  def waitStatusDecode(status: Int): Int =
    if (status & 0x7f) == 0 then (status >> 8) & 0xff else -1

  /** 子プロセスの環境は /proc/self/environ (ヌル区切り) から自前で読む。 */
  private def environPairs(): Vector[String] =
    readAllLoop("/proc/self/environ") match
      case Some(s) => s.split("\u0000").toVector.filter(_.nonEmpty)
      case None => Vector.empty

  /** 子プロセスをposix_spawnで起動し stdout を全部取って返す。stderrは継承(端末に出る)。
    * (Scala 3.9 では非局所returnが使えないため if/else で畳む)。
    * 【重要】file_actions で子の stdout(1) を pipe の write 端に dup2 する。
    * これをしないと子の出力は端末に出てしまい、pipe からは何も読めない (EOF 即返り)。 */
  def runCaptureStdout(argv: Vector[String], envExtra: Map[String, String] = Map.empty): (Int, String) = Zone.acquire { implicit z =>
    if argv.isEmpty then (-1, "")
    else
      val argvArr = alloc[CString](argv.size + 1)
      var i = 0
      while i < argv.size do
        argvArr(i) = toCString(argv(i))
        i += 1
      argvArr(argv.size) = null
      val envPairs = (environPairs().map { e =>
        val idx = e.indexOf('=')
        if idx > 0 then (e.substring(0, idx), e.substring(idx + 1)) else (e, "")
      }.toMap ++ envExtra).toVector
      val envArr = alloc[CString](envPairs.size + 1)
      i = 0
      while i < envPairs.size do
        envArr(i) = toCString(envPairs(i)._1 + "=" + envPairs(i)._2)
        i += 1
      envArr(envPairs.size) = null
      val fds = alloc[CInt](2)
      if C.pipe(fds) != 0 then (-1, "")
      else
        val readFd = fds(0)
        val writeFd = fds(1)
        val pid = alloc[CInt](1)
        val actions = alloc[Byte](256) // posix_spawn_file_actions_t (glibcで約80B) 用の領域
        C.posix_spawn_file_actions_init(actions)
        C.posix_spawn_file_actions_adddup2(actions, writeFd, 1) // 1 = STDOUT_FILENO
        val exe = which(argv.head).getOrElse(argv.head)
        val rc = C.posix_spawn(pid, toCString(exe), actions, null, argvArr, envArr)
        C.posix_spawn_file_actions_destroy(actions)
        C.close(writeFd)
        if rc != 0 then
          C.close(readFd)
          (-1, "")
        else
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
          val status = alloc[CInt](1)
          C.waitpid(pid(0), status, 0)
          (waitStatusDecode(status(0)), sb.toString)
  }
