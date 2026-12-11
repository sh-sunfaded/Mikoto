package mikoto.posix

import scala.scalanative.unsafe.*

/** struct bpf_uprobe_opts (libbpf 1.x) のレイアウト。
  * sz=0, funcName="malloc", offset=0 で attach_uprobe_opts に渡すと libbpf が ELF を読んで
  * シンボルオフセットを自分で解決してくれる。 */
@struct class UprobeOpts:
  var sz: CSize = 0
  var funcName: CString = null
  var offset: CUnsignedLongLong = 0
  var retprobe: CChar = 0
  var refCtrOffset: CChar = 0
  var fetchReturn: CChar = 0
  var cookie: CUnsignedLongLong = 0

/** libbpf 1.x 直叩き FFI。opaque pointer は Ptr[Byte] で扱う。 */
@extern object Libbpf:
  def bpf_object__open_buffer(buf: Ptr[Byte], size: CSize, name: CString): Ptr[Byte] = extern
  def libbpf_get_error(ptr: Ptr[Byte]): CLong = extern
  def bpf_object__load(obj: Ptr[Byte]): CInt = extern
  def bpf_object__find_program_by_name(obj: Ptr[Byte], name: CString): Ptr[Byte] = extern
  def bpf_object__find_map_by_name(obj: Ptr[Byte], name: CString): Ptr[Byte] = extern
  def bpf_map__fd(map: Ptr[Byte]): CInt = extern
  def bpf_program__attach_uprobe_opts(prog: Ptr[Byte], retprobe: CInt, binaryPath: CString, funcOffset: CUnsignedLongLong, opts: Ptr[UprobeOpts]): Ptr[Byte] = extern
  def bpf_program__attach_uprobe(prog: Ptr[Byte], retprobe: CInt, fetchReturn: CInt, binaryPath: CString, funcOffset: CUnsignedLongLong): Ptr[Byte] = extern
  def bpf_link__destroy(link: Ptr[Byte]): CInt = extern
  def bpf_object__close(obj: Ptr[Byte]): Unit = extern
  def bpf_map_update_elem(fd: CInt, key: Ptr[Byte], value: Ptr[Byte], flags: CUnsignedLongLong): CInt = extern
  def bpf_map_get_next_key(fd: CInt, key: Ptr[Byte], nextKey: Ptr[Byte]): CInt = extern
  def bpf_map_lookup_elem(fd: CInt, key: Ptr[Byte], value: Ptr[Byte]): CInt = extern
