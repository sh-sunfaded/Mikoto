package mikoto.posix

import scala.scalanative.unsafe.*

/** struct bpf_uprobe_opts (libbpf 1.x) のレイアウト。
  * Scala Native 0.5.13 には @struct アノテーションが無いので CStruct7 で表現する。
  * フィールド順: sz, func_name, offset, retprobe, ref_ctr_offset, fetch_return, cookie
  * (bool 3つの後は 8 byte alignment で cookie が offset 32 に来る = C と同じ並び、size 40)。
  * sz=sizeof, funcName="malloc", offset=0 で attach_uprobe_opts に渡すと libbpf が ELF を読んで
  * シンボルオフセットを自分で解決してくれる。 */
class UprobeOpts extends CStruct7[CSize, CString, CUnsignedLongLong, CChar, CChar, CChar, CUnsignedLongLong]:
  def sz: CSize = _1
  def sz_=(v: CSize): Unit = _1 = v
  def funcName: CString = _2
  def funcName_=(v: CString): Unit = _2 = v
  def offset: CUnsignedLongLong = _3
  def offset_=(v: CUnsignedLongLong): Unit = _3 = v
  def retprobe: CChar = _4
  def retprobe_=(v: CChar): Unit = _4 = v
  def refCtrOffset: CChar = _5
  def refCtrOffset_=(v: CChar): Unit = _5 = v
  def fetchReturn: CChar = _6
  def fetchReturn_=(v: CChar): Unit = _6 = v
  def cookie: CUnsignedLongLong = _7
  def cookie_=(v: CUnsignedLongLong): Unit = _7 = v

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
