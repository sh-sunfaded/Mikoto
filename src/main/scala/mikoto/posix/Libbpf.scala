package mikoto.posix

import scala.scalanative.unsafe.*

/** struct bpf_uprobe_opts (libbpf 1.x) の型。
  * Scala Native の CStructN は final class (private ctor) なので継承できず、型エイリアスとしてそのまま使う。
  * フィールド順: _1=sz, _2=func_name, _3=offset, _4=retprobe, _5=ref_ctr_offset, _6=fetch_return, _7=cookie。
  * (bool 3つの後は 8 byte alignment で cookie が offset 32 に来る = C と同じ並び、size 40)。
  * sz=sizeof, funcName="malloc", offset=0 で attach_uprobe_opts に渡すと libbpf が ELF を読んで
  * シンボルオフセットを自分で解決してくれる。 */
type UprobeOpts = CStruct7[CSize, CString, CUnsignedLongLong, CChar, CChar, CChar, CUnsignedLongLong]

/** libbpf 1.x 直叩き FFI。opaque pointer は Ptr[Byte] で扱う。 */
@extern object Libbpf:
  // nixpkgs の libbpf は deprecated 化された bpf_object__open_buffer を削除済みのため open_mem を使う (opts=NULL はデフォルト)
  def bpf_object__open_mem(buf: Ptr[Byte], size: CSize, opts: Ptr[Byte]): Ptr[Byte] = extern
  def libbpf_get_error(ptr: Ptr[Byte]): CLong = extern
  def bpf_object__load(obj: Ptr[Byte]): CInt = extern
  def bpf_object__find_program_by_name(obj: Ptr[Byte], name: CString): Ptr[Byte] = extern
  def bpf_object__find_map_by_name(obj: Ptr[Byte], name: CString): Ptr[Byte] = extern
  def bpf_map__fd(map: Ptr[Byte]): CInt = extern
  def bpf_program__attach_uprobe_opts(prog: Ptr[Byte], retprobe: CInt, binaryPath: CString, funcOffset: CUnsignedLongLong, opts: Ptr[UprobeOpts]): Ptr[Byte] = extern
  // 第3引数は pid (pid_t): -1 で全プロセス対象 (uprobe はバイナリ単位なので通常 -1。対象絞り込みは BPF 側の config map で行う)
  def bpf_program__attach_uprobe(prog: Ptr[Byte], retprobe: CInt, pid: CInt, binaryPath: CString, funcOffset: CUnsignedLongLong): Ptr[Byte] = extern
  def bpf_link__destroy(link: Ptr[Byte]): CInt = extern
  def bpf_object__close(obj: Ptr[Byte]): Unit = extern
  def bpf_map_update_elem(fd: CInt, key: Ptr[Byte], value: Ptr[Byte], flags: CUnsignedLongLong): CInt = extern
  def bpf_map_get_next_key(fd: CInt, key: Ptr[Byte], nextKey: Ptr[Byte]): CInt = extern
  def bpf_map_lookup_elem(fd: CInt, key: Ptr[Byte], value: Ptr[Byte]): CInt = extern
