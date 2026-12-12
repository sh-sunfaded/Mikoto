/* memleak.bpf.c — libbpf でロードする eBPF プログラム (2026-12-12 未開放outstanding方式に全面改訂)。
 * vmlinux.h 不要の自己完結版 (ビルド時に clang -target bpf -g で .o 化し単一バイナリに埋め込む)。
 *
 * 方式 (gross総要求バイト方式は実プロセスで誤検出したため廃止、2026-12-12):
 *   - entry uprobe (malloc/calloc/realloc): 要求サイズと呼び出し元リターンアドレス ([sp]) を
 *     pending map (key=pid_tgid) に一時保存
 *   - retprobe (uretprobe, 同じ関数): 返り値 ptr (ax) が非0なら allocs map (key=ptr, value={size, caller}) に記録。
 *     realloc は旧 ptr (arg0) を allocs から delete (返り値非0のとき)
 *   - uprobe (free): arg0=ptr を allocs から delete
 *   よって allocs に残るのは「現時点で未開放のアロケーション」だけ = リーク候補。
 *   config[0] に対象 pid (0 = 全プロセス) をユーザランドから書き、各プログラムで pid フィルタする。 */

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

enum { BPF_MAP_TYPE_HASH = 1, BPF_MAP_TYPE_ARRAY = 2 };
#define BPF_ANY 0

/* x86_64 の pt_regs (必要なフィールドのみの並び。PARM1/2, SP, RC(ax) に使う) */
struct pt_regs {
    unsigned long r15, r14, r13, r12, bp, bx;
    unsigned long r11, r10, r9, r8, ax, cx, dx, si, di;
    unsigned long orig_ax, ip, cs, flags, sp, ss;
};
#define PT_REGS_PARM1(x) ((x)->di)
#define PT_REGS_PARM2(x) ((x)->si)
#define PT_REGS_SP(x)    ((x)->sp)
#define PT_REGS_RC(x)    ((x)->ax)

/* BPF helpers (呼び出し番号は uapi enum bpf_func_id 固定。109 は bpf_send_signal なので注意。probe_read_user は 112) */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)112;

/* allocs/pending の値: size と呼び出し元リターンアドレス (realloc のときは oldptr も)。
 * pidtgid は「この alloc を行ったプロセス」の特定用 (全プロセススキャン時のシンボル還元に必須。
 * 2026-12-12 Fedora実機: 非PIE低アドレスが別プロセスにもマッチして還元元を誤特定したため追加) */
struct alloc_info {
    __u64 size;
    __u64 caller;
    __u64 oldptr; /* realloc の旧 ptr。それ以外は 0 */
    __u64 pidtgid; /* bpf_get_current_pid_tgid() の値 (上位32bit = tgid = pid) */
};

/* config[0] = 対象 pid (0 = フィルタ無効 = 全プロセス) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} config SEC(".maps");

/* pending: entry probe で retprobe までの受け渡し (key = pid_tgid = スレッドごと) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct alloc_info);
} pending SEC(".maps");

/* allocs: 未開放アロケーション (key = 返り値 ptr, value = {size, caller}) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072);
    __type(key, __u64);
    __type(value, struct alloc_info);
} allocs SEC(".maps");

static __always_inline int target_pid_ok(void) {
    __u32 zero = 0;
    __u64 *t = bpf_map_lookup_elem(&config, &zero);
    if (!t) return 0;
    if (*t == 0) return 1; /* 0 = 全プロセス */
    return (bpf_get_current_pid_tgid() >> 32) == *t;
}

/* entry: 要求サイズと caller と pidtgid を pending へ */
static __always_inline int entry_alloc(struct pt_regs *ctx, __u64 size, __u64 oldptr) {
    if (!target_pid_ok()) return 0;
    struct alloc_info in = {0, 0, 0, 0};
    in.size = size;
    in.oldptr = oldptr;
    __u64 sp = PT_REGS_SP(ctx);
    __u64 caller = 0;
    bpf_probe_read_user(&caller, sizeof(caller), (void *)sp); /* 呼び出し元リターンアドレス */
    in.caller = caller;
    __u64 id = bpf_get_current_pid_tgid();
    in.pidtgid = id;
    bpf_map_update_elem(&pending, &id, &in, BPF_ANY);
    return 0;
}

/* retprobe: 返り値 ptr を allocs に記録 (realloc なら旧 ptr を削除) */
static __always_inline int ret_alloc(struct pt_regs *ctx) {
    if (!target_pid_ok()) return 0;
    __u64 id = bpf_get_current_pid_tgid();
    struct alloc_info *in = bpf_map_lookup_elem(&pending, &id);
    if (!in) return 0;
    __u64 ptr = (__u64)PT_REGS_RC(ctx);
    if (ptr != 0) {
        bpf_map_update_elem(&allocs, &ptr, in, BPF_ANY);
        if (in->oldptr != 0)
            bpf_map_delete_elem(&allocs, &in->oldptr);
    }
    bpf_map_delete_elem(&pending, &id);
    return 0;
}

/* free: ptr を allocs から削除 */
static __always_inline int entry_free(struct pt_regs *ctx) {
    if (!target_pid_ok()) return 0;
    __u64 ptr = (__u64)PT_REGS_PARM1(ctx);
    bpf_map_delete_elem(&allocs, &ptr);
    return 0;
}

SEC("uprobe/malloc") int on_malloc(struct pt_regs *ctx) {
    return entry_alloc(ctx, (__u64)PT_REGS_PARM1(ctx), 0);
}
SEC("uprobe/calloc") int on_calloc(struct pt_regs *ctx) {
    return entry_alloc(ctx, (__u64)PT_REGS_PARM1(ctx) * (__u64)PT_REGS_PARM2(ctx), 0);
}
SEC("uprobe/realloc") int on_realloc(struct pt_regs *ctx) {
    return entry_alloc(ctx, (__u64)PT_REGS_PARM2(ctx), (__u64)PT_REGS_PARM1(ctx));
}
SEC("uprobe/free") int on_free(struct pt_regs *ctx) {
    return entry_free(ctx);
}

SEC("uretprobe/malloc") int on_malloc_ret(struct pt_regs *ctx) { return ret_alloc(ctx); }
SEC("uretprobe/calloc") int on_calloc_ret(struct pt_regs *ctx) { return ret_alloc(ctx); }
SEC("uretprobe/realloc") int on_realloc_ret(struct pt_regs *ctx) { return ret_alloc(ctx); }

char LICENSE[] SEC("license") = "GPL"; /* probe_read_user は gpl_only のため */
