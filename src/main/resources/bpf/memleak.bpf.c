/* memleak.bpf.c — libbpf でロードする eBPF プログラム (2026-12-11 本実装)。
 * vmlinux.h 不要の自己完結版 (ビルド時に clang -target bpf -g で .o 化し単一バイナリに埋め込む)。
 *
 * 方式: uprobe を libc の malloc に attach し、呼び出し元リターンアドレス ([sp] の値) ごとに
 *   sum(arg0) を allocs HASH map に集計する (bpftrace フォールバックと同じキー設計)。
 *   ustack は使わない (map_update_elem が E2BIG になる環境があるため)。
 *   config[0] に対象 pid をユーザランドから書き、プログラム内で pid フィルタする。 */

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

enum { BPF_MAP_TYPE_HASH = 1, BPF_MAP_TYPE_ARRAY = 2 };
#define BPF_ANY 0

/* x86_64 の pt_regs (必要なフィールドのみの並び。PT_REGS_SP / PT_REGS_PARM1 に使う) */
struct pt_regs {
    unsigned long r15, r14, r13, r12, bp, bx;
    unsigned long r11, r10, r9, r8, ax, cx, dx, si, di;
    unsigned long orig_ax, ip, cs, flags, sp, ss;
};
#define PT_REGS_PARM1(x) ((x)->di)
#define PT_REGS_SP(x)   ((x)->sp)

/* BPF helpers (呼び出し番号は ABI 固定) */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)109;
static long (*bpf_probe_read)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)4; /* x86-64 はアドレス空間重複のため user メモリも読める */

/* config[0] = 対象 pid (ユーザランドからロード後に書き込む) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} config SEC(".maps");

/* allocs: key = 呼び出し元リターンアドレス, value = 要求バイトの累計 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u64);
} allocs SEC(".maps");

/* dbg: key=0 に ctx->sp, key=1 に probe_read_user の rc を記録 (caller=0x0 問題の切り分け用) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} dbg SEC(".maps");

SEC("uprobe/malloc")
int on_malloc(struct pt_regs *ctx) {
    __u32 zero = 0;
    __u64 *target = bpf_map_lookup_elem(&config, &zero);
    if (!target) return 0;
    if ((bpf_get_current_pid_tgid() >> 32) != *target) return 0; /* 対象プロセス以外は捨てる */
    __u64 retaddr = 0;
    __u64 sp = PT_REGS_SP(ctx);
    long rc = bpf_probe_read_user(&retaddr, sizeof(retaddr), (void *)sp); /* [sp] = リターンアドレス */
    if (rc != 0) rc = bpf_probe_read(&retaddr, sizeof(retaddr), (void *)sp); /* 旧 helper は x86-64 で user 読める */
    __u32 k0 = 0, k1 = 1;
    __u64 *d0 = bpf_map_lookup_elem(&dbg, &k0);
    if (d0) *d0 = sp;
    __u64 *d1 = bpf_map_lookup_elem(&dbg, &k1);
    if (d1) *d1 = (__u64)rc;
    __u64 size = (__u64)PT_REGS_PARM1(ctx);
    __u64 *v = bpf_map_lookup_elem(&allocs, &retaddr);
    if (v) __sync_fetch_and_add(v, size);
    else bpf_map_update_elem(&allocs, &retaddr, &size, BPF_ANY);
    return 0;
}

char LICENSE[] SEC("license") = "BSD-2-Clause"; /* libbpf と同じ BSD-2-Clause */
