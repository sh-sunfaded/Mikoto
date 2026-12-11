/* memleak.bpf.c — libbpf でロードする eBPF プログラム (現状スタブ骨格)。
 * 将来: libbpf 直叩き (bpf_object__open/load + perf_buffer) で malloc/free を追跡し、
 * 未開放アロケーションのスタックを ring buffer 経由でユーザランドへ渡す。 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);   /* alloc id */
    __type(value, u64); /* size */
} allocs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
} events SEC(".maps");

SEC("uprobe/malloc")
int on_malloc(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 size = PT_REGS_PARM2(ctx);
    u64 id = bpf_get_current_task() & 0xffffffff;
    bpf_map_update_elem(&allocs, &id, &size, BPF_ANY);
    return 0;
}

char LICENSE[] SEC("license") = "BSD-2-Clause"; /* libbpf 側と同じ BSD-2-Clause で統一 */
