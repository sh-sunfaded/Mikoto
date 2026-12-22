# Mikoto

English | [日本語](README.ja.md)

A one-shot diagnostic CLI that, "just by running, checks for unnatural memory-release leaks on the PC in the field".

It detects Linux memory leaks, automatically falling back to fit the environment, and summarizes everything into a single report.
Distributed as a single native binary (built with Scala Native).

## Usage

```sh
mikoto probe                          # What this environment can do (capability receipt)
mikoto scan --pid 1234                # Scan unfreed allocations (leak candidates) for a given PID
mikoto scan                          # Scan all processes at once without --pid
mikoto trend --pid 1234 --duration 60 # Sample for 60 seconds and judge the RssAnon slope
mikoto report                         # Output the latest consolidated report
mikoto version
```

Reports are output in both Markdown and JSON. Exit codes: 0=no leaks, 1=suspected leak, 2=execution error.

## Detection chain

eBPF memleak (libbpf used directly first, bpftrace child process as fallback) → kmemleak → smaps_rollup slope.
`mikoto probe` automatically determines which is usable from the environment (kernel flags/BTF/permissions/debugfs).

### eBPF memleak method (outstanding/unfreed approach, revised 2026-12-12)

Attach entry uprobes and uretrobes to libc's `malloc`/`calloc`/`realloc`, and an uprobe to `free`.

- At entry, save the requested size, caller return address, and pidtgid as pending; at the uretrobe, if the return value ptr is non-zero, record `allocs[ptr] = {size, caller, oldptr, pidtgid}`
- Delete from `allocs` on `free` (and the old ptr of realloc)
- Only those remaining at the end of the scan window (5 seconds) are "unfreed = leak candidates". Aggregated per caller; those under 64KiB are discarded as in-flight noise

The previous "total requested bytes per caller (gross)" method was abolished because it produced 12MB/5s false positives on a real process (niri) where alloc/free cycle quickly.

Report stacks carry `file:line (function)` reduced by `addr2line` and `ptr=0x…`.

## Permissions

Using eBPF requires CAP_BPF (+ CAP_PERFMON). In unprivileged environments it automatically falls back or is treated as Clean (check with `probe`). For a systemd unit:

```ini
[Service]
AmbientCapability=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
```

## Build

Scala 3.9 LTS + Scala Native 0.5.13, sbt 2.1.2. See [SPEC.md](SPEC.md) for details.
At build time `memleak.bpf.c` is compiled to a .o with `clang -target bpf` and embedded into the binary (requires clang with BPF backend).

### Installing on NixOS / nix

```sh
nix build github:sh-sunfaded/Mikoto#mikoto
./result/bin/mikoto probe
```

To keep it available as a command, add it to your profile (verified on real hardware 2026-12-12). To install from a local clone:

```sh
cd ~/Mikoto
nix profile add .#mikoto
mikoto probe
```

When installing directly from GitHub, `--no-write-lock-file` is required because the lock file cannot be written:

```sh
nix profile add --no-write-lock-file github:sh-sunfaded/Mikoto#mikoto
mikoto probe
```

The package places the single native binary at `result/bin/mikoto` (flake.nix `packages`, libbpf/elfutils/zlib/zstd/boehmgc resolved automatically via autoPatchelfHook).
sbt dependencies are fetched offline via a fixed-output derivation. On the first build the dependency hash is unset, so a `hash mismatch` error shows the actual hash; transcribe the shown value into `sbtDeps.outputHash` in flake.nix and rebuild.

## Tests

The canonical form is **not CI, but setting up a virtual environment on real hardware (devhost, NixOS) and deliberately causing memory leaks to detect them**.
See [test/e2e/DEVHOST.md](test/e2e/DEVHOST.md) for the procedure.

- `test/e2e/run-e2e.sh` — canonical runner (bulk acceptance of probe/trend/scan)
- `test/e2e/run-e2e-extended.sh` — extended suite, 7 cases 15 checks (malloc/calloc leak detection, clean, pid filter, nonexistent pid, unprivileged probe, all-process scan). As of 2026-12-12 **PASS=15 FAIL=0**, accepted on both devhost (NixOS) and Fedora 45 (fc45)
- Also verified on real hardware (no namespaces): non-leaking niri exits Clean exit=0, leaking processes point to `leaky.c:18` with DefinitelySuspect exit=1

## All-process batch scan

Without `--pid`, `scan` targets all processes. Internally it sets the config pid to 0 (filter disabled), and since uprobes are attached only to the libc file, they work on all processes. Stack reduction identifies the source process from the pidtgid recorded in the alloc record (via `/proc/<pid>/maps` mappings + vaddr calculation incorporating the ELF base vaddr), and feeds it to `addr2line` (output with pid).

## License

LGPL-3.0-only ([LICENSE](LICENSE)). The MPL notation is incorrect and is not adopted.
