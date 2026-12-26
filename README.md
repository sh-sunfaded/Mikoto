# Mikoto

English | [日本語](README.ja.md)

A command that inspects running Linux processes and reports suspected memory leaks. You do not need to rebuild or restart the program you want to check.

## Usage

```sh
mikoto probe                           # see which detection methods work here
mikoto scan --pid 1234                 # check one process
mikoto scan                            # check all processes
mikoto trend --pid 1234 --duration 60  # watch memory growth for 60 seconds
mikoto report                          # show the latest result
```

Results are written as Markdown and JSON. When possible, they include the source file and line that allocated the memory.

| Exit code | Meaning |
|---|---|
| 0 | No leak found |
| 1 | Suspected leak |
| 2 | Error |

## Installation

Install with Nix.

```sh
nix profile add --no-write-lock-file github:sh-sunfaded/Mikoto#mikoto
mikoto probe
```

## Reading the results

`scan` watches for 5 seconds and groups memory that was allocated but not freed in that time by the code that allocated it. Groups under 64 KiB are not reported.

- Memory that is meant to be long-lived can appear as a candidate. Use `trend` to see whether it keeps growing.
- A leak that does not happen during those 5 seconds is not found.

## Permissions

The main detection method of `scan` (eBPF) needs `CAP_BPF` and `CAP_PERFMON`, so run it as `sudo "$(command -v mikoto)" scan`. Without them, Mikoto falls back to another method or may report no leaks. Check with `mikoto probe` first.

## Development

Written in Scala 3.9 and Scala Native 0.5. See [SPEC.md](SPEC.md) for the design and [test/e2e/DEVHOST.md](test/e2e/DEVHOST.md) for testing on real hardware (both Japanese).

## License

[LGPL-3.0-only](LICENSE). Third-party licenses are in [NOTICE.md](NOTICE.md).
