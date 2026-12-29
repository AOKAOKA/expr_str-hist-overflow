# expr_str — Linux kernel tracefs histogram heap overflow (no CVE)

A full-chain local privilege escalation exploit for an unbounded string overflow
in the tracefs histogram expression builder (`expr_str()` / `expr_field_str()`
in `kernel/trace/trace_events_hist.c`).

Demonstrated on:

- **Device**: HONOR WIN RT (AAK-AN00), Android 17 (SDK 37)
- **Kernel**: `6.6.118-android15-8-g554929766a0d-abogki544555896-4k` (arm64, 4K pages, GKI)
- **Starting context**: shell domain (`uid 2000`, `u:r:shell:s0`; e.g. `adb shell` or Shizuku)
- **SELinux**: `Enforcing=1` the entire time (never writes `selinux_state` or `/sys/fs/selinux/enforce`)
- **Result**: arbitrary kernel module load — `finit_module() == 0` with a harmless
  printk-only test module (`poc/mini.c`), `/proc/modules` shows the module live,
  `enforce=1` (see `poc/run-on-honor-winrt.log`)

> **Status**: fixed upstream. **No CVE ID has been assigned** (verified 2026-12-29).
> This repository is an independent exploit + writeup; the upstream fix is
> credited to its author (see below).

## Upstream fix

- **mainline**: `935601a4276f28105498609f7f98aa66e86e9c96`
  *"tracing: Bound histogram expression strings with seq_buf"*
  (Pengpeng Hou, applied by Steven Rostedt, 2026-07-28; first released in **v7.3**, 2026-10-18)
- **6.6.y**: `a9522d5d5d21acef8a2453a4f05012802f188d62`
  (first released in **v6.6.163**, 2026-11-23; not in v6.6.162)
- **other stable branches**: 6.1.193, 6.12.117, 6.18.61 (same series)
- **companion patches**: `988995c055` (*Use __free() for expr_str() buffer*),
  `a5ca27e8ff1c` (*Return ERR_PTR() from expr_str()*)
- **vulnerable**: kernels with the pre-`seq_buf` `expr_str()` (the tested 6.6.118 build is one)

The fix converts expression-name construction to `seq_buf` and returns `-E2BIG`
when the rendered name would exceed `MAX_FILTER_STR_VAL` (256).

## CVE status

**No CVE ID.** Checked on 2026-12-29 against:

- Linux kernel CNA repository `git.kernel.org/pub/scm/linux/security/vulns.git`
  (HEAD `e4c0ecd`; all directories: `published/2026` (63,079 files), `reserved`,
  `review`, `rejected`, `returned`): 0 hits for `935601a4276f`, `a9522d5d5d21`,
  `Bound histogram expression strings`, `expr_field_str`, and the companion
  commits. Positive control `CVE-2026-64028` found.
- NVD keyword search: 0 hits for "Bound histogram expression strings",
  "expr_field_str", "expr_str", "histogram seq_buf".
- cvelistV5 and the GitHub Advisory Database: no record for this fix.
- OSV commit query (`935601a4276f…`): empty.
- Both commit messages contain no CVE reference.

Related but **distinct** CVEs in the same file (not this bug):
CVE-2026-64028 (`hist_field_name()` NULL on truncation), CVE-2026-97922
(histogram var ref leak), CVE-2026-68283 (trigger private data UAF),
CVE-2026-97934 (`STACKTRACE` histogram key memory corruption).

## The chain in one paragraph

A histogram variable name is not length-limited. Registering trigger
T1 `hist:keys=common_pid:<NAME>=size` with a 278-byte `NAME`, then trigger
T2 `hist:keys=common_pid:<var>=3+$<NAME>`, makes `expr_str()` build
`"3+$" + NAME` into a 256-byte `kzalloc` buffer via `expr_field_str()`'s
unbounded `strcat()` — FORTIFY does not catch it because `expr_field_str()` is
a separate function (`strlcat(..., SIZE_MAX)`). The 26-byte overflow corrupts an
adjacent `perf_buffer` (`nr_pages` 1 → 51). A `PERF_SAMPLE_REGS_USER` sample then
lands at an attacker-chosen address (`data_pages[2]`, taken from the next
kmalloc-256 object): first the current `cred` (→ `euid=0`, full caps, SID stays
shell), then two SELinux `avc_node`s (→ `finit_module()` passes `capable()` and
`module_load` checks under `Enforcing=1`). Result: arbitrary kernel module load.

Full details: [WRITEUP.md](WRITEUP.md).

## Repository layout

| Path | Contents |
|---|---|
| `WRITEUP.md` | Full technical writeup (root cause, heap layout, chain, SELinux, CVE verification) |
| `poc/expr_str_poc.c` | The exact exploit source that produced the run log |
| `poc/mini.c`, `poc/versions.S`, `poc/sections.S`, `poc/build_mini.sh` | Harmless printk-only test module for the target build |
| `poc/run-on-honor-winrt.log` | Device run log (success) |

## Build & run

```sh
# 1. Build the PoC (aarch64 Android/bionic; clang 21 / NDK r30 tested)
clang -O2 -o expr_str_poc poc/expr_str_poc.c

# 2. Build the test module (needs clang and ld.lld)
cd poc && ./build_mini.sh && cd ..

# 3. Push and run from a shell context on the device
adb push expr_str_poc /data/local/tmp/expr_str_poc
adb push poc/mini.ko /data/local/tmp/x.ko
adb shell
$ cd /data/local/tmp && chmod 755 expr_str_poc && ./expr_str_poc 2>&1 | tee stage8.log
```

Requirements:

- shell context (`uid 2000`, `u:r:shell:s0`) with tracefs mounted at
  `/sys/kernel/tracing` and `perf_event_open` permitted
  (`perf_event_paranoid <= 1`)
- clean boot (no `kernelsu`/`kernelsu_lkm` module already loaded)
- the PoC constants (allocation call-site low 21 bits, struct offsets) target the
  exact build listed above; other kernels require re-deriving offsets from their
  `vmlinux`/BTF

## Disclaimer

For security research and education on devices you own or are authorized to
test. The vulnerability is fixed upstream. Do not use this against systems you
do not own.

## Credits & timeline

- 2026-04 … 2026-06: upstream patch series posted to linux-trace-kernel by
  **Pengpeng Hou** (Institute of Software, CAS); v5 mainlined
- 2026-07-28: mainline commit `935601a4276f` (Steven Rostedt)
- 2026-10-18: Linux **v7.3** released
- 2026-11-23: stable backport `a9522d5d5d21` in **v6.6.163**
- 2026-12-29: independent exploit chain developed and tested on HONOR WIN RT
  (6.6.118); writeup and PoC published (this repository)

## Ports & extensions

- **HONOR Magic7 Pro (6.6.139-g160)** — enforcing-only chain extended to
  KernelSU late-load and manager takeover, 270 ms cold boot:
  [`ports/honor-magic7-pro-6.6.139-g160/README.md`](ports/honor-magic7-pro-6.6.139-g160/README.md)
  (mirror: [fvhfn-ai/expr-str-g160-enforcing-chain](https://github.com/fvhfn-ai/expr-str-g160-enforcing-chain))

## License

MIT — see [LICENSE](LICENSE).
