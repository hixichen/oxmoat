# oxmoat-ebpf-c — CO-RE C kernel programs

Every Oxmoat kernel program that walks kernel structs is written in C here and
compiled by clang with `preserve_access_index`/`BPF_CORE_READ`. The loader
resolves each field relocation against the running kernel's BTF, so the object
carries no hand-resolved offsets (DESIGN §25). The `fmod_ret` shells, the
kprobe-override rung and the fork/exit tracepoints stay in Rust
(`oxmoat-ebpf`, `oxmoat-ebpf-fmod`): Aya has no `fmod_ret` program type.

| File | Programs |
|---|---|
| `src/exec.bpf.c` | `bprm_check_security` as LSM / fentry / kprobe, and `sched_process_exec`; container-exec verdict and Firecracker jail registration and F1 (DESIGN §27) |
| `src/file.bpf.c` | `file_open`, `inode_unlink`, `inode_create`, `inode_rename`, `path_chmod`, `inode_setattr` (plus the 6.3+ idmap variants), each as LSM / fentry / kprobe; inode watch rules, container path prefixes, Firecracker F3 |
| `src/syscall.bpf.c` | `sys_enter` as raw tracepoint and tracepoint, the 32-bit compat guard, Firecracker jail syscalls (F2/F4/F5/F6/F8), `raw_tp/signal_generate` (F7 SIGSYS), and `sys_enter_selftest` for `BPF_PROG_TEST_RUN` (never attached) |
| `include/oxmoat_abi.h` | layout shared with `oxmoat-common`, checked by `oxmoat-common/tests/abi.rs` |
| `include/aya_shared_maps.h` | weak, shape-identical declarations of the Rust object's maps |
| `include/oxmoat_jail.h` | jail lookup with the pid-reuse start-time check, allowed device numbers |
| `include/bpf/` | vendored libbpf v1.4.0 headers |
| `include/vmlinux_aarch64.h` | reference BTF, Ubuntu 24.04 6.8 aarch64 |
| `include/vmlinux_x86_64.h` | reference BTF, BTFHub 5.11 x86_64 |
| `scripts/gen-vmlinux.sh` | regenerate either header with `bpftool` |

## Build

`oxmoat/build.rs` does this for the agent's target arch:

```sh
clang -target bpf -O2 -g -Wall -Wextra -Wshadow -Wpointer-arith -Wundef -Werror \
      -D__TARGET_ARCH_{x86,arm64} -I include -c src/<name>.bpf.c -o oxmoat-c-<name>
llvm-objcopy --strip-debug oxmoat-c-<name>          # keeps .BTF and .BTF.ext
bpftool gen object oxmoat-ebpf-merged oxmoat-ebpf oxmoat-c-*   # static link with the Rust object
```

`-g` is mandatory: the relocations live in `.BTF.ext`. `bpftool gen object`
links the C objects with the Rust object into one ELF, resolving the weak map
declarations to the Rust maps, so Aya loads a single object with natively shared
maps and nothing is ever pinned in bpffs.

Prerequisites: `clang`, `llvm` and `bpftool`. Ubuntu ships `bpftool` only inside
`linux-tools-<kernel>`; set `BPFTOOL=/usr/lib/linux-tools/<version>/bpftool`
when the `/usr/sbin/bpftool` wrapper does not match the running kernel (CI does
this). `CLANG` overrides the compiler.

## Rules

`.claude/skills/oxmoat-ebpf/SKILL.md` has the full list. The essentials:
- Fail open on unknown.
- Verdict before rate limiting or ring-buffer reservation.
- Mandatory rails.
- `bpf_core_field_exists` around every optional field.
- Bounded loops.
- A test that fails before every fix.

## Tests

- `cargo test -p oxmoat-common --test abi` checks the C header against the Rust
  layouts with generated `_Static_assert`s.
- `cargo test -p oxmoat --test c_guards` pins source properties the test bed
  cannot isolate: field-exists guards, verdict-before-rate-limit ordering, the
  fail-open jail walk, start-time checks and token-bucket refill.
- `oxmoat selftest bpf` (Linux, root) drives `sys_enter_selftest` through
  `BPF_PROG_TEST_RUN`. It covers filter, scope, rails, argument matching, rate
  limiting, the compat guard and the Firecracker jail cases. Kill cases run in a
  forked child that must die with SIGKILL. vm-test runs it on every target.
- `oxmoat doctor --load-all` loads every program variant; a relocation or
  verifier failure is a non-zero report.
- `testbed/verify.sh` step `c-analyze` compiles every `src/*.bpf.c` for both
  arches with `-Werror` and runs `clang --analyze`.
- From macOS, `cargo build -p oxmoat --target x86_64-unknown-linux-gnu` compiles
  the x86 object. It should fail only at the final Linux link.

## Licenses

The sources and `oxmoat_*.h` headers here are `GPL-2.0-only` (SPDX headers), and
the objects declare `"GPL"` so GPL-only helpers and BPF LSM stay available. The
libbpf headers are `LGPL-2.1 OR BSD-2-Clause` (`LICENSE-libbpf*`). The
`vmlinux_*.h` files are type descriptions generated from kernel BTF and contain
no code.
