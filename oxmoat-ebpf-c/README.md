# oxmoat-ebpf-c — real CO-RE exec programs

The exec struct walkers live here, compiled by clang with
`preserve_access_index`/`BPF_CORE_READ`. They replace the Rust
`bprm_check_{lsm,fentry,kprobe}` and `sched_process_exec` programs; the loader
resolves every field relocation against the running kernel's BTF, so the object
carries no hand-resolved offsets (DESIGN §25).

| File | Purpose |
|---|---|
| `src/exec.bpf.c` | `oxmoat_exec_{lsm,fentry,kprobe,tp}` |
| `include/oxmoat_abi.h` | shared `EventHeader`/`ExecEvent`/`Config` layout + static asserts |
| `include/bpf/` | vendored libbpf v1.4.0 headers and `bpf_helper_defs.h` |
| `include/vmlinux_aarch64.h` | reference BTF, 6.8 aarch64 |
| `include/vmlinux_x86_64.h` | reference BTF, 5.11 x86_64 |
| `scripts/gen-vmlinux.sh` | regenerate either header with `bpftool` |

`oxmoat/build.rs` runs:

```sh
clang -target bpf -O2 -g -Wall -Werror -D__TARGET_ARCH_{x86,arm64} \
      -I include -c src/exec.bpf.c -o "$OUT_DIR/oxmoat-ebpf-c"
llvm-objcopy --strip-debug <object>   # keeps .BTF and .BTF.ext
```

`-g` is mandatory (relocations are in `.BTF.ext`). The object is embedded in the
agent; at startup the loader shares the Rust object's `EVENTS`, `CONFIG`,
`STATS` and `POLICY_MASK` maps through a temporary bpffs pin and unpins them
immediately after the load.

## Licenses

The libbpf headers are `LGPL-2.1 OR BSD-2-Clause` (see `LICENSE-libbpf*`). The
generated `vmlinux_*.h` files are type descriptions produced from kernel BTF;
they contain no code. `src/exec.bpf.c` and `oxmoat_abi.h` are
`LGPL-2.1 OR BSD-2-Clause`, matching the other eBPF objects
(`char LICENSE[] = "Dual MIT/GPL"` keeps the kernel helpers available).

## Tests

- `cargo test -p oxmoat-common --test abi` compiles generated `_Static_assert`s
  from the Rust layouts against `include/oxmoat_abi.h`.
- `oxmoat doctor --load-all` loads all four programs and reports them as
  `c:oxmoat_exec_*`; a relocation or verifier failure is a non-zero report.
- `oxmoat selftest bpf` (Linux, root) loads the merged object and drives
  `sys_enter_selftest` (same decision body as `sys_enter_raw`) through `BPF_PROG_TEST_RUN`: filter/scope/rails/argument
  matching, rate-limit exhaustion/refill, and the compat kill path (a forked
  child must die with SIGKILL). vm-test runs it on every target.
- `testbed/verify.sh` step `c-analyze` compiles every `src/*.bpf.c` for both
  reference arches with `-Wextra -Wshadow -Wpointer-arith -Wundef -Werror` and
  runs `clang --analyze`.
