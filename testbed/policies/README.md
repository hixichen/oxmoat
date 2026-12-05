# Test-bed policies

Not samples: inputs for the test suites. Use `policies/` for real deployments.

- `test-*.yaml`: fixtures for `testbed/vm-test.sh`, `perf.sh`, `soak.sh` and the
  `oxmoat-core` policy tests. Several are `mode: enforce` and block or kill
  ordinary commands on purpose (`test-enforce`, `test-kill`, `test-fmod`).
- `tetragon/`: the rest of the Tetragon translation corpus (the other part is the
  TracingPolicy samples in `policies/`). These keep `apiVersion: cilium.io/v1alpha1`
  so the Tetragon API group stays tested; the samples use `oxmoat.dev/v1alpha1`. These exercise translator corners
  (Sigkill, uprobes, tracepoints, unconditional Override, conflicting rules) and
  are pinned byte-for-byte by `oxmoat-core/tests/golden.rs`. Some are unsafe on
  a real node: `bpf-override.yaml` denies every `bpf()` call and
  `kubectl-exec.yaml` denies every shell exec.
