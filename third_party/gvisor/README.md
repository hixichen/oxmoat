# Vendored gVisor protobuf definitions

These files are copied verbatim from gVisor at commit
`e0ce3210eb4f47d19da88343562ba9f2d238fc69` (fetched 2026-12-02) so the wire
format Oxmoat decodes cannot drift with the upstream default branch:

- `pkg/sentry/seccheck/points/common.proto`
- `pkg/sentry/seccheck/points/container.proto`
- `pkg/sentry/seccheck/points/sentry.proto`
- `pkg/sentry/seccheck/points/syscall.proto`

Upstream: <https://github.com/google/gvisor/tree/e0ce3210eb4f47d19da88343562ba9f2d238fc69/pkg/sentry/seccheck/points>

License: Apache License 2.0 (`LICENSE` in this directory), the same license as
the rest of gVisor.

`oxmoat-core/build.rs` compiles these files with `protox` (a pure-Rust protobuf
compiler) and `prost-build`; no system `protoc` is required. To move to a newer
gVisor commit, replace the files and the commit in this README, then rebuild.
