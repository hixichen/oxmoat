//! Types generated from the vendored gVisor seccheck protobuf files.

#[allow(clippy::all, missing_docs)]
pub mod common {
    include!(concat!(env!("OUT_DIR"), "/gvisor.common.rs"));
}
#[allow(clippy::all, missing_docs)]
pub mod container {
    include!(concat!(env!("OUT_DIR"), "/gvisor.container.rs"));
}
#[allow(clippy::all, missing_docs)]
pub mod sentry {
    include!(concat!(env!("OUT_DIR"), "/gvisor.sentry.rs"));
}
#[allow(clippy::all, missing_docs)]
pub mod syscall {
    include!(concat!(env!("OUT_DIR"), "/gvisor.syscall.rs"));
}
