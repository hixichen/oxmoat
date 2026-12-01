//! Pure detectors. Everything here is unit-tested on any host OS; the agent
//! only supplies `/proc` and kernel data.

pub mod container_exec;

pub use container_exec::{
    detect as detect_container_exec, ExecObservation, ExecSessions, Finding, Injector,
};
