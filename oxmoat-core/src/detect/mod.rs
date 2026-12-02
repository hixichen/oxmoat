//! Pure detectors. Everything here is unit-tested on any host OS; the agent
//! only supplies `/proc` and kernel data.

pub mod container_escape;
pub mod container_exec;

pub use container_escape::{
    ContainerEscape, Finding as EscapeFinding, Observation as EscapeObservation,
    Signal as EscapeSignal,
};
pub use container_exec::{
    detect as detect_container_exec, detect_with_filter, ExecObservation, ExecSessions, Finding,
    Injector,
};
