//! gVisor seccheck "remote" sink protocol (DESIGN §26).
//!
//! Pure decoding, event mapping and user-space policy evaluation. I/O (the
//! `SOCK_SEQPACKET` listener) lives in the agent.

pub mod config;
pub mod eval;
pub mod point;
pub mod proto;
pub mod wire;
