#![no_main]
//! `AgentConfig` is untrusted input: YAML parsing and validation (including the
//! `egress:`/`devices:` sections) must never panic.
use libfuzzer_sys::fuzz_target;
use oxmoat_core::config::AgentConfig;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(config) = AgentConfig::from_yaml_str(text) {
        let _ = oxmoat_core::cgroup::compile(&config.egress, &config.devices);
    }
});
