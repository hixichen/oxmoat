//! Live memory gauges for `/metrics` (DESIGN §11.1).

use std::fs;

use oxmoat_core::memory as parse;

/// Resident set size of this process, in bytes.
#[must_use]
pub fn rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    parse::parse_vm_rss_bytes(&status)
}

/// Sum of `memlock` over every open BPF map/program fd.
#[must_use]
pub fn bpf_map_memory_bytes() -> Option<u64> {
    let entries = fs::read_dir("/proc/self/fdinfo").ok()?;
    let mut total = 0u64;
    let mut any = false;
    for entry in entries.flatten() {
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let value = parse::parse_memlock_bytes(&text);
        if value > 0 {
            total = total.saturating_add(value);
            any = true;
        }
    }
    any.then_some(total)
}
