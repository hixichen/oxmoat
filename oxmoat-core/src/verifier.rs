//! Parsing for the eBPF verifier's statistics and the load report emitted by
//! `oxmoat doctor --load-all` (DESIGN §19, SAFETY §3).
//!
//! The processed-instruction count comes from `bpf_prog_info.verified_insns`
//! on kernels ≥ 5.16, and from the verifier log's final stats line on older
//! kernels (or when a load fails). The stats line looks like:
//!
//! ```text
//! processed 173 insns (limit 1000000) max_states_per_insn 0 total_states 13 peak_states 13 mark_read 7
//! ```
//!
//! Stack depth is not exposed by `bpf_prog_info`; the load report therefore
//! scans each program's instructions for the largest negative frame-pointer
//! offset, which is the verifier-enforced stack use for a single frame (all
//! Oxmoat programs inline their helpers).

use serde::{Deserialize, Serialize};

/// Kernel verifier instruction budget.
pub const INSN_LIMIT: u32 = 1_000_000;

/// Final verifier statistics for one program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierStats {
    pub processed_insns: u32,
    pub limit_insns: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_states_per_insn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_states: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_states: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark_read: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_depth: Option<u32>,
}

impl VerifierStats {
    /// Fraction of the 1M instruction budget used, for the report table.
    #[must_use]
    pub fn limit_fraction(&self) -> f64 {
        if self.limit_insns == 0 {
            0.0
        } else {
            f64::from(self.processed_insns) / f64::from(self.limit_insns)
        }
    }
}

/// Parse the verifier's `processed ... insns (limit ...)` statistics line.
///
/// The last matching line wins (retries with a larger log buffer can repeat
/// it). A `stack depth N` occurrence anywhere in the text is recorded too.
#[must_use]
pub fn parse_verifier_stats(text: &str) -> Option<VerifierStats> {
    let mut stats = None;
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("processed ") else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let Some(processed) = tokens.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        if tokens.next() != Some("insns") {
            continue;
        }
        let mut limit = INSN_LIMIT;
        let mut max_states_per_insn = None;
        let mut total_states = None;
        let mut peak_states = None;
        let mut mark_read = None;
        while let Some(token) = tokens.next() {
            let value = tokens
                .next()
                .map(|value| value.trim_end_matches(')'))
                .and_then(|value| value.parse::<u32>().ok());
            match token {
                "(limit" => {
                    if let Some(value) = value {
                        limit = value;
                    }
                }
                "max_states_per_insn" => max_states_per_insn = value,
                "total_states" => total_states = value,
                "peak_states" => peak_states = value,
                "mark_read" => mark_read = value,
                _ => {}
            }
        }
        stats = Some(VerifierStats {
            processed_insns: processed,
            limit_insns: limit,
            max_states_per_insn,
            total_states,
            peak_states,
            mark_read,
            stack_depth: parse_stack_depth(text),
        });
    }
    // A line without a `processed` prefix may still contain the stack depth
    // when the program failed before the final stats pass.
    stats.or_else(|| {
        parse_stack_depth(text).map(|stack_depth| VerifierStats {
            processed_insns: 0,
            limit_insns: INSN_LIMIT,
            max_states_per_insn: None,
            total_states: None,
            peak_states: None,
            mark_read: None,
            stack_depth: Some(stack_depth),
        })
    })
}

fn parse_stack_depth(text: &str) -> Option<u32> {
    let mut depth = None;
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("stack depth ") {
            depth = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                .or(depth);
        }
    }
    depth
}

/// Largest negative frame-pointer offset used by a BPF instruction stream.
///
/// Each instruction is 8 bytes: `code: u8`, `dst: u4`, `src: u4`, `off: i16`,
/// `imm: i32`, little endian. Reads use `src = r10`, writes use `dst = r10`;
/// helper calls do not touch that frame. BPF-to-BPF calls are not followed;
/// Oxmoat programs inline their logic, so one frame is the whole program.
#[must_use]
pub fn max_stack_bytes(insns: &[u8]) -> Option<u32> {
    const FP: u8 = 10;
    let mut max = 0u32;
    for instruction in insns.as_chunks::<8>().0 {
        let dst = instruction[1] & 0x0f;
        let src = instruction[1] >> 4;
        let off = i16::from_le_bytes([instruction[2], instruction[3]]);
        if off >= 0 {
            continue;
        }
        let accesses_frame = dst == FP || src == FP;
        if accesses_frame {
            max = max.max(u32::from(off.unsigned_abs()));
        }
    }
    (max > 0).then_some(max)
}

/// The last `max` non-empty lines of a verifier log (or any load error text).
///
/// The verifier's failure detail is at the end of the log; the first line only
/// names the syscall or the failing check. Keeping the tail makes the report
/// actionable without embedding megabytes of successful-path log.
#[must_use]
pub fn verifier_log_tail(text: &str, max: usize) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();
    if lines.len() > max {
        lines.drain(..lines.len() - max);
    }
    lines
}

/// Program-section prefixes whose global function is a loadable entry point.
const ENTRY_SECTION_PREFIXES: &[&str] = &[
    "lsm/",
    "lsm.s/",
    "fentry/",
    "fentry.s/",
    "fexit/",
    "fexit.s/",
    "kprobe/",
    "kretprobe/",
    "uprobe/",
    "uprobe.s/",
    "uretprobe/",
    "uprobe.multi/",
    "uprobe.multi.s/",
    "uretprobe.multi/",
    "uretprobe.multi.s/",
    "tracepoint/",
    "tp/",
    "raw_tp/",
    "raw_tp.s/",
    "raw_tracepoint/",
    "raw_tracepoint.w/",
    "xdp/",
    "classifier/",
    "cgroup/",
    "perf_event/",
    "socket/",
    "sk_msg/",
    // Section names without a target suffix (aya's defaults for kprobe/uprobe).
    "uprobe",
    "uretprobe",
    "kprobe",
    "kretprobe",
];

/// Global functions in the object that are **not** program entry points.
///
/// The kernel reads linkage from BTF, so the check parses `.BTF` FUNC records
/// (aya-ebpf's `mem*` hooks are emitted as global FUNC entries; the build
/// script marks them static). Entry-point names come from the ELF symbols in
/// program sections. Kernels before 6.8 reject a global subprogram whose
/// arguments are pointers, so this must stay empty.
#[must_use]
pub fn global_subprograms(elf: &[u8]) -> Vec<String> {
    use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};

    let Ok(file) = object::File::parse(elf) else {
        return Vec::new();
    };
    let mut entries = std::collections::BTreeSet::new();
    for symbol in file.symbols() {
        if symbol.kind() != SymbolKind::Text || !symbol.is_global() {
            continue;
        }
        let section = symbol
            .section_index()
            .and_then(|index| file.section_by_index(index).ok())
            .and_then(|section| section.name().ok())
            .unwrap_or("");
        if ENTRY_SECTION_PREFIXES
            .iter()
            .any(|prefix| section.starts_with(prefix))
        {
            if let Ok(name) = symbol.name() {
                entries.insert(name.to_owned());
            }
        }
    }
    let Some(btf) = file.section_by_name(".BTF").and_then(|s| s.data().ok()) else {
        return Vec::new();
    };
    let mut bad = Vec::new();
    for name in btf_global_funcs(btf) {
        if !entries.contains(&name) {
            bad.push(format!("{name} (BTF linkage=global)"));
        }
    }
    bad.sort();
    bad
}

/// Names of `BTF_KIND_FUNC` records whose linkage is not `static`.
fn btf_global_funcs(btf: &[u8]) -> Vec<String> {
    if btf.len() < 24 || u16::from_le_bytes([btf[0], btf[1]]) != 0xeb9f {
        return Vec::new();
    }
    let u32_at = |offset: usize| {
        btf.get(offset..offset + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let (Some(hdr_len), Some(type_off), Some(type_len), Some(str_off), Some(str_len)) = (
        u32_at(4).map(|v| v as usize),
        u32_at(8).map(|v| v as usize),
        u32_at(12).map(|v| v as usize),
        u32_at(16).map(|v| v as usize),
        u32_at(20).map(|v| v as usize),
    ) else {
        return Vec::new();
    };
    let start = hdr_len.saturating_add(type_off);
    let end = start.saturating_add(type_len);
    let strings_start = hdr_len.saturating_add(str_off);
    let strings_end = strings_start.saturating_add(str_len);
    if end > btf.len() || strings_end > btf.len() {
        return Vec::new();
    }
    let strings = &btf[strings_start..strings_end];
    let mut names = Vec::new();
    let mut offset = start;
    while offset + 12 <= end {
        let (Some(name_off), Some(info)) = (u32_at(offset), u32_at(offset + 4)) else {
            break;
        };
        let name_off = name_off as usize;
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let extra = match kind {
            1 => 4,
            2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
            3 => 12,
            4 | 5 => vlen * 12,
            6 => vlen * 8,
            13 => vlen * 8,
            14 => 4,
            15 => vlen * 12,
            17 => 4,
            19 => vlen * 12,
            _ => return names,
        };
        if kind == 12 && info & 0xffff != 0 {
            if let Some(rest) = strings.get(name_off..) {
                if let Some(end) = rest.iter().position(|byte| *byte == 0) {
                    if let Ok(name) = std::str::from_utf8(&rest[..end]) {
                        names.push(name.to_owned());
                    }
                }
            }
        }
        offset += 12 + extra;
    }
    names
}

/// One program in the `doctor --load-all` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramReport {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach: Option<String>,
    /// `loaded`, `skipped`, or `failed`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processed_insns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_insns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jited_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xlated_bytes: Option<u32>,
    /// Last lines of the verifier log when the load failed (DESIGN §19.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifier_log: Vec<String>,
}

impl ProgramReport {
    /// Report for a program that was not loaded, with `status: skipped`.
    #[must_use]
    pub fn skipped(
        name: impl Into<String>,
        kind: impl Into<String>,
        attach: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            attach,
            status: "skipped".to_owned(),
            reason: Some(reason.into()),
            processed_insns: None,
            limit_insns: None,
            stack_bytes: None,
            jited_bytes: None,
            xlated_bytes: None,
            verifier_log: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal BTF blob: header, the given type records, then strings.
    fn btf_blob(types: &[u8], strings: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&0xeb9f_u16.to_le_bytes()); // magic
        blob.push(1); // version
        blob.push(0); // flags
        blob.extend_from_slice(&24_u32.to_le_bytes()); // hdr_len
        blob.extend_from_slice(&0_u32.to_le_bytes()); // type_off
        blob.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
        blob.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
        blob.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // str_len
        blob.extend_from_slice(types);
        blob.extend_from_slice(strings);
        blob
    }

    /// One 12-byte `btf_type` record.
    fn btf_type(name_off: u32, kind: u32, vlen: u32, type_id: u32) -> Vec<u8> {
        let mut record = Vec::new();
        record.extend_from_slice(&name_off.to_le_bytes());
        record.extend_from_slice(&((kind << 24) | vlen).to_le_bytes());
        record.extend_from_slice(&type_id.to_le_bytes());
        record
    }

    // Strings: 0 = "", 1 = "global_fn", 11 = "static_fn", 21 = "after_struct".
    const STRINGS: &[u8] = b"\0global_fn\0static_fn\0after_struct\0";

    #[test]
    fn btf_global_funcs_reports_only_non_static_functions() {
        let mut types = Vec::new();
        types.extend(btf_type(1, 12, 1, 0)); // FUNC, linkage global
        types.extend(btf_type(11, 12, 0, 0)); // FUNC, linkage static

        // A STRUCT with two members (12 bytes each) must be skipped whole.
        types.extend(btf_type(0, 4, 2, 8));
        types.extend([0u8; 24]);
        types.extend(btf_type(21, 12, 2, 0)); // FUNC, linkage extern
        let names = btf_global_funcs(&btf_blob(&types, STRINGS));
        assert_eq!(
            names,
            vec!["global_fn".to_owned(), "after_struct".to_owned()]
        );
    }

    #[test]
    fn btf_global_funcs_rejects_bad_headers() {
        let types = btf_type(1, 12, 1, 0);
        let good = btf_blob(&types, STRINGS);
        assert_eq!(btf_global_funcs(&good).len(), 1);
        let mut bad_magic = good.clone();
        bad_magic[0] = 0;
        assert!(btf_global_funcs(&bad_magic).is_empty());
        // Section offsets that point past the end of the blob.
        let mut bad_len = good.clone();
        bad_len[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(btf_global_funcs(&bad_len).is_empty());
        let mut bad_strings = good;
        bad_strings[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(btf_global_funcs(&bad_strings).is_empty());
    }

    #[test]
    fn btf_global_funcs_never_panics_on_truncated_or_random_input() {
        let mut types = Vec::new();
        types.extend(btf_type(1, 12, 1, 0));
        types.extend(btf_type(0, 4, 2, 8));
        types.extend([0u8; 24]);
        let good = btf_blob(&types, STRINGS);
        for len in 0..good.len() {
            let _ = btf_global_funcs(&good[..len]);
        }
        // Deterministic pseudo-random blobs that keep a valid magic.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..2000 {
            let mut blob = good.clone();
            for byte in &mut blob[2..] {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if state.is_multiple_of(7) {
                    *byte = (state >> 32) as u8;
                }
            }
            let _ = btf_global_funcs(&blob);
        }
    }

    #[test]
    fn parses_the_full_stats_line() {
        let stats = parse_verifier_stats(
            "processed 173 insns (limit 1000000) max_states_per_insn 2 total_states 13 peak_states 13 mark_read 7",
        )
        .unwrap();
        assert_eq!(stats.processed_insns, 173);
        assert_eq!(stats.limit_insns, 1_000_000);
        assert_eq!(stats.max_states_per_insn, Some(2));
        assert_eq!(stats.total_states, Some(13));
        assert_eq!(stats.peak_states, Some(13));
        assert_eq!(stats.mark_read, Some(7));
        assert_eq!(stats.stack_depth, None);
        assert!(stats.limit_fraction() < 0.001);
    }

    #[test]
    fn keeps_the_last_stats_line_and_reads_stack_depth() {
        let text = "processed 10 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n\
                    stack depth 256\n\
                    processed 42 insns (limit 500000) max_states_per_insn 1 total_states 2 peak_states 3 mark_read 4\n";
        let stats = parse_verifier_stats(text).unwrap();
        assert_eq!(stats.processed_insns, 42);
        assert_eq!(stats.limit_insns, 500_000);
        assert_eq!(stats.stack_depth, Some(256));
        assert_eq!(stats.mark_read, Some(4));
    }

    #[test]
    fn rejects_unrelated_text() {
        assert_eq!(parse_verifier_stats("R0 invalid mem access"), None);
        assert_eq!(parse_verifier_stats("processed many insns"), None);
    }

    #[test]
    fn scans_stack_offsets() {
        // STX r10-16, ST r10-8, LDX src=r10 off=-32, unrelated r1-64.
        let mut insns = Vec::new();
        for (dst, src, off) in [(10u8, 1u8, -16i16), (10, 0, -8), (0, 10, -32), (1, 1, -64)] {
            insns.push(0u8);
            insns.push(dst | (src << 4));
            insns.extend_from_slice(&off.to_le_bytes());
            insns.extend_from_slice(&0i32.to_le_bytes());
        }
        assert_eq!(max_stack_bytes(&insns), Some(32));
        assert_eq!(max_stack_bytes(&[]), None);
        assert_eq!(max_stack_bytes(&[0u8; 4]), None);
    }

    #[test]
    fn verifier_edges_and_elf_scanning() {
        assert!(ProgramReport::skipped("p", "kprobe", None, "unavailable")
            .reason
            .is_some());
        let stats = parse_verifier_stats("processed 5 insns (limit 0)").unwrap();
        assert_eq!(stats.limit_fraction(), 0.0);
        assert!(parse_verifier_stats("processed 5 (limit 10)").is_none());
        assert!(parse_verifier_stats("processed x insns").is_none());
        // Non-ELF and empty inputs are rejected without panicking.
        assert!(global_subprograms(b"").is_empty());
        assert!(global_subprograms(b"not an elf").is_empty());
    }

    #[test]
    fn keeps_the_tail_of_a_verifier_log() {
        let text = "line1\n\nline2\nline3\nline4\n";
        assert_eq!(verifier_log_tail(text, 2), vec!["line3", "line4"]);
        assert_eq!(verifier_log_tail("  \n only \n", 5), vec![" only"]);
        assert!(verifier_log_tail("", 5).is_empty());
    }

    #[test]
    fn reports_are_serializable() {
        let report =
            ProgramReport::skipped("x", "lsm", Some("file_open".into()), "BPF LSM inactive");
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"status\":\"skipped\""));
        assert!(json.contains("\"reason\":\"BPF LSM inactive\""));
    }
}
