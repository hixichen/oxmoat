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
}

impl ProgramReport {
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn reports_are_serializable() {
        let report =
            ProgramReport::skipped("x", "lsm", Some("file_open".into()), "BPF LSM inactive");
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"status\":\"skipped\""));
        assert!(json.contains("\"reason\":\"BPF LSM inactive\""));
    }
}
