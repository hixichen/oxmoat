//! Listening-port inventory from `/proc/net/{tcp,tcp6,udp,udp6}` (DESIGN §22).
//!
//! Input is the raw text of the procfs tables; nothing here touches the
//! filesystem. Rows are decoded into a stable, deduplicated [`Inventory`] so the
//! agent can diff snapshots and flag sockets bound to a wildcard address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Transport protocol of a socket row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

/// Address family of a socket row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    V4,
    V6,
}

/// How reachable a bound address is from off-host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    Wildcard,
    Specific,
    Loopback,
}

/// One decoded line of a `/proc/net/*` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketRow {
    pub proto: Proto,
    pub family: Family,
    pub addr: String,
    pub port: u16,
    pub state: u8,
    pub inode: u64,
}

impl SocketRow {
    /// Whether this row represents a bound/listening socket for `proto`.
    ///
    /// TCP counts only the `LISTEN` state (`0x0A`); UDP has no listen state, so
    /// every bound row (non-zero port) counts.
    #[must_use]
    pub fn is_listening(&self, proto: Proto) -> bool {
        match proto {
            Proto::Tcp => self.state == 0x0A,
            Proto::Udp => self.port != 0,
        }
    }
}

/// A bound socket in the deduplicated inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortEntry {
    pub proto: Proto,
    pub family: Family,
    pub addr: String,
    pub port: u16,
    pub exposure: Exposure,
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns: Option<String>,
    /// Process that owns the socket, when the agent could map its inode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Matches a `ports.allow` entry (or the allow list is empty).
    #[serde(default = "default_allowed")]
    pub allowed: bool,
}

const fn default_allowed() -> bool {
    true
}

/// A set of listening sockets, possibly gathered from several namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Inventory {
    pub entries: Vec<PortEntry>,
}

/// A listen/close transition between two inventories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortChangeKind {
    Listen,
    Close,
}

/// One transition between two inventories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortChange {
    pub kind: PortChangeKind,
    pub entry: PortEntry,
}

/// Error produced while parsing a procfs socket table.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PortParseError {
    /// A field could not be decoded.
    #[error("malformed socket row: {0}")]
    Malformed(String),
    /// A specific line of the table failed to parse.
    #[error("line {0}: {1}")]
    Line(usize, String),
}

/// Parse the text of `/proc/net/{tcp,tcp6,udp,udp6}`.
///
/// The header line and blank lines are skipped; any other line that cannot be
/// decoded yields a [`PortParseError`]. Decoding stops at the first bad line.
#[tracing::instrument(skip_all, fields(bytes = text.len()))]
pub fn parse_proc_net(
    text: &str,
    proto: Proto,
    family: Family,
) -> Result<Vec<SocketRow>, PortParseError> {
    let mut rows = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let fields: Vec<&str> = raw.split_whitespace().collect();
        let Some(first) = fields.first() else {
            continue;
        };
        // Header rows start with "sl" (or "  sl"); anything whose first field
        // is not a numeric slot number is not a socket row.
        if first.trim_end_matches(':').parse::<u64>().is_err() {
            continue;
        }
        if fields.len() < 10 {
            return Err(PortParseError::Line(
                lineno,
                format!("expected at least 10 columns, found {}", fields.len()),
            ));
        }
        let local = fields[1];
        let addr = decode_local(local, family)
            .map_err(|err| PortParseError::Line(lineno, err.to_string()))?;
        let state = u8::from_str_radix(fields[3], 16)
            .map_err(|_| PortParseError::Line(lineno, format!("bad state {:?}", fields[3])))?;
        let inode = fields[9]
            .parse::<u64>()
            .map_err(|_| PortParseError::Line(lineno, format!("bad inode {:?}", fields[9])))?;
        rows.push(SocketRow {
            proto,
            family,
            addr,
            port: decode_port(local)
                .map_err(|err| PortParseError::Line(lineno, err.to_string()))?,
            state,
            inode,
        });
    }
    Ok(rows)
}

/// Decode the `local_address` field into a textual address and port.
fn decode_local(field: &str, family: Family) -> Result<String, PortParseError> {
    let (hex, _port) = field
        .split_once(':')
        .ok_or_else(|| PortParseError::Malformed(format!("missing port in {field:?}")))?;
    decode_addr(hex, family)
}

/// Decode the port part of `local_address` (big-endian 4 hex digits).
fn decode_port(field: &str) -> Result<u16, PortParseError> {
    let (_, port) = field
        .split_once(':')
        .ok_or_else(|| PortParseError::Malformed(format!("missing port in {field:?}")))?;
    u16::from_str_radix(port, 16)
        .map_err(|_| PortParseError::Malformed(format!("bad port in {field:?}")))
}

fn decode_addr(hex: &str, family: Family) -> Result<String, PortParseError> {
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PortParseError::Malformed(format!(
            "non-hex address {hex:?}"
        )));
    }
    match family {
        Family::V4 => {
            if hex.len() != 8 {
                return Err(PortParseError::Malformed(format!(
                    "IPv4 address must be 8 hex chars, got {hex:?}"
                )));
            }
            let word = u32::from_str_radix(hex, 16)
                .map_err(|_| PortParseError::Malformed(format!("bad IPv4 address {hex:?}")))?;
            Ok(Ipv4Addr::from(word.to_le_bytes()).to_string())
        }
        Family::V6 => {
            if hex.len() != 32 {
                return Err(PortParseError::Malformed(format!(
                    "IPv6 address must be 32 hex chars, got {hex:?}"
                )));
            }
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let start = i * 8;
                let word = u32::from_str_radix(&hex[start..start + 8], 16)
                    .map_err(|_| PortParseError::Malformed(format!("bad IPv6 address {hex:?}")))?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            Ok(Ipv6Addr::from(bytes).to_string())
        }
    }
}

/// Classify a bound address by reachability.
#[must_use]
pub fn exposure(addr: &str) -> Exposure {
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) if v4.is_unspecified() => Exposure::Wildcard,
        Ok(IpAddr::V4(v4)) if v4.is_loopback() => Exposure::Loopback,
        Ok(IpAddr::V6(v6)) if v6.is_unspecified() => Exposure::Wildcard,
        Ok(IpAddr::V6(v6)) if v6.is_loopback() => Exposure::Loopback,
        _ => Exposure::Specific,
    }
}

/// Sort key shared by inventory construction and diffing.
fn row_key(entry: &PortEntry) -> (Proto, Family, &str, u16, u64) {
    (
        entry.proto,
        entry.family,
        entry.addr.as_str(),
        entry.port,
        entry.inode,
    )
}

impl Inventory {
    /// Build an inventory from decoded rows, keeping only bound/listening
    /// sockets and deduplicating by `(proto, family, addr, port, inode)`.
    #[must_use]
    pub fn from_rows(rows: impl IntoIterator<Item = SocketRow>, netns: Option<&str>) -> Self {
        let netns = netns.map(str::to_owned);
        let mut entries: Vec<PortEntry> = rows
            .into_iter()
            .filter(|row| row.port != 0 && row.is_listening(row.proto))
            .map(|row| PortEntry {
                proto: row.proto,
                family: row.family,
                exposure: exposure(&row.addr),
                addr: row.addr,
                port: row.port,
                inode: row.inode,
                netns: netns.clone(),
                pid: None,
                comm: None,
                exe: None,
                allowed: true,
            })
            .collect();
        entries.sort_by(|a, b| row_key(a).cmp(&row_key(b)));
        entries.dedup_by(|a, b| row_key(a) == row_key(b));
        Self { entries }
    }

    /// Merge another inventory into this one, re-normalizing the result.
    pub fn merge(&mut self, other: Self) {
        self.entries.extend(other.entries);
        self.entries.sort_by(|a, b| row_key(a).cmp(&row_key(b)));
        self.entries.dedup_by(|a, b| row_key(a) == row_key(b));
    }

    /// Diff against `previous`: new sockets are [`PortChangeKind::Listen`],
    /// vanished sockets are [`PortChangeKind::Close`], both sorted.
    #[must_use]
    pub fn changes_from(&self, previous: &Self) -> Vec<PortChange> {
        let mut changes = Vec::new();
        for entry in &self.entries {
            if !previous
                .entries
                .iter()
                .any(|prev| row_key(prev) == row_key(entry))
            {
                changes.push(PortChange {
                    kind: PortChangeKind::Listen,
                    entry: entry.clone(),
                });
            }
        }
        for entry in &previous.entries {
            if !self
                .entries
                .iter()
                .any(|cur| row_key(cur) == row_key(entry))
            {
                changes.push(PortChange {
                    kind: PortChangeKind::Close,
                    entry: entry.clone(),
                });
            }
        }
        changes.sort_by(|a, b| row_key(&a.entry).cmp(&row_key(&b.entry)));
        changes
    }

    /// Entries for `proto` bound to a wildcard address.
    #[must_use]
    pub fn is_widely_open(&self, proto: Proto) -> Vec<&PortEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.proto == proto && entry.exposure == Exposure::Wildcard)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    const TCP6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn tcp_fixture() -> String {
        let mut text = String::from(TCP_HEADER);
        text.push_str("   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n");
        text.push_str("   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0\n");
        text.push_str("   2: 0501A8C0:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 100 0 0 10 0\n");
        text.push_str("   3: 0100007F:0CEA 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0\n");
        text
    }

    fn tcp6_fixture() -> String {
        let mut text = String::from(TCP6_HEADER);
        text.push_str("   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0000000000000000 100 0 0 10 0\n");
        text.push_str("   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 66666 1 0000000000000000 100 0 0 10 0\n");
        text
    }

    fn udp_fixture() -> String {
        let mut text = String::from(TCP_HEADER);
        text.push_str("   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77777 2 0000000000000000 0\n");
        text.push_str("   1: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 88888 2 0000000000000000 0\n");
        text
    }

    #[test]
    fn parses_tcp_table() {
        let rows = parse_proc_net(&tcp_fixture(), Proto::Tcp, Family::V4).expect("fixture");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].addr, "127.0.0.1");
        assert_eq!(rows[0].port, 8080);
        assert_eq!(rows[0].state, 0x0A);
        assert_eq!(rows[0].inode, 12345);
        assert!(rows[0].is_listening(Proto::Tcp));

        assert_eq!(rows[1].addr, "0.0.0.0");
        assert_eq!(rows[1].port, 80);
        assert_eq!(rows[2].addr, "192.168.1.5");
        assert_eq!(rows[2].port, 5432);
        assert_eq!(rows[3].state, 0x01);
        assert!(!rows[3].is_listening(Proto::Tcp));
    }

    #[test]
    fn parses_tcp6_table() {
        let rows = parse_proc_net(&tcp6_fixture(), Proto::Tcp, Family::V6).expect("fixture");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].addr, "::");
        assert_eq!(rows[0].port, 80);
        assert_eq!(rows[1].addr, "::1");
        assert_eq!(rows[1].port, 8080);
        assert!(rows.iter().all(|row| row.is_listening(Proto::Tcp)));
    }

    #[test]
    fn parses_udp_table() {
        let rows = parse_proc_net(&udp_fixture(), Proto::Udp, Family::V4).expect("fixture");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].addr, "0.0.0.0");
        assert_eq!(rows[0].port, 68);
        assert_eq!(rows[0].state, 0x07);
        assert_eq!(rows[1].addr, "127.0.0.1");
        assert_eq!(rows[1].port, 53);
        assert!(rows.iter().all(|row| row.is_listening(Proto::Udp)));
    }

    #[test]
    fn skips_header_and_blank_lines() {
        let text = format!("{TCP_HEADER}\n   \n");
        let rows = parse_proc_net(&text, Proto::Tcp, Family::V4).expect("only headers");
        assert!(rows.is_empty());
    }

    #[test]
    fn rejects_short_line() {
        let text = format!("{TCP_HEADER}   0: 0100007F:1F90 00000000:0000 0A\n");
        let err = parse_proc_net(&text, Proto::Tcp, Family::V4).expect_err("short row");
        assert!(matches!(err, PortParseError::Line(2, _)));
    }

    #[test]
    fn rejects_bad_address_and_port() {
        let text = format!("{TCP_HEADER}   0: 0100007F 00000000:0000 0A 0 0 0 0 0 1\n");
        let err = parse_proc_net(&text, Proto::Tcp, Family::V4).expect_err("missing port");
        assert!(matches!(err, PortParseError::Line(2, _)));

        let text = format!("{TCP_HEADER}   0: ZZ00007F:1F90 00000000:0000 0A 0 0 0 0 0 1\n");
        let err = parse_proc_net(&text, Proto::Tcp, Family::V4).expect_err("bad hex");
        assert!(matches!(err, PortParseError::Line(2, _)));

        let text = format!("{TCP_HEADER}   0: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 x\n");
        let err = parse_proc_net(&text, Proto::Tcp, Family::V4).expect_err("bad inode");
        assert!(matches!(err, PortParseError::Line(2, _)));

        let text = format!("{TCP6_HEADER}   0: 0000:1F90 0000:0000 0A 0 0 0 0 0 1\n");
        let err = parse_proc_net(&text, Proto::Tcp, Family::V6).expect_err("short v6");
        assert!(matches!(err, PortParseError::Line(2, _)));
    }

    #[test]
    fn exposure_classes() {
        assert_eq!(exposure("0.0.0.0"), Exposure::Wildcard);
        assert_eq!(exposure("::"), Exposure::Wildcard);
        assert_eq!(exposure("127.0.0.1"), Exposure::Loopback);
        assert_eq!(exposure("127.1.2.3"), Exposure::Loopback);
        assert_eq!(exposure("::1"), Exposure::Loopback);
        assert_eq!(exposure("192.168.1.5"), Exposure::Specific);
        assert_eq!(exposure("2001:db8::1"), Exposure::Specific);
        assert_eq!(exposure("not-an-ip"), Exposure::Specific);
    }

    #[test]
    fn inventory_dedups_and_sorts() {
        let mut rows = parse_proc_net(&tcp_fixture(), Proto::Tcp, Family::V4).expect("fixture");
        rows.extend(parse_proc_net(&tcp6_fixture(), Proto::Tcp, Family::V6).expect("fixture"));
        rows.push(rows[0].clone());
        let inv = Inventory::from_rows(rows, Some("4026531840"));
        // Non-listening row 3 is dropped; the duplicate collapses.
        assert_eq!(inv.entries.len(), 5);
        assert!(inv
            .entries
            .iter()
            .all(|e| e.netns.as_deref() == Some("4026531840")));
        // Sorted by (proto, family, addr, port, inode): all V4 rows first.
        assert_eq!(
            inv.entries.iter().map(|e| e.port).collect::<Vec<_>>(),
            vec![80, 8080, 5432, 80, 8080]
        );
        assert_eq!(inv.entries[0].addr, "0.0.0.0");
        assert_eq!(inv.entries[3].addr, "::");
    }

    #[test]
    fn inventory_merge_dedups() {
        let rows = parse_proc_net(&tcp_fixture(), Proto::Tcp, Family::V4).expect("fixture");
        let mut a = Inventory::from_rows(rows.clone(), None);
        let before = a.entries.len();
        a.merge(Inventory::from_rows(rows, None));
        assert_eq!(a.entries.len(), before);
    }

    #[test]
    fn changes_detect_listen_and_close() {
        let old_rows = parse_proc_net(
            &format!("{TCP_HEADER}   0: 00000000:0050 00000000:0000 0A 0 0 0 0 0 1\n"),
            Proto::Tcp,
            Family::V4,
        )
        .expect("old");
        let new_rows = parse_proc_net(
            &format!("{TCP_HEADER}   1: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 2\n"),
            Proto::Tcp,
            Family::V4,
        )
        .expect("new");
        let old = Inventory::from_rows(old_rows, None);
        let new = Inventory::from_rows(new_rows, None);

        let changes = new.changes_from(&old);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].kind, PortChangeKind::Close);
        assert_eq!(changes[0].entry.port, 80);
        assert_eq!(changes[1].kind, PortChangeKind::Listen);
        assert_eq!(changes[1].entry.port, 8080);

        assert!(new.changes_from(&new).is_empty());
        assert!(old.changes_from(&old).is_empty());
    }

    #[test]
    fn widely_open_lists_wildcards() {
        let mut rows = parse_proc_net(&tcp_fixture(), Proto::Tcp, Family::V4).expect("fixture");
        rows.extend(parse_proc_net(&tcp6_fixture(), Proto::Tcp, Family::V6).expect("fixture"));
        rows.extend(parse_proc_net(&udp_fixture(), Proto::Udp, Family::V4).expect("fixture"));
        let inv = Inventory::from_rows(rows, None);

        let tcp_wide = inv.is_widely_open(Proto::Tcp);
        assert_eq!(tcp_wide.len(), 2);
        assert!(tcp_wide.iter().all(|e| e.port == 80));
        let udp_wide = inv.is_widely_open(Proto::Udp);
        assert_eq!(udp_wide.len(), 1);
        assert_eq!(udp_wide[0].port, 68);
    }

    fn proto_strategy() -> impl Strategy<Value = Proto> {
        prop_oneof![Just(Proto::Tcp), Just(Proto::Udp)]
    }

    fn family_strategy() -> impl Strategy<Value = Family> {
        prop_oneof![Just(Family::V4), Just(Family::V6)]
    }

    fn rows_strategy() -> impl Strategy<Value = Vec<SocketRow>> {
        proptest::collection::vec(
            (
                proto_strategy(),
                family_strategy(),
                "[0-9a-f.]{0,42}",
                any::<u16>(),
                any::<u8>(),
                any::<u64>(),
            ),
            0..32,
        )
        .prop_map(|items| {
            items
                .into_iter()
                .map(|(proto, family, addr, port, state, inode)| SocketRow {
                    proto,
                    family,
                    addr,
                    port,
                    state,
                    inode,
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn arbitrary_text_never_panics(text in any::<String>(), proto in proto_strategy(), family in family_strategy()) {
            let _ = parse_proc_net(&text, proto, family);
        }

        #[test]
        fn arbitrary_inventory_has_no_self_changes(rows in rows_strategy()) {
            let inv = Inventory::from_rows(rows, None);
            prop_assert!(inv.changes_from(&inv).is_empty());
        }
    }
}
