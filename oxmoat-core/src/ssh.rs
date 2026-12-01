//! G5 ssh correlation helpers (DESIGN §5.6).
//!
//! The libpam uprobes only know a pid and a PAM function. These pure parsers
//! recover the login user from the OpenSSH proctitle and the peer address from
//! `/proc/net/tcp{,6}` records matched by socket inode. Filesystem access
//! stays in the agent (`oxmoat/src/ssh.rs`), so everything here is testable on
//! macOS.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Standard locations for `libpam.so.0`, checked when no sshd process is
/// running yet (the file is loaded lazily by sshd, so `/proc/<pid>/maps` is
/// preferred when available).
pub const LIBPAM_CANDIDATES: &[&str] = &[
    "/lib/aarch64-linux-gnu/libpam.so.0",
    "/usr/lib/aarch64-linux-gnu/libpam.so.0",
    "/lib/x86_64-linux-gnu/libpam.so.0",
    "/usr/lib/x86_64-linux-gnu/libpam.so.0",
    "/lib64/libpam.so.0",
    "/usr/lib64/libpam.so.0",
    "/lib/libpam.so.0",
    "/usr/lib/libpam.so.0",
];

/// Whether `comm` names an sshd process (`sshd`, `sshd-session`, `sshd-auth`).
#[must_use]
pub fn is_sshd_comm(comm: &str) -> bool {
    comm == "sshd" || comm.starts_with("sshd-")
}

/// Path of `libpam.so.0` in a `/proc/<pid>/maps` dump.
///
/// Maps lines end with the mapped file path; a deleted mapping carries a
/// trailing ` (deleted)` that must not become part of the path.
#[must_use]
pub fn libpam_from_maps(maps: &str) -> Option<String> {
    for line in maps.lines() {
        let Some(path) = line.split_whitespace().last() else {
            continue;
        };
        let path = path.strip_suffix(" (deleted)").unwrap_or(path);
        if path.rsplit('/').next() == Some("libpam.so.0") && path.starts_with('/') {
            return Some(path.to_owned());
        }
    }
    None
}

/// Login user from an OpenSSH proctitle (`/proc/<pid>/cmdline`).
///
/// Accepted shapes: `sshd: alice [priv]`, `sshd-session: alice [net]`,
/// `sshd: alice@pts/0`. The leading token after the colon is the user;
/// anything from `@` on (tty) is dropped.
#[must_use]
pub fn sshd_login_user(cmdline: &str) -> Option<String> {
    let line = cmdline.replace('\0', " ");
    let rest = ["sshd: ", "sshd-session: ", "sshd-auth: "]
        .iter()
        .find_map(|prefix| line.trim_start().strip_prefix(prefix))?;
    let token = rest.split_whitespace().next()?;
    let user = token.split('@').next()?;
    if user.is_empty() || user.contains(':') || user.starts_with('[') {
        None
    } else {
        Some(user.to_owned())
    }
}

/// One connected TCP socket from `/proc/net/tcp{,6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPeer {
    pub inode: u64,
    pub remote: String,
}

/// Parse a `/proc/net/tcp` or `/proc/net/tcp6` table.
///
/// Rows are `sl local rem st ... uid timeout inode`. Listening sockets (remote
/// port 0) are skipped; addresses are printed in the usual `ip:port` form.
#[must_use]
pub fn parse_net_tcp(text: &str) -> Vec<TcpPeer> {
    let mut peers = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(remote) = parse_hex_addr(fields[2]) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        peers.push(TcpPeer { inode, remote });
    }
    peers
}

/// Remote endpoint for a socket inode, preferring the first connected socket.
#[must_use]
pub fn peer_for_inode(peers: &[TcpPeer], inodes: &[u64]) -> Option<String> {
    peers
        .iter()
        .find(|peer| inodes.contains(&peer.inode))
        .map(|peer| peer.remote.clone())
}

/// Host part of a `peer_for_inode` endpoint (`127.0.0.1:5432` ->
/// `127.0.0.1`, `[::1]:5432` -> `::1`).
#[must_use]
pub fn remote_host(remote: &str) -> &str {
    if let Some(rest) = remote.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        remote.split(':').next().unwrap_or(remote)
    }
}

/// Inode of a `/proc/<pid>/fd/*` link (`socket:[12345]`).
#[must_use]
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Whether a file name is an interactive shell sshd may have started.
#[must_use]
pub fn is_shell_name(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    matches!(
        base,
        "bash" | "sh" | "dash" | "zsh" | "ksh" | "ksh93" | "fish" | "ash"
    )
}

fn parse_hex_addr(text: &str) -> Option<String> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if port == 0 {
        return None;
    }
    if addr.len() == 8 {
        let value = u32::from_str_radix(addr, 16).ok()?;
        let ip = Ipv4Addr::from(value.to_le_bytes());
        Some(format!("{ip}:{port}"))
    } else if addr.len() == 32 {
        let mut bytes = [0u8; 16];
        for (index, chunk) in addr.as_bytes().chunks(8).enumerate() {
            let word = u32::from_str_radix(core::str::from_utf8(chunk).ok()?, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let ip = Ipv6Addr::from(bytes);
        Some(format!("[{ip}]:{port}"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_libpam_from_sshd_maps() {
        let maps = "\
7f0000000000-7f0000001000 r-xp 00000000 fd:01 1234 /usr/lib/aarch64-linux-gnu/libpam.so.0
7f0000001000-7f0000002000 r--p 00001000 fd:01 1234 /usr/lib/aarch64-linux-gnu/libpam.so.0 (deleted)
";
        assert_eq!(
            libpam_from_maps(maps).as_deref(),
            Some("/usr/lib/aarch64-linux-gnu/libpam.so.0")
        );
        assert_eq!(libpam_from_maps("no pam here\n"), None);
    }

    #[test]
    fn extracts_the_login_user_from_proctitles() {
        assert_eq!(
            sshd_login_user("sshd: alice [priv]").as_deref(),
            Some("alice")
        );
        assert_eq!(
            sshd_login_user("sshd-session: bob [net]\0").as_deref(),
            Some("bob")
        );
        assert_eq!(
            sshd_login_user("sshd: carol@pts/0").as_deref(),
            Some("carol")
        );
        assert_eq!(sshd_login_user("sshd-session"), None);
        assert_eq!(sshd_login_user("bash"), None);
    }

    #[test]
    fn parses_tcp_tables_and_matches_inodes() {
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 424242 1 0000 20 4
   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 424200 1 0000 100 0
";
        let peers = parse_net_tcp(tcp);
        assert_eq!(
            peers,
            vec![TcpPeer {
                inode: 424242,
                remote: "127.0.0.1:50000".to_owned()
            }]
        );
        assert_eq!(
            peer_for_inode(&peers, &[424242]).as_deref(),
            Some("127.0.0.1:50000")
        );
        assert_eq!(peer_for_inode(&peers, &[1]), None);

        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0016 00000000000000000000000001000000:9A1B 01 00000000:00000000 00:00000000 00000000     0        0 777 1 0000 20 4
";
        assert_eq!(parse_net_tcp(tcp6)[0].remote, "[::1]:39451".to_owned());
    }

    #[test]
    fn parses_socket_fd_links_and_shell_names() {
        assert_eq!(socket_inode("socket:[987]"), Some(987));
        assert_eq!(socket_inode("/dev/null"), None);
        assert!(is_shell_name("/bin/bash"));
        assert!(is_shell_name("sh"));
        assert!(!is_shell_name("/usr/bin/true"));
        assert!(is_sshd_comm("sshd"));
        assert!(is_sshd_comm("sshd-session"));
        assert_eq!(remote_host("127.0.0.1:50000"), "127.0.0.1");
        assert_eq!(remote_host("[::1]:50000"), "::1");
        assert!(!is_sshd_comm("sshd_config"));
    }
}
