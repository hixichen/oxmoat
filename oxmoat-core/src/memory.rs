//! Parsers for the memory gauges exported on `/metrics` (DESIGN §11.1).

/// `VmRSS` from `/proc/<pid>/status`, in bytes.
#[must_use]
pub fn parse_vm_rss_bytes(status: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("VmRSS:")?;
        let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        Some(kb.saturating_mul(1024))
    })
}

/// Sum the `memlock:` lines of one `/proc/<pid>/fdinfo/<fd>` file.
#[must_use]
pub fn parse_memlock_bytes(fdinfo: &str) -> u64 {
    fdinfo
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("memlock:")?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
        .fold(0u64, u64::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_vmrss() {
        let status = "Name:\toxmoat\nVmRSS:\t  1234 kB\nThreads:\t2\n";
        assert_eq!(parse_vm_rss_bytes(status), Some(1234 * 1024));
        assert_eq!(parse_vm_rss_bytes("VmSize:\t9 kB\n"), None);
        assert_eq!(parse_vm_rss_bytes("VmRSS:\tnan kB\n"), None);
    }

    #[test]
    fn sums_memlock() {
        assert_eq!(parse_memlock_bytes("memlock:\t4096\n"), 4096);
        assert_eq!(
            parse_memlock_bytes("pos:\t0\nmemlock:\t4096\nmemlock:\t512\n"),
            4608
        );
        assert_eq!(parse_memlock_bytes("pos:\t0\n"), 0);
    }
}
