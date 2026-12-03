//! Footprint limits (DESIGN §24.1) and the pure validators for them.

use std::fmt;

/// 2 MiB default ring buffer: enough headroom for bursts, 14 MiB smaller than
/// the original 16 MiB, and valid on 4 KiB, 16 KiB and 64 KiB page kernels.
pub const DEFAULT_RINGBUF_BYTES: u32 = 2 * 1024 * 1024;

/// Node-scale default map sizes. Entries are user-populated and use
/// `BPF_F_NO_PREALLOC`, so only live entries cost memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub watched_inodes: u32,
    pub cgroups: u32,
    pub rate_buckets: u32,
    pub ringbuf_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            watched_inodes: 8192,
            // 2 x 256 pods.
            cgroups: 512,
            rate_buckets: 4096,
            ringbuf_bytes: DEFAULT_RINGBUF_BYTES,
        }
    }
}

/// Why a `--ringbuf-size` value is unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingbufSizeError {
    TooSmall { page_size: u32 },
    NotPowerOfTwo,
}

impl fmt::Display for RingbufSizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall { page_size } => {
                write!(
                    f,
                    "ring buffer must be at least one page ({page_size} bytes)"
                )
            }
            Self::NotPowerOfTwo => f.write_str("ring buffer size must be a power of two"),
        }
    }
}

impl std::error::Error for RingbufSizeError {}

/// Validate a ring-buffer size against the runtime page size.
///
/// The kernel requires a power-of-two number of pages; a power-of-two byte
/// count that is at least one page satisfies both.
pub fn validate_ringbuf_size(bytes: u32, page_size: u32) -> Result<(), RingbufSizeError> {
    if bytes < page_size {
        return Err(RingbufSizeError::TooSmall { page_size });
    }
    if !bytes.is_power_of_two() {
        return Err(RingbufSizeError::NotPowerOfTwo);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_power_of_two_pages() {
        for page in [4096, 16384, 65536] {
            assert_eq!(validate_ringbuf_size(DEFAULT_RINGBUF_BYTES, page), Ok(()));
            assert_eq!(validate_ringbuf_size(page, page), Ok(()));
        }
    }

    #[test]
    fn rejects_small_or_unaligned_sizes() {
        assert_eq!(
            validate_ringbuf_size(2048, 4096),
            Err(RingbufSizeError::TooSmall { page_size: 4096 })
        );
        assert_eq!(
            validate_ringbuf_size(3 * 4096, 4096),
            Err(RingbufSizeError::NotPowerOfTwo)
        );
    }

    #[test]
    fn defaults_are_valid_on_every_supported_page_size() {
        let limits = Limits::default();
        // 4 KiB (x86_64, most arm64), 16 KiB and 64 KiB (arm64 options).
        for page in [4096, 16384, 65536] {
            assert_eq!(validate_ringbuf_size(limits.ringbuf_bytes, page), Ok(()));
        }
        assert_eq!(limits.ringbuf_bytes, DEFAULT_RINGBUF_BYTES);
        assert!(limits.watched_inodes > 0 && limits.cgroups > 0 && limits.rate_buckets > 0);
    }

    #[test]
    fn edge_sizes() {
        assert_eq!(
            validate_ringbuf_size(0, 4096),
            Err(RingbufSizeError::TooSmall { page_size: 4096 })
        );
        assert_eq!(validate_ringbuf_size(1 << 31, 4096), Ok(()));
        assert_eq!(
            validate_ringbuf_size(u32::MAX, 4096),
            Err(RingbufSizeError::NotPowerOfTwo)
        );
        // One 64 KiB page is valid; 32 KiB is less than a page there.
        assert_eq!(validate_ringbuf_size(65536, 65536), Ok(()));
        assert_eq!(
            validate_ringbuf_size(32768, 65536),
            Err(RingbufSizeError::TooSmall { page_size: 65536 })
        );
    }

    #[test]
    fn errors_explain_the_fix() {
        assert_eq!(
            RingbufSizeError::TooSmall { page_size: 16384 }.to_string(),
            "ring buffer must be at least one page (16384 bytes)"
        );
        assert_eq!(
            RingbufSizeError::NotPowerOfTwo.to_string(),
            "ring buffer size must be a power of two"
        );
    }
}
