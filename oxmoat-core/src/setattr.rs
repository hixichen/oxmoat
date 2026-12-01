//! Classification of `inode_setattr` into a policy file operation.
//!
//! `chmod` and `chown` both arrive through the `inode_setattr` LSM hook. The
//! `iattr.ia_valid` mask says what is being changed:
//!
//! * `ATTR_UID`/`ATTR_GID` -> `chown`
//! * `ATTR_SIZE` -> `truncate`
//! * `ATTR_MODE` only -> `chmod`, unless the `path_chmod` hook is attached and
//!   already emits that operation (then it is skipped to avoid a duplicate)
//! * timestamps only -> no event
//!
//! `ATTR_CTIME` accompanies every change (the kernel updates it implicitly), so
//! it never decides the operation on its own.

/// Operation an `inode_setattr` invocation represents, or `None` when it must
/// not produce an event. The rule lives in `oxmoat-common` so the kernel
/// programs and user space share one implementation.
#[must_use]
pub fn classify(ia_valid: u32, path_chmod_attached: bool) -> Option<u32> {
    oxmoat_common::setattr_op(ia_valid, path_chmod_attached)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxmoat_common::{file_event_op, setattr};

    #[test]
    fn chown_uid_or_gid() {
        assert_eq!(
            classify(setattr::ATTR_UID | setattr::ATTR_CTIME, false),
            Some(file_event_op::CHOWN)
        );
        assert_eq!(
            classify(setattr::ATTR_GID | setattr::ATTR_CTIME, true),
            Some(file_event_op::CHOWN)
        );
        assert_eq!(
            classify(
                setattr::ATTR_UID | setattr::ATTR_GID | setattr::ATTR_CTIME,
                false
            ),
            Some(file_event_op::CHOWN)
        );
    }

    #[test]
    fn truncate_wins_over_mode_but_not_chown() {
        assert_eq!(
            classify(setattr::ATTR_SIZE | setattr::ATTR_CTIME, false),
            Some(file_event_op::TRUNCATE)
        );
        assert_eq!(
            classify(setattr::ATTR_SIZE | setattr::ATTR_MODE, false),
            Some(file_event_op::TRUNCATE)
        );
        assert_eq!(
            classify(setattr::ATTR_SIZE | setattr::ATTR_UID, false),
            Some(file_event_op::CHOWN)
        );
    }

    #[test]
    fn mode_is_deduplicated_only_when_path_chmod_is_attached() {
        let chmod = setattr::ATTR_MODE | setattr::ATTR_CTIME;
        assert_eq!(classify(chmod, true), None);
        assert_eq!(classify(chmod, false), Some(file_event_op::CHMOD));
        // setuid/setgid scrubbing sets extra ATTR_KILL_* bits; they are not
        // modelled because ATTR_MODE already decides the operation.
        assert_eq!(
            classify(chmod | (1 << 10) | (1 << 11), false),
            Some(file_event_op::CHMOD)
        );
    }

    #[test]
    fn timestamps_only_produce_no_event() {
        let times = setattr::ATTR_ATIME
            | setattr::ATTR_MTIME
            | setattr::ATTR_CTIME
            | setattr::ATTR_ATIME_SET
            | setattr::ATTR_MTIME_SET;
        assert_eq!(classify(times, false), None);
        assert_eq!(classify(0, false), None);
    }
}
