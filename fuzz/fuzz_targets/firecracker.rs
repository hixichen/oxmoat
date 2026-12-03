#![no_main]
//! Firecracker `/proc` parsers and jail identity accept untrusted host input.
use libfuzzer_sys::fuzz_target;
use oxmoat_core::firecracker::{
    cgroup_jail_path, identify, jail_root_from_exe, parse_cgroup, parse_ns_inode, parse_status,
    ExecContext, Firecracker,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let status = parse_status(text);
    let lines = parse_cgroup(text);
    let _ = cgroup_jail_path(&lines);
    let _ = parse_ns_inode(text);
    let config = Firecracker::default();
    let _ = jail_root_from_exe(text, &config);
    let context = ExecContext {
        exe: text.to_owned(),
        argv: vec![text.to_owned()],
        uid: status.uid.unwrap_or(0),
        gid: status.gid.unwrap_or(0),
        cgroup: text.to_owned(),
        mnt_ns: 1,
        pid_ns: 2,
        net_ns: 3,
        start_time: 4,
        parent_comm: None,
        parent_exe: None,
        host_mnt_ns: 0,
    };
    let _ = identify(&context, &config);
});
