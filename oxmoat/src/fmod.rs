//! `BPF_MODIFY_RETURN` (fmod_ret) enforcement (DESIGN §16, §24.3).
//!
//! aya 0.16 has no fmod_ret program type, so this module loads the dedicated
//! `oxmoat-ebpf-fmod` object with the raw `bpf(2)` syscall. The object is
//! parsed and relocated by `aya-obj` (the same linker aya uses): map symbols
//! point at the **main object's** existing maps (found by scanning our open
//! file descriptors), and BPF-to-BPF calls are resolved exactly as in the main
//! object. A program is attached with `BPF_RAW_TRACEPOINT_OPEN`, which is how
//! libbpf attaches fentry/fmod_ret/fexit tracing programs.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use aya::Btf;
use aya_obj::btf::BtfKind;
use aya_obj::generated::{
    bpf_attach_type::BPF_MODIFY_RETURN, bpf_attr, bpf_cmd, bpf_func_info, bpf_line_info,
    bpf_map_info, bpf_prog_type::BPF_PROG_TYPE_TRACING,
};
use oxmoat_core::caps::Capabilities;

use crate::loader::AttachedFmod;

/// Program name → kernel function it must guard.
const PROGRAMS: &[(&str, &str)] = &[
    ("file_open_fmod", "security_file_open"),
    ("inode_unlink_fmod", "security_inode_unlink"),
    ("inode_rename_fmod", "security_inode_rename"),
    ("path_chmod_fmod", "security_path_chmod"),
    ("inode_create_fmod", "security_inode_create"),
    ("inode_setattr_fmod", "security_inode_setattr"),
    ("inode_setattr_fmod_idmap", "security_inode_setattr"),
    ("bprm_check_fmod", "security_bprm_check"),
    ("ptrace_access_check_fmod", "security_ptrace_access_check"),
    ("bpf_fmod", "security_bpf"),
    ("sb_mount_fmod", "security_sb_mount"),
];

/// Try to load and attach the fmod_ret variants needed for `plan`.
///
/// `files`/`exec`/`syscalls` decide which shells are wanted. Every attach is
/// independent: a missing `security_*` symbol or a verifier rejection degrades
/// that shell and is reported to the caller.
pub fn attach(
    btf: &Btf,
    caps: &Capabilities,
    files: bool,
    exec: bool,
    syscalls: bool,
    setattr_idmap: bool,
) -> AttachedFmod {
    let mut attached = AttachedFmod::default();
    if !caps.fmod_ret {
        attached.reason = Some("fmod_ret needs BTF + BPF trampolines".to_owned());
        return attached;
    }
    let bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/oxmoat-ebpf-fmod"));
    let mut object = match aya_obj::Object::parse(bytes) {
        Ok(object) => object,
        Err(err) => {
            attached.reason = Some(format!("parsing the fmod_ret object: {err}"));
            return attached;
        }
    };
    let map_fds = match self_map_fds() {
        Ok(fds) => fds,
        Err(err) => {
            attached.reason = Some(format!("locating the main object's maps: {err}"));
            return attached;
        }
    };
    let maps = std::mem::take(&mut object.maps);
    if let Err(err) = check_maps(&maps, &map_fds) {
        attached.reason = Some(err);
        return attached;
    }
    let text_sections: HashSet<usize> = object
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    if let Err(err) = object.relocate_maps(
        maps.iter().map(|(name, map)| {
            let fd = map_fds.get(&truncate_name(name)).map_or(-1, |live| live.fd);
            (name.as_str(), fd, map)
        }),
        &text_sections,
    ) {
        attached.reason = Some(format!("relocating fmod_ret maps: {err}"));
        return attached;
    }
    if let Err(err) = object.relocate_externs() {
        attached.reason = Some(format!("relocating fmod_ret externs: {err}"));
        return attached;
    }
    if let Err(err) = object.relocate_calls(&text_sections) {
        attached.reason = Some(format!("relocating fmod_ret calls: {err}"));
        return attached;
    }
    object.sanitize_functions(|| true);
    let btf_fd = match object.fixup_and_sanitize_btf(|| Some(|_feature| true)) {
        Ok(Some(btf)) => match load_btf(&btf.to_bytes()) {
            Ok(fd) => Some(fd),
            Err(err) => {
                attached.reason = Some(format!("loading the fmod_ret BTF: {err}"));
                return attached;
            }
        },
        Ok(None) => None,
        Err(err) => {
            attached.reason = Some(format!("sanitizing the fmod_ret BTF: {err}"));
            return attached;
        }
    };
    let wanted = |name: &str| -> bool {
        match name {
            "bprm_check_fmod" => exec,
            "ptrace_access_check_fmod" | "bpf_fmod" | "sb_mount_fmod" => syscalls,
            _ => files,
        }
    };
    for &(program, function) in PROGRAMS {
        if !wanted(program) {
            continue;
        }
        // `security_inode_setattr` gained a leading `struct mnt_idmap *` on
        // some kernels; attach only the variant that matches this kernel.
        if program == "inode_setattr_fmod" && setattr_idmap {
            continue;
        }
        if program == "inode_setattr_fmod_idmap" && !setattr_idmap {
            continue;
        }
        let Some(prog) = object.programs.get(program) else {
            tracing::warn!(program, "fmod_ret program missing from the object");
            continue;
        };
        let key = prog.function_key();
        let Some(function_info) = object.functions.get(&key) else {
            continue;
        };
        let btf_id = match btf.id_by_type_name_kind(function, BtfKind::Func) {
            Ok(id) => id,
            Err(err) => {
                tracing::warn!(function, error = %err, "fmod_ret target not in kernel BTF");
                continue;
            }
        };
        match load_program(
            function_info,
            object.license.to_bytes(),
            btf_id,
            btf_fd.as_ref().map(AsRawFd::as_raw_fd),
        ) {
            Ok(program_fd) => match attach_raw(program_fd.as_raw_fd()) {
                Ok(link) => {
                    tracing::info!(program, function, "fmod_ret attached");
                    attached.programs.push(program_fd);
                    attached.links.push(link);
                    attached.attached.push(program.to_owned());
                }
                Err(err) => {
                    tracing::warn!(program, function, error = %err, "fmod_ret attach failed");
                    attached.reason = Some(format!("attaching {program}: {err}"));
                }
            },
            Err(err) => {
                tracing::warn!(program, function, error = %err, "fmod_ret program rejected");
                attached.reason = Some(format!("loading {program}: {err}"));
            }
        }
    }
    if attached.programs.is_empty() && attached.reason.is_none() {
        attached.reason = Some("no fmod_ret program could be attached".to_owned());
    }
    attached
}

/// Whether a feature currently has an fmod_ret shell attached.
#[must_use]
pub fn active(attached: &AttachedFmod, feature: &str) -> bool {
    count(attached, feature) > 0
}

/// Number of attached fmod_ret shells serving `feature`.
#[must_use]
pub fn count(attached: &AttachedFmod, feature: &str) -> usize {
    attached
        .attached
        .iter()
        .filter(|name| match feature {
            "files" => is_file_shell(name),
            "exec" => name.as_str() == "bprm_check_fmod",
            "syscalls" => {
                name.as_str() == "ptrace_access_check_fmod"
                    || name.as_str() == "bpf_fmod"
                    || name.as_str() == "sb_mount_fmod"
            }
            _ => false,
        })
        .count()
}

fn is_file_shell(name: &str) -> bool {
    !name.starts_with("bprm")
        && !name.starts_with("ptrace")
        && !name.starts_with("bpf")
        && !name.starts_with("sb_mount")
}

fn truncate_name(name: &str) -> String {
    name.chars().take(15).collect()
}

/// Every map the fmod object references must be one of the main object's live maps with the
/// same key/value layout; otherwise refuse to load rather than bind the wrong map.
fn check_maps<'a, M>(maps: M, live: &HashMap<String, LiveMap>) -> Result<(), String>
where
    M: IntoIterator<Item = (&'a String, &'a aya_obj::Map)>,
{
    for (name, map) in maps {
        match live.get(&truncate_name(name)) {
            None => return Err(format!("fmod_ret map {name} not found in the main object")),
            Some(found)
                if found.key_size != map.key_size() || found.value_size != map.value_size() =>
            {
                return Err(format!(
                    "fmod_ret map {name} layout mismatch (key {} vs {}, value {} vs {})",
                    map.key_size(),
                    found.key_size,
                    map.value_size(),
                    found.value_size
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// An open map of this process, as reported by `BPF_OBJ_GET_INFO_BY_FD`.
#[derive(Debug, Clone, Copy)]
struct LiveMap {
    fd: RawFd,
    key_size: u32,
    value_size: u32,
}

/// Map names (as the kernel stores them, truncated to 15 bytes) → open map.
#[allow(clippy::unnecessary_cast)] // `c_char` is `u8` on aarch64 and `i8` on x86_64
fn self_map_fds() -> io::Result<HashMap<String, LiveMap>> {
    let mut result = HashMap::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(fd) = name.parse::<RawFd>() else {
            continue;
        };
        // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
        let mut info = unsafe { std::mem::zeroed::<bpf_map_info>() };
        // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
        let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
        attr.info.bpf_fd = fd as u32;
        attr.info.info_len = size_of::<bpf_map_info>() as u32;
        attr.info.info = (&mut info as *mut bpf_map_info).cast::<u64>() as u64;
        if bpf_call(bpf_cmd::BPF_OBJ_GET_INFO_BY_FD, &mut attr).is_ok() {
            let name: String = info
                .name
                .iter()
                .take_while(|byte| **byte != 0)
                .map(|byte| *byte as u8 as char)
                .collect();
            if !name.is_empty() {
                result.insert(
                    name,
                    LiveMap {
                        fd,
                        key_size: info.key_size,
                        value_size: info.value_size,
                    },
                );
            }
        }
    }
    Ok(result)
}

fn load_btf(bytes: &[u8]) -> io::Result<OwnedFd> {
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
    attr.__bindgen_anon_7.btf = bytes.as_ptr().cast::<u8>() as u64;
    attr.__bindgen_anon_7.btf_size = bytes.len() as u32;
    let fd = bpf_call(bpf_cmd::BPF_BTF_LOAD, &mut attr)?;
    // SAFETY: `fd` is a fresh descriptor returned by the kernel.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn load_program(
    function: &aya_obj::Function,
    license: &[u8],
    btf_id: u32,
    prog_btf_fd: Option<RawFd>,
) -> io::Result<OwnedFd> {
    let license =
        CString::new(license).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let func_info = function.func_info.func_info_bytes();
    let line_info = function.line_info.line_info_bytes();
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
    {
        attr.__bindgen_anon_3.prog_type = BPF_PROG_TYPE_TRACING as u32;
        attr.__bindgen_anon_3.insn_cnt = function.instructions.len() as u32;
        attr.__bindgen_anon_3.insns = function.instructions.as_ptr().cast::<u8>() as u64;
        attr.__bindgen_anon_3.license = license.as_ptr() as u64;
        attr.__bindgen_anon_3.expected_attach_type = BPF_MODIFY_RETURN as u32;
        attr.__bindgen_anon_3.attach_btf_id = btf_id;
        if let Some(fd) = prog_btf_fd {
            attr.__bindgen_anon_3.prog_btf_fd = fd as u32;
            if !func_info.is_empty() {
                attr.__bindgen_anon_3.func_info_rec_size = size_of::<bpf_func_info>() as u32;
                attr.__bindgen_anon_3.func_info = func_info.as_ptr() as u64;
                attr.__bindgen_anon_3.func_info_cnt = function.func_info.len() as u32;
            }
            if !line_info.is_empty() {
                attr.__bindgen_anon_3.line_info_rec_size = size_of::<bpf_line_info>() as u32;
                attr.__bindgen_anon_3.line_info = line_info.as_ptr() as u64;
                attr.__bindgen_anon_3.line_info_cnt = function.line_info.len() as u32;
            }
        }
        let name = truncate_name(&function.name);
        for (index, byte) in name.bytes().enumerate().take(15) {
            // SAFETY: `prog_name` is a 16-byte array inside the union member.
            unsafe {
                attr.__bindgen_anon_3.prog_name[index] = byte as core::ffi::c_char;
            }
        }
    }
    let fd = bpf_call(bpf_cmd::BPF_PROG_LOAD, &mut attr)?;
    // SAFETY: `fd` is a fresh descriptor returned by the kernel.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn attach_raw(prog_fd: RawFd) -> io::Result<OwnedFd> {
    let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
    attr.raw_tracepoint.name = 0;
    attr.raw_tracepoint.prog_fd = prog_fd as u32;
    let fd = bpf_call(bpf_cmd::BPF_RAW_TRACEPOINT_OPEN, &mut attr)?;
    // SAFETY: `fd` is a fresh link descriptor returned by the kernel.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bpf_call(cmd: bpf_cmd, attr: &mut bpf_attr) -> io::Result<i32> {
    // SAFETY: `attr` is a valid `bpf_attr` for the duration of the syscall.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as u32,
            attr as *mut bpf_attr,
            size_of::<bpf_attr>(),
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(i32::try_from(ret).unwrap_or(i32::MAX))
    }
}

/// One fmod_ret program's verifier result for `doctor --load-all`.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub name: String,
    pub status: &'static str,
    pub processed_insns: Option<u32>,
    pub reason: Option<String>,
}

/// Load every fmod_ret program without attaching it (DESIGN §19).
#[must_use]
pub fn verify(btf: &Btf, caps: &Capabilities) -> Vec<VerifyReport> {
    let mut reports = Vec::new();
    let bytes = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/oxmoat-ebpf-fmod"));
    let mut object = match aya_obj::Object::parse(bytes) {
        Ok(object) => object,
        Err(err) => {
            reports.push(VerifyReport {
                name: "fmod_ret object".to_owned(),
                status: "failed",
                processed_insns: None,
                reason: Some(err.to_string()),
            });
            return reports;
        }
    };
    if !caps.fmod_ret {
        reports.push(VerifyReport {
            name: "fmod_ret object".to_owned(),
            status: "skipped",
            processed_insns: None,
            reason: Some("probe predicts fmod_ret unavailable".to_owned()),
        });
        return reports;
    }
    let Ok(map_fds) = self_map_fds() else {
        reports.push(VerifyReport {
            name: "fmod_ret object".to_owned(),
            status: "failed",
            processed_insns: None,
            reason: Some("cannot locate the main object's maps".to_owned()),
        });
        return reports;
    };
    let maps = std::mem::take(&mut object.maps);
    if let Err(err) = check_maps(&maps, &map_fds) {
        reports.push(VerifyReport {
            name: "fmod_ret object".to_owned(),
            status: "failed",
            processed_insns: None,
            reason: Some(err),
        });
        return reports;
    }
    let text_sections: HashSet<usize> = object
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    if let Err(err) = object.relocate_maps(
        maps.iter().map(|(name, map)| {
            let fd = map_fds.get(&truncate_name(name)).map_or(-1, |live| live.fd);
            (name.as_str(), fd, map)
        }),
        &text_sections,
    ) {
        reports.push(VerifyReport {
            name: "fmod_ret object".to_owned(),
            status: "failed",
            processed_insns: None,
            reason: Some(format!("relocating maps: {err}")),
        });
        return reports;
    }
    let relocated = object
        .relocate_externs()
        .map_err(|err| format!("relocating externs: {err}"))
        .and_then(|()| {
            object
                .relocate_calls(&text_sections)
                .map_err(|err| format!("relocating calls: {err}"))
        });
    if let Err(reason) = relocated {
        reports.push(VerifyReport {
            name: "fmod_ret object".to_owned(),
            status: "failed",
            processed_insns: None,
            reason: Some(reason),
        });
        return reports;
    }
    object.sanitize_functions(|| true);
    let btf_fd = match object.fixup_and_sanitize_btf(|| Some(|_feature| true)) {
        Ok(Some(btf)) => load_btf(&btf.to_bytes()).ok(),
        Ok(None) => None,
        Err(err) => {
            reports.push(VerifyReport {
                name: "fmod_ret object".to_owned(),
                status: "failed",
                processed_insns: None,
                reason: Some(format!("sanitizing BTF: {err}")),
            });
            return reports;
        }
    };
    for &(program, function) in PROGRAMS {
        let Some(prog) = object.programs.get(program) else {
            continue;
        };
        let key = prog.function_key();
        let Some(function_info) = object.functions.get(&key) else {
            continue;
        };
        let btf_id = match btf.id_by_type_name_kind(function, BtfKind::Func) {
            Ok(id) => id,
            Err(err) => {
                reports.push(VerifyReport {
                    name: program.to_owned(),
                    status: "skipped",
                    processed_insns: None,
                    reason: Some(err.to_string()),
                });
                continue;
            }
        };
        match load_program(
            function_info,
            object.license.to_bytes(),
            btf_id,
            btf_fd.as_ref().map(AsRawFd::as_raw_fd),
        ) {
            Ok(fd) => {
                let processed = program_info(fd.as_raw_fd()).map(|info| info.verified_insns);
                reports.push(VerifyReport {
                    name: program.to_owned(),
                    status: "loaded",
                    processed_insns: processed,
                    reason: None,
                });
            }
            Err(err) => reports.push(VerifyReport {
                name: program.to_owned(),
                status: "failed",
                processed_insns: None,
                reason: Some(err.to_string()),
            }),
        }
    }
    reports
}

fn program_info(fd: RawFd) -> Option<aya_obj::generated::bpf_prog_info> {
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut info = unsafe { std::mem::zeroed::<aya_obj::generated::bpf_prog_info>() };
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
    attr.info.bpf_fd = fd as u32;
    attr.info.info_len = size_of::<aya_obj::generated::bpf_prog_info>() as u32;
    attr.info.info = (&mut info as *mut aya_obj::generated::bpf_prog_info).cast::<u64>() as u64;
    bpf_call(bpf_cmd::BPF_OBJ_GET_INFO_BY_FD, &mut attr).ok()?;
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attached(names: &[&str]) -> AttachedFmod {
        AttachedFmod {
            attached: names.iter().map(|name| (*name).to_owned()).collect(),
            ..AttachedFmod::default()
        }
    }

    #[test]
    fn classifies_attached_shells() {
        let files = attached(&["file_open_fmod", "inode_unlink_fmod"]);
        assert!(active(&files, "files"));
        assert!(!active(&files, "exec"));
        assert!(!active(&files, "syscalls"));

        let all = attached(&[
            "file_open_fmod",
            "bprm_check_fmod",
            "bpf_fmod",
            "sb_mount_fmod",
        ]);
        assert!(active(&all, "files"));
        assert!(active(&all, "exec"));
        assert!(active(&all, "syscalls"));
        assert!(!active(&all, "unknown"));
    }

    #[test]
    fn map_names_are_truncated_like_the_kernel() {
        assert_eq!(truncate_name("CONTAINER_PATH_RULES"), "CONTAINER_PATH_");
        assert_eq!(truncate_name("CONFIG"), "CONFIG");
    }
}
