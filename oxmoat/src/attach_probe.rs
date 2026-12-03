//! Real try-load+try-attach probes for the trampoline rungs (DESIGN §14.1).
//!
//! Version tables only predict. On arm64 6.1 (Debian 12) and 6.3 an LSM
//! program *loads* but `bpf_raw_tracepoint_open` returns ENOTSUPP, so the
//! agent used to run "healthy but blind". Each rung is therefore proven here
//! with a trivial one-instruction program: load, attach, detach immediately.
//!
//! The probe programs return 0 (allow). Attaching an LSM/fentry program is
//! side-effect free; the `fmod_ret` probe briefly overrides a security hook's
//! return to 0, which is fail-open for the few microseconds it is attached.
//! It is the only way to prove `BPF_MODIFY_RETURN` trampolines work, and the
//! alternative (discovering it at first enforcement) is worse.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use aya::Btf;
use aya_obj::btf::BtfKind;
use aya_obj::generated::{
    bpf_attach_type::{BPF_LSM_MAC, BPF_MODIFY_RETURN, BPF_TRACE_FENTRY},
    bpf_attr, bpf_cmd, bpf_insn,
    bpf_prog_type::{BPF_PROG_TYPE_LSM, BPF_PROG_TYPE_TRACING},
};
use oxmoat_core::caps::AttachAttempt;

/// The proven outcome for every trampoline rung.
#[derive(Debug, Clone)]
pub struct Trampolines {
    pub lsm: AttachAttempt,
    pub fentry: AttachAttempt,
    pub fmod: AttachAttempt,
}

/// LSM hook candidates, in order (first one present in BTF wins).
const LSM_HOOKS: &[&str] = &["bpf_lsm_file_open", "bpf_lsm_bprm_check_security"];
/// Kernel functions used for fentry/fmod_ret.
const FUNCTIONS: &[&str] = &["security_file_open", "security_bprm_check"];

#[derive(Debug, Clone, Copy)]
enum Rung {
    Lsm,
    Fentry,
    Fmod,
}

/// Probe every rung. Never fails: an unavailable rung carries its reason.
#[must_use]
pub fn probe(btf: &Btf) -> Trampolines {
    Trampolines {
        lsm: probe_rung(btf, Rung::Lsm),
        fentry: probe_rung(btf, Rung::Fentry),
        fmod: probe_rung(btf, Rung::Fmod),
    }
}

fn probe_rung(btf: &Btf, rung: Rung) -> AttachAttempt {
    let (name, expected) = match rung {
        Rung::Lsm => {
            let Some(id) = LSM_HOOKS.iter().find_map(|name| btf_id(btf, name)) else {
                return AttachAttempt::failed("no bpf_lsm_* hook in kernel BTF");
            };
            (id, BPF_LSM_MAC as u32)
        }
        Rung::Fentry => {
            let Some(id) = FUNCTIONS.iter().find_map(|name| btf_id(btf, name)) else {
                return AttachAttempt::failed("no security_* function in kernel BTF");
            };
            (id, BPF_TRACE_FENTRY as u32)
        }
        Rung::Fmod => {
            let Some(id) = FUNCTIONS.iter().find_map(|name| btf_id(btf, name)) else {
                return AttachAttempt::failed("no security_* function in kernel BTF");
            };
            (id, BPF_MODIFY_RETURN as u32)
        }
    };
    let program_type = match rung {
        Rung::Lsm => BPF_PROG_TYPE_LSM as u32,
        Rung::Fentry | Rung::Fmod => BPF_PROG_TYPE_TRACING as u32,
    };
    let label = match rung {
        Rung::Lsm => "lsm",
        Rung::Fentry => "fentry",
        Rung::Fmod => "fmod_ret",
    };
    let program = match load_trivial(program_type, expected, name, label) {
        Ok(fd) => fd,
        Err(err) => return AttachAttempt::failed(format!("load failed: {err}")),
    };
    match attach_raw(program.as_raw_fd()) {
        Ok(link) => {
            // Detach before returning: dropping the link closes the raw
            // tracepoint and the program fd unloads the program.
            drop(link);
            drop(program);
            AttachAttempt::ok("load+attach+detach ok")
        }
        Err(err) => AttachAttempt::failed(format!("attach failed: {err}")),
    }
}

fn btf_id(btf: &Btf, name: &str) -> Option<u32> {
    btf.id_by_type_name_kind(name, BtfKind::Func).ok()
}

/// `BPF_ALU64 | BPF_MOV | BPF_K` (mov64 imm).
const MOV64_IMM: u8 = 0xb7;
/// `BPF_JMP | BPF_EXIT`.
const EXIT: u8 = 0x95;

/// Build `r0 = 0; exit` with `dst`/`src`/`off` zeroed.
fn trivial_instructions() -> [bpf_insn; 2] {
    // SAFETY: `bpf_insn` is a plain C struct of integers.
    let mut instructions = [unsafe { std::mem::zeroed::<bpf_insn>() }; 2];
    instructions[0].code = MOV64_IMM;
    instructions[0].imm = 0;
    instructions[1].code = EXIT;
    instructions
}

fn load_trivial(
    program_type: u32,
    expected_attach_type: u32,
    attach_btf_id: u32,
    name: &str,
) -> io::Result<OwnedFd> {
    let mut instructions = trivial_instructions();
    // `LICENSE` is a static NUL-terminated string valid for the syscall.
    static LICENSE: &[u8] = b"GPL\0";
    // SAFETY: a plain C struct/union of integers; all-zero bytes are a valid value and give the zeroed padding the kernel ABI requires.
    let mut attr = unsafe { std::mem::zeroed::<bpf_attr>() };
    {
        // SAFETY: the union is zero-initialized and the program-load member is
        // the one `BPF_PROG_LOAD` reads.
        let load = unsafe { &mut attr.__bindgen_anon_3 };
        load.prog_type = program_type;
        load.insn_cnt = u32::try_from(instructions.len()).unwrap_or(0);
        load.insns = instructions.as_mut_ptr().cast::<u8>() as u64;
        load.license = LICENSE.as_ptr() as u64;
        load.expected_attach_type = expected_attach_type;
        load.attach_btf_id = attach_btf_id;
        for (index, byte) in name.bytes().enumerate().take(15) {
            load.prog_name[index] = byte as core::ffi::c_char;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trivial_program_is_mov_r0_zero_then_exit() {
        let instructions = trivial_instructions();
        assert_eq!(instructions.len(), 2);
        assert_eq!(instructions[0].code, 0xb7);
        assert_eq!(instructions[0].dst_reg(), 0);
        assert_eq!(instructions[0].imm, 0);
        assert_eq!(instructions[1].code, 0x95);
    }
}
