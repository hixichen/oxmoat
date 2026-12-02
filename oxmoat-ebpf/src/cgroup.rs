//! Cgroup enforcement programs (DESIGN §24.3): per-container egress and device
//! access, usable without BPF LSM. Every program fails open: a missing map
//! entry, an unresolved read, or a disabled safety rail allows the operation.
//!
//! Events are sampled (one record per 64 decisions per CPU); the exact counts
//! are in `STATS[stats::CGROUP_EGRESS|CGROUP_DEVICE|CGROUP_DENIED]`.

use aya_ebpf::macros::{cgroup_device, cgroup_sock_addr};
use aya_ebpf::programs::{DeviceContext, SockAddrContext};
use aya_ebpf::EbpfContext;

use oxmoat_common::{
    consts, device_kind, egress_proto, event_source, header_flags, rule_action, stats, Action,
    Config, DeviceEvent, DeviceRule, EgressEvent, EgressRule, EventKind,
};

use crate::helpers;

const SAMPLE_MASK: u64 = 63;

/// `bpf_cgroup_dev_ctx.access_type` bits.
const DEV_ACC_MKNOD: u32 = 1;
const DEV_ACC_READ: u32 = 2;
const DEV_ACC_WRITE: u32 = 4;
const DEV_TYPE_BLOCK: u32 = 1 << 16;
const DEV_TYPE_CHAR: u32 = 1 << 17;

#[inline(always)]
fn ip6_bytes(words: &[u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut index = 0;
    while index < 4 {
        let bytes = words[index].to_ne_bytes();
        out[index * 4] = bytes[0];
        out[index * 4 + 1] = bytes[1];
        out[index * 4 + 2] = bytes[2];
        out[index * 4 + 3] = bytes[3];
        index += 1;
    }
    out
}

#[inline(always)]
fn prefix_matches(addr: &[u8; 16], rule: &EgressRule) -> bool {
    let prefix = rule.prefix as usize;
    if prefix > 128 {
        return false;
    }
    let full = prefix / 8;
    let bits = prefix % 8;
    let mut index = 0;
    while index < 16 {
        if index < full && addr[index] != rule.addr[index] {
            return false;
        }
        index += 1;
    }
    if bits == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - bits);
    // A dynamic index into the map value (`addr[full]`) is rejected by the
    // cgroup/sock_addr verifier; compare each possible byte explicitly.
    if full == 0 {
        return (addr[0] & mask) == (rule.addr[0] & mask);
    }
    if full == 1 {
        return (addr[1] & mask) == (rule.addr[1] & mask);
    }
    if full == 2 {
        return (addr[2] & mask) == (rule.addr[2] & mask);
    }
    if full == 3 {
        return (addr[3] & mask) == (rule.addr[3] & mask);
    }
    if full == 4 {
        return (addr[4] & mask) == (rule.addr[4] & mask);
    }
    if full == 5 {
        return (addr[5] & mask) == (rule.addr[5] & mask);
    }
    if full == 6 {
        return (addr[6] & mask) == (rule.addr[6] & mask);
    }
    if full == 7 {
        return (addr[7] & mask) == (rule.addr[7] & mask);
    }
    if full == 8 {
        return (addr[8] & mask) == (rule.addr[8] & mask);
    }
    if full == 9 {
        return (addr[9] & mask) == (rule.addr[9] & mask);
    }
    if full == 10 {
        return (addr[10] & mask) == (rule.addr[10] & mask);
    }
    if full == 11 {
        return (addr[11] & mask) == (rule.addr[11] & mask);
    }
    if full == 12 {
        return (addr[12] & mask) == (rule.addr[12] & mask);
    }
    if full == 13 {
        return (addr[13] & mask) == (rule.addr[13] & mask);
    }
    if full == 14 {
        return (addr[14] & mask) == (rule.addr[14] & mask);
    }
    (addr[15] & mask) == (rule.addr[15] & mask)
}

#[inline(always)]
fn log_decision(
    config: &Config,
    family: u8,
    addr: &[u8; 16],
    port: u16,
    rule_index: u16,
    configured: u8,
    blocked: bool,
    ctx: *mut core::ffi::c_void,
) {
    let count = helpers::bump_count(stats::CGROUP_EGRESS);
    // Emit the first four decisions on each CPU, then 1 in 64. The first
    // decision can be missed if a probe invocation precedes the workload's
    // actual connect; the small head window keeps the event deterministic.
    if count > 64 && count & SAMPLE_MASK != 1 {
        return;
    }
    let Some(mut entry) = helpers::reserve::<EgressEvent>() else {
        helpers::dropped();
        return;
    };
    // SAFETY: every field is written before the entry is submitted.
    let event = unsafe { entry.assume_init_mut() };
    helpers::write_header(&mut event.hdr, EventKind::Egress, event_source::CGROUP);
    if blocked {
        event.hdr.flags |= header_flags::ENFORCED_RULE;
    }
    event.hdr.action = Action::Observed as u8 + blocked as u8;
    event.family = family;
    event.proto = if family == 0 { 0 } else { configured };
    event.action = u8::from(blocked);
    event._pad = 0;
    event.port = port;
    event.rule = rule_index;
    event.addr = *addr;
    event._pad2 = [0; 4];
    let _ = config;
    helpers::commit_with_context(entry, ctx);
}

#[inline(always)]
fn egress_verdict(
    ctx: *mut core::ffi::c_void,
    family: u8,
    proto: u8,
    addr: [u8; 16],
    port: u16,
) -> i32 {
    let Some(config) = helpers::config_ref() else {
        return 1;
    };
    let mut index = 0u32;
    let mut deny = false;
    let mut matched = u16::MAX;
    let mut action = 0u8;
    while index < consts::EGRESS_RULES_MAX {
        if let Some(rule) = crate::EGRESS_RULES.get_ptr(index) {
            let rule = unsafe { &*rule };
            let family_ok = rule.family == family;
            let proto_ok = rule.proto == egress_proto::ANY || rule.proto == proto;
            let port_ok = rule.port_min == 0 || (port >= rule.port_min && port <= rule.port_max);
            if family_ok && proto_ok && port_ok && prefix_matches(&addr, rule) && rule.action != 0 {
                deny = true;
                matched = index as u16;
                action = rule.action;
                break;
            }
        }
        index += 1;
    }
    let blocked = deny && action >= rule_action::BLOCK as u8 && helpers::enforcement_active(config);
    if blocked {
        helpers::bump(stats::CGROUP_DENIED);
    }
    log_decision(config, family, &addr, port, matched, proto, blocked, ctx);
    if blocked {
        return 0;
    }
    return 1;
}

#[cgroup_sock_addr(connect4)]
pub fn egress_connect4(ctx: SockAddrContext) -> i32 {
    // Direct context reads: `bpf_probe_read_kernel` on a `PTR_TO_CTX` gave
    // stale/garbage fields on 6.8 (the verifier allows the load instead).
    let sock = unsafe { &*ctx.sock_addr };
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&sock.user_ip4.to_ne_bytes());
    egress_verdict(
        ctx.as_ptr(),
        4,
        egress_proto::TCP,
        addr,
        u16::from_be(sock.user_port as u16),
    )
}

#[cgroup_sock_addr(connect6)]
pub fn egress_connect6(ctx: SockAddrContext) -> i32 {
    let sock = unsafe { &*ctx.sock_addr };
    egress_verdict(
        ctx.as_ptr(),
        6,
        egress_proto::TCP,
        ip6_bytes(&sock.user_ip6),
        u16::from_be(sock.user_port as u16),
    )
}

#[cgroup_sock_addr(sendmsg4)]
pub fn egress_sendmsg4(ctx: SockAddrContext) -> i32 {
    let sock = unsafe { &*ctx.sock_addr };
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&sock.user_ip4.to_ne_bytes());
    egress_verdict(
        ctx.as_ptr(),
        4,
        egress_proto::UDP,
        addr,
        u16::from_be(sock.user_port as u16),
    )
}

#[cgroup_sock_addr(sendmsg6)]
pub fn egress_sendmsg6(ctx: SockAddrContext) -> i32 {
    let sock = unsafe { &*ctx.sock_addr };
    egress_verdict(
        ctx.as_ptr(),
        6,
        egress_proto::UDP,
        ip6_bytes(&sock.user_ip6),
        u16::from_be(sock.user_port as u16),
    )
}

#[inline(always)]
fn device_matches(rule: &DeviceRule, access: u32, major: u32, minor: u32) -> bool {
    let kind_ok = match rule.kind {
        device_kind::CHAR => access & DEV_TYPE_CHAR != 0,
        device_kind::BLOCK => access & DEV_TYPE_BLOCK != 0,
        _ => true,
    };
    let major_ok = rule.major == u32::MAX || rule.major == major;
    let minor_ok = rule.minor == u32::MAX || rule.minor == minor;
    let acc = access & (DEV_ACC_MKNOD | DEV_ACC_READ | DEV_ACC_WRITE);
    let access_ok = rule.access == 0 || rule.access & acc != 0;
    kind_ok && major_ok && minor_ok && access_ok
}

#[cgroup_device]
pub fn device_filter(ctx: DeviceContext) -> i32 {
    let Some(config) = helpers::config_ref() else {
        return 1;
    };
    let device = unsafe { &*ctx.device };
    let access = device.access_type;
    let major = device.major;
    let minor = device.minor;
    let mut index = 0u32;
    let mut deny = false;
    let mut matched = u16::MAX;
    while index < consts::DEVICE_RULES_MAX {
        if let Some(rule) = crate::DEVICE_RULES.get_ptr(index) {
            // SAFETY: array map value owned by the kernel and initialized.
            let rule = unsafe { &*rule };
            if rule.action != 0 && device_matches(rule, access, major, minor) {
                deny = true;
                matched = index as u16;
                break;
            }
        }
        index += 1;
    }
    // `cgroup/dev` on 5.15 allows neither task helpers nor `bpf_probe_read`,
    // so the pid rails cannot be evaluated here. The rule is scoped to one
    // explicit workload cgroup; mode + break-glass remain the global rails.
    let blocked =
        deny && config.mode == oxmoat_common::Mode::Enforce as u8 && config.break_glass == 0;
    if blocked {
        helpers::bump(stats::CGROUP_DENIED);
    }
    let count = helpers::bump_count(stats::CGROUP_DEVICE);
    if count <= 64 || count & SAMPLE_MASK == 1 {
        // `bpf_ringbuf_output` copies from the stack; `reserve` is rejected at
        // run time by some cgroup/dev kernels even though it verifies.
        let event = DeviceEvent {
            hdr: oxmoat_common::EventHeader {
                kind: EventKind::Device as u16,
                action: Action::Observed as u8 + blocked as u8,
                source: event_source::CGROUP,
                flags: u32::from(blocked) * header_flags::ENFORCED_RULE,
                ts_ns: 0,
                pid: 0,
                tid: 0,
                ppid: 0,
                uid: 0,
                gid: 0,
                _pad1: 0,
                cgroup_id: 0,
                mnt_ns: 0,
                pid_ns: 0,
                comm: [0; 16],
            },
            access,
            major,
            minor,
            action: u8::from(blocked),
            rule: if matched == u16::MAX {
                0
            } else {
                matched.saturating_add(1) as u8
            },
            _pad: 0,
        };
        let result = unsafe {
            aya_ebpf::helpers::bpf_ringbuf_output(
                core::ptr::addr_of!(crate::EVENTS) as *mut core::ffi::c_void,
                core::ptr::addr_of!(event) as *mut core::ffi::c_void,
                core::mem::size_of::<DeviceEvent>() as u64,
                0,
            )
        };
        if result == 0 {
            helpers::bump(stats::EVENTS);
        } else {
            helpers::dropped();
        }
    }
    // `BPF_CGROUP_DEVICE`: 1 allows, 0 denies.
    if blocked {
        return 0;
    }
    return 1;
}
