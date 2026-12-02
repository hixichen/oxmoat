//! `oxmoat selftest bpf`: drive the CO-RE syscall decision body through
//! `BPF_PROG_TEST_RUN` and assert its decisions (DESIGN §19, M13 part 3).
//!
//! The tested program is `sys_enter_selftest`, which shares `oxs_enter_classified`
//! with the attached `sys_enter_raw`/`sys_enter_tp` programs. Only the
//! extraction of the six arguments differs: a live raw tracepoint has a kernel
//! `pt_regs` pointer (and the kernel rejects a program that reads context slots
//! the tracepoint does not pass), so the selftest entry reads them inline.
//!
//! The harness loads the same merged Rust+C object the agent uses, fills
//! `CONFIG`, `SYSCALL_FILTER`, `ENFORCE`, `POLICY_MASK` and the argument-match
//! maps, and runs the program with crafted raw-tracepoint contexts. Records
//! are read from the `EVENTS` ring buffer and counters from `STATS`.
//!
//! Kernel-side kills (`bpf_send_signal(SIGKILL)`) are run in forked children:
//! the parent asserts the child died with SIGKILL, never the test process.
//! Compat detection is exercised for real: the child (or the test process for
//! the audit case) issues `BPF_PROG_TEST_RUN` through `int $0x80`, so
//! `thread_info.status & TS_COMPAT` is set exactly as on a 32-bit entry.
//! AArch64 has no equivalent instruction; the compat cases report SKIP there.
//!
//! `BPF_PROG_TEST_RUN` for raw tracepoints has no kernel `pt_regs`, and a
//! live `sys_enter` raw tracepoint has only two context slots. The selftest
//! entry therefore takes the six arguments inline in slots 2..7.

use anyhow::{anyhow, bail, Context, Result};
use aya::maps::Map;
use aya::maps::{Array, HashMap, MapData, PerCpuArray, PerCpuValues, RingBuf};
use aya::programs::RawTracePoint;
use aya::{Ebpf, EbpfLoader, VerifierLogLevel};
use oxmoat_common::consts;
use oxmoat_common::{arg_match_op, stats, Action, ArgMatch, Config, Mode, Scope, TokenBucket};
use oxmoat_core::decode::{decode, Decoded};
use oxmoat_core::syscalls::Arch;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd};

/// The statically linked Rust + CO-RE C object (DESIGN §25.3).
const OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/oxmoat-ebpf-merged"));

/// Syscall numbers used only by this harness. They are inside the 512-entry
/// filter/enforce arrays and are never installed by a real policy.
const NR_OBSERVE: u32 = 200;
const NR_KILL: u32 = 201;
const NR_ARG: u32 = 202;
const NR_IGNORE: u32 = 203;

/// `BPF_PROG_TEST_RUN` (include/uapi/linux/bpf.h).
const BPF_PROG_TEST_RUN: u32 = 10;
/// `union bpf_attr` as used by `BPF_PROG_TEST_RUN` for a raw tracepoint.
#[repr(C)]
#[derive(Default)]
struct TestRunAttr {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    /// Kernel-side `offsetofend(union bpf_attr, test.batch_size)` is 76; the
    /// struct's 8-byte alignment would otherwise leave bytes 76..80
    /// uninitialized, and the kernel's tail-zero check reads them.
    _pad: u32,
}

struct Harness {
    /// Keeps the loaded object (and the program fd) alive.
    _ebpf: Ebpf,
    prog_fd: i32,
    config: Array<MapData, Config>,
    filter: Array<MapData, u8>,
    enforce: Array<MapData, u64>,
    policy_mask: Array<MapData, u64>,
    arg_match: Array<MapData, ArgMatch>,
    rate: HashMap<MapData, u32, TokenBucket>,
    stats: PerCpuArray<MapData, u64>,
    compat: Array<MapData, u64>,
    events: RingBuf<MapData>,
    ncpus: usize,
}

impl Harness {
    fn load() -> Result<Self> {
        let mut loader = EbpfLoader::new();
        loader.verifier_log_level(VerifierLogLevel::STATS);
        let mut ebpf = loader
            .load(OBJECT)
            .context("loading the merged eBPF object")?;

        let config = take(&mut ebpf, consts::MAP_CONFIG)?.try_into()?;
        let filter = take(&mut ebpf, consts::MAP_SYSCALL_FILTER)?.try_into()?;
        let enforce = take(&mut ebpf, consts::MAP_ENFORCE)?.try_into()?;
        let policy_mask = take(&mut ebpf, consts::MAP_POLICY_MASK)?.try_into()?;
        let arg_match = take(&mut ebpf, consts::MAP_SYSCALL_ARG_MATCH)?.try_into()?;
        let rate = take(&mut ebpf, consts::MAP_RATE)?.try_into()?;
        let stats = take(&mut ebpf, consts::MAP_STATS)?.try_into()?;
        let compat = take(&mut ebpf, consts::MAP_COMPAT_ENFORCE)?.try_into()?;
        let events = RingBuf::try_from(take(&mut ebpf, consts::MAP_EVENTS)?)?;

        let prog_fd = {
            let program: &mut RawTracePoint = ebpf
                .program_mut("sys_enter_selftest")
                .ok_or_else(|| anyhow!("sys_enter_selftest is missing from the object"))?
                .try_into()
                .context("sys_enter_selftest is not a raw tracepoint program")?;
            program.load().context("loading sys_enter_selftest")?;
            program.fd().context("program fd")?.as_fd().as_raw_fd()
        };
        let ncpus = aya::util::online_cpus()
            .map_err(|(_, err)| err)?
            .len()
            .max(1);
        Ok(Self {
            _ebpf: ebpf,
            prog_fd,
            config,
            filter,
            enforce,
            policy_mask,
            arg_match,
            rate,
            stats,
            compat,
            events,
            ncpus,
        })
    }

    fn base_config(&self) -> Result<Config> {
        Ok(Config {
            host_mnt_ns: ns_inode("/proc/self/ns/mnt")?,
            host_pid_ns: ns_inode("/proc/self/ns/pid")?,
            mode: Mode::Audit as u8,
            scope: Scope::All as u8,
            arch: match Arch::host() {
                Arch::X86_64 => oxmoat_common::arch_kind::X86_64,
                Arch::Aarch64 => oxmoat_common::arch_kind::AARCH64,
            },
            compat_flag: Arch::host().compat_bit(),
            ..Config::default()
        })
    }

    fn configure(&mut self, cfg: Config) -> Result<()> {
        self.config.set(0, &cfg, 0)?;
        Ok(())
    }

    fn reset(&mut self) -> Result<()> {
        for index in 0..consts::SYSCALL_FILTER_LEN {
            self.filter.set(index, &0, 0)?;
            self.enforce.set(index, &0, 0)?;
            self.arg_match.set(index, &ArgMatch::default(), 0)?;
        }
        self.policy_mask.set(0, &0, 0)?;
        self.compat.set(0, &0, 0)?;
        let _ = self.rate.remove(&std::process::id());
        for key in 0..consts::STATS_LEN {
            let zeros = PerCpuValues::try_from(vec![0u64; self.ncpus])?;
            self.stats.set(key, zeros, 0)?;
        }
        while self.events.next().is_some() {}
        Ok(())
    }

    fn set_filter(&mut self, nr: u32, level: u8) -> Result<()> {
        self.filter.set(nr, &level, 0)?;
        Ok(())
    }

    fn set_rule(&mut self, nr: u32, action: u32, scope: u8, bits: u64) -> Result<()> {
        let packed = oxmoat_common::pack_enforcement(action, scope, bits);
        self.enforce.set(nr, &packed, 0)?;
        Ok(())
    }

    fn set_arg_match(&mut self, nr: u32, op: u8, index: u8, value: u64) -> Result<()> {
        self.arg_match.set(
            nr,
            &ArgMatch {
                enabled: 1,
                op,
                index,
                _pad: 0,
                value,
            },
            0,
        )?;
        Ok(())
    }

    fn set_compat_rule(&mut self, action: u32, scope: u8, bits: u64) -> Result<()> {
        let packed = oxmoat_common::pack_enforcement(action, scope, bits);
        self.compat.set(0, &packed, 0)?;
        Ok(())
    }

    fn counter(&self, key: u32) -> u64 {
        self.stats
            .get(&key, 0)
            .map(|values| values.iter().copied().sum())
            .unwrap_or(0)
    }

    fn records(&mut self) -> Vec<Decoded> {
        let mut out = Vec::new();
        while let Some(item) = self.events.next() {
            match decode(&item) {
                Ok(decoded) => out.push(decoded),
                Err(err) => panic!("ring-buffer record does not decode: {err}"),
            }
        }
        out
    }

    /// One 64-bit `BPF_PROG_TEST_RUN` of `sys_enter_selftest`; `args` are the
    /// six syscall arguments (passed inline, see the module comment).
    fn run(&self, nr: u32, args: [u64; 6]) -> Result<()> {
        let mut ctx = [0u64; 12];
        ctx[1] = u64::from(nr);
        ctx[2..8].copy_from_slice(&args);
        run_bpf_test_run(self.prog_fd, &mut ctx)
    }

    /// One compat `BPF_PROG_TEST_RUN`: same program, but the syscall that
    /// executes it is entered through `int $0x80` (x86_64 only).
    fn run_compat(&self, nr: u32, args: [u64; 6]) -> Result<()> {
        let mut ctx = [0u64; 12];
        ctx[1] = u64::from(nr);
        ctx[2..8].copy_from_slice(&args);
        run_bpf_test_run_compat(self.prog_fd, &mut ctx)
    }

    fn set_rate(&mut self, key: u32, bucket: TokenBucket) -> Result<()> {
        self.rate.insert(&key, &bucket, 0)?;
        Ok(())
    }
}

fn take(ebpf: &mut Ebpf, name: &str) -> Result<Map> {
    ebpf.take_map(name)
        .ok_or_else(|| anyhow!("map {name} is missing from the object"))
}

fn ns_inode(path: &str) -> Result<u32> {
    use std::os::unix::fs::MetadataExt;

    let inode = std::fs::metadata(path)
        .with_context(|| format!("stat {path}"))?
        .ino();
    u32::try_from(inode).map_err(|_| anyhow!("{path} inode does not fit in u32"))
}

fn boot_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_BOOTTIME matches bpf_ktime_get_boot_ns().
    unsafe {
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

fn run_bpf_test_run(prog_fd: i32, ctx: &mut [u64; 12]) -> Result<()> {
    let mut attr = TestRunAttr {
        prog_fd: prog_fd as u32,
        ctx_size_in: size_of::<[u64; 12]>() as u32,
        ctx_in: ctx.as_mut_ptr() as u64,
        ..TestRunAttr::default()
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN,
            &mut attr as *mut TestRunAttr,
            size_of::<TestRunAttr>() as u32,
        )
    };
    if ret < 0 {
        bail!(
            "BPF_PROG_TEST_RUN failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Issue `BPF_PROG_TEST_RUN` from a compat (`int $0x80`) entry so the program
/// observes `TS_COMPAT` on the current task. The attribute and context must be
/// below 4 GiB; they live in one MAP_32BIT page.
#[cfg(target_arch = "x86_64")]
fn run_bpf_test_run_compat(prog_fd: i32, ctx: &mut [u64; 12]) -> Result<()> {
    const PAGE: usize = 4096;
    let base = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_32BIT,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        bail!("mmap(MAP_32BIT): {}", std::io::Error::last_os_error());
    }
    let attr_ptr = base.cast::<TestRunAttr>();
    let ctx_ptr = unsafe { base.cast::<u8>().add(512).cast::<u64>() };
    unsafe {
        ctx_ptr.copy_from_nonoverlapping(ctx.as_ptr(), 12);
        std::ptr::write(
            attr_ptr,
            TestRunAttr {
                prog_fd: prog_fd as u32,
                ctx_size_in: size_of::<[u64; 12]>() as u32,
                ctx_in: ctx_ptr as u64,
                ..TestRunAttr::default()
            },
        );
    }
    // i386 `__NR_bpf` = 357; bpf(cmd, attr, size). rbx holds the second
    // argument, and Rust's inline asm forbids rbx, so this tiny shim saves it.
    let ret = unsafe { oxmoat_int80_bpf(attr_ptr as u32, size_of::<TestRunAttr>() as u32) };
    unsafe {
        libc::munmap(base, PAGE);
    }
    if ret < 0 {
        bail!("compat BPF_PROG_TEST_RUN failed: errno {}", -ret);
    }
    Ok(())
}

// `bpf(BPF_PROG_TEST_RUN, attr, size)` through the i386 `int 0x80` entry.
#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".global oxmoat_int80_bpf",
    "oxmoat_int80_bpf:",
    "pushq %rbx",
    "movl %edi, %ecx",
    "movl %esi, %edx",
    "movl $10, %ebx",
    "movl $357, %eax",
    "int $0x80",
    "popq %rbx",
    "ret",
    // Rust's asm macros default to Intel syntax; this shim is AT&T.
    options(att_syntax),
);

#[cfg(target_arch = "x86_64")]
extern "C" {
    /// `attr` (SysV `edi`) goes to i386 `ecx`, `size` (`esi`) to `edx`, and
    /// `ebx` = 10 (`BPF_PROG_TEST_RUN`); returns the raw syscall result.
    fn oxmoat_int80_bpf(attr: u32, size: u32) -> i32;
}

#[cfg(not(target_arch = "x86_64"))]
fn run_bpf_test_run_compat(_prog_fd: i32, _ctx: &mut [u64; 12]) -> Result<()> {
    bail!("compat entry (int 0x80) is x86_64-only")
}

/// Fork, run `child` in the new process, and return the wait status.
///
/// The parent and child share the loaded maps and program fd. The harness is
/// single-threaded, so running Rust code in the child before `_exit` is safe.
unsafe fn fork_child(child: impl FnOnce() -> i32) -> Result<libc::c_int> {
    let pid = libc::fork();
    if pid < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if pid == 0 {
        let code = child();
        libc::_exit(code);
    }
    let mut status = 0;
    if libc::waitpid(pid, &mut status, 0) < 0 {
        bail!("waitpid: {}", std::io::Error::last_os_error());
    }
    Ok(status)
}

fn sigkill(status: libc::c_int) -> bool {
    libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL
}

/// One harness case: name plus body. `Ok(None)` means SKIP with a reason.
type Case = (&'static str, fn(&mut Harness) -> Result<Option<String>>);

fn cases() -> Vec<Case> {
    vec![
        ("filter-ignore", filter_ignore),
        ("filter-observe", filter_observe),
        ("scope-host", scope_host),
        ("scope-containers", scope_containers),
        ("rails-agent-tgid", rails_agent),
        ("rails-break-glass", rails_break_glass),
        ("rails-audit-mode", rails_audit),
        ("arg-eq", arg_eq),
        ("arg-ne", arg_ne),
        ("arg-mask", arg_mask),
        ("arg-index-out-of-range", arg_index_out_of_range),
        ("rate-limit-exhaust-refill", rate_limit),
        ("rate-limit-steady-flood-refills", rate_limit_steady_flood),
        ("compat-audit-event", compat_audit),
        ("native-kill-after-rate-exhaust", native_kill),
        ("compat-kill-after-rate-exhaust", compat_kill),
    ]
}

/// Run every case, printing one line per case; returns the failure count.
pub fn run() -> Result<usize> {
    let mut harness = Harness::load().context("loading the BPF selftest harness")?;
    let mut failures = 0;
    for (name, case) in cases() {
        harness.reset().context("resetting maps")?;
        match case(&mut harness) {
            Ok(None) => println!("PASS {name}"),
            Ok(Some(reason)) => println!("SKIP {name}: {reason}"),
            Err(err) => {
                failures += 1;
                println!("FAIL {name}: {err:#}");
            }
        }
    }
    println!(
        "bpf selftest: {} case(s), {failures} failure(s)",
        cases().len()
    );
    Ok(failures)
}

// ---------------------------------------------------------------------------
// Cases

fn filter_ignore(harness: &mut Harness) -> Result<Option<String>> {
    let cfg = harness.base_config()?;
    harness.configure(cfg)?;
    harness.set_filter(NR_IGNORE, oxmoat_common::syscall_action::IGNORE)?;
    harness.run(NR_IGNORE, [0; 6])?;
    if !harness.records().is_empty() {
        bail!("an ignored syscall produced a record");
    }
    if harness.counter(stats::EVENTS) != 0 {
        bail!("an ignored syscall bumped STATS.EVENTS");
    }
    Ok(None)
}

fn filter_observe(harness: &mut Harness) -> Result<Option<String>> {
    let cfg = harness.base_config()?;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    harness.run(NR_OBSERVE, [0; 6])?;
    let records = harness.records();
    let [Decoded::Syscall(event)] = records.as_slice() else {
        bail!("expected exactly one syscall record, got {records:?}");
    };
    if event.nr != NR_OBSERVE {
        bail!("record carries nr {}, expected {NR_OBSERVE}", event.nr);
    }
    if event.hdr.action != Action::Observed as u8 {
        bail!("record action {} is not observed", event.hdr.action);
    }
    if event.hdr.source != oxmoat_common::event_source::RAW_TP {
        bail!("record source {} is not raw_tp", event.hdr.source);
    }
    Ok(None)
}

fn scope_host(harness: &mut Harness) -> Result<Option<String>> {
    let mut cfg = harness.base_config()?;
    cfg.scope = Scope::Host as u8;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    harness.run(NR_OBSERVE, [0; 6])?;
    if harness.records().len() != 1 {
        bail!("host scope did not record the host-mount-namespace syscall");
    }
    Ok(None)
}

fn scope_containers(harness: &mut Harness) -> Result<Option<String>> {
    let mut cfg = harness.base_config()?;
    cfg.scope = Scope::Containers as u8;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    harness.run(NR_OBSERVE, [0; 6])?;
    if !harness.records().is_empty() {
        bail!("container scope recorded a host-mount-namespace syscall");
    }
    Ok(None)
}

fn rails_config(harness: &mut Harness) -> Result<Config> {
    let mut cfg = harness.base_config()?;
    cfg.mode = Mode::Enforce as u8;
    harness.set_filter(NR_KILL, oxmoat_common::syscall_action::ENFORCE)?;
    harness.set_rule(
        NR_KILL,
        oxmoat_common::rule_action::KILL,
        Scope::All as u8,
        1,
    )?;
    harness.policy_mask.set(0, &1, 0)?;
    Ok(cfg)
}

fn rails_agent(harness: &mut Harness) -> Result<Option<String>> {
    let mut cfg = rails_config(harness)?;
    cfg.agent_tgid = std::process::id();
    harness.configure(cfg)?;
    harness.run(NR_KILL, [0; 6])?;
    if harness.counter(stats::KILLED) != 0 {
        bail!("the agent tgid was killed");
    }
    if !harness.records().is_empty() {
        bail!("the agent tgid produced an event of its own");
    }
    Ok(None)
}

fn rails_break_glass(harness: &mut Harness) -> Result<Option<String>> {
    let mut cfg = rails_config(harness)?;
    cfg.break_glass = 1;
    harness.configure(cfg)?;
    harness.run(NR_KILL, [0; 6])?;
    if harness.counter(stats::KILLED) != 0 {
        bail!("break-glass did not disable the kill");
    }
    Ok(None)
}

fn rails_audit(harness: &mut Harness) -> Result<Option<String>> {
    let mut cfg = rails_config(harness)?;
    cfg.mode = Mode::Audit as u8;
    harness.configure(cfg)?;
    harness.run(NR_KILL, [0; 6])?;
    if harness.counter(stats::KILLED) != 0 {
        bail!("audit mode killed the task");
    }
    Ok(None)
}

fn observe_with_arg(
    harness: &mut Harness,
    op: u8,
    index: u8,
    value: u64,
    args: [u64; 6],
) -> Result<Vec<Decoded>> {
    let cfg = harness.base_config()?;
    harness.configure(cfg)?;
    harness.set_filter(NR_ARG, oxmoat_common::syscall_action::OBSERVE)?;
    harness.set_arg_match(NR_ARG, op, index, value)?;
    harness.run(NR_ARG, args)?;
    Ok(harness.records())
}

fn arg_eq(harness: &mut Harness) -> Result<Option<String>> {
    let matching = observe_with_arg(harness, arg_match_op::EQUAL, 0, 0, [0; 6])?;
    if matching.len() != 1 {
        bail!("eq(0) with arg0=0 produced {} records", matching.len());
    }
    harness.reset()?;
    let differing = observe_with_arg(harness, arg_match_op::EQUAL, 0, 1, [0; 6])?;
    if !differing.is_empty() {
        bail!("eq(1) with arg0=0 produced a record");
    }
    Ok(None)
}

fn arg_ne(harness: &mut Harness) -> Result<Option<String>> {
    let differing = observe_with_arg(harness, arg_match_op::NOT_EQUAL, 0, 0, [0; 6])?;
    if !differing.is_empty() {
        bail!("ne(0) with arg0=0 produced a record");
    }
    harness.reset()?;
    let matching = observe_with_arg(harness, arg_match_op::NOT_EQUAL, 0, 1, [0; 6])?;
    if matching.len() != 1 {
        bail!("ne(1) with arg0=0 produced {} records", matching.len());
    }
    Ok(None)
}

fn arg_mask(harness: &mut Harness) -> Result<Option<String>> {
    let matching = observe_with_arg(harness, arg_match_op::MASK, 0, 0x4, [4, 0, 0, 0, 0, 0])?;
    if matching.len() != 1 {
        bail!("mask(4) with arg0=4 produced {} records", matching.len());
    }
    harness.reset()?;
    let differing = observe_with_arg(harness, arg_match_op::MASK, 0, 0x8, [4, 0, 0, 0, 0, 0])?;
    if !differing.is_empty() {
        bail!("mask(8) with arg0=4 produced a record");
    }
    Ok(None)
}

fn arg_index_out_of_range(harness: &mut Harness) -> Result<Option<String>> {
    // Argument index 6 does not exist; the match must fail open (no event).
    let records = observe_with_arg(harness, arg_match_op::EQUAL, 6, 0, [0; 6])?;
    if !records.is_empty() {
        bail!("an out-of-range argument index matched");
    }
    Ok(None)
}

fn rate_limit(harness: &mut Harness) -> Result<Option<String>> {
    let cfg = harness.base_config()?;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    let tgid = std::process::id();
    let _ = harness.rate.remove(&tgid);
    let burst = consts::SYSCALL_RATE_BURST as usize;
    for _ in 0..=burst {
        harness.run(NR_OBSERVE, [0; 6])?;
    }
    let drained = harness.records().len();
    if drained != burst {
        bail!("burst emitted {drained} records, expected {burst}");
    }
    if harness.counter(stats::SYSCALL_RATE_LIMITED) != 1 {
        bail!("the exhausted bucket did not rate-limit exactly one record");
    }
    // Refill: pretend the bucket was last used a second ago.
    harness.set_rate(
        tgid,
        TokenBucket {
            tokens: 1,
            last_ts_ns: boot_ns().saturating_sub(1_000_000_000),
            rate_per_sec: consts::SYSCALL_RATE_PER_SEC,
            burst: consts::SYSCALL_RATE_BURST,
        },
    )?;
    harness.run(NR_OBSERVE, [0; 6])?;
    if harness.records().len() != 1 {
        bail!("a refilled bucket did not emit a record");
    }
    Ok(None)
}

/// Regression: a task calling faster than one token per interval (10 ms at
/// 100/s) must still get the documented rate after its burst. The bucket used
/// to reset its clock on every call, discarding the fractional interval, so a
/// steady flood never refilled: a permanent blind spot an attacker can choose.
fn rate_limit_steady_flood(harness: &mut Harness) -> Result<Option<String>> {
    let cfg = harness.base_config()?;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    let tgid = std::process::id();
    harness.set_rate(
        tgid,
        TokenBucket {
            tokens: 0,
            last_ts_ns: boot_ns(),
            rate_per_sec: consts::SYSCALL_RATE_PER_SEC,
            burst: consts::SYSCALL_RATE_BURST,
        },
    )?;
    // 40 calls 3 ms apart: >= 120 ms of flood, worth >= 12 tokens. Every
    // single gap is below the 10 ms token interval.
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_millis(3));
        harness.run(NR_OBSERVE, [0; 6])?;
    }
    let emitted = harness.records().len();
    if emitted < 6 {
        bail!("a steady flood emitted {emitted} records in >=120 ms, expected >= 6 at 100/s");
    }
    Ok(None)
}

fn compat_rule(harness: &mut Harness) -> Result<()> {
    harness.set_compat_rule(oxmoat_common::rule_action::BLOCK, Scope::All as u8, 1)?;
    harness.policy_mask.set(0, &1, 0)?;
    Ok(())
}

fn compat_audit(harness: &mut Harness) -> Result<Option<String>> {
    if std::env::consts::ARCH != "x86_64" {
        return Ok(Some("compat entry is x86_64-only".to_owned()));
    }
    let cfg = harness.base_config()?;
    harness.configure(cfg)?;
    compat_rule(harness)?;
    harness.run_compat(165, [0; 6])?;
    let records = harness.records();
    let [Decoded::CompatSyscall(event)] = records.as_slice() else {
        bail!("expected one compat_syscall record, got {records:?}");
    };
    if event.nr != 165 {
        bail!("compat record nr {}", event.nr);
    }
    if event.hdr.action != Action::Observed as u8 {
        bail!(
            "audit-rail compat action {} is not observed",
            event.hdr.action
        );
    }
    if harness.counter(stats::KILLED) != 0 {
        bail!("audit mode killed a compat task");
    }
    Ok(None)
}

/// Drain the rate bucket with native observed syscalls, then attempt the kill.
/// Before the M13 fix the bucket was checked before the verdict, so an empty
/// bucket turned the kill into a silent allow.
fn native_kill(harness: &mut Harness) -> Result<Option<String>> {
    let cfg = rails_config(harness)?;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    PROG_FD.store(harness.prog_fd, std::sync::atomic::Ordering::Relaxed);
    let killed_before = harness.counter(stats::KILLED);
    let status = unsafe {
        fork_child(|| {
            // The child shares the maps and the program fd.
            let mut ctx = [0u64; 12];
            ctx[1] = u64::from(NR_OBSERVE);
            for _ in 0..(consts::SYSCALL_RATE_BURST + 5) {
                if run_bpf_test_run(prog_fd_of(), &mut ctx).is_err() {
                    return 2;
                }
            }
            ctx[1] = u64::from(NR_KILL);
            if run_bpf_test_run(prog_fd_of(), &mut ctx).is_err() {
                return 3;
            }
            // Reached only when the kill was rate-limited/skipped.
            42
        })
    }?;
    if !sigkill(status) {
        bail!("native kill did not fire after rate exhaustion (status {status})");
    }
    if harness.counter(stats::KILLED) <= killed_before {
        bail!("STATS.KILLED did not count the child kill");
    }
    Ok(None)
}

fn compat_kill(harness: &mut Harness) -> Result<Option<String>> {
    if std::env::consts::ARCH != "x86_64" {
        return Ok(Some("compat entry is x86_64-only".to_owned()));
    }
    let mut cfg = rails_config(harness)?;
    cfg.mode = Mode::Enforce as u8;
    harness.configure(cfg)?;
    harness.set_filter(NR_OBSERVE, oxmoat_common::syscall_action::OBSERVE)?;
    compat_rule(harness)?;
    PROG_FD.store(harness.prog_fd, std::sync::atomic::Ordering::Relaxed);
    let killed_before = harness.counter(stats::KILLED);
    let status = unsafe {
        fork_child(|| {
            let mut ctx = [0u64; 12];
            ctx[1] = u64::from(NR_OBSERVE);
            // A compat task draining its own bucket with native syscalls is
            // the documented bypass; the guard must still kill it.
            for _ in 0..(consts::SYSCALL_RATE_BURST + 5) {
                if run_bpf_test_run(prog_fd_of(), &mut ctx).is_err() {
                    return 2;
                }
            }
            ctx[1] = 165;
            if run_bpf_test_run_compat(prog_fd_of(), &mut ctx).is_err() {
                return 3;
            }
            42
        })
    }?;
    if !sigkill(status) {
        bail!("compat kill did not fire after rate exhaustion (status {status})");
    }
    if harness.counter(stats::KILLED) <= killed_before {
        bail!("STATS.KILLED did not count the compat kill");
    }
    Ok(None)
}

/// The forked child needs the program fd the parent loaded; `fork` inherits
/// it, and the value is stored before forking so the closure captures nothing.
static PROG_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn prog_fd_of() -> i32 {
    PROG_FD.load(std::sync::atomic::Ordering::Relaxed)
}
