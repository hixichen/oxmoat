//! Build metadata plus the embedded eBPF object.
//!
//! * Build metadata (git describe/commit, target triple, static linkage) is
//!   emitted for every target, so `version`/startup logging work even in a
//!   source tarball without `.git`. Git data is read from `.git` files
//!   directly: blaze runs build scripts in a sandbox that forbids spawning
//!   processes (including `git`), and CI tarballs have no `.git` at all -> the
//!   fallback is `"unknown"`.
//! * The eBPF object is built by `aya-build` on a Linux build host. That build
//!   script runs on the **host**, not the agent's target, so the decision below
//!   is deliberately about the host: cross-compiling the agent from macOS is
//!   not a supported release path (CI and the VM build on Linux). `aya-build`
//!   itself derives the BPF architecture from `CARGO_CFG_TARGET_ARCH`, i.e. the
//!   agent target, and passes an explicit `--target bpfel-unknown-none` to the
//!   inner build so musl/gnu linker flags never leak into the BPF object.
//!
//! On non-Linux hosts a placeholder file is written so that
//! `cargo check --target x86_64-unknown-linux-gnu` (type-checking the
//! Linux-only agent modules on a macOS host) can resolve the `include_bytes!`.

use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    emit_build_info();
    #[cfg(target_os = "linux")]
    build_ebpf();
    #[cfg(not(target_os = "linux"))]
    write_placeholder();
}

/// Git describe/commit and target facts consumed by `logging.rs`.
fn emit_build_info() {
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=CARGO_MANIFEST_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let root = Path::new(&manifest_dir).join("..");
    let git_dir = root.join(".git");
    if git_dir.exists() {
        // A new commit updates HEAD or a ref; without these a stale describe
        // survives incremental builds.
        println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
        println!("cargo:rerun-if-changed={}", git_dir.join("refs").display());
    }
    let (describe, commit) = git_metadata(&root).unwrap_or_else(unknown);
    println!("cargo:rustc-env=OXMOAT_GIT_DESCRIBE={describe}");
    println!("cargo:rustc-env=OXMOAT_GIT_COMMIT={commit}");

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=OXMOAT_TARGET={target}");
    // musl targets default to `+crt-static`. `CARGO_CFG_TARGET_FEATURE` in a
    // build script describes the build host (observed: it lacks crt-static
    // when cross-compiling to musl), so the target triple is the reliable
    // signal; the feature list still catches explicit static gnu builds.
    let features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let static_link =
        target.ends_with("-musl") || features.split(',').any(|feature| feature == "crt-static");
    println!("cargo:rustc-env=OXMOAT_STATIC={static_link}");
}

fn unknown() -> (String, String) {
    ("unknown".to_owned(), "unknown".to_owned())
}

/// Best-effort `git describe --always` + `rev-parse --short HEAD` without
/// spawning `git` (see the module comment).
fn git_metadata(root: &Path) -> Option<(String, String)> {
    let git_dir = resolve_git_dir(root)?;
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    let commit = if let Some(reference) = head.strip_prefix("ref: ") {
        resolve_ref(&git_dir, reference)?
    } else if is_hex_sha(head) {
        head.to_owned()
    } else {
        return None;
    };
    let short = commit.get(..7).unwrap_or(&commit).to_owned();
    let mut describe = short.clone();
    for tag in tags(&git_dir) {
        if tag.1 == commit {
            describe = tag.0;
            break;
        }
    }
    Some((describe, short))
}

fn resolve_git_dir(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    // Worktrees and submodules store the real git dir in a small `.git` file.
    let text = fs::read_to_string(&dot_git).ok()?;
    let path = text.trim().strip_prefix("gitdir: ")?;
    let path = root.join(path);
    path.is_dir().then_some(path)
}

fn resolve_ref(git_dir: &Path, reference: &str) -> Option<String> {
    let direct = git_dir.join(reference);
    if let Ok(text) = fs::read_to_string(&direct) {
        let value = text.trim();
        if is_hex_sha(value) {
            return Some(value.to_owned());
        }
        if let Some(next) = value.strip_prefix("ref: ") {
            return resolve_ref(git_dir, next);
        }
    }
    let packed = fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let (sha, name) = line.split_once(' ')?;
        if name == reference && is_hex_sha(sha) {
            return Some(sha.to_owned());
        }
    }
    None
}

/// All tags as `(name, commit)`; annotated tags are skipped because the tag
/// object id differs from the commit id (describe falls back to the short sha).
fn tags(git_dir: &Path) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let refs = git_dir.join("refs").join("tags");
    if let Ok(entries) = fs::read_dir(&refs) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Ok(commit) = fs::read_to_string(entry.path()) {
                    let commit = commit.trim();
                    if is_hex_sha(commit) {
                        result.push((name, commit.to_owned()));
                    }
                }
            }
        }
    }
    if let Ok(packed) = fs::read_to_string(git_dir.join("packed-refs")) {
        for line in packed.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = line.split_once(' ') {
                if let Some(tag) = name.strip_prefix("refs/tags/") {
                    if is_hex_sha(sha) {
                        result.push((tag.to_owned(), sha.to_owned()));
                    }
                }
            }
        }
    }
    result
}

fn is_hex_sha(value: &str) -> bool {
    value.len() >= 7 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
fn build_ebpf() {
    // aya-build mirrors every stderr line of the inner `cargo build` as a
    // `cargo::warning`. Suppress its progress output so a successful build has
    // no warning lines; rustc diagnostics still arrive via `--message-format=json`.
    std::env::set_var("CARGO_TERM_QUIET", "true");
    std::env::set_var("CARGO_TERM_COLOR", "never");
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=CARGO_MANIFEST_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let ebpf_dir = format!("{manifest_dir}/../oxmoat-ebpf");
    println!("cargo:rerun-if-changed={ebpf_dir}/src");
    println!("cargo:rerun-if-changed={ebpf_dir}/Cargo.toml");
    // Shared kernel/user structs and constants live in oxmoat-common; a change there must
    // rebuild the eBPF object or its layout silently diverges from user space.
    let common_dir = format!("{manifest_dir}/../oxmoat-common");
    println!("cargo:rerun-if-changed={common_dir}/src");
    println!("cargo:rerun-if-changed={common_dir}/Cargo.toml");
    let package = aya_build::Package {
        name: "oxmoat-ebpf",
        root_dir: &ebpf_dir,
        no_default_features: false,
        features: &[],
    };
    let fmod_dir = format!("{manifest_dir}/../oxmoat-ebpf-fmod");
    println!("cargo:rerun-if-changed={fmod_dir}/src");
    println!("cargo:rerun-if-changed={fmod_dir}/Cargo.toml");
    let fmod = aya_build::Package {
        name: "oxmoat-ebpf-fmod",
        root_dir: &fmod_dir,
        no_default_features: false,
        features: &[],
    };
    if let Err(err) = aya_build::build_ebpf([package, fmod], aya_build::Toolchain::default()) {
        println!("cargo::error=failed to build the eBPF objects: {err:#}");
        std::process::exit(1);
    }
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let object = Path::new(&out_dir).join("oxmoat-ebpf");
    if let Err(err) = localize_memory_builtins(&object) {
        println!("cargo::error=localizing eBPF memory builtins: {err}");
        std::process::exit(1);
    }
}

/// Mark aya-ebpf's `mem*` implementations as static in `.BTF`.
///
/// They are `#[no_mangle]` helpers in the aya-ebpf crate, so bpf-linker emits
/// them as GLOBAL FUNC records even when LLVM inlined every call. Kernels
/// before 6.8 reject a global subprogram whose arguments are pointers, and the
/// object test requires no global FUNC outside a program entry section.
/// aya-obj already sanitises these to `BTF_FUNC_STATIC` before loading the BTF;
/// doing it in the object makes the checked-in invariant match what the kernel
/// actually sees, without relying on that sanitisation.
#[cfg(target_os = "linux")]
fn localize_memory_builtins(object: &Path) -> Result<(), String> {
    use object::{Object, ObjectSection};
    use std::io::{Read, Seek, SeekFrom, Write};

    const BUILTINS: &[&str] = &["memset", "memcpy", "memmove", "memcmp", "bcmp"];
    const BTF_KIND_FUNC: u32 = 12;

    let bytes = fs::read(object).map_err(|err| format!("reading {}: {err}", object.display()))?;
    let file = object::File::parse(bytes.as_slice())
        .map_err(|err| format!("parsing {}: {err}", object.display()))?;
    let section = file
        .section_by_name(".BTF")
        .ok_or_else(|| "no .BTF section".to_owned())?;
    let (file_offset, size) = section
        .file_range()
        .ok_or_else(|| "no file range for .BTF".to_owned())?;
    let mut btf = bytes[file_offset as usize..(file_offset + size) as usize].to_vec();
    if btf.len() < 24 || u16::from_le_bytes([btf[0], btf[1]]) != 0xeb9f {
        return Err("bad BTF header".to_owned());
    }
    let hdr_len = u32::from_le_bytes(btf[4..8].try_into().unwrap()) as usize;
    let type_off = u32::from_le_bytes(btf[8..12].try_into().unwrap()) as usize;
    let type_len = u32::from_le_bytes(btf[12..16].try_into().unwrap()) as usize;
    let str_off = u32::from_le_bytes(btf[16..20].try_into().unwrap()) as usize;
    let str_len = u32::from_le_bytes(btf[20..24].try_into().unwrap()) as usize;
    let types_start = hdr_len + type_off;
    let types_end = types_start
        .checked_add(type_len)
        .ok_or_else(|| "BTF type range overflow".to_owned())?;
    let strings_start = hdr_len + str_off;
    let strings_end = strings_start
        .checked_add(str_len)
        .ok_or_else(|| "BTF string range overflow".to_owned())?;
    if types_end > btf.len() || strings_end > btf.len() {
        return Err("BTF section truncated".to_owned());
    }
    fn string_at(strings: &[u8], offset: usize) -> Option<String> {
        let rest = strings.get(offset..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        std::str::from_utf8(&rest[..end]).ok().map(str::to_owned)
    }

    let mut offset = types_start;
    let mut changed = 0usize;
    while offset < types_end {
        if offset + 12 > types_end {
            return Err(format!("truncated BTF type at {offset}"));
        }
        let name_off = u32::from_le_bytes(btf[offset..offset + 4].try_into().unwrap()) as usize;
        let info = u32::from_le_bytes(btf[offset + 4..offset + 8].try_into().unwrap());
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let extra = match kind {
            1 => 4, // INT
            2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
            3 => 12,            // ARRAY
            4 | 5 => vlen * 12, // STRUCT/UNION
            6 => vlen * 8,      // ENUM
            13 => vlen * 8,     // FUNC_PROTO
            14 => 4,            // VAR
            15 => vlen * 12,    // DATASEC
            17 => 4,            // DECL_TAG
            19 => vlen * 12,    // ENUM64
            other => return Err(format!("unknown BTF kind {other} at {offset}")),
        };
        if kind == BTF_KIND_FUNC {
            let linkage = info & 0xffff;
            let name = string_at(&btf[strings_start..strings_end], name_off);
            if linkage != 0 && name.is_some_and(|name| BUILTINS.contains(&name.as_str())) {
                let patched = info & 0xffff_0000;
                btf[offset + 4..offset + 8].copy_from_slice(&patched.to_le_bytes());
                changed += 1;
            }
        }
        offset += 12 + extra;
    }
    if changed == 0 {
        return Ok(());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(object)
        .map_err(|err| format!("opening {}: {err}", object.display()))?;
    file.seek(SeekFrom::Start(file_offset))
        .map_err(|err| format!("seeking .BTF: {err}"))?;
    let mut original = vec![0u8; size as usize];
    file.read_exact(&mut original)
        .map_err(|err| format!("reading .BTF: {err}"))?;
    file.seek(SeekFrom::Start(file_offset))
        .map_err(|err| format!("seeking .BTF: {err}"))?;
    file.write_all(&btf)
        .map_err(|err| format!("writing .BTF: {err}"))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn write_placeholder() {
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let path = std::path::Path::new(&out_dir).join("oxmoat-ebpf");
    if let Err(err) = std::fs::write(&path, []) {
        println!("cargo::error=writing {}: {err}", path.display());
        std::process::exit(1);
    }
}
