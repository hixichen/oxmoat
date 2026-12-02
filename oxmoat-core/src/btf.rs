//! Resolve the kernel field offsets the eBPF programs dereference.
//!
//! `/sys/kernel/btf/vmlinux` is parsed at agent startup and turned into a
//! [`KernelOffsets`] value written into the `CONFIG` map. Programs then read
//! fields with `bpf_probe_read_kernel(base + offset)` instead of relying on
//! user-space `/proc` attribution (which races with short-lived processes and
//! cannot be used for LSM enforcement).
//!
//! The blob is validated with the platform-independent `aya-obj` BTF parser.
//! `aya-obj` 0.6 does not expose struct members publicly, so this module walks
//! the (already validated) type section itself to extract member bit offsets.
//! That keeps offset resolution testable on macOS with a synthetic BTF blob.
//! A field that cannot be resolved is reported in [`Resolution::missing`] and
//! left as [`KernelOffsets::MISSING`]; the agent then falls back to `/proc`
//! for that piece of attribution.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use object::Endianness;
use oxmoat_common::KernelOffsets;
use thiserror::Error;

/// Errors from reading or resolving a BTF blob.
#[derive(Debug, Error)]
pub enum BtfError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid BTF: {0}")]
    Invalid(String),
}

/// Resolved offsets plus the names of fields that were not found.
#[derive(Debug, Clone)]
pub struct Resolution {
    pub offsets: KernelOffsets,
    pub missing: Vec<&'static str>,
    /// Index of the `dentry` argument of `bpf_lsm_inode_setattr` (the LSM
    /// attach target) and of `security_inode_setattr` (fentry/kprobe target).
    /// 1 when the function takes `struct mnt_idmap *` first.
    pub setattr_lsm_base: u8,
    pub setattr_probe_base: u8,
    /// Byte offset of `struct pt_regs.syscallno` (`KernelOffsets::MISSING`
    /// when the arch has no such member, e.g. x86_64).
    pub syscall_nr_offset: u32,
}

/// Resolve offsets from the running kernel's BTF.
#[tracing::instrument(skip_all, fields(path = %path.display()))]
pub fn resolve_file(path: &Path) -> Result<Resolution, BtfError> {
    let data = std::fs::read(path).map_err(|source| BtfError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    resolve(&data)
}

/// Resolve offsets from a raw BTF blob.
#[tracing::instrument(skip_all, fields(bytes = data.len()))]
pub fn resolve(data: &[u8]) -> Result<Resolution, BtfError> {
    // Reject malformed input with the maintained parser before our own walk.
    aya_obj::btf::Btf::parse(data, Endianness::default())
        .map_err(|err| BtfError::Invalid(err.to_string()))?;

    let types = parse_types(data)?;
    let structs = build_structs(&types);
    Ok(Resolver::new(&structs).run(
        function_arg_base(&types, "bpf_lsm_inode_setattr"),
        function_arg_base(&types, "security_inode_setattr"),
    ))
}

/// Index of the `dentry` argument of a two-argument `(dentry, iattr *)`
/// function that may have gained a leading `struct mnt_idmap *`. The BTF
/// prototype is authoritative: `security_inode_setattr` and the BPF LSM
/// trampoline `bpf_lsm_inode_setattr` do not necessarily have the same arity.
fn function_arg_base(types: &[TypeDef], name: &str) -> u8 {
    let proto = types
        .iter()
        .find(|def| def.kind == KIND_FUNC && def.name.as_deref() == Some(name))
        .and_then(|def| def.size_or_type.checked_sub(1))
        .and_then(|index| types.get(index as usize));
    match proto {
        Some(def) if def.members.len() >= 3 => 1,
        _ => 0,
    }
}

/// One struct definition, keyed by member name, with byte (not bit) offsets.
///
/// Members of anonymous nested structs/unions are flattened in, because the C
/// names they expose are members of the outer struct (that is how the kernel
/// dumps `mm_struct`, for example).
struct StructDef {
    size: u32,
    members: HashMap<String, u32>,
}

/// One BTF type record (only the fields this resolver needs).
#[derive(Debug)]
struct TypeDef {
    name: Option<String>,
    kind: u32,
    size_or_type: u32,
    members: Vec<Member>,
}

#[derive(Debug)]
struct Member {
    name: Option<String>,
    type_id: u32,
    bit_offset: u32,
}

struct Resolver<'a> {
    structs: &'a HashMap<String, StructDef>,
    offsets: KernelOffsets,
    missing: Vec<&'static str>,
}

impl<'a> Resolver<'a> {
    fn new(structs: &'a HashMap<String, StructDef>) -> Self {
        Self {
            structs,
            offsets: KernelOffsets::unresolved(),
            missing: Vec::new(),
        }
    }

    fn field(&mut self, struct_name: &str, field: &str, label: &'static str) -> u32 {
        let value = self
            .structs
            .get(struct_name)
            .and_then(|def| def.members.get(field))
            .copied();
        match value {
            Some(offset) => offset,
            None => {
                self.missing.push(label);
                KernelOffsets::MISSING
            }
        }
    }

    /// Absolute offset of `inner_struct.inner` inside `outer.inner_field`.
    fn nested(
        &mut self,
        outer: &str,
        inner_field: &str,
        inner_struct: &str,
        inner: &str,
        label: &'static str,
    ) -> u32 {
        self.structs
            .get(outer)
            .and_then(|def| def.members.get(inner_field))
            .copied()
            .and_then(|base| {
                self.structs
                    .get(inner_struct)
                    .and_then(|def| def.members.get(inner))
                    .and_then(|inner| base.checked_add(*inner))
            })
            .unwrap_or_else(|| {
                self.missing.push(label);
                KernelOffsets::MISSING
            })
    }

    fn run(mut self, setattr_lsm_base: u8, setattr_probe_base: u8) -> Resolution {
        self.offsets.task_tgid = self.field("task_struct", "tgid", "task_struct.tgid");
        self.offsets.task_pid = self.field("task_struct", "pid", "task_struct.pid");
        self.offsets.task_real_parent =
            self.field("task_struct", "real_parent", "task_struct.real_parent");
        self.offsets.task_nsproxy = self.field("task_struct", "nsproxy", "task_struct.nsproxy");
        self.offsets.task_thread_pid =
            self.field("task_struct", "thread_pid", "task_struct.thread_pid");
        self.offsets.task_mm = self.field("task_struct", "mm", "task_struct.mm");
        self.offsets.task_comm = self.field("task_struct", "comm", "task_struct.comm");
        self.offsets.task_flags = self.field("task_struct", "flags", "task_struct.flags");
        self.offsets.task_thread_info_flags = self.nested(
            "task_struct",
            "thread_info",
            "thread_info",
            "flags",
            "task_struct.thread_info.flags",
        );
        // x86-only: absent on aarch64, so it never lands in `missing`. The
        // loader checks the field its own architecture needs and disables the
        // guard (with a doctor WARN) instead of guessing.
        self.offsets.task_thread_info_status = self
            .structs
            .get("task_struct")
            .and_then(|def| def.members.get("thread_info"))
            .copied()
            .and_then(|base| {
                self.structs
                    .get("thread_info")
                    .and_then(|def| def.members.get("status"))
                    .and_then(|inner| base.checked_add(*inner))
            })
            .unwrap_or(KernelOffsets::MISSING);
        self.offsets.bprm_interp = self.field("linux_binprm", "interp", "linux_binprm.interp");

        self.offsets.nsproxy_mnt_ns = self.field("nsproxy", "mnt_ns", "nsproxy.mnt_ns");
        self.offsets.nsproxy_pid_ns_for_children = self.field(
            "nsproxy",
            "pid_ns_for_children",
            "nsproxy.pid_ns_for_children",
        );

        self.offsets.mnt_namespace_ns_inum = self.nested(
            "mnt_namespace",
            "ns",
            "ns_common",
            "inum",
            "mnt_namespace.ns.inum",
        );
        self.offsets.ns_common_inum = self.field("ns_common", "inum", "ns_common.inum");
        self.offsets.pid_namespace_ns_inum = self.nested(
            "pid_namespace",
            "ns",
            "ns_common",
            "inum",
            "pid_namespace.ns.inum",
        );

        self.offsets.pid_level = self.field("pid", "level", "pid.level");
        self.offsets.pid_numbers = self.field("pid", "numbers", "pid.numbers");
        self.offsets.upid_ns = self.field("upid", "ns", "upid.ns");
        self.offsets.upid_nr = self.field("upid", "nr", "upid.nr");
        self.offsets.upid_size = match self.structs.get("upid") {
            Some(def) => def.size,
            None => {
                self.missing.push("sizeof(upid)");
                KernelOffsets::MISSING
            }
        };

        self.offsets.mm_struct_exe_file = self.field("mm_struct", "exe_file", "mm_struct.exe_file");
        self.offsets.file_f_inode = self.field("file", "f_inode", "file.f_inode");
        self.offsets.file_f_path = self.field("file", "f_path", "file.f_path");
        self.offsets.file_f_mode = self.field("file", "f_mode", "file.f_mode");
        self.offsets.inode_i_ino = self.field("inode", "i_ino", "inode.i_ino");
        self.offsets.inode_i_sb = self.field("inode", "i_sb", "inode.i_sb");
        self.offsets.super_block_s_dev = self.field("super_block", "s_dev", "super_block.s_dev");
        self.offsets.dentry_d_inode = self.field("dentry", "d_inode", "dentry.d_inode");
        self.offsets.dentry_d_parent = self.field("dentry", "d_parent", "dentry.d_parent");
        self.offsets.dentry_d_name = self.field("dentry", "d_name", "dentry.d_name");
        self.offsets.qstr_len = self.field("qstr", "len", "qstr.len");
        self.offsets.qstr_name = self.field("qstr", "name", "qstr.name");
        self.offsets.path_dentry = self.field("path", "dentry", "path.dentry");
        self.offsets.iattr_ia_valid = self.field("iattr", "ia_valid", "iattr.ia_valid");

        // Optional member: absent on x86_64, so do not report it as missing.
        let syscall_nr_offset = self
            .structs
            .get("pt_regs")
            .and_then(|def| def.members.get("syscallno"))
            .copied()
            .unwrap_or(KernelOffsets::MISSING);
        Resolution {
            offsets: self.offsets,
            missing: self.missing,
            setattr_lsm_base,
            setattr_probe_base,
            syscall_nr_offset,
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal BTF type-section walk
// ---------------------------------------------------------------------------

const BTF_MAGIC: u16 = 0xeb9f;
const HEADER_LEN: usize = 24;
const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

/// Parse the BTF type section into a flat, index-addressable table (BTF type
/// ids are 1-based positions).
fn parse_types(data: &[u8]) -> Result<Vec<TypeDef>, BtfError> {
    if data.len() < HEADER_LEN {
        return Err(invalid("blob shorter than the BTF header"));
    }
    let magic = read_u16(data, 0)?;
    if magic != BTF_MAGIC {
        return Err(invalid(format!("bad magic 0x{magic:04x}")));
    }
    let hdr_len = read_u32(data, 4)? as usize;
    let type_off = read_u32(data, 8)? as usize;
    let type_len = read_u32(data, 12)? as usize;
    let str_off = read_u32(data, 16)? as usize;
    let str_len = read_u32(data, 20)? as usize;

    let type_start = hdr_len
        .checked_add(type_off)
        .ok_or_else(|| invalid("type section offset overflow"))?;
    let str_start = hdr_len
        .checked_add(str_off)
        .ok_or_else(|| invalid("string section offset overflow"))?;
    let types = data
        .get(type_start..type_start.saturating_add(type_len))
        .ok_or_else(|| invalid("type section out of bounds"))?;
    let strings = data
        .get(str_start..str_start.saturating_add(str_len))
        .ok_or_else(|| invalid("string section out of bounds"))?;

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < types.len() {
        let name_off = read_u32(types, pos)?;
        let info = read_u32(types, pos + 4)?;
        let size_or_type = read_u32(types, pos + 8)?;
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let extra = match kind {
            KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
            KIND_ARRAY => 12,
            KIND_STRUCT | KIND_UNION | KIND_DATASEC => 12 * vlen,
            KIND_ENUM => 8 * vlen,
            KIND_FUNC_PROTO => 8 * vlen,
            KIND_ENUM64 => 12 * vlen,
            _ => 0,
        };
        let end = pos
            .checked_add(12)
            .and_then(|value| value.checked_add(extra))
            .ok_or_else(|| invalid("type record length overflow"))?;
        if end > types.len() {
            return Err(invalid("type record out of bounds"));
        }

        let mut members = Vec::new();
        if matches!(kind, KIND_STRUCT | KIND_UNION) {
            for index in 0..vlen {
                let base = pos + 12 + index * 12;
                let member_name = read_u32(types, base)?;
                let type_id = read_u32(types, base + 4)?;
                // With `kind_flag` set the top 8 bits are the bitfield width.
                let bit_offset = read_u32(types, base + 8)? & 0x00ff_ffff;
                members.push(Member {
                    name: string_at(strings, member_name).filter(|name| !name.is_empty()),
                    type_id,
                    bit_offset,
                });
            }
        } else if kind == KIND_FUNC_PROTO {
            // Function parameters: `(name_off, type_id)` pairs. Only the count
            // and names are needed (arity of security_inode_setattr).
            for index in 0..vlen {
                let base = pos + 12 + index * 8;
                let member_name = read_u32(types, base)?;
                let type_id = read_u32(types, base + 4)?;
                members.push(Member {
                    name: string_at(strings, member_name).filter(|name| !name.is_empty()),
                    type_id,
                    bit_offset: 0,
                });
            }
        }
        out.push(TypeDef {
            name: string_at(strings, name_off).filter(|name| !name.is_empty()),
            kind,
            size_or_type,
            members,
        });
        pos = end;
    }
    Ok(out)
}

fn build_structs(types: &[TypeDef]) -> HashMap<String, StructDef> {
    let mut defs = HashMap::new();
    for (index, def) in types.iter().enumerate() {
        if !matches!(def.kind, KIND_STRUCT | KIND_UNION) {
            continue;
        }
        let Some(name) = def.name.as_deref() else {
            continue;
        };
        let mut members = HashMap::new();
        // `index + 1` is this type's BTF type id.
        flatten(types, index as u32 + 1, 0, &mut members, 0);
        defs.entry(name.to_owned()).or_insert(StructDef {
            size: def.size_or_type,
            members,
        });
    }
    defs
}

/// Collect `type_id`'s members into `out`, adding `base_bits` to every offset.
///
/// Anonymous struct/union members are transparent in C and in BTF, so their
/// members are hoisted; modifiers (typedef/const/volatile/restrict) are
/// followed. Pointers are not dereferenced.
fn flatten(
    types: &[TypeDef],
    type_id: u32,
    base_bits: u32,
    out: &mut HashMap<String, u32>,
    depth: u32,
) {
    if depth > 32 {
        return;
    }
    let Some(def) = type_id
        .checked_sub(1)
        .and_then(|index| types.get(index as usize))
    else {
        return;
    };
    match def.kind {
        KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
            flatten(types, def.size_or_type, base_bits, out, depth + 1);
        }
        KIND_STRUCT | KIND_UNION => {
            for member in &def.members {
                let bits = base_bits.saturating_add(member.bit_offset);
                match member.name.as_deref() {
                    Some(name) => {
                        out.entry(name.to_owned()).or_insert(bits / 8);
                    }
                    None => flatten(types, member.type_id, bits, out, depth + 1),
                }
            }
        }
        _ => {}
    }
}

fn string_at(strings: &[u8], offset: u32) -> Option<String> {
    let start = usize::try_from(offset).ok()?;
    let tail = strings.get(start..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    String::from_utf8(tail[..end].to_vec()).ok()
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, BtfError> {
    let raw = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| invalid("truncated header"))?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, BtfError> {
    let raw = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| invalid("truncated type record"))?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn invalid(message: impl Into<String>) -> BtfError {
    BtfError::Invalid(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxmoat_common::KernelOffsets;

    /// Small synthetic BTF blob builder: structs only, no member types.
    #[derive(Default)]
    struct Builder {
        strings: Vec<u8>,
        types: Vec<u8>,
        next_id: u32,
    }

    impl Builder {
        fn new() -> Self {
            let mut builder = Self::default();
            builder.strings.push(0);
            builder
        }

        fn string(&mut self, value: &str) -> u32 {
            let offset = self.strings.len() as u32;
            self.strings.extend_from_slice(value.as_bytes());
            self.strings.push(0);
            offset
        }

        /// Push one struct record; `members` are `(name_off, type_id,
        /// bit_offset)`. Returns the new type id.
        fn push_struct(&mut self, name_off: u32, size: u32, members: &[(u32, u32, u32)]) -> u32 {
            self.next_id += 1;
            self.types.extend_from_slice(&name_off.to_le_bytes());
            let info = (KIND_STRUCT << 24) | members.len() as u32;
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&size.to_le_bytes());
            for (member, type_id, bits) in members {
                self.types.extend_from_slice(&member.to_le_bytes());
                self.types.extend_from_slice(&type_id.to_le_bytes());
                self.types.extend_from_slice(&bits.to_le_bytes());
            }
            self.next_id
        }

        /// `members` are byte offsets, converted to the BTF bit encoding.
        fn add_struct(&mut self, name: &str, size: u32, members: &[(&str, u32)]) {
            let name = self.string(name);
            let member_defs: Vec<(u32, u32, u32)> = members
                .iter()
                .map(|(member, bytes)| (self.string(member), 0, *bytes * 8))
                .collect();
            self.push_struct(name, size, &member_defs);
        }

        /// A named struct whose members reference other type ids.
        fn add_nested_struct(
            &mut self,
            name: &str,
            size: u32,
            members: &[(&str, u32, u32)],
        ) -> u32 {
            let name = self.string(name);
            let member_defs: Vec<(u32, u32, u32)> = members
                .iter()
                .map(|(member, type_id, bytes)| (self.string(member), *type_id, *bytes * 8))
                .collect();
            self.push_struct(name, size, &member_defs)
        }

        /// An anonymous struct (the way BTF represents unnamed nested
        /// aggregates); members are `(name, byte offset)`.
        fn add_anon_struct(&mut self, size: u32, members: &[(&str, u32)]) -> u32 {
            let member_defs: Vec<(u32, u32, u32)> = members
                .iter()
                .map(|(member, bytes)| (self.string(member), 0, *bytes * 8))
                .collect();
            self.push_struct(0, size, &member_defs)
        }

        /// A function prototype with `params` then the `func` declaration
        /// pointing at it. Returns the function type id.
        fn add_function(&mut self, func: &str, params: &[&str]) -> u32 {
            self.next_id += 1;
            let proto_id = self.next_id;
            self.types.extend_from_slice(&0u32.to_le_bytes()); // anonymous
            let info = (KIND_FUNC_PROTO << 24) | params.len() as u32;
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&0u32.to_le_bytes()); // return type
            for param in params {
                let name = self.string(param);
                self.types.extend_from_slice(&name.to_le_bytes());
                self.types.extend_from_slice(&0u32.to_le_bytes()); // void *
            }
            self.next_id += 1;
            let name = self.string(func);
            self.types.extend_from_slice(&name.to_le_bytes());
            let info = KIND_FUNC << 24;
            self.types.extend_from_slice(&info.to_le_bytes());
            self.types.extend_from_slice(&proto_id.to_le_bytes());
            self.next_id
        }

        fn finish(self) -> Vec<u8> {
            let mut blob = Vec::new();
            blob.extend_from_slice(&BTF_MAGIC.to_le_bytes());
            blob.push(1);
            blob.push(0);
            blob.extend_from_slice(&(HEADER_LEN as u32).to_le_bytes());
            blob.extend_from_slice(&0u32.to_le_bytes()); // type_off
            blob.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
            blob.extend_from_slice(&(self.types.len() as u32).to_le_bytes()); // str_off
            blob.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
            blob.extend_from_slice(&self.types);
            blob.extend_from_slice(&self.strings);
            blob
        }
    }

    fn full_blob() -> Vec<u8> {
        let mut builder = Builder::new();
        builder.add_struct(
            "task_struct",
            0x1000,
            &[
                ("tgid", 64),
                ("pid", 68),
                ("real_parent", 80),
                ("nsproxy", 88),
                ("thread_pid", 96),
                ("mm", 104),
                ("comm", 112),
                ("flags", 120),
                ("thread_info", 0),
            ],
        );
        builder.add_struct("nsproxy", 64, &[("mnt_ns", 0), ("pid_ns_for_children", 8)]);
        builder.add_struct("mnt_namespace", 64, &[("ns", 0)]);
        builder.add_struct("ns_common", 32, &[("inum", 8)]);
        builder.add_struct("pid_namespace", 128, &[("ns", 0)]);
        builder.add_struct("pid", 64, &[("level", 8), ("numbers", 16)]);
        builder.add_struct("upid", 16, &[("ns", 0), ("nr", 8)]);
        builder.add_struct("mm_struct", 512, &[("exe_file", 200)]);
        builder.add_struct(
            "file",
            256,
            &[("f_inode", 40), ("f_path", 16), ("f_mode", 24)],
        );
        builder.add_struct("inode", 512, &[("i_ino", 64), ("i_sb", 40)]);
        builder.add_struct("super_block", 1024, &[("s_dev", 32)]);
        builder.add_struct(
            "dentry",
            128,
            &[("d_inode", 48), ("d_parent", 24), ("d_name", 32)],
        );
        builder.add_struct("qstr", 16, &[("len", 4), ("name", 8)]);
        builder.add_struct("path", 16, &[("dentry", 8)]);
        builder.add_struct("iattr", 48, &[("ia_valid", 0)]);
        builder.add_struct("thread_info", 32, &[("flags", 0), ("status", 16)]);
        builder.add_struct("linux_binprm", 128, &[("interp", 72)]);
        builder.finish()
    }

    #[test]
    fn resolves_all_offsets() {
        let resolution = resolve(&full_blob()).unwrap();
        assert!(resolution.missing.is_empty(), "{:?}", resolution.missing);
        let offsets = resolution.offsets;
        assert_eq!(offsets.task_tgid, 64);
        assert_eq!(offsets.task_comm, 112);
        assert_eq!(offsets.task_flags, 120);
        assert_eq!(offsets.task_thread_info_flags, 0);
        assert_eq!(offsets.task_thread_info_status, 16);
        assert_eq!(offsets.bprm_interp, 72);
        assert_eq!(offsets.nsproxy_mnt_ns, 0);
        assert_eq!(offsets.mnt_namespace_ns_inum, 8);
        assert_eq!(offsets.pid_level, 8);
        assert_eq!(offsets.pid_numbers, 16);
        assert_eq!(offsets.upid_ns, 0, "offset zero is a valid field offset");
        assert_eq!(offsets.upid_nr, 8);
        assert_eq!(offsets.upid_size, 16);
        assert_eq!(offsets.pid_namespace_ns_inum, 8);
        assert_eq!(offsets.mm_struct_exe_file, 200);
        assert_eq!(offsets.file_f_inode, 40);
        assert_eq!(offsets.file_f_mode, 24);
        assert_eq!(offsets.inode_i_ino, 64);
        assert_eq!(offsets.inode_i_sb, 40);
        assert_eq!(offsets.super_block_s_dev, 32);
        assert_eq!(offsets.dentry_d_inode, 48);
        assert_eq!(offsets.dentry_d_name, 32);
        assert_eq!(offsets.qstr_len, 4);
        assert_eq!(offsets.qstr_name, 8);
        assert_eq!(offsets.path_dentry, 8);
        assert_eq!(offsets.iattr_ia_valid, 0);
    }

    #[test]
    fn flattens_anonymous_nested_members() {
        // Kernel BTF represents `mm_struct` as an anonymous struct holding the
        // real members, so `exe_file` is only reachable through the nesting.
        let mut builder = Builder::new();
        let anon = builder.add_anon_struct(256, &[("exe_file", 40), ("arg_start", 56)]);
        builder.add_nested_struct("mm_struct", 512, &[("", anon, 0)]);
        builder.add_struct("task_struct", 1024, &[("mm", 128)]);
        builder.add_struct(
            "file",
            256,
            &[("f_inode", 40), ("f_path", 16), ("f_mode", 24)],
        );
        builder.add_struct("inode", 512, &[("i_ino", 64), ("i_sb", 40)]);
        builder.add_struct("super_block", 1024, &[("s_dev", 32)]);
        builder.add_struct(
            "dentry",
            128,
            &[("d_inode", 48), ("d_parent", 24), ("d_name", 32)],
        );
        builder.add_struct("qstr", 16, &[("len", 4), ("name", 8)]);
        builder.add_struct("path", 16, &[("dentry", 8)]);
        builder.add_struct("iattr", 48, &[("ia_valid", 0)]);

        let resolution = resolve(&builder.finish()).unwrap();
        assert_eq!(resolution.offsets.mm_struct_exe_file, 40);
        assert!(!resolution.missing.contains(&"mm_struct.exe_file"));
    }

    #[test]
    fn detects_inode_setattr_argument_bases_from_btf() {
        let mut old = Builder::new();
        old.add_function("security_inode_setattr", &["dentry", "attr"]);
        old.add_function("bpf_lsm_inode_setattr", &["dentry", "attr"]);
        let resolution = resolve(&old.finish()).unwrap();
        assert_eq!(resolution.setattr_probe_base, 0);
        assert_eq!(resolution.setattr_lsm_base, 0);

        let mut mixed = Builder::new();
        mixed.add_function("security_inode_setattr", &["idmap", "dentry", "attr"]);
        mixed.add_function("bpf_lsm_inode_setattr", &["dentry", "attr"]);
        let resolution = resolve(&mixed.finish()).unwrap();
        assert_eq!(resolution.setattr_probe_base, 1);
        assert_eq!(resolution.setattr_lsm_base, 0);

        // The full fixture has no function records: default to the old layout.
        let resolution = resolve(&full_blob()).unwrap();
        assert_eq!(resolution.setattr_probe_base, 0);
        assert_eq!(resolution.setattr_lsm_base, 0);
    }

    #[test]
    fn missing_fields_are_reported_and_sentineled() {
        let mut builder = Builder::new();
        builder.add_struct("task_struct", 4096, &[("tgid", 64)]);
        let resolution = resolve(&builder.finish()).unwrap();
        assert_eq!(resolution.offsets.task_tgid, 64);
        assert_eq!(resolution.offsets.task_comm, KernelOffsets::MISSING);
        assert!(resolution.missing.contains(&"task_struct.comm"));
        assert!(resolution.missing.contains(&"task_struct.flags"));
        assert!(resolution.missing.contains(&"nsproxy.mnt_ns"));
    }

    #[test]
    fn rejects_malformed_blobs() {
        assert!(matches!(resolve(&[]), Err(BtfError::Invalid(_))));
        // Valid header magic but a truncated type section.
        let mut blob = Builder::new().finish();
        blob[12..16].copy_from_slice(&4096u32.to_le_bytes());
        assert!(resolve(&blob).is_err());
    }
}
