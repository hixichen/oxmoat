//! Parse tracefs `events/<category>/<name>/format` files.
//!
//! Kernel tracepoint record layouts change between releases (and with config
//! options), so the agent reads the running kernel's `format` files at startup
//! and passes the offsets to the programs through the `TP_OFFSETS` map. No
//! tracepoint offsets are compiled into the eBPF object.

use oxmoat_common::TpOffsets;
use thiserror::Error;

/// Errors from parsing a `format` file.
#[derive(Debug, Error)]
pub enum FormatError {
    #[error("malformed tracepoint format line: {0}")]
    Malformed(String),
    #[error("missing tracepoint field {0:?}")]
    MissingField(&'static str),
    #[error("tracepoint field {0:?} is not a __data_loc field")]
    NotDataLoc(&'static str),
}

/// One field from a tracepoint record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// Byte offset relative to the start of the trace record.
    pub offset: u32,
    pub size: u32,
    /// `__data_loc`: the field stores a `(length << 16) | offset` pair.
    pub is_data_loc: bool,
}

/// A parsed tracepoint format.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Format {
    pub name: String,
    pub fields: Vec<Field>,
}

impl Format {
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name == name)
    }
}

/// Parse `format` file text.
#[tracing::instrument(skip_all, fields(bytes = text.len()))]
pub fn parse_format(text: &str) -> Result<Format, FormatError> {
    let mut format = Format::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("name:") {
            format.name = name.trim().to_owned();
            continue;
        }
        let Some(declaration) = line.strip_prefix("field:") else {
            // `ID:`, `print fmt:`, blank lines and comment lines.
            if line.starts_with("print fmt:") {
                break;
            }
            continue;
        };
        format.fields.push(parse_field(declaration)?);
    }
    if format.fields.is_empty() {
        return Err(FormatError::Malformed(
            "no `field:` lines found; is this a tracepoint format file?".to_owned(),
        ));
    }
    Ok(format)
}

fn parse_field(declaration: &str) -> Result<Field, FormatError> {
    let mut parts = declaration.split(';');
    let decl = parts
        .next()
        .ok_or_else(|| FormatError::Malformed(declaration.to_owned()))?
        .trim();
    let field_type = decl
        .split_whitespace()
        .next()
        .ok_or_else(|| FormatError::Malformed(declaration.to_owned()))?;
    let is_data_loc =
        decl.split_whitespace().any(|token| token == "__data_loc") || field_type == "__data_loc";

    let mut name = decl
        .split_whitespace()
        .last()
        .ok_or_else(|| FormatError::Malformed(declaration.to_owned()))?
        .trim_start_matches('*')
        .to_owned();
    if name.ends_with(']') {
        if let Some(bracket) = name.rfind('[') {
            name.truncate(bracket);
        }
    }
    if name.is_empty() {
        return Err(FormatError::Malformed(declaration.to_owned()));
    }

    let mut offset = None;
    let mut size = None;
    for part in parts {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("offset:") {
            offset = parse_number(value, declaration)?;
        } else if let Some(value) = part.strip_prefix("size:") {
            size = parse_number(value, declaration)?;
        }
    }
    Ok(Field {
        name,
        offset: offset.ok_or_else(|| FormatError::Malformed(declaration.to_owned()))?,
        size: size.ok_or_else(|| FormatError::Malformed(declaration.to_owned()))?,
        is_data_loc,
    })
}

fn parse_number(value: &str, declaration: &str) -> Result<Option<u32>, FormatError> {
    value
        .trim()
        .parse::<u32>()
        .map(Some)
        .map_err(|_| FormatError::Malformed(declaration.to_owned()))
}

/// Build the `TP_OFFSETS` payload from the `sched_process_exec` and
/// `sched_process_fork` formats of the running kernel.
pub fn tp_offsets(exec: &Format, fork: &Format) -> Result<TpOffsets, FormatError> {
    let filename = exec
        .field("filename")
        .ok_or(FormatError::MissingField("filename"))?;
    if !filename.is_data_loc {
        return Err(FormatError::NotDataLoc("filename"));
    }
    let child_pid = fork
        .field("child_pid")
        .ok_or(FormatError::MissingField("child_pid"))?;
    let child_comm = fork
        .field("child_comm")
        .ok_or(FormatError::MissingField("child_comm"))?;
    let parent_comm = fork.field("parent_comm");
    let parent_pid = fork.field("parent_pid");

    Ok(TpOffsets {
        exec_filename_loc: filename.offset,
        fork_parent_comm: parent_comm
            .filter(|field| !field.is_data_loc)
            .map_or(0, |field| field.offset),
        fork_parent_pid: parent_pid.map_or(0, |field| field.offset),
        fork_child_comm: if child_comm.is_data_loc {
            0
        } else {
            child_comm.offset
        },
        fork_child_comm_loc: if child_comm.is_data_loc {
            child_comm.offset
        } else {
            0
        },
        fork_child_pid: child_pid.offset,
        // Filled by `sys_enter_offsets` when the fallback tracepoint is used.
        sys_enter_id: 0,
        sys_enter_args: 0,
    })
}

/// Offsets of the `raw_syscalls/sys_enter` record fields used by the
/// tracepoint fallback when `raw_tp/sys_enter` is unavailable (DESIGN §14.2).
pub fn sys_enter_offsets(format: &Format) -> Result<(u32, u32), FormatError> {
    let id = format.field("id").ok_or(FormatError::MissingField("id"))?;
    let args = format
        .field("args")
        .ok_or(FormatError::MissingField("args"))?;
    if args.size < 8 {
        return Err(FormatError::Malformed(
            "raw_syscalls/sys_enter args is not an array of 64-bit values".to_owned(),
        ));
    }
    Ok((id.offset, args.offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXEC_5_15: &str =
        include_str!("../tests/fixtures/tracepoints/5.15_sched_process_exec.format");
    const FORK_5_15: &str =
        include_str!("../tests/fixtures/tracepoints/5.15_sched_process_fork.format");
    const EXEC_6_8: &str =
        include_str!("../tests/fixtures/tracepoints/6.8_sched_process_exec.format");
    const FORK_6_8: &str =
        include_str!("../tests/fixtures/tracepoints/6.8_sched_process_fork.format");
    const FORK_DATA_LOC: &str =
        include_str!("../tests/fixtures/tracepoints/6.13_sched_process_fork_dataloc.format");

    #[test]
    fn parses_exec_format() {
        let format = parse_format(EXEC_5_15).unwrap();
        assert_eq!(format.name, "sched_process_exec");
        let filename = format.field("filename").unwrap();
        assert_eq!(filename.offset, 8);
        assert_eq!(filename.size, 4);
        assert!(filename.is_data_loc);
        assert_eq!(format.field("pid").unwrap().offset, 12);
        assert_eq!(format.field("old_pid").unwrap().offset, 16);
        assert!(!format.field("common_pid").unwrap().is_data_loc);
    }

    #[test]
    fn parses_static_and_dynamic_fork_variants() {
        let static_fork = parse_format(FORK_5_15).unwrap();
        assert_eq!(static_fork.field("parent_comm").unwrap().offset, 8);
        assert_eq!(static_fork.field("parent_comm").unwrap().size, 16);
        assert!(!static_fork.field("parent_comm").unwrap().is_data_loc);
        assert_eq!(static_fork.field("child_comm").unwrap().offset, 28);
        assert_eq!(static_fork.field("child_pid").unwrap().offset, 44);

        let dynamic_fork = parse_format(FORK_DATA_LOC).unwrap();
        assert_eq!(dynamic_fork.field("parent_comm").unwrap().offset, 8);
        assert!(dynamic_fork.field("parent_comm").unwrap().is_data_loc);
        assert_eq!(dynamic_fork.field("child_comm").unwrap().offset, 16);
        assert_eq!(dynamic_fork.field("child_comm").unwrap().size, 4);
        assert!(dynamic_fork.field("child_comm").unwrap().is_data_loc);
        assert_eq!(dynamic_fork.field("child_pid").unwrap().offset, 20);
    }

    #[test]
    fn builds_offsets_for_both_kernel_generations() {
        let old = tp_offsets(
            &parse_format(EXEC_5_15).unwrap(),
            &parse_format(FORK_5_15).unwrap(),
        )
        .unwrap();
        assert_eq!(
            old,
            TpOffsets {
                exec_filename_loc: 8,
                fork_parent_comm: 8,
                fork_parent_pid: 24,
                fork_child_comm: 28,
                fork_child_comm_loc: 0,
                fork_child_pid: 44,
                sys_enter_id: 0,
                sys_enter_args: 0,
            }
        );

        let new = tp_offsets(
            &parse_format(EXEC_6_8).unwrap(),
            &parse_format(FORK_DATA_LOC).unwrap(),
        )
        .unwrap();
        assert_eq!(
            new,
            TpOffsets {
                exec_filename_loc: 8,
                fork_parent_comm: 0,
                fork_parent_pid: 12,
                fork_child_comm: 0,
                fork_child_comm_loc: 16,
                fork_child_pid: 20,
                sys_enter_id: 0,
                sys_enter_args: 0,
            }
        );
    }

    #[test]
    fn new_kernel_formats_match_old_layout() {
        let old = tp_offsets(
            &parse_format(EXEC_5_15).unwrap(),
            &parse_format(FORK_5_15).unwrap(),
        )
        .unwrap();
        let new = tp_offsets(
            &parse_format(EXEC_6_8).unwrap(),
            &parse_format(FORK_6_8).unwrap(),
        )
        .unwrap();
        assert_eq!(old, new);
    }

    #[test]
    fn rejects_missing_or_non_data_loc_fields() {
        let exec = parse_format(EXEC_5_15).unwrap();
        let mut fork = parse_format(FORK_5_15).unwrap();
        fork.fields.retain(|field| field.name != "child_pid");
        assert!(matches!(
            tp_offsets(&exec, &fork),
            Err(FormatError::MissingField("child_pid"))
        ));

        let mut static_exec = parse_format(EXEC_5_15).unwrap();
        static_exec
            .fields
            .iter_mut()
            .find(|field| field.name == "filename")
            .unwrap()
            .is_data_loc = false;
        assert!(matches!(
            tp_offsets(&static_exec, &parse_format(FORK_5_15).unwrap()),
            Err(FormatError::NotDataLoc("filename"))
        ));
    }

    #[test]
    fn resolves_sys_enter_offsets() {
        let text = "\
name: sys_enter
ID: 8
format:
	field:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
	field:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
	field:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

	field:long id;\toffset:8;\tsize:8;\tsigned:1;
	field:unsigned long args[6];\toffset:16;\tsize:48;\tsigned:0;
";
        let format = parse_format(text).unwrap();
        assert_eq!(sys_enter_offsets(&format).unwrap(), (8, 16));

        let mut missing = format.clone();
        missing.fields.retain(|field| field.name != "args");
        assert!(matches!(
            sys_enter_offsets(&missing),
            Err(FormatError::MissingField("args"))
        ));
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            parse_format("nothing here"),
            Err(FormatError::Malformed(_))
        ));
        assert!(matches!(
            parse_format("field:char comm[16];\toffset:oops;\tsize:16;"),
            Err(FormatError::Malformed(_))
        ));
    }
}
