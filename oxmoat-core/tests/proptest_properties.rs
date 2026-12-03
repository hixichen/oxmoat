//! L2 property tests (DESIGN §12.1): parsers and compilers must never panic on
//! untrusted input, and successful parses must be stable across runs.
//!
//! `PROPTEST_CASES` overrides the default case count (1000; nightly runs 10k).

use globset::Glob;
use oxmoat_core::caps::{
    config_flag, detect_syscall_prefix, error_injection_has, has_symbol, lsm_has_bpf,
    parse_tracepoint_id, parse_uname_release,
};
use oxmoat_core::control::parse_request;
use oxmoat_core::decode::decode;
use oxmoat_core::firecracker::{
    cgroup_jail_path, detect as detect_firecracker, identify, jail_root_from_exe, parse_cgroup,
    parse_ns_inode, parse_status, Activity, ExecContext, Firecracker, JailTable, Signal,
};
use oxmoat_core::gvisor::proto::{common, container, sentry, syscall};
use oxmoat_core::gvisor::wire::{self, Decoded};
use oxmoat_core::http::{parse_request_head, Method, Route};
use oxmoat_core::metrics::Registry;
use oxmoat_core::policy::tetragon::TracingPolicy;
use oxmoat_core::policy::{parse_documents, Policy, PolicyDocument};
use oxmoat_core::syscalls::Arch;
use oxmoat_core::tracepoint::parse_format;
use oxmoat_core::verifier::parse_verifier_stats;
use proptest::prelude::*;
use prost::Message;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000)
}

fn config() -> ProptestConfig {
    ProptestConfig::with_cases(cases())
}

fn yaml_text() -> impl Strategy<Value = String> {
    prop::collection::vec(any::<char>(), 0..400).prop_map(|chars| chars.into_iter().collect())
}

fn path_text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec!['a', 'b', '/', '.', '*', '?', '[', ']', '0', '-']),
        1..80,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

const NATIVE: &str = r#"
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: generated
    paths: ["/tmp/proptest/**"]
    ops: [read, write, create, rename, unlink, chmod, chown]
    action: observe
containerExec:
  action: observe
"#;

proptest! {
    #![proptest_config(config())]

    // Native policy YAML: parse/validate/compile never panic, and a successful
    // compile is deterministic.
    #[test]
    fn native_policy_yaml_never_panics(text in yaml_text()) {
        if let Ok(policy) = Policy::from_yaml_str(&text) {
            if policy.validate().is_ok() {
                for arch in Arch::ALL {
                    if let Ok(first) = policy.compile(arch) {
                        let second = policy.compile(arch).expect("same input compiles twice");
                        prop_assert_eq!(first, second);
                    }
                }
            }
        }
    }

    // Tetragon YAML: parse/translate/compile never panic; translate→compile is
    // stable for both architectures.
    #[test]
    fn tetragon_policy_yaml_never_panics(text in yaml_text()) {
        if let Ok(tracing) = TracingPolicy::from_yaml_str(&text) {
            if let Ok(translation) = tracing.translate() {
                for arch in Arch::ALL {
                    if let Ok(first) = translation.policy.compile(arch) {
                        let second = translation
                            .policy
                            .compile(arch)
                            .expect("translated policy compiles twice");
                        prop_assert_eq!(first, second);
                    }
                }
            }
        }
    }

    #[test]
    fn policy_document_parsing_never_panics(text in yaml_text()) {
        if let Ok(documents) = parse_documents(&text) {
            for document in &documents {
                match document {
                    PolicyDocument::Native(policy) => {
                        let _ = policy.validate();
                    }
                    PolicyDocument::Tetragon(translation) => {
                        for arch in Arch::ALL {
                            let _ = translation.policy.compile(arch);
                        }
                    }
                }
            }
        }
    }

    // Control-socket messages never panic; a successful parse is stable.
    #[test]
    fn control_request_never_panics(text in yaml_text()) {
        if let Ok(first) = parse_request(&text) {
            let second = parse_request(&text).expect("same request parses twice");
            prop_assert_eq!(first, second);
        }
    }

    // Verifier statistics parsing over arbitrary verifier-log text.
    #[test]
    fn verifier_text_never_panics(text in yaml_text()) {
        if let Some(stats) = parse_verifier_stats(&text) {
            prop_assert!(stats.limit_insns > 0);
            prop_assert!(stats.limit_fraction() >= 0.0);
        }
    }

    #[test]
    fn verifier_stats_round_trip(processed in 0u32..1_000_000u32) {
        let text = format!("processed {processed} insns (limit 1000000) max_states_per_insn 3");
        let stats = parse_verifier_stats(&text).expect("structured stats parse");
        prop_assert_eq!(stats.processed_insns, processed);
        prop_assert_eq!(stats.limit_insns, 1_000_000);
    }

    // /proc, kernel-config, kallsyms and tracefs text parsers.
    #[test]
    fn proc_and_tracefs_parsers_never_panic(text in yaml_text()) {
        let _ = parse_uname_release(&text);
        let _ = config_flag(&text, "CONFIG_BPF_LSM");
        let _ = lsm_has_bpf(&text);
        let _ = has_symbol(&text, "security_file_open");
        let _ = detect_syscall_prefix(&text);
        let _ = error_injection_has(&text, "__arm64_sys_ptrace");
        let _ = parse_tracepoint_id(&text);
        let _ = parse_format(&text);
    }

    // HTTP request parsing: garbage never panics; a successful parse obeys the
    // method/path contract.
    #[test]
    fn http_request_parsing_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..5000)) {
        if let Ok(request) = parse_request_head(&bytes) {
            prop_assert!(request.path.len() <= oxmoat_core::http::MAX_TARGET_BYTES);
            match request.method {
                Method::Get => prop_assert!(Route::parse(&request.path).is_some()),
                Method::Other => {}
            }
        }
    }

    // Prometheus rendering escapes arbitrary label values and emits no bare
    // newline inside a sample.
    #[test]
    fn metrics_rendering_never_panics(value in yaml_text(), number in any::<u64>()) {
        let mut registry = Registry::new();
        registry.counter(
            "oxmoat_proptest_total",
            "property test",
            &[("value", value.as_str())],
            number,
        );
        registry.gauge("oxmoat_proptest_gauge", "property test", &[], number as f64);
        let rendered = registry.render();
        for line in rendered.lines() {
            prop_assert!(!line.contains('\n'));
        }
        prop_assert!(rendered.contains("oxmoat_proptest_total"));
    }

    // Path/glob matching: a generated pattern either fails to compile or is
    // matched deterministically, and policy validation never panics.
    #[test]
    fn path_and_glob_matching_never_panics(pattern in path_text(), path in path_text()) {
        if let Ok(glob) = Glob::new(&pattern) {
            let matcher = glob.compile_matcher();
            let first = matcher.is_match(&path);
            let second = glob.compile_matcher().is_match(&path);
            prop_assert_eq!(first, second);
        }
        let policy = NATIVE.replace("/tmp/proptest/**", &format!("/{pattern}"));
        if let Ok(parsed) = Policy::from_yaml_str(&policy) {
            let _ = parsed.validate();
        }
    }

    // Ring-buffer decoding over arbitrary bytes.
    #[test]
    fn event_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        if let Ok(decoded) = decode(&bytes) {
            prop_assert!(!decoded.kind().is_empty());
            let _ = decoded.header().kind;
        }
    }

    // Syscall tables: for any number, the name it resolves to maps back to the
    // same number, on both supported native architectures.
    #[test]
    fn syscall_tables_round_trip(nr in any::<u16>(), which in 0usize..2) {
        let arch = Arch::ALL[which];
        if let Some(name) = arch.name(nr) {
            prop_assert_eq!(arch.nr(name), Some(nr));
        }
    }

    // gVisor wire input is untrusted (gVisor asks monitors to assume the
    // Sentry may be compromised). Decoding any bytes must terminate without a
    // panic and must never allocate beyond the message limit.
    #[test]
    fn gvisor_wire_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = wire::decode_handshake(&bytes);
        if let Ok((header, decoded)) = wire::decode_datagram(&bytes) {
            let _ = wire::message_type_name(header.message_type);
            let _ = oxmoat_core::gvisor::point::map(decoded, Arch::X86_64);
        }
    }

    // encode -> decode round trip for the mapped protobuf types.
    #[test]
    fn gvisor_points_round_trip(
        tgid in any::<i32>(),
        tid in any::<i32>(),
        sysno in any::<u64>(),
        arg in any::<u64>(),
        path in "[a-z/]{0,40}",
        container_id in "[a-z0-9]{0,40}",
    ) {
        let context = common::ContextData {
            time_ns: 1_700_000_000_000_000_000,
            thread_id: tid,
            thread_group_id: tgid,
            container_id,
            process_name: "p".to_owned(),
            ..Default::default()
        };
        let open = syscall::Open {
            context_data: Some(context.clone()),
            exit: None,
            sysno,
            fd: -100,
            fd_path: String::new(),
            pathname: path.clone(),
            flags: 0,
            mode: 0,
        };
        let bytes = wire::encode_datagram(
            common::MessageType::MessageSyscallOpen as u16,
            7,
            &open.encode_to_vec(),
        );
        let (header, decoded) = wire::decode_datagram(&bytes).unwrap();
        prop_assert_eq!(header.dropped_count, 7);
        match decoded {
            Decoded::Open(value) => {
                prop_assert_eq!(value.pathname, path.clone());
                prop_assert_eq!(value.context_data.unwrap().thread_group_id, tgid);
            }
            other => prop_assert!(false, "wrong type {other:?}"),
        }

        let raw = syscall::Syscall {
            context_data: Some(context),
            exit: None,
            sysno,
            arg1: arg,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
            arg6: 0,
        };
        let bytes = wire::encode_datagram(
            common::MessageType::MessageSyscallRaw as u16,
            0,
            &raw.encode_to_vec(),
        );
        match wire::decode_datagram(&bytes).unwrap().1 {
            Decoded::RawSyscall(value) => prop_assert_eq!(value.arg1, arg),
            other => prop_assert!(false, "wrong type {other:?}"),
        }

        let start = container::Start {
            context_data: Some(common::ContextData {
                thread_group_id: tgid,
                ..Default::default()
            }),
            id: "c".to_owned(),
            cwd: "/".to_owned(),
            args: vec![],
            env: vec![],
            terminal: false,
        };
        let bytes = wire::encode_datagram(
            common::MessageType::MessageContainerStart as u16,
            0,
            &start.encode_to_vec(),
        );
        prop_assert!(matches!(
            wire::decode_datagram(&bytes).unwrap().1,
            Decoded::ContainerStart(_)
        ));

        let exec = sentry::ExecveInfo {
            context_data: Some(common::ContextData {
                thread_group_id: tgid,
                ..Default::default()
            }),
            binary_path: path,
            ..Default::default()
        };
        let bytes = wire::encode_datagram(
            common::MessageType::MessageSentryExec as u16,
            0,
            &exec.encode_to_vec(),
        );
        prop_assert!(matches!(
            wire::decode_datagram(&bytes).unwrap().1,
            Decoded::SentryExec(_)
        ));
    }


    // Firecracker parsers and identity: arbitrary /proc text, argv and paths
    // never panic; a successful parse is deterministic.
    #[test]
    fn firecracker_proc_and_identity_never_panic(
        status in yaml_text(),
        cgroup in yaml_text(),
        ns in yaml_text(),
        exe in path_text(),
        argv in prop::collection::vec(path_text(), 0..8),
    ) {
        let parsed = parse_status(&status);
        prop_assert_eq!(parsed.clone(), parse_status(&status));
        let lines = parse_cgroup(&cgroup);
        let _ = cgroup_jail_path(&lines);
        let _ = parse_ns_inode(&ns);
        let config = Firecracker::default();
        let root = jail_root_from_exe(&exe, &config);
        if let Some(root) = root {
            prop_assert!(root.root.to_string_lossy().ends_with("/root"));
        }
        let context = ExecContext {
            exe: exe.clone(),
            argv,
            uid: 1000,
            gid: 1000,
            cgroup,
            mnt_ns: 1,
            pid_ns: 2,
            net_ns: 3,
            start_time: 4,
            parent_comm: None,
            parent_exe: None,
            host_mnt_ns: 0,
        };
        if let Some(identity) = identify(&context, &config) {
            let mut table = JailTable::default();
            table.upsert(oxmoat_core::firecracker::JailRecord::from_identity(
                &identity, 42, 0,
            ));
            let record = table.by_tgid(42);
            for activity in [
                Activity::Exec {
                    member: true,
                    descendant: false,
                    filename: &exe,
                },
                Activity::Fork {
                    creates_process: Some(true),
                },
                Activity::Seccomp {
                    mode: Some(2),
                    no_seccomp_arg: false,
                },
                Activity::Signal { signo: 31 },
            ] {
                let _ = detect_firecracker(record, &activity, &config);
            }
        }
        // The signal labels are a closed set, not user input.
        for signal in [
            Signal::Exec,
            Signal::Fork,
            Signal::FileEscape,
            Signal::CredentialChange,
            Signal::NamespaceChange,
            Signal::DangerousSyscall,
            Signal::Seccomp,
            Signal::Network,
            Signal::Drift,
            Signal::HostTamper,
            Signal::JailerConfig,
        ] {
            prop_assert!(!signal.rule().is_empty());
            prop_assert!(!signal.as_str().is_empty());
        }
    }

}
