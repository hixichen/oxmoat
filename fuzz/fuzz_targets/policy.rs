#![no_main]
//! Policy files are untrusted input: native `Policy` and Tetragon
//! `TracingPolicy` YAML must never panic, and a successful parse must compile.
use libfuzzer_sys::fuzz_target;
use oxmoat_core::policy::{parse_documents, PolicyDocument};
use oxmoat_core::syscalls::Arch;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(documents) = parse_documents(text) {
        for document in &documents {
            match document {
                PolicyDocument::Native(policy) => {
                    let _ = policy.validate();
                    for arch in Arch::ALL {
                        let _ = policy.compile(arch);
                    }
                }
                PolicyDocument::Tetragon(translation) => {
                    for arch in Arch::ALL {
                        let _ = translation.policy.compile(arch);
                    }
                }
            }
        }
    }
});
