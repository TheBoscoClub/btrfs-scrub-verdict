//! `#![forbid(unsafe_code)]` everywhere except the one `ioctl` module.
use std::fs;
use std::path::PathBuf;

fn src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn code_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with("//"))
}

#[test]
fn only_ioctl_rs_contains_unsafe_code() {
    for entry in fs::read_dir(src()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).unwrap();
        let uses_unsafe = code_lines(&text).any(|l| {
            let l = l
                .replace("forbid(unsafe_code)", "")
                .replace("deny(unsafe_code)", "")
                .replace("allow(unsafe_code)", "");
            l.contains("unsafe")
        });
        if name == "ioctl.rs" {
            assert!(uses_unsafe, "ioctl.rs is expected to hold the FFI");
            assert!(text.contains("#![allow(unsafe_code)]"));
        } else {
            assert!(!uses_unsafe, "{name} must not contain unsafe");
            let guard = if name == "lib.rs" {
                "#![deny(unsafe_code)]"
            } else {
                "#![forbid(unsafe_code)]"
            };
            assert!(text.contains(guard), "{name} lacks {guard}");
        }
    }
}
