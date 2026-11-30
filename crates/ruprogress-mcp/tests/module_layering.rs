//! Pins the module layering recorded in `docs/adr/0010-policy-leaf-module.md`:
//! `policy` is a leaf, `config` depends on nothing else in the crate, and the
//! stdio transport stays below `tools`, `oauth` and `logging`. The scan is
//! textual and skips comment lines, so a doc mention is not a dependency.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};

const ADR: &str = "docs/adr/0010-policy-leaf-module.md";

fn src(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(relative)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn code_lines(path: &Path) -> Vec<(usize, String)> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .zip(1_usize..)
        .filter(|(line, _)| !line.trim_start().starts_with("//"))
        .map(|(line, line_no)| (line_no, line.to_owned()))
        .collect()
}

#[test]
fn policy_imports_nothing_from_the_crate() {
    let mut files = Vec::new();
    rust_files(&src("policy"), &mut files);
    assert!(!files.is_empty(), "src/policy has no sources to scan");
    for file in files {
        for (line_no, line) in code_lines(&file) {
            assert!(
                !line.contains("crate::"),
                "{}:{line_no}: `policy` must not import from the rest of the crate; see {ADR}\n  {line}",
                file.display()
            );
        }
    }
}

#[test]
fn config_imports_only_policy_from_the_crate() {
    let file = src("config.rs");
    for (line_no, line) in code_lines(&file) {
        for (at, _) in line.match_indices("crate::") {
            assert!(
                line[at + "crate::".len()..].starts_with("policy::"),
                "{}:{line_no}: `config` may import only `crate::policy`; see {ADR}\n  {line}",
                file.display()
            );
        }
    }
}

#[test]
fn stdio_transport_imports_no_higher_layer() {
    let file = src("transport/stdio.rs");
    for (line_no, line) in code_lines(&file) {
        for banned in ["crate::tools", "crate::oauth", "crate::logging"] {
            assert!(
                !line.contains(banned),
                "{}:{line_no}: the stdio transport must not import `{banned}`; see {ADR}\n  {line}",
                file.display()
            );
        }
    }
}
