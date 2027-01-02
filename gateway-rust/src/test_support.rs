// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Where a test finds a file of the repository outside this crate.
//!
//! A test file is read when the test runs, never embedded with
//! `include_str!`: the image build copies only what the gateway itself
//! needs (`tests/test_rust_build_context_complete.py`).

use std::path::{Path, PathBuf};

/// `rel` (relative to the repository root, the parent of this crate) as a
/// path. The caller's own read says so when the file is missing.
pub fn repo_file(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("gateway-rust has a parent directory")
        .join(rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repo_file_is_found_from_the_repository_root() {
        let table = repo_file("tests/fixtures/folder_entry_cases.json");
        assert!(table.ends_with("tests/fixtures/folder_entry_cases.json"));
        assert!(table.is_file(), "{}", table.display());
    }
}
