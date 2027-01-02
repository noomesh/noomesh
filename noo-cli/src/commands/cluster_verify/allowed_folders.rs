// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The `allowed folders` controller row: does `allowed_folders` cover every
//! folder `noomesh.yaml` puts to use, and is each listed folder still the
//! folder it names ([`crate::allowed_folders`])? A warning, in the words the
//! start prints.

use super::{ok, warn, Check};
use std::path::Path;

const NAME: &str = "allowed folders";

/// The row for the install at `root`.
pub(super) fn row(root: &Path) -> Check {
    let text = std::fs::read_to_string(root.join("noomesh.yaml")).unwrap_or_default();
    judge(&crate::allowed_folders::warnings_in(&text))
}

fn judge(warnings: &[String]) -> Check {
    if warnings.is_empty() {
        return ok(NAME, "no folder in use is outside allowed_folders");
    }
    warn(NAME, warnings.join(" "), Some(format!("`{}`", crate::allowed_folders::REVIEW)))
}

#[cfg(test)]
mod tests {
    use super::super::Verdict;
    use super::*;

    /// Mutations: answer OK for a folder outside the list, or for a list that
    /// cannot be read; drop the row from the controller's checks.
    #[test]
    fn a_folder_outside_the_list_warns_and_names_the_command() {
        let dir = crate::private_tmp::Dir::new("noo-verify-folders").expect("a folder");
        assert_eq!(row(dir.path()).verdict, Verdict::Ok, "no file");
        for (text, want) in [
            ("workspace: {enabled: false, host: /srv/noo-verify-test, mount: /workspace}\n", Verdict::Ok),
            ("allowed_folders: []\n", Verdict::Ok),
            ("workspace: {enabled: true, host: /srv/noo-verify-test, mount: /workspace}\n", Verdict::Warn),
            ("tools: {allowed_paths: [/data]}\n", Verdict::Warn),
            ("allowed_folders: [{name: a, path: /srv/noo-verify-test/not-there}]\n", Verdict::Warn),
            ("allowed_folders: /srv\n", Verdict::Warn),
        ] {
            std::fs::write(dir.path().join("noomesh.yaml"), text).expect("written");
            let check = row(dir.path());
            assert_eq!(check.verdict, want, "{text}: {}", check.detail);
            assert_eq!(check.remedy.as_deref(), (want == Verdict::Warn).then_some("`noo folders review`"), "{text}");
        }
        let verify = crate::test_src::own_code(include_str!("../cluster_verify.rs"));
        assert!(verify.contains("checks.push(allowed_folders::row(&crate::envfile::repo_root()));"));
    }
}
