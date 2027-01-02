# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""The config keys only an admin person writes are the ones their readers use.

The gateway lists them as `(section, key)` in `PERSON_CONFIG_KEYS`. The names
are compared here with what reads them: the worker's tool risk classifier, the
file tools' policy and the launcher's mounts. Reads files only.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETTINGS = ROOT / "gateway-rust/src/routes/settings.rs"
LOCAL_FILES = ROOT / "gateway-rust/src/local_files.rs"
GATEWAY_CONFIG = ROOT / "gateway-rust/src/config.rs"
LAUNCH_RENDER = ROOT / "noo-cli/src/commands/launch_render.rs"
FOLDER_ENTRY = ROOT / "gateway-rust/src/folder_entry.rs"
CONFIG = ROOT / "src/noomesh/config.py"
WORKER_POOL = ROOT / "src/noomesh/gateway/worker_pool.py"


def person_keys() -> dict[str, set[str]]:
    listed = re.search(r"const PERSON_CONFIG_KEYS: &\[\(&str, &str\)\] = &\[(.*?)\];", SETTINGS.read_text(), re.S)
    assert listed, "PERSON_CONFIG_KEYS not found"
    out: dict[str, set[str]] = {}
    for section, key in re.findall(r'\("(\w+)", "(\w+)"\)', listed.group(1)):
        out.setdefault(section, set()).add(key)
    return out


def between(path: Path, start: str, end: str) -> str:
    """The text of `path` from `start` up to the next `end`."""
    text = path.read_text()
    assert start in text, f"{start!r} not found in {path.name}"
    return text.split(start, 1)[1].split(end, 1)[0]


class PersonConfigKeys(unittest.TestCase):
    def test_every_tool_list_the_worker_classifies_with_is_listed(self) -> None:
        read = set(re.findall(r"(\w+_risk_tools)=sec\.\1", WORKER_POOL.read_text()))
        self.assertTrue(read)
        self.assertEqual(read, person_keys()["security"])
        declared = between(CONFIG, "class SecurityConfig(BaseModel):", "\nclass ")
        for key in read:
            self.assertRegex(declared, rf"(?m)^    {key}: list\[str\]")

    def test_every_setting_the_file_policy_reads_is_listed(self) -> None:
        body = between(LOCAL_FILES, "pub fn from_config(", "\n    }\n")
        read = set(re.findall(r"cfg\s*\.(\w+)\s*\.(\w+)", body))
        self.assertEqual(
            read,
            {
                ("tools", "allowed_paths"),
                ("watched_folders", "enabled"),
                ("watched_folders", "folders"),
                ("workspace", "path"),
            },
        )
        # `workspace.path()` is computed; these are the settings it reads.
        computed = between(GATEWAY_CONFIG, "pub fn path(&self) -> String {", "\n    }\n")
        workspace = set(re.findall(r"self\.(\w+)", computed))
        self.assertEqual(workspace, {"enabled", "mount"})
        listed = person_keys()
        for section, key in read:
            self.assertIn(key, listed[section])
        self.assertLessEqual(workspace, listed["workspace"])

    def test_every_setting_the_launcher_mounts_from_is_listed(self) -> None:
        body = between(LAUNCH_RENDER, "fn declared_mounts(", "\n}\n")
        listed = person_keys()
        for var, section in (("wf", "watched_folders"), ("ws", "workspace")):
            read = set(re.findall(rf'\b{var}\.get\("(\w+)"\)', body))
            self.assertTrue(read, section)
            self.assertLessEqual(read, listed[section], section)

    def test_the_list_of_allowed_folders_is_a_persons_section(self) -> None:
        """The list is a whole section, so it is in the lists of sections."""
        read = re.findall(r'config\.get\("(\w+)"\)', between(FOLDER_ENTRY, "fn listed_folders(", "\n}\n"))
        self.assertEqual(read, ["allowed_folders"])
        for name in ("PERSON_CONFIG_SECTIONS", "GATED_CONFIG_SECTIONS"):
            listed = between(SETTINGS, f"const {name}: &[&str] =", "];")
            self.assertIn('"allowed_folders"', listed, name)


if __name__ == "__main__":
    unittest.main()
