# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""One rule for a folder entry and for an allowed folder, in both crates.

The gateway and noo-cli are binary crates that share no code, so each carries
`folder_entry.rs`, byte for byte the same, and runs every row of
tests/fixtures/folder_entry_cases.json. The rule's mount prefixes are compared
here with what the compose files mount in the two services that get the
folders. Reads files only.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COPIES = (ROOT / "noo-cli/src/folder_entry.rs", ROOT / "gateway-rust/src/folder_entry.rs")
CASES = ROOT / "tests/fixtures/folder_entry_cases.json"
LAUNCH_RENDER = ROOT / "noo-cli/src/commands/launch_render.rs"
ONBOARD_STEPS = ROOT / "noo-cli/src/onboard/steps.rs"
LIB_CONFIG = ROOT / "scripts/lib-config.sh"


def service_block(path: Path, service: str) -> str:
    """The text of one service of a compose file, comments left out."""
    lines = [ln for ln in path.read_text().splitlines() if not ln.lstrip().startswith("#")]
    start = lines.index(f"  {service}:")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r" {0,2}\S", lines[i])), len(lines))
    return "\n".join(lines[start:end])


class FolderEntryCopies(unittest.TestCase):
    def test_both_copies_are_byte_identical(self) -> None:
        a, b = (p.read_bytes() for p in COPIES)
        self.assertGreater(len(a), 3000)
        self.assertEqual(a, b, "edit noo-cli/src/folder_entry.rs and gateway-rust/src/folder_entry.rs together")

    def test_both_copies_run_the_shared_cases(self) -> None:
        cases = json.loads(CASES.read_text())["cases"]
        names = [c["name"] for c in cases]
        self.assertEqual(len(names), len(set(names)), "each case has its own name")
        for field in ("host", "mount"):
            of_field = [c for c in cases if c["field"] == field]
            self.assertTrue(any("refused" in c for c in of_field) and any("refused" not in c for c in of_field), field)
        for path in COPIES:
            text = path.read_text()
            self.assertIn('repo_file("tests/fixtures/folder_entry_cases.json")', text)
            self.assertIn("fn every_shared_case_holds()", text)
            self.assertRegex((path.parent / "main.rs").read_text(), r"(?m)^mod folder_entry;$")

    def test_both_copies_run_the_shared_cases_of_an_allowed_folder(self) -> None:
        cases = json.loads(CASES.read_text())["allowed"]
        names = [c["name"] for c in cases]
        self.assertEqual(len(names), len(set(names)), "each case has its own name")
        for field in ("name", "path"):
            of_field = [c for c in cases if c["field"] == field]
            self.assertTrue(any("refused" in c for c in of_field) and any("refused" not in c for c in of_field), field)
        refused = {c["value"] for c in cases if "refused" in c}
        self.assertLessEqual({"/", "/home/alice/", "/mnt/c", "/mnt/c/users/alice"}, refused)
        for path in COPIES:
            self.assertIn("fn every_shared_allowed_case_holds()", path.read_text())

    def test_no_service_mount_is_at_or_around_a_folder_prefix(self) -> None:
        """A folder's mount never covers one of the product's own."""
        targets: set[str] = set()
        for name, service in (("docker-compose.cluster.yml", "gateway"), ("docker-compose.trellion.yml", "trellion")):
            found = re.findall(r"(?m)^ +- \S*?:(/[^:\s\"'}]+)(?::\w+)?[\"']?$", service_block(ROOT / name, service))
            self.assertGreater(len(found), 5, f"{name}: {service}")
            targets.update(t.rstrip("/") for t in found)
        self.assertIn("/app/docker-compose.override.yml", targets)
        for target in targets:
            for prefix in ("/user-dirs", "/workspace"):
                self.assertFalse(f"{target}/".startswith(f"{prefix}/") or f"{prefix}/".startswith(f"{target}/"), target)

    def test_every_writer_of_the_override_takes_its_volumes_from_one_function(self) -> None:
        """`volume_scalar` checks and quotes; no other code writes a volume."""
        render = LAUNCH_RENDER.read_text()
        self.assertIn("pub(crate) fn volume_scalar(", render)
        self.assertEqual(render.count(':{mode}")'), 1)
        steps = ONBOARD_STEPS.read_text().split("fn generate_compose_override(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("launch_render::volume_scalar(", steps)
        self.assertNotIn("- {h}", steps)
        shell = LIB_CONFIG.read_text().split("\nregen_compose_override() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("config launch-render override noomesh.yaml", shell)
        self.assertNotIn("python3", shell)


if __name__ == "__main__":
    unittest.main()
