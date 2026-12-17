# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 PersonifAI LLC

"""i83 E1e: the Linux applier installs the vendor CLI the controller staged.

The `vendor_install` block of scripts/noo-apply.sh is lifted out between its
markers and run unprivileged against a temp root (VENDOR_ROOT / VENDOR_BIN
redirected, VENDOR_OWN=0), with fake artefacts and manifests in the exact
layout noo-cli's `cluster_vendor::manifest_text` writes (one key per line,
which is also `json.dumps(indent=2)`). The wrapper text it writes is pinned
here to the same strings `cluster_vendor::wrapper_script`'s tests pin, so the
Mac and Linux wrappers cannot drift.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
APPLIER = REPO / "scripts" / "noo-apply.sh"
ELF = b"\x7fELF" + b"\x00" * 60


def block() -> str:
    m = re.search(r"# BEGIN vendor_install\n(.*?)# END vendor_install", APPLIER.read_text(), re.S)
    assert m, "vendor_install is not delimited in noo-apply.sh"
    return m.group(1)


def tgz(members: dict[str, bytes], top_symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            t.addfile(info, io.BytesIO(data))
        for name, target in (top_symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            t.addfile(info)
    return buf.getvalue()


def manifest(**kv: str | None) -> str:
    return json.dumps(kv, indent=2) + "\n"


def cli_manifest(payload: bytes, name: str, version: str, entry: str, unpack: str = "tgz",
                 fmt: str = "tarball") -> str:
    return manifest(kind=name, name=name, version=version, sha256=hashlib.sha256(payload).hexdigest(),
                    format=fmt, unpack=unpack, entry=entry)


def stage(tmp: Path, files: dict[str, bytes | str]) -> Path:
    d = tmp / "files"
    if d.exists():
        for f in d.iterdir():
            f.unlink()
    d.mkdir(exist_ok=True)
    for k, v in files.items():
        (d / k).write_bytes(v.encode() if isinstance(v, str) else v)
    return d


def run(tmp: Path, files_dir: Path, func: str = "apply") -> subprocess.CompletedProcess:
    body = {
        "apply": f'vendor_check "{files_dir}" || exit $?\nvendor_apply "{files_dir}" || exit $?',
        "check": f'vendor_check "{files_dir}" || exit $?',
        # The install step on its own, without the bundle check before it.
        "install": f'vendor_install "{files_dir}/vendor-cli" "{files_dir}/vendor-cli-manifest" vendor-cli || exit $?',
        # What the report step does after a bundle that carried nothing.
        "report": "vendor_report_installed",
        "apply_report": f'vendor_check "{files_dir}" || exit $?\nvendor_apply "{files_dir}" || exit $?\nvendor_report_installed',
    }[func]
    script = f"""set -eu
logger() {{ :; }}
binary_shas=""; applied=""
note_binary_sha() {{ binary_shas="$binary_shas $1=$(sha256sum "$2" | awk '{{print $1}}')"; }}
{block()}
VENDOR_ROOT="{tmp}/opt/noo/vendor"; VENDOR_BIN="{tmp}/usr/local/bin"; VENDOR_OWN=0
mkdir -p "$VENDOR_BIN"
{body}
echo "applied:$applied"
echo "binary-sha:$binary_shas"
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


def test_a_native_cli_installs_with_a_wrapper_and_is_idempotent(tmp_path: Path) -> None:
    art = tgz({"copilot": ELF})
    d = stage(tmp_path, {"vendor-cli": art, "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")})
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    root = tmp_path / "opt/noo/vendor/copilot/1.0.0"
    assert (root / "copilot").read_bytes() == ELF
    assert (root / ".noo-sha256").read_text().strip() == hashlib.sha256(art).hexdigest()
    wrapper = tmp_path / "usr/local/bin/copilot"
    assert wrapper.stat().st_mode & 0o777 == 0o755
    assert wrapper.read_text() == (
        "#!/bin/sh\n"
        "# noomesh vendor wrapper: copilot 1.0.0, staged by the controller; do not edit\n"
        f'exec "{tmp_path}/opt/noo/vendor/copilot/1.0.0/copilot" "$@"\n'
    )
    assert "applied: vendor-cli\n" in r.stdout
    assert "vendor-cli: copilot 1.0.0 installed" in r.stdout
    assert f"vendor-cli={hashlib.sha256(art).hexdigest()}" in r.stdout
    # Same bundle again: a no-op, said so.
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert "applied: vendor-cli=unchanged\n" in r.stdout
    assert "unchanged — already installed, nothing to do" in r.stdout
    assert not list((tmp_path / "usr/local/bin").glob(".*.next"))


def test_two_clis_in_one_bundle_each_install_from_their_own_slot(tmp_path: Path) -> None:
    """A node can carry chosen vendor CLIs whatever its placement names: the
    bundle carries one slot per CLI, each verified against its own manifest."""
    cop = tgz({"copilot": ELF})
    cod = tgz({"bin/codex": ELF + b"codex"})
    d = stage(tmp_path, {
        "vendor-cli": cod, "vendor-cli-manifest": cli_manifest(cod, "codex", "0.46.0", "bin/codex"),
        "vendor-cli-2": cop, "vendor-cli-2-manifest": cli_manifest(cop, "copilot", "1.0.0", "copilot"),
    })
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "opt/noo/vendor/codex/0.46.0/bin/codex").read_bytes() == ELF + b"codex"
    assert (tmp_path / "opt/noo/vendor/copilot/1.0.0/copilot").read_bytes() == ELF
    assert "/codex/0.46.0/bin/codex" in (tmp_path / "usr/local/bin/codex").read_text()
    assert "/copilot/1.0.0/copilot" in (tmp_path / "usr/local/bin/copilot").read_text()
    assert "applied: vendor-cli vendor-cli-2\n" in r.stdout
    assert "vendor-cli: codex 0.46.0 installed" in r.stdout
    assert "vendor-cli-2: copilot 1.0.0 installed" in r.stdout
    assert f"vendor-cli={hashlib.sha256(cod).hexdigest()}" in r.stdout
    assert f"vendor-cli-2={hashlib.sha256(cop).hexdigest()}" in r.stdout
    # Again: both unchanged, each said so.
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert "applied: vendor-cli=unchanged vendor-cli-2=unchanged\n" in r.stdout
    # A later bundle carrying only slot 2 leaves codex installed (nothing
    # uninstalls), and slot 2 alone is applied.
    d = stage(tmp_path, {"vendor-cli-2": cop, "vendor-cli-2-manifest": cli_manifest(cop, "copilot", "1.0.0", "copilot")})
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert "applied: vendor-cli-2=unchanged\n" in r.stdout
    assert (tmp_path / "usr/local/bin/codex").exists()


def test_a_tampered_second_slot_refuses_the_bundle_before_anything(tmp_path: Path) -> None:
    good = tgz({"copilot": ELF})
    bad = tgz({"bin/codex": ELF})
    d = stage(tmp_path, {
        "vendor-cli": good, "vendor-cli-manifest": cli_manifest(good, "copilot", "1.0.0", "copilot"),
        "vendor-cli-2": bad + b"x", "vendor-cli-2-manifest": cli_manifest(bad, "codex", "0.46.0", "bin/codex"),
    })
    r = run(tmp_path, d)
    assert r.returncode == 65 and "REFUSED vendor-cli-2" in r.stderr and "does not hash" in r.stderr, r.stderr
    assert not (tmp_path / "opt").exists(), "the check runs before slot 1 installs"
    # Slot 2 without its manifest, and two slots carrying the same CLI.
    r = run(tmp_path, stage(tmp_path, {"vendor-cli-2": ELF}), "check")
    assert r.returncode == 65 and "REFUSED vendor-cli-2" in r.stderr and "must ride together" in r.stderr
    r = run(tmp_path, stage(tmp_path, {
        "vendor-cli": good, "vendor-cli-manifest": cli_manifest(good, "copilot", "1.0.0", "copilot"),
        "vendor-cli-3": good, "vendor-cli-3-manifest": cli_manifest(good, "copilot", "1.0.0", "copilot"),
    }), "check")
    assert r.returncode == 65 and "a second slot carries copilot" in r.stderr, r.stderr


def test_a_new_version_replaces_the_wrapper_and_prunes_the_old(tmp_path: Path) -> None:
    a1 = tgz({"bin/codex": ELF})
    d = stage(tmp_path, {"vendor-cli": a1, "vendor-cli-manifest": cli_manifest(a1, "codex", "0.1.0", "bin/codex")})
    assert run(tmp_path, d).returncode == 0
    a2 = tgz({"bin/codex": ELF + b"v2"})
    d = stage(tmp_path, {"vendor-cli": a2, "vendor-cli-manifest": cli_manifest(a2, "codex", "0.2.0", "bin/codex")})
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    vd = tmp_path / "opt/noo/vendor/codex"
    assert sorted(p.name for p in vd.iterdir()) == ["0.2.0"]
    assert "/codex/0.2.0/bin/codex" in (tmp_path / "usr/local/bin/codex").read_text()


def test_a_single_binary_unpack_none(tmp_path: Path) -> None:
    d = stage(tmp_path, {"vendor-cli": ELF,
                         "vendor-cli-manifest": cli_manifest(ELF, "claude", "2.0.0", "claude", unpack="none", fmt="binary")})
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "opt/noo/vendor/claude/2.0.0/claude").read_bytes() == ELF


def test_a_payload_that_does_not_hash_to_its_manifest_is_refused_before_anything(tmp_path: Path) -> None:
    art = tgz({"copilot": ELF})
    d = stage(tmp_path, {"vendor-cli": art + b"tampered",
                         "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")})
    r = run(tmp_path, d, "check")
    assert r.returncode == 65 and "does not hash" in r.stderr
    assert not (tmp_path / "opt").exists()


def test_a_payload_without_its_manifest_is_refused(tmp_path: Path) -> None:
    r = run(tmp_path, stage(tmp_path, {"vendor-cli": ELF}), "check")
    assert r.returncode == 65 and "must ride together" in r.stderr


def test_values_that_would_escape_or_shadow_are_refused(tmp_path: Path) -> None:
    art = tgz({"copilot": ELF})
    for kw, why in [
        ({"entry": "../../etc/passwd"}, "entry is not a plain relative path"),
        ({"entry": "/usr/bin/id"}, "entry is not a plain relative path"),
        ({"name": "noo-gateway"}, "would shadow a noomesh binary"),
        ({"version": "1.0;id"}, "is not a plain version"),
        ({"unpack": "rar"}, "is not tgz, zip or none"),
    ]:
        fields = json.loads(cli_manifest(art, "copilot", "1.0.0", "copilot"))
        fields.update(kw)
        r = run(tmp_path, stage(tmp_path, {"vendor-cli": art, "vendor-cli-manifest": manifest(**fields)}), "check")
        assert r.returncode == 65 and why in r.stderr, (kw, r.stderr)


def test_a_non_elf_native_entry_is_refused(tmp_path: Path) -> None:
    art = tgz({"copilot": b"#!/bin/sh\necho hi\n"})
    r = run(tmp_path, stage(tmp_path, {"vendor-cli": art,
                                       "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")}))
    assert r.returncode == 65 and "not an ELF executable" in r.stderr
    assert not (tmp_path / "usr/local/bin/copilot").exists()
    assert not (tmp_path / "opt/noo/vendor/copilot/1.0.0").exists()


def test_an_archive_that_climbs_out_is_refused(tmp_path: Path) -> None:
    for art, why in ((tgz({"../escape": ELF, "copilot": ELF}), "outside its own directory"),
                     (tgz({"copilot": ELF}, top_symlinks={"evil": "/etc"}), "absolute symlink")):
        r = run(tmp_path, stage(tmp_path, {"vendor-cli": art,
                                           "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")}))
        assert r.returncode == 65 and why in r.stderr, r.stderr
        assert not (tmp_path / "escape").exists() and not (tmp_path / "opt/noo/escape").exists()


def test_the_applier_runs_the_check_before_installing_and_the_step_after() -> None:
    text = APPLIER.read_text()
    check = text.index('vendor_check "$WORK/files" || exit 65')
    # The check runs with the other shape checks, before verify-only's exit
    # (the last point before the first write); the install runs after it.
    verify_only_exit = text.index('if [ "$VERIFY_ONLY" = 1 ]; then', check)
    assert check < verify_only_exit < text.index('vendor_apply "$WORK/files" || exit $?')
    # Production paths: /opt/noo/vendor and /usr/local/bin, root-owned.
    assert re.search(r"^VENDOR_ROOT=/opt/noo/vendor$", block(), re.M)
    assert re.search(r"^VENDOR_BIN=/usr/local/bin$", block(), re.M)
    assert re.search(r"^VENDOR_OWN=1 ", block(), re.M)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def reported(out: str) -> dict[str, str]:
    """The pairs after the last `binary-sha:`, parsed as the controller does."""
    line = out[out.rfind("binary-sha:"):].splitlines()[0]
    return dict(p.split("=", 1) for p in line[len("binary-sha:"):].split() if "=" in p)


def install_two(tmp: Path) -> tuple[bytes, bytes]:
    cod = tgz({"bin/codex": ELF + b"codex"})
    cop = tgz({"copilot": ELF})
    d = stage(tmp, {
        "vendor-cli": cod, "vendor-cli-manifest": cli_manifest(cod, "codex", "0.46.0", "bin/codex"),
        "vendor-cli-2": cop, "vendor-cli-2-manifest": cli_manifest(cop, "copilot", "1.0.0", "copilot"),
    })
    r = run(tmp, d)
    assert r.returncode == 0, r.stderr
    return cod, cop


def test_a_carried_cli_is_stated_by_name_as_well_as_by_slot(tmp_path: Path) -> None:
    """Guards the `vendor/$_va_n=` line in vendor_apply_slot."""
    # A bundle that carries codex in the THIRD slot: slot and name are both stated.
    cod2 = tgz({"bin/codex": ELF + b"codex"})
    d = stage(tmp_path, {"vendor-cli-3": cod2, "vendor-cli-3-manifest": cli_manifest(cod2, "codex", "0.46.0", "bin/codex")})
    r = run(tmp_path, d)
    got = reported(r.stdout)
    assert got["vendor-cli-3"] == sha(cod2) and got["vendor/codex"] == sha(cod2), r.stdout


def test_a_bundle_without_vendor_slots_still_states_every_installed_cli(tmp_path: Path) -> None:
    """The proof must survive an applier-only or key-only bundle: guards
    vendor_report_installed, called from the report_installed block."""
    cod, cop = install_two(tmp_path)
    d = stage(tmp_path, {})
    r = run(tmp_path, d, "report")
    assert r.returncode == 0, r.stderr
    got = reported(r.stdout)
    assert got == {"vendor/codex": sha(cod), "vendor/copilot": sha(cop)}, r.stdout
    # Names and shas only: no path of this node appears in the line.
    line = r.stdout[r.stdout.rfind("binary-sha:"):]
    assert str(tmp_path) not in line and "/" not in line.replace("vendor/", "")


def test_a_carried_cli_is_not_restated(tmp_path: Path) -> None:
    cod, cop = install_two(tmp_path)
    d = stage(tmp_path, {"vendor-cli": cod, "vendor-cli-manifest": cli_manifest(cod, "codex", "0.46.0", "bin/codex")})
    r = run(tmp_path, d, "apply_report")
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("vendor/codex=") == 1, r.stdout
    assert reported(r.stdout)["vendor/copilot"] == sha(cop)


def test_a_cli_failing_the_intact_check_states_nothing(tmp_path: Path) -> None:
    """Each case breaks one condition of the intact check in
    vendor_report_installed on a fresh node; only the CLI left whole is
    stated."""
    def fresh(tag: str) -> tuple[Path, bytes, bytes]:
        t = tmp_path / tag
        t.mkdir()
        cod, cop = install_two(t)
        return t, cod, cop

    def only(t: Path) -> dict[str, str]:
        return reported(run(t, stage(t, {}), "report").stdout)

    cases = {
        "no-sha": lambda d: (d / ".noo-sha256").unlink(),
        "bad-sha": lambda d: (d / ".noo-sha256").write_text("not-a-sha\n"),
        "no-entry": lambda d: (d / "copilot").unlink(),
        "not-exec": lambda d: (d / "copilot").chmod(0o644),
    }
    for tag, break_it in cases.items():
        t, cod, _ = fresh(tag)
        break_it(t / "opt/noo/vendor/copilot/1.0.0")
        assert only(t) == {"vendor/codex": sha(cod)}, tag
    # A directory replaced by a symlink states nothing.
    t, _, cop = fresh("symlink")
    cod_dir = t / "opt/noo/vendor/codex/0.46.0"
    cod_dir.rename(t / "elsewhere")
    cod_dir.symlink_to(t / "elsewhere")
    assert only(t) == {"vendor/copilot": sha(cop)}
    # A wrapper this applier did not write states nothing.
    t, _, cop = fresh("foreign")
    (t / "usr/local/bin/codex").write_text("#!/bin/sh\nexec /opt/other \"$@\"\n")
    assert only(t) == {"vendor/copilot": sha(cop)}


def test_a_bundle_that_omits_a_cli_does_not_remove_it(tmp_path: Path) -> None:
    """Omission is not uninstall: guards vendor_apply (loops only over the
    slots the bundle carries) and vendor_prune (runs only for a carried
    slot). Another CLI's bundle leaves codex, its wrapper and its tree alone."""
    cod, cop = install_two(tmp_path)
    cop2 = tgz({"copilot": ELF + b"v2"})
    d = stage(tmp_path, {"vendor-cli": cop2, "vendor-cli-manifest": cli_manifest(cop2, "copilot", "1.1.0", "copilot")})
    r = run(tmp_path, d, "apply_report")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "opt/noo/vendor/codex/0.46.0/bin/codex").read_bytes() == ELF + b"codex"
    assert "/codex/0.46.0/bin/codex" in (tmp_path / "usr/local/bin/codex").read_text()
    assert reported(r.stdout)["vendor/codex"] == sha(cod)
    # And a bundle with no vendor slot at all.
    r = run(tmp_path, stage(tmp_path, {}), "apply_report")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "opt/noo/vendor/codex/0.46.0/bin/codex").exists()
    assert (tmp_path / "usr/local/bin/codex").exists()


def test_a_carried_cli_is_still_verified_before_install(tmp_path: Path) -> None:
    """Guards vendor_check/vendor_install: a payload that does not hash to
    its manifest is refused and nothing is stated or installed, whatever the
    node reported before."""
    cod, cop = install_two(tmp_path)
    bad = tgz({"bin/codex": ELF + b"evil"})
    d = stage(tmp_path, {"vendor-cli": bad, "vendor-cli-manifest": cli_manifest(cod, "codex", "0.47.0", "bin/codex")})
    r = run(tmp_path, d, "apply_report")
    assert r.returncode != 0
    assert not (tmp_path / "opt/noo/vendor/codex/0.47.0").exists()


def test_the_report_stays_free_of_shell_warnings_for_any_file_in_the_vendor_bin(tmp_path: Path) -> None:
    """Guards the first-bytes test in vendor_report_installed and
    vendor_prune: a file whose first bytes include NUL reaches no command
    substitution, so the applier's stderr (and the report cut from it) stays
    empty, and only this applier's own wrappers are stated."""
    sha_ok = "ab" * 32
    ver = tmp_path / "opt/noo/vendor/examplecli/1.0.0"
    ver.mkdir(parents=True)
    (ver / "examplecli").write_text("#!/bin/sh\n")
    (ver / "examplecli").chmod(0o755)
    (ver / ".noo-sha256").write_text(sha_ok + "\n")
    bindir = tmp_path / "usr/local/bin"
    bindir.mkdir(parents=True)
    wrapper = bindir / "examplecli"
    wrapper.write_text(
        "#!/bin/sh\n# noomesh vendor wrapper: examplecli 1.0.0, staged by the controller; do not edit\n"
        f'exec "{tmp_path}/opt/noo/vendor/examplecli/1.0.0/examplecli" "$@"\n')
    wrapper.chmod(0o755)
    # Files whose first nine bytes carry NUL: one ELF-like, one that starts like
    # a wrapper and then holds NUL on its marker line, one all NUL.
    (bindir / "compiled").write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00" * 4)
    (bindir / "nulled").write_bytes(b"#!/bin/sh\n# noomesh vendor wrapper: x\x00y 1.0.0\n")
    (bindir / "zeros").write_bytes(b"\x00" * 64)
    (bindir / "shortnul").write_bytes(b"#!/bi\x00n/sh")
    r = run(tmp_path, stage(tmp_path, {}), "report")
    assert r.returncode == 0, r.stderr
    assert r.stderr == "", r.stderr
    assert reported(r.stdout) == {"vendor/examplecli": sha_ok}, r.stdout
    assert "compiled" not in r.stdout and "nulled" not in r.stdout


def wrapper_lines(tmp: Path, name: str) -> list[str]:
    return (tmp / "usr/local/bin" / name).read_text().splitlines()


def test_a_cli_whose_entry_file_is_a_symlink_states_nothing(tmp_path: Path) -> None:
    """The intact check wants the entry to be a regular file: a symlink to an
    executable file elsewhere still reads as a file and as executable, so only
    the symlink test refuses it."""
    cod, cop = install_two(tmp_path)
    entry = tmp_path / "opt/noo/vendor/copilot/1.0.0/copilot"
    target = tmp_path / "opt/noo/vendor/codex/0.46.0/bin/codex"
    assert target.is_file() and target.stat().st_mode & 0o111
    entry.unlink()
    entry.symlink_to(target)
    r = run(tmp_path, stage(tmp_path, {}), "report")
    assert r.returncode == 0, r.stderr
    assert reported(r.stdout) == {"vendor/codex": sha(cod)}, r.stdout
    # The sha file as a symlink to a well-formed one states nothing either.
    t = tmp_path / "again"
    t.mkdir()
    cod, cop = install_two(t)
    f = t / "opt/noo/vendor/copilot/1.0.0/.noo-sha256"
    real = t / "elsewhere-sha"
    real.write_text(sha(cop) + "\n")
    f.unlink()
    f.symlink_to(real)
    assert reported(run(t, stage(t, {}), "report").stdout) == {"vendor/codex": sha(cod)}


def test_a_wrapper_with_the_right_start_but_another_marker_line_states_nothing(tmp_path: Path) -> None:
    """The second line must open with the applier's marker. A line that has the
    `name version,` shape without the marker would otherwise parse as a name
    and a version, and the exec line and the files all agree."""
    cod, cop = install_two(tmp_path)
    lines = wrapper_lines(tmp_path, "copilot")
    assert lines[1].startswith("# noomesh vendor wrapper: copilot 1.0.0,")
    for tag, second in {
        "no-marker": "copilot 1.0.0, staged by the controller; do not edit",
        "other-marker": "# vendor wrapper: copilot 1.0.0, staged by the controller; do not edit",
    }.items():
        (tmp_path / "usr/local/bin/copilot").write_text("\n".join([lines[0], second, lines[2]]) + "\n")
        r = run(tmp_path, stage(tmp_path, {}), "report")
        assert r.returncode == 0 and r.stderr == "", r.stderr
        assert reported(r.stdout) == {"vendor/codex": sha(cod)}, (tag, r.stdout)
    # The unedited wrapper is stated, so the cases above differ only in line 2.
    (tmp_path / "usr/local/bin/copilot").write_text("\n".join(lines) + "\n")
    assert reported(run(tmp_path, stage(tmp_path, {}), "report").stdout) == {"vendor/codex": sha(cod), "vendor/copilot": sha(cop)}


def test_a_wrapper_with_the_right_marker_but_another_exec_line_states_nothing(tmp_path: Path) -> None:
    """The third line must be the exec of this version's directory. A bare
    entry name is a well-formed relative path that names a real file in the
    directory, so only the exec shape refuses it; so does an exec of a path
    elsewhere or of another version."""
    cod, cop = install_two(tmp_path)
    lines = wrapper_lines(tmp_path, "copilot")
    assert lines[2].startswith('exec "') and lines[2].endswith('" "$@"')
    root = tmp_path / "opt/noo/vendor"
    for tag, third in {
        "bare-entry": "copilot",
        "elsewhere": 'exec "/opt/other/copilot" "$@"',
        "other-version": f'exec "{root}/copilot/9.9.9/copilot" "$@"',
        "no-args": f'exec "{root}/copilot/1.0.0/copilot"',
    }.items():
        (tmp_path / "usr/local/bin/copilot").write_text("\n".join(lines[:2] + [third]) + "\n")
        r = run(tmp_path, stage(tmp_path, {}), "report")
        assert r.returncode == 0 and r.stderr == "", r.stderr
        assert reported(r.stdout) == {"vendor/codex": sha(cod)}, (tag, r.stdout)


def test_the_bundle_check_alone_refuses_a_payload_that_does_not_hash_to_its_manifest(tmp_path: Path) -> None:
    """The bundle check judges the hash on its own, with no install after it."""
    art = tgz({"copilot": ELF})
    for payload in (art + b"tampered", b""):
        d = stage(tmp_path, {"vendor-cli": payload,
                             "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")})
        r = run(tmp_path, d, "check")
        assert r.returncode == 65, (payload, r.stdout, r.stderr)
        assert "REFUSED vendor-cli" in r.stderr and "does not hash to its manifest" in r.stderr, r.stderr
        assert not (tmp_path / "opt").exists() and not (tmp_path / "usr/local/bin/copilot").exists()
    # The same bundle with the right payload passes that check.
    d = stage(tmp_path, {"vendor-cli": art, "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")})
    assert run(tmp_path, d, "check").returncode == 0


def test_the_install_step_alone_refuses_a_payload_that_does_not_hash_to_its_manifest(tmp_path: Path) -> None:
    """The install step verifies the payload itself, without the bundle check
    before it: nothing is unpacked, installed or wrapped."""
    art = tgz({"copilot": ELF})
    for payload in (art + b"tampered", tgz({"copilot": ELF + b"other"})):
        d = stage(tmp_path, {"vendor-cli": payload,
                             "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")})
        r = run(tmp_path, d, "install")
        assert r.returncode == 65, (r.stdout, r.stderr)
        assert "REFUSED vendor-cli" in r.stderr and "is not the manifest's" in r.stderr, r.stderr
        assert not (tmp_path / "opt").exists() and not (tmp_path / "usr/local/bin/copilot").exists()
    # The right payload installs through the same call.
    d = stage(tmp_path, {"vendor-cli": art, "vendor-cli-manifest": cli_manifest(art, "copilot", "1.0.0", "copilot")})
    r = run(tmp_path, d, "install")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "opt/noo/vendor/copilot/1.0.0/copilot").read_bytes() == ELF


def test_a_sha_file_with_nul_bytes_is_read_without_a_shell_warning_and_by_its_cleaned_content(tmp_path: Path) -> None:
    """Both reads of `.noo-sha256` (the report's, and the install step's
    already-installed test) drop NUL before the shell sees it: no warning on
    stderr, and the cleaned content is what is judged."""
    cod, cop = install_two(tmp_path)
    shaf = tmp_path / "opt/noo/vendor/copilot/1.0.0/.noo-sha256"
    # NUL inside, at the end and before the newline: the cleaned content is the sha.
    for raw in (sha(cop)[:20].encode() + b"\x00" + sha(cop)[20:].encode() + b"\n",
                sha(cop).encode() + b"\x00\x00\n", b"\x00" + sha(cop).encode() + b"\n"):
        shaf.write_bytes(raw)
        r = run(tmp_path, stage(tmp_path, {}), "report")
        assert r.returncode == 0, r.stderr
        assert r.stderr == "" and "null byte" not in r.stderr, r.stderr
        assert reported(r.stdout) == {"vendor/codex": sha(cod), "vendor/copilot": sha(cop)}, (raw, r.stdout)
    # Cleaned content that is not a sha states nothing, still with no warning.
    shaf.write_bytes(b"ab\x00cd\n")
    r = run(tmp_path, stage(tmp_path, {}), "report")
    assert r.stderr == "" and reported(r.stdout) == {"vendor/codex": sha(cod)}, (r.stderr, r.stdout)
    # The install step: the same bundle over a sha file with NUL in it is
    # unchanged, quietly.
    shaf.write_bytes(sha(cop)[:30].encode() + b"\x00" + sha(cop)[30:].encode() + b"\n")
    d = stage(tmp_path, {"vendor-cli": cop, "vendor-cli-manifest": cli_manifest(cop, "copilot", "1.0.0", "copilot")})
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert r.stderr == "" and "applied: vendor-cli=unchanged\n" in r.stdout, (r.stderr, r.stdout)


def test_pruning_with_a_binary_file_in_the_vendor_bin_is_free_of_shell_warnings(tmp_path: Path) -> None:
    """The prune step runs on an install of a new version, past binary files
    in the bin directory: no warning on stderr, a version a wrapper still names
    stays, and one nothing names goes."""
    a1 = tgz({"bin/codex": ELF + b"v1"})
    d = stage(tmp_path, {"vendor-cli": a1, "vendor-cli-manifest": cli_manifest(a1, "codex", "0.1.0", "bin/codex")})
    assert run(tmp_path, d).returncode == 0
    vd = tmp_path / "opt/noo/vendor/codex"
    bindir = tmp_path / "usr/local/bin"
    # A second wrapper of the applier's still names 0.1.0; 0.0.5 is named by none.
    (bindir / "codex-pinned").write_text((bindir / "codex").read_text())
    (bindir / "codex-pinned").chmod(0o755)
    (vd / "0.0.5").mkdir()
    (vd / "0.0.5/stale").write_text("x")
    # Files with NUL in their first nine bytes, which sort on both sides of the wrappers.
    (bindir / "a-compiled").write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00" * 4)
    (bindir / "b-nulled").write_bytes(b"#!/bin/sh\n# noomesh vendor wrapper: x\x00y 1.0.0\n")
    (bindir / "z-zeros").write_bytes(b"\x00" * 64)
    (bindir / "z-shortnul").write_bytes(b"#!/bi\x00n/sh")
    a2 = tgz({"bin/codex": ELF + b"v2"})
    d = stage(tmp_path, {"vendor-cli": a2, "vendor-cli-manifest": cli_manifest(a2, "codex", "0.2.0", "bin/codex")})
    r = run(tmp_path, d)
    assert r.returncode == 0, r.stderr
    assert r.stderr == "" and "null byte" not in r.stderr, r.stderr
    assert sorted(p.name for p in vd.iterdir()) == ["0.1.0", "0.2.0"], "the named version stays, the unnamed one goes"
    assert "/codex/0.2.0/bin/codex" in (bindir / "codex").read_text()
    # Once nothing names 0.1.0, the next install removes it.
    (bindir / "codex-pinned").unlink()
    a3 = tgz({"bin/codex": ELF + b"v3"})
    d = stage(tmp_path, {"vendor-cli": a3, "vendor-cli-manifest": cli_manifest(a3, "codex", "0.3.0", "bin/codex")})
    r = run(tmp_path, d)
    assert r.returncode == 0 and r.stderr == "", r.stderr
    assert sorted(p.name for p in vd.iterdir()) == ["0.3.0"]
