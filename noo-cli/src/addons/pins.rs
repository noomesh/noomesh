// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The controller's add-on pins.
//!
//! Two kinds of file sit beside `stack.lock` in the install root:
//!   * `addons.lock`: for each pinned add-on, the version, the stack tag it is
//!     pinned for, its images as `name: ref@digest`, and the index of the
//!     entitlement key that signed the lock (0 = current). JSON. The launcher
//!     reads it only through `noo addons launch-pins`, which re-verifies it.
//!   * `addon-locks/<addon>-<sha12>.json` and `.json.sig`: the verified lock,
//!     byte for byte, named by its content hash, kept so `noo addons verify`
//!     and the launcher can re-verify it offline against the installed
//!     entitlement. The pin records the full hash (`lock_sha256`).
//!
//! The pair is atomic: a new lock is cached under a NEW name first (the one
//! the old pin names is never touched), then `addons.lock` is replaced by
//! rename, then superseded cache files are removed. A crash or a failed write
//! at any point leaves an old pin whose lock is intact, never a pin whose
//! lock looks tampered with. The read-modify-write of `addons.lock` holds an
//! exclusive `flock` on `.addons.lock.lck`. Every file write is a temporary
//! file plus rename and takes `stack.lock`'s permissions.
//!
//! A bundle lock (`noo-addon-lock/2`) also brings the add-on's files (its
//! compose overlay at least). They are materialised under
//! `<root>/addons/<addon>/` ([`materialise`]), never into the core slice,
//! after the pin moves, by swapping in a fully written directory. The
//! launcher composes `<root>/addons/<addon>/docker-compose.yml`, and every
//! offline check holds those bytes to the cached signed lock, so a file
//! edited on disk (or left over from another version) refuses like a
//! tampered lock.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::addon_lock::VerifiedLock;

pub const PINS_FILE: &str = "addons.lock";
pub const CACHE_DIR: &str = "addon-locks";
/// Where bundle files are materialised: `<root>/addons/<addon>/<name>`.
pub const ADDONS_DIR: &str = "addons";

/// One add-on's pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub version: String,
    /// The stack tag this pin was resolved for.
    pub stack: String,
    /// Image name to its `ref@sha256:…`.
    pub images: BTreeMap<String, String>,
    pub key_index: usize,
    /// The trusted key that signed the lock (hex), kept beside `key_index`
    /// because an index moves when the trusted keys change. A pin written
    /// before this field has none (i358: two dev builds of one version switch
    /// without `--allow-downgrade` only against a pin that names its key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// sha256 (hex) of the cached lock bytes this pin was made from.
    pub lock_sha256: String,
    /// The root the images were pulled from when it is not the signed
    /// registry: the entitlement's `pull` root (the vendor's add-on registry
    /// proxy). Docker records the pulled reference, and a digest reference
    /// cannot be retagged onto another host, so compose must run
    /// [`Pin::local_ref`]. Not signed content; absent = the registry, and a
    /// CLI that predates it ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pulled_from: Option<String>,
    /// Set when the lock verified only against a development key (i163 part
    /// A): that key's expiry, unix seconds. Never written to `addons.lock`:
    /// it is decided on every verification against the keys trusted then.
    #[serde(skip)]
    pub dev_expires_at: Option<i64>,
}

impl Pin {
    pub fn from_verified(v: &VerifiedLock, stack_tag: &str, lock_bytes: &[u8], pulled_from: Option<String>) -> Pin {
        Pin {
            version: v.lock.version.clone(),
            stack: stack_tag.trim().to_string(),
            images: v.lock.images.clone(),
            key_index: v.key_index,
            signer: Some(v.signer.clone()),
            lock_sha256: sha256_hex(lock_bytes),
            pulled_from,
            dev_expires_at: v.dev_expires_at,
        }
    }

    /// A signed image ref (`images` value) as docker holds it on this
    /// controller: the same ref with the host swapped to `pulled_from`'s
    /// (the pull root is the registry's path on another host).
    pub fn local_ref(&self, reference: &str) -> String {
        let Some(host) = self.pulled_from.as_deref().and_then(|p| p.trim().split('/').next()).filter(|h| !h.is_empty()) else {
            return reference.to_string();
        };
        match reference.split_once('/') {
            Some((_, rest)) => format!("{host}/{rest}"),
            None => reference.to_string(),
        }
    }

    /// `images` as docker holds them ([`Pin::local_ref`]): what compose
    /// runs and what the running-container check compares with.
    pub fn local_images(&self) -> BTreeMap<String, String> {
        self.images.iter().map(|(k, r)| (k.clone(), self.local_ref(r))).collect()
    }

    /// The first image's digest, short, for listings.
    pub fn short_digest(&self) -> String {
        self.images
            .values()
            .next()
            .and_then(|r| r.rsplit_once("@sha256:"))
            .map(|(_, h)| format!("sha256:{}", h.get(..12).unwrap_or(h)))
            .unwrap_or_default()
    }
}

pub type Pins = BTreeMap<String, Pin>;

pub fn pins_path(root: &Path) -> PathBuf {
    root.join(PINS_FILE)
}

pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn cache_paths(root: &Path, addon: &str, sha: &str) -> (PathBuf, PathBuf) {
    let d = root.join(CACHE_DIR);
    let short = sha.get(..12).unwrap_or(sha);
    (d.join(format!("{addon}-{short}.json")), d.join(format!("{addon}-{short}.json.sig")))
}

/// The pins on disk. A missing file is no pins; an unreadable one is an
/// error, never "no pins": a launcher that read garbage as empty would
/// refuse for the wrong reason, and an upgrade would lose the downgrade
/// guard.
pub fn read(root: &Path) -> Result<Pins, String> {
    let p = pins_path(root);
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{} is not a pins file: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Pins::new()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// The verified lock a pin names, as `(lock bytes, sig text)`; `Err` says
/// what is wrong (missing, or bytes that no longer hash to the pin).
pub fn cached_lock(root: &Path, addon: &str, pin: &Pin) -> Result<(Vec<u8>, String), String> {
    let (l, s) = cache_paths(root, addon, &pin.lock_sha256);
    let lock = std::fs::read(&l).map_err(|e| format!("{addon}'s verified lock {} is missing ({e})", l.display()))?;
    let sig = std::fs::read_to_string(&s).map_err(|e| format!("{addon}'s lock signature {} is missing ({e})", s.display()))?;
    if sha256_hex(&lock) != pin.lock_sha256 {
        return Err(format!("{addon}'s cached lock {} was altered: it no longer hashes to its pin", l.display()));
    }
    Ok((lock, sig))
}

/// The mode new files take: `stack.lock`'s when it exists, else 0644 (what
/// `stack_lock` writes under the usual umask).
#[cfg(unix)]
fn mode_like_stack_lock(root: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(root.join("stack.lock")).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o644)
}

/// Write `bytes` to `path` atomically, with `stack.lock`'s permissions.
pub fn write_atomic(root: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or_else(|| format!("{} has no directory", path.display()))?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("pins");
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(mode_like_stack_lock(root)))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

fn write(root: &Path, pins: &Pins) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(pins).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write_atomic(root, &pins_path(root), &bytes)
}

/// An exclusive advisory lock on `<root>/.addons.lock.lck`, held for the
/// life of the value, so two writers never interleave a read-modify-write.
struct FileLock(std::fs::File, Option<crate::lock_holder::Holding>);

impl FileLock {
    fn take(root: &Path) -> Result<FileLock, String> {
        let p = root.join(".addons.lock.lck");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        #[cfg(unix)]
        let holder = {
            // Waits as long as it takes; names the holder after a short grace.
            let record = crate::lock_holder::sidecar_for(&p);
            crate::lock_holder::flock_waiting(&f, &record).map_err(|e| format!("{}: {e}", p.display()))?;
            Some(crate::lock_holder::publish(&record))
        };
        #[cfg(not(unix))]
        let holder = None;
        Ok(FileLock(f, holder))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if let Some(h) = self.1.as_mut() {
            h.release();
        }
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd as _;
            // SAFETY: unlocking our own descriptor.
            unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

/// Set `addon`'s pin from a verified lock: cache the lock under its content
/// name, replace `addons.lock` (other pins kept), then drop superseded cache
/// files. Under the pins lock throughout.
pub fn set_pin(root: &Path, addon: &str, pin: &Pin, lock: &[u8], sig: &str) -> Result<(), String> {
    if sha256_hex(lock) != pin.lock_sha256 {
        return Err(format!("{addon}: the pin does not name these lock bytes"));
    }
    let _held = FileLock::take(root)?;
    let mut all = read(root)?;
    let (l, s) = cache_paths(root, addon, &pin.lock_sha256);
    write_atomic(root, &l, lock)?;
    write_atomic(root, &s, sig.as_bytes())?;
    all.insert(addon.to_string(), pin.clone());
    write(root, &all)?;
    // Superseded cache files for this add-on: nothing names them any more.
    let keep: Vec<std::ffi::OsString> =
        [l, s].iter().filter_map(|p| p.file_name().map(|n| n.to_os_string())).collect();
    if let Ok(entries) = std::fs::read_dir(root.join(CACHE_DIR)) {
        for e in entries.flatten() {
            let n = e.file_name();
            let name = n.to_string_lossy();
            if name.starts_with(&format!("{addon}-")) && !keep.contains(&n) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

/// `<root>/addons/<addon>`: the add-on's materialised bundle files.
pub fn addon_dir(root: &Path, addon: &str) -> PathBuf {
    root.join(ADDONS_DIR).join(addon)
}

/// The bytes of each named file in `<root>/addons/<addon>/` that exists and
/// is a regular file (a symlink is not read). Missing names are simply
/// absent; `addon_lock::verify_files` says which.
pub fn materialised_files<'a>(root: &Path, addon: &str, names: impl IntoIterator<Item = &'a String>) -> BTreeMap<String, Vec<u8>> {
    let dir = addon_dir(root, addon);
    let mut out = BTreeMap::new();
    for n in names {
        let p = dir.join(n);
        let regular = std::fs::symlink_metadata(&p).map(|m| m.file_type().is_file()).unwrap_or(false);
        if regular {
            if let Ok(b) = std::fs::read(&p) {
                out.insert(n.clone(), b);
            }
        }
    }
    out
}

/// A materialised bundle is read by container uids, not only by this
/// process: the gateway (uid 65532) reads an add-on's route manifest through
/// a bind mount of it. So its directory and files get these modes set
/// explicitly, never what the umask leaves (`create_dir` under umask 077 is
/// 0700, and `write_atomic` copies `stack.lock`'s mode, 0600 when that was
/// written under umask 077) — the same 0755/0644 the launcher sets on the
/// declaration dirs it materialises (scripts/lib-dist.sh). The bytes are
/// public: verified against the add-on's signed lock, no secret among them.
pub(crate) const BUNDLE_DIR_MODE: u32 = 0o755;
pub(crate) const BUNDLE_FILE_MODE: u32 = 0o644;

fn set_bundle_mode(p: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (p, mode);
    Ok(())
}

/// Replace `<root>/addons/<addon>/` with exactly `files` (name to bytes;
/// the caller has verified them against the signed lock). The new set is
/// written to a sibling temporary directory first and swapped in by rename,
/// so a failure leaves the previous directory whole. An empty `files` (a
/// lock that predates bundles) removes the directory: a bundle left from
/// another version must never be composed beside a pin that does not list it.
pub fn materialise(root: &Path, addon: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    let dir = addon_dir(root, addon);
    let parent = root.join(ADDONS_DIR);
    let pid = std::process::id();
    let old = parent.join(format!(".{addon}.old.{pid}"));
    let remove_old = |p: &Path| -> Result<(), String> {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(p).map_err(|e| format!("{}: {e}", p.display())),
            Ok(_) => std::fs::remove_file(p).map_err(|e| format!("{}: {e}", p.display())),
            Err(_) => Ok(()),
        }
    };
    if files.is_empty() {
        return remove_old(&dir);
    }
    for name in files.keys() {
        if !crate::addon_lock::valid_file_name(name) {
            return Err(format!("{addon}: bundle file name {name:?} is not a plain file name"));
        }
    }
    let parent_existed = parent.exists();
    std::fs::create_dir_all(&parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    if !parent_existed {
        set_bundle_mode(&parent, BUNDLE_DIR_MODE)?;
    }
    let new = parent.join(format!(".{addon}.new.{pid}"));
    remove_old(&new)?;
    std::fs::create_dir(&new).map_err(|e| format!("{}: {e}", new.display()))?;
    let written = (|| -> Result<(), String> {
        set_bundle_mode(&new, BUNDLE_DIR_MODE)?;
        for (name, bytes) in files {
            let p = new.join(name);
            write_atomic(root, &p, bytes)?;
            set_bundle_mode(&p, BUNDLE_FILE_MODE)?;
        }
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_dir_all(&new);
        return Err(e);
    }
    let had_old = std::fs::symlink_metadata(&dir).is_ok();
    if had_old {
        remove_old(&old)?;
        std::fs::rename(&dir, &old).map_err(|e| {
            let _ = std::fs::remove_dir_all(&new);
            format!("{}: {e}", dir.display())
        })?;
    }
    if let Err(e) = std::fs::rename(&new, &dir) {
        if had_old {
            let _ = std::fs::rename(&old, &dir);
        }
        let _ = std::fs::remove_dir_all(&new);
        return Err(format!("{}: {e}", dir.display()));
    }
    if had_old {
        let _ = remove_old(&old);
    }
    Ok(())
}

/// The env var the launcher exports for an add-on image and the overlays
/// read: `NOO_ADDON_IMAGE_<NAME>`, the lock's image name upper-cased with
/// `-` and `.` as `_`. Derived, so core names no add-on image.
pub fn image_env_var(image: &str) -> Option<String> {
    let up: String = image
        .chars()
        .map(|c| match c {
            '-' | '.' => '_',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    let ok = !up.is_empty()
        && up.starts_with(|c: char| c.is_ascii_uppercase())
        && up.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    ok.then(|| format!("NOO_ADDON_IMAGE_{up}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noo-addon-pins-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A second writer can read who holds the pins lock, and the record goes
    /// with the lock.
    #[cfg(unix)]
    #[test]
    fn the_pins_lock_names_its_holder_until_released() {
        let d = scratch("holder");
        let record = crate::lock_holder::sidecar_for(&d.join(".addons.lock.lck"));
        let held = FileLock::take(&d).unwrap();
        let line = crate::lock_holder::wait_line(&record, crate::lock_holder::unix_secs()).expect("a holder record");
        assert!(line.starts_with("waiting for `noo` (pid "), "{line}");
        drop(held);
        assert!(!record.exists(), "the record outlived the lock");
        // A leftover of a dead holder is replaced by the next take.
        std::fs::write(&record, "pid=2000000000\nstart=1\ncmd=noo gone\n").unwrap();
        let again = FileLock::take(&d).unwrap();
        assert!(std::fs::read_to_string(&record).unwrap().contains(&format!("pid={}", std::process::id())));
        drop(again);
    }

    fn pin() -> Pin {
        Pin {
            version: "1.2.0".into(),
            stack: "v0.6.0".into(),
            images: BTreeMap::from([("evolve".into(), format!("ghcr.io/x/evolve@sha256:{}", "ab".repeat(32)))]),
            key_index: 0,
            signer: None,
            lock_sha256: sha256_hex(b"{}"),
            pulled_from: None,
            dev_expires_at: None,
        }
    }

    #[test]
    fn pulled_from_round_trips_maps_refs_and_is_omitted_when_absent() {
        let d = scratch("pf");
        let via = Pin { pulled_from: Some("addons.noomesh.ai/x/evolve".into()), ..pin() };
        set_pin(&d, "evolve", &via, b"{}", "sig").unwrap();
        assert_eq!(read(&d).unwrap()["evolve"], via);
        let r = via.images["evolve"].clone();
        assert_eq!(via.local_ref(&r), format!("addons.noomesh.ai/x/evolve@sha256:{}", "ab".repeat(32)));
        assert_eq!(via.local_images()["evolve"], via.local_ref(&r));
        assert_eq!(pin().local_ref(&r), r, "no pulled_from: the signed ref itself");
        assert!(!serde_json::to_string(&pin()).unwrap().contains("pulled_from"));
        // A pins file written before the field still reads.
        let old = r#"{"evolve":{"version":"1","stack":"v0.6.0","images":{},"key_index":0,"lock_sha256":"x"}}"#;
        std::fs::write(pins_path(&d), old).unwrap();
        assert_eq!(read(&d).unwrap()["evolve"].pulled_from, None);
        assert_eq!(read(&d).unwrap()["evolve"].signer, None, "an old pin names no signer (i358)");
        assert!(!serde_json::to_string(&pin()).unwrap().contains("signer"));
    }

    #[test]
    fn round_trip_missing_file_and_garbage() {
        let d = scratch("rt");
        assert!(read(&d).unwrap().is_empty(), "no file is no pins");
        set_pin(&d, "evolve", &pin(), b"{}", "sig").unwrap();
        assert_eq!(read(&d).unwrap(), Pins::from([("evolve".to_string(), pin())]));
        std::fs::write(pins_path(&d), "not json").unwrap();
        assert!(read(&d).is_err(), "garbage must not read as empty");
        assert!(set_pin(&d, "evolve", &pin(), b"{}", "sig").is_err(), "a corrupt pins file is never overwritten as if empty");
    }

    #[test]
    fn a_new_lock_never_touches_the_one_the_old_pin_names_until_the_pin_moves() {
        let d = scratch("pair");
        set_pin(&d, "evolve", &pin(), b"{}", "sig").unwrap();
        let old = pin();
        // The pins file cannot be replaced (a directory squats its temp
        // name's target): the old pin and ITS lock stay intact and verify.
        let mut new = pin();
        new.version = "1.3.0".into();
        new.lock_sha256 = sha256_hex(b"{\"v\":2}");
        std::fs::remove_file(pins_path(&d)).unwrap();
        std::fs::create_dir(pins_path(&d)).unwrap();
        assert!(set_pin(&d, "evolve", &new, b"{\"v\":2}", "sig2").is_err());
        std::fs::remove_dir(pins_path(&d)).unwrap();
        write(&d, &Pins::from([("evolve".to_string(), old.clone())])).unwrap();
        assert_eq!(cached_lock(&d, "evolve", &old).unwrap(), (b"{}".to_vec(), "sig".to_string()));
        // A successful move prunes the superseded files.
        set_pin(&d, "evolve", &new, b"{\"v\":2}", "sig2").unwrap();
        assert!(cached_lock(&d, "evolve", &old).is_err(), "superseded cache file kept");
        assert_eq!(cached_lock(&d, "evolve", &new).unwrap().0, b"{\"v\":2}".to_vec());
        assert!(set_pin(&d, "evolve", &new, b"other", "x").is_err(), "a pin must name its bytes");
    }

    #[cfg(unix)]
    #[test]
    fn writes_take_stack_lock_permissions_and_leave_no_temp_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = scratch("perm");
        std::fs::write(d.join("stack.lock"), "# tag v0.6.0\n").unwrap();
        std::fs::set_permissions(d.join("stack.lock"), std::fs::Permissions::from_mode(0o640)).unwrap();
        set_pin(&d, "evolve", &pin(), b"{}", "noo-sig1 x").unwrap();
        let (l, s) = cache_paths(&d, "evolve", &pin().lock_sha256);
        for p in [pins_path(&d), l, s] {
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640, "{}", p.display());
        }
        assert_eq!(cached_lock(&d, "evolve", &pin()).unwrap(), (b"{}".to_vec(), "noo-sig1 x".to_string()));
        let stray: Vec<_> = std::fs::read_dir(&d).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
        assert!(stray.is_empty(), "{stray:?}");
    }

    #[test]
    fn env_var_names_are_derived_and_safe() {
        assert_eq!(image_env_var("trellion-intel").as_deref(), Some("NOO_ADDON_IMAGE_TRELLION_INTEL"));
        assert_eq!(image_env_var("evolve").as_deref(), Some("NOO_ADDON_IMAGE_EVOLVE"));
        for bad in ["", "9x", "a/b", "a:b", "a b"] {
            assert!(image_env_var(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn materialise_swaps_in_exactly_the_files_and_an_empty_set_removes_them() {
        let d = scratch("materialise");
        let one = BTreeMap::from([("docker-compose.yml".to_string(), b"a: 1\n".to_vec()), ("x.json".to_string(), b"{}".to_vec())]);
        materialise(&d, "evolve", &one).unwrap();
        let names: Vec<String> = one.keys().cloned().collect();
        assert_eq!(materialised_files(&d, "evolve", &names), one);
        // A second version replaces the set wholesale: x.json is gone.
        let two = BTreeMap::from([("docker-compose.yml".to_string(), b"a: 2\n".to_vec())]);
        materialise(&d, "evolve", &two).unwrap();
        assert!(!addon_dir(&d, "evolve").join("x.json").exists());
        assert_eq!(materialised_files(&d, "evolve", &names), two);
        let left: Vec<_> = std::fs::read_dir(d.join(ADDONS_DIR)).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("evolve")], "no temporary directory left behind");
        // A bundle-less lock removes the directory.
        materialise(&d, "evolve", &BTreeMap::new()).unwrap();
        assert!(!addon_dir(&d, "evolve").exists());
        // A path is never written.
        let bad = BTreeMap::from([("../x".to_string(), b"".to_vec())]);
        assert!(materialise(&d, "evolve", &bad).is_err());
        assert!(!d.join("x").exists());
    }

    /// The bundle is readable by the gateway's uid whatever the umask or
    /// `stack.lock`'s mode: 0.6.10-rc.3 materialised `.<addon>.new.<pid>`
    /// 0700 under umask 077 and the gateway (65532) could not read the
    /// bind-mounted route manifest. A `stack.lock` written 0600 (umask 077)
    /// is the deterministic half of that here; the directory's mode is the
    /// explicit set below (a test cannot change the process umask without
    /// racing every other test's file creation).
    #[cfg(unix)]
    #[test]
    fn materialise_sets_world_readable_modes_whatever_the_umask_left() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = scratch("modes");
        std::fs::write(d.join("stack.lock"), b"{}").unwrap();
        std::fs::set_permissions(d.join("stack.lock"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let files = BTreeMap::from([("evolve.routes.json".to_string(), b"{}".to_vec()), ("docker-compose.yml".to_string(), b"a: 1\n".to_vec())]);
        materialise(&d, "evolve", &files).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&addon_dir(&d, "evolve")), BUNDLE_DIR_MODE, "the bundle dir");
        assert_eq!(mode(&d.join(ADDONS_DIR)), BUNDLE_DIR_MODE, "the addons/ dir this call created");
        for n in files.keys() {
            assert_eq!(mode(&addon_dir(&d, "evolve").join(n)), BUNDLE_FILE_MODE, "{n}");
        }
        // A tightened dir from an older materialise is replaced, not kept.
        std::fs::set_permissions(addon_dir(&d, "evolve"), std::fs::Permissions::from_mode(0o700)).unwrap();
        materialise(&d, "evolve", &files).unwrap();
        assert_eq!(mode(&addon_dir(&d, "evolve")), BUNDLE_DIR_MODE);
        let src = crate::test_src::own_code(include_str!("pins.rs"));
        let body = crate::test_src::fn_body(&src, "pub fn materialise(");
        assert!(
            body.contains("set_bundle_mode(&new, BUNDLE_DIR_MODE)"),
            "the new bundle dir's mode must be set explicitly, not left to the umask"
        );
    }

    #[test]
    fn short_digest() {
        assert_eq!(pin().short_digest(), "sha256:abababababab");
    }
}
