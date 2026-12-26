// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Secret generation + host probing helpers for the wizard.

use std::io::Read as _;
use std::net::{IpAddr, UdpSocket};
use std::process::Command;

/// `secrets.token_urlsafe(nbytes)` parity: base64url(nbytes of urandom) with
/// `=` padding stripped. 32 bytes → 43 chars, matching the on-disk secret
/// files. Same primitive the Rust gateway's auth secret generator uses.
pub fn token_urlsafe(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("read /dev/urandom");
    b64url_nopad(&buf)
}

/// A secret that survives the NATS config parser: strictly alphanumeric
/// with a guaranteed LEADING LETTER. nats-server interpolates `$VAR`
/// references untyped — a value starting with a digit is parsed as a
/// number and the trailing characters become "Parse error on line 1"
/// (found by the sandbox --dist rehearsal; older installs survived on
/// password luck). ~190 bits of entropy at n=32.
pub fn token_alnum(len: usize) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut buf = vec![0u8; len];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("read /dev/urandom");
    buf.iter()
        .enumerate()
        .map(|(i, b)| {
            let set = if i == 0 { ALPHA } else { ALNUM };
            set[(*b as usize) % set.len()] as char
        })
        .collect()
}

/// URL-safe base64 (RFC 4648 §5) with no padding — the alphabet + trimming
/// that `base64.urlsafe_b64encode(...).rstrip(b"=")` produces.
fn b64url_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        }
    }
    out
}

/// Best-effort LAN IP via the UDP-connect trick, then hostname resolution,
/// then `127.0.0.1` — parity with `step_environment._detect_ip` (minus the
/// NOO_CONTROLLER_IP env override, which the caller handles).
pub fn detect_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if ip != "0.0.0.0" {
                    return ip;
                }
            }
        }
    }
    // hostname -I first token (avoids 127.0.0.1 when a real IP exists)
    if let Ok(out) = Command::new("hostname").arg("-I").output() {
        if let Some(first) = String::from_utf8_lossy(&out.stdout).split_whitespace().next() {
            if let Ok(IpAddr::V4(_)) = first.parse::<IpAddr>() {
                if first != "127.0.0.1" {
                    return first.to_string();
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

/// What the GPU query found.
#[derive(Debug, Clone, PartialEq)]
pub enum GpuDetect {
    Found(String, f64),
    /// `nvidia-smi` did not answer within the deadline: a driver is there, the
    /// model and VRAM are unknown.
    Busy,
    /// A driver is there and cannot read its card
    /// ([`crate::host_exec::card_lost`]).
    Lost,
    None,
}

/// GPU model + VRAM (GB) via `nvidia-smi`, mirroring `_detect_gpu`, under the
/// 5 s deadline. Silent: the caller prints the one busy line.
pub fn detect_gpu() -> GpuDetect {
    use crate::host_exec::{nvidia_smi_within, SMI_DEADLINE};
    detected(&nvidia_smi_within(SMI_DEADLINE, &["--query-gpu=name,memory.total", "--format=csv,noheader,nounits"]), crate::host_exec::card_lost)
}

/// What one answer to the GPU query says; `lost` tells whether the driver can
/// read its card, and is asked only when there is an answer. Pure.
fn detected(answer: &crate::host_exec::SmiAnswer, lost: impl Fn() -> bool) -> GpuDetect {
    use crate::host_exec::SmiAnswer;
    match answer {
        SmiAnswer::Busy => GpuDetect::Busy,
        SmiAnswer::Absent => GpuDetect::None,
        SmiAnswer::Done(_) if lost() => GpuDetect::Lost,
        SmiAnswer::Done(out) => match parse_gpu_line(&String::from_utf8_lossy(&out.stdout)) {
            Some((m, v)) => GpuDetect::Found(m, v),
            None => GpuDetect::None,
        },
    }
}

/// Model and VRAM (GB) from the first line of the csv query. Pure.
pub fn parse_gpu_line(stdout: &str) -> Option<(String, f64)> {
    let line = stdout.lines().next()?;
    let mut parts = line.split(',');
    let model = parts.next()?.trim().to_string();
    let vram_mb: f64 = parts.next()?.trim().parse().ok()?;
    Some((model, vram_mb / 1024.0))
}

/// The local GPU's CUDA compute capability (`"8.6"`), the LOWEST across its
/// GPUs (the agent's heartbeat `gpu_compute_cap` takes the same), via one
/// `nvidia-smi --query-gpu=compute_cap` under the deadline. None when nvidia-smi
/// is absent, busy, too old to know the field, or says something that does not
/// parse: unknown, which the vLLM compute floor reads as below it.
pub fn detect_compute_cap() -> Option<String> {
    use crate::host_exec::{nvidia_smi_within, SmiAnswer, SMI_DEADLINE};
    match nvidia_smi_within(SMI_DEADLINE, &["--query-gpu=compute_cap", "--format=csv,noheader"]) {
        SmiAnswer::Done(out) if out.status.success() => lowest_compute_cap(&String::from_utf8_lossy(&out.stdout)),
        _ => None,
    }
}

/// The lowest compute capability in the csv answer, one GPU per line, compared
/// as numbers. Any line that does not parse makes the answer unknown. Pure.
pub fn lowest_compute_cap(stdout: &str) -> Option<String> {
    let mut lowest: Option<((u32, u32), &str)> = None;
    for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let v = crate::vllm_floor::parse_compute_cap(line)?;
        match lowest {
            Some((l, _)) if l <= v => {}
            _ => lowest = Some((v, line)),
        }
    }
    lowest.map(|(_, s)| s.to_string())
}

/// The tier when the GPU query is busy: keep the one already chosen, and only
/// when none was (0) say CPU-only 3 rather than guess a VRAM. Pure.
pub fn tier_when_busy(current: u8) -> u8 {
    if current == 0 { 3 } else { current }
}

/// The tier chosen before this answer: this run's, else the one an earlier
/// run saved (`NODE_TIER`), else 0. Pure.
pub fn chosen_tier(this_run: u8, saved: &str) -> u8 {
    if this_run != 0 { this_run } else { saved.trim().parse().ok().filter(|t| (1..=3).contains(t)).unwrap_or(0) }
}

/// How a tier that was kept without asking the card is set right.
const SET_AGAIN: &str = "run noo onboard again, in full, to set the tier, GPU model and VRAM and to choose a model for them";

/// The busy line for the GPU query sites.
pub fn gpu_busy_line(tier: u8) -> String {
    crate::host_exec::busy_line(&format!("model and VRAM unknown, keeping Tier {tier}. When it answers, {SET_AGAIN}"))
}

/// The line for a card its driver cannot read: the launcher's words, what
/// setup does about it, and what brings each part back.
pub fn gpu_lost_line(tier: u8) -> String {
    format!(
        "{}: setup goes on without it at Tier {tier}, and a service that wants it runs on CPU or is left out. \
         Reboot to get the GPU back. Then noo stack start puts the embedder and the GPU exporter back on it and changes nothing else; \
         {SET_AGAIN}. \
         If this box has no NVIDIA card, remove the NVIDIA driver instead",
        crate::host_exec::GPU_LOST
    )
}

/// Tier from VRAM, matching `step_prerequisites`: ≥10 GB → 1, ≥4 → 2, else 3.
pub fn tier_for_vram(vram_gb: f64) -> u8 {
    if vram_gb >= 10.0 {
        1
    } else if vram_gb >= 4.0 {
        2
    } else {
        3
    }
}

/// Current local time as `%Y-%m-%d %H:%M:%S` for the .env header stamp.
/// Uses `date` so the value matches the operator's wall clock like Python's
/// `time.strftime`.
pub fn local_timestamp() -> String {
    Command::new("date")
        .arg("+%Y-%m-%d %H:%M:%S")
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_urlsafe_shape() {
        let t = token_urlsafe(32);
        assert_eq!(t.len(), 43, "token_urlsafe(32) is 43 chars like Python");
        assert!(!t.contains('='), "padding stripped");
        assert!(
            t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "url-safe alphabet only"
        );
        // Uniqueness across calls (not a fixed value).
        assert_ne!(token_urlsafe(32), token_urlsafe(32));
    }

    #[test]
    fn b64url_known_vectors() {
        assert_eq!(b64url_nopad(b""), "");
        assert_eq!(b64url_nopad(b"f"), "Zg");
        assert_eq!(b64url_nopad(b"fo"), "Zm8");
        assert_eq!(b64url_nopad(b"foo"), "Zm9v");
        assert_eq!(b64url_nopad(b"foob"), "Zm9vYg");
        // byte that exercises the url-safe '-'/'_' substitutions
        assert_eq!(b64url_nopad(&[0xff, 0xff, 0xff]), "____");
        assert_eq!(b64url_nopad(&[0xfb, 0xff, 0xbf]), "-_-_");
    }

    #[test]
    fn tier_boundaries() {
        assert_eq!(tier_for_vram(24.0), 1);
        assert_eq!(tier_for_vram(10.0), 1);
        assert_eq!(tier_for_vram(9.9), 2);
        assert_eq!(tier_for_vram(4.0), 2);
        assert_eq!(tier_for_vram(3.9), 3);
        assert_eq!(tier_for_vram(0.0), 3);
    }

    #[test]
    fn the_gpu_csv_line_parses_and_a_bad_one_does_not() {
        assert_eq!(parse_gpu_line("NVIDIA RTX 4090, 24564\n"), Some(("NVIDIA RTX 4090".to_string(), 24564.0 / 1024.0)));
        assert_eq!(parse_gpu_line("NVIDIA GB10, [N/A]\n"), None);
        assert_eq!(parse_gpu_line(""), None);
        assert_eq!(lowest_compute_cap("8.6\n6.1\n").as_deref(), Some("6.1"), "the lowest GPU decides");
        assert_eq!(lowest_compute_cap("10.0\n8.9\n").as_deref(), Some("8.9"), "as numbers");
        assert_eq!(lowest_compute_cap("8.6\n[N/A]\n"), None, "one unknown GPU makes it unknown");
        assert_eq!(lowest_compute_cap(""), None);
    }

    #[test]
    fn a_card_the_driver_cannot_read_is_lost_and_no_driver_is_no_gpu() {
        use crate::host_exec::SmiAnswer;
        use std::os::unix::process::ExitStatusExt as _;
        let done = |code: i32, out: &str| {
            SmiAnswer::Done(std::process::Output { status: std::process::ExitStatus::from_raw(code << 8), stdout: out.into(), stderr: Vec::new() })
        };
        assert_eq!(detected(&done(255, ""), || true), GpuDetect::Lost);
        assert_eq!(detected(&SmiAnswer::Absent, || panic!("not asked")), GpuDetect::None);
        assert_eq!(detected(&SmiAnswer::Busy, || panic!("not asked")), GpuDetect::Busy);
        assert!(matches!(detected(&done(0, "NVIDIA RTX 4090, 24564\n"), || false), GpuDetect::Found(..)));
        // A card that does not report its memory is not a lost one.
        assert_eq!(detected(&done(0, "NVIDIA RTX 4090, [Unknown Error]\n"), || false), GpuDetect::None);
    }

    #[test]
    fn a_saved_tier_is_kept_when_the_card_does_not_answer() {
        assert_eq!(chosen_tier(0, "1"), 1, "a re-run keeps what the first run saved");
        assert_eq!(chosen_tier(2, "1"), 2, "this run's answer is newer");
        for none in ["", "0", "7", "x"] {
            assert_eq!(chosen_tier(0, none), 0, "{none:?}");
        }
    }

    #[test]
    fn the_lost_line_says_what_a_start_does_not_bring_back() {
        let l = gpu_lost_line(1);
        assert!(l.contains("Tier 1") && l.contains("changes nothing else") && l.contains("noo onboard again, in full"), "{l}");
    }

    #[test]
    fn a_busy_gpu_keeps_the_chosen_tier_and_never_guesses_vram() {
        assert_eq!(tier_when_busy(1), 1);
        assert_eq!(tier_when_busy(2), 2);
        assert_eq!(tier_when_busy(0), 3);
        let l = gpu_busy_line(1);
        assert!(l.contains("did not answer within 5 s") && l.contains("VRAM unknown") && l.contains("keeping Tier 1."), "{l}");
        assert!(l.contains("noo onboard again, in full"), "how to correct it: {l}");
    }
}
