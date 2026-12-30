// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo cluster place --on cpu|gpu` and the automatic tuning behind it.
//!
//! Pure: every decision here is made from values the caller fetched (the
//! node's reported hardware, its usage profile, the gateway's fit report), so
//! the mapping, the defaults and the arithmetic are tested without a gateway.
//!
//! ## The hardware target
//!
//! `--on cpu|gpu` is stored with the placement (the `target` column, migration
//! 088) and acted on by the node agent: a `cpu` container gets no GPU device
//! and `CUDA_VISIBLE_DEVICES` emptied. Per backend:
//!
//! * llamacpp: `gpu` runs the CUDA image (docker/Dockerfile.llamacpp-cuda)
//!   on a node that can use it ([`llamacpp_gpu_usable`]: an NVIDIA GPU of
//!   compute [`LLAMACPP_MIN_COMPUTE_CAP`] or newer and the nvidia container
//!   runtime, as its heartbeat reports them); on any other node `place` turns
//!   a `gpu` target into `cpu` and says so, and the gateway's fit and the
//!   node agent take it as `cpu` too. `cpu` also writes `N_GPU_LAYERS=0`
//!   into the placement env, so the choice is visible in `noo cluster
//!   desired` and an older agent that ignores `target` still offloads
//!   nothing; `gpu` removes a stored `N_GPU_LAYERS=0` (the agent's `auto`
//!   then offloads every layer);
//! * ollama: no env key - the daemon's device is the agent's to withhold
//!   (`num_gpu` is a per-request option and `CUDA_VISIBLE_DEVICES` is not on
//!   the placement allow-list, deliberately);
//! * vllm: refused on `cpu`.
//!
//! The default, with no `--on`: the target the placement already has (same
//! model); else `cpu` when its env pins `N_GPU_LAYERS=0`; else `gpu` when the
//! node has a GPU, `cpu` when it has none. `gpu` on a node without one is
//! refused.
//!
//! ## Tuning
//!
//! From the node's reported `cpu_cores` and the free memory the fit report
//! leaves in the target's pool, under the node's usage profile:
//!
//! | key | shared | dedicated |
//! |---|---|---|
//! | `N_THREADS` (llamacpp on cpu) | 25% of cores, at least 2 | cores - 2, at least 1 |
//! | `N_PARALLEL` / `OLLAMA_NUM_PARALLEL` | 1 | chat: 2 on gpu, 1 on cpu; embed: 4 |
//! | `N_BATCH` (llamacpp) | 256 cpu / 512 gpu | 512 cpu / 2048 gpu |
//! | `N_CTX` (llamacpp chat) / `OLLAMA_CONTEXT_LENGTH` (ollama chat) | half the pool's free memory as KV | same |
//!
//! `N_CTX` and `OLLAMA_CONTEXT_LENGTH` use the fit check's conservative KV
//! figure ([`kv_bytes_per_token`]: 16 KiB per token per slot per GB of
//! weights, at least 144 KiB) and are rounded down to a power of two in
//! [`MIN_CTX`, `MAX_CTX`]; without a model size or a pool it stays at the
//! backend default. An explicit `--env` always wins, and a key the placement
//! already carries for the same model and target is kept.

use serde_json::Value;

/// Conservative KV bytes per token per slot per GB of weights; the gateway's
/// `placement_fit::KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS`.
pub const KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS: f64 = 16.0 * 1024.0;
/// The floor under that figure; the gateway's
/// `placement_fit::KV_BYTES_PER_TOKEN_FLOOR`.
pub const KV_BYTES_PER_TOKEN_FLOOR: f64 = 144.0 * 1024.0;
/// An ollama chat context is never pinned below this (finding 126: the
/// working minimum; below it a reasoning model spends its window thinking).
pub const OLLAMA_MIN_CHAT_CTX: u64 = 4096;

/// Conservative f16 KV bytes per token per slot for a model whose
/// architecture is not reported: 16 KiB per GB of weights, at least 144 KiB.
/// The per-GB figure alone undercounts small models (qwen3-4b: 144 KiB a
/// token on 2.4 GB of weights); the floor alone overcounts nothing big
/// (gemma-4-26B's 15.8 GB already gives 253 KiB).
pub fn kv_bytes_per_token(weights_gb: f64) -> f64 {
    (weights_gb * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS).max(KV_BYTES_PER_TOKEN_FLOOR)
}
pub const MIN_CTX: u64 = 2048;
pub const MAX_CTX: u64 = 32768;
pub const DEFAULT_CTX: u64 = 4096;

/// What the node reports about itself (`GET /api/cluster/nodes`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hardware {
    pub cpu_cores: Option<u64>,
    pub ram_gb: Option<f64>,
    pub vram_gb: Option<f64>,
}

impl Hardware {
    /// Read from a node record; capabilities first (the live heartbeat), the
    /// top-level fields as the fallback (the registry row of an offline node).
    pub fn of(node: &Value) -> Hardware {
        let caps = &node["capabilities"];
        let pos = |v: &Value| v.as_f64().filter(|x| *x > 0.0);
        Hardware {
            cpu_cores: caps["cpu_cores"].as_u64().or_else(|| node["cpu_cores"].as_u64()).filter(|c| *c > 0),
            ram_gb: pos(&caps["ram_gb"]).or_else(|| pos(&node["ram_gb"])),
            vram_gb: pos(&caps["vram_gb"]).or_else(|| pos(&node["vram_gb"])),
        }
    }

    /// `Some(true|false)` when the node reports memory; `None` when it reports
    /// nothing (unknown is not "no GPU").
    pub fn has_gpu(&self) -> Option<bool> {
        if self.vram_gb.is_some() {
            Some(true)
        } else if self.ram_gb.is_some() {
            Some(false)
        } else {
            None
        }
    }
}

fn is_vllm(backend: &str) -> bool {
    crate::backend_key::is_vllm(backend)
}

fn env_str(env: &Value, key: &str) -> Option<String> {
    match &env[key] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A GPU build of llama.cpp exists: since 0.6.28 the CUDA image
/// (`docker/Dockerfile.llamacpp-cuda`, CUDA 12.9) beside the OpenBLAS CPU
/// image. Before it, a llamacpp placement `--on gpu` was accepted, sized with
/// GPU numbers and given the GPU device, and then ran on the CPU with
/// `--gpu-layers` ignored (noomesh-internal i545 45/46). The gateway's
/// `placement_fit::LLAMACPP_HAS_GPU_BUILD` and the node agent's
/// `docker.LlamacppHasGPUBuild` make the same claim, and
/// tests/test_llamacpp_gpu_build_claim.py holds all three to the CUDA
/// Dockerfile.
pub const LLAMACPP_HAS_GPU_BUILD: bool = true;

/// The lowest compute capability the CUDA image carries code for (its lowest
/// cubin and its PTX fallback are compute_61; PTX only runs forward). The
/// gateway's `placement_fit::LLAMACPP_MIN_COMPUTE_CAP`, the agent's
/// `docker.LlamacppMinComputeCap`.
pub const LLAMACPP_MIN_COMPUTE_CAP: &str = "6.1";

/// Why a llamacpp `gpu` target is not honoured on a node, said where it happens.
pub const LLAMACPP_NO_GPU_NOTE: &str =
    "this node cannot run the CUDA llama.cpp image (it needs an NVIDIA GPU of compute 6.1 or newer and the nvidia container runtime, as the node reports them), so on a GPU target it would run on the CPU with GPU sizing";

/// `(major, minor)` of a compute capability (`"8.6"`), None when it does not parse.
fn compute_cap(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.trim().split_once('.')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// Can this node run llama.cpp on its GPU, from its record (`GET
/// /api/cluster/nodes`: the heartbeat's `nvidia_runtime` and
/// `gpu_compute_cap`): a GPU build exists, it reports a GPU, the nvidia
/// runtime is registered and its lowest GPU is at least
/// [`LLAMACPP_MIN_COMPUTE_CAP`], compared as numbers. A fact not reported is
/// "no". The gateway's `placement_fit::llamacpp_gpu_usable` and the agent's
/// `docker.LlamacppGPUUsable` are the same rule.
pub fn llamacpp_gpu_usable(node: &Value) -> bool {
    let caps = &node["capabilities"];
    let runtime = node["nvidia_runtime"].as_bool().or_else(|| caps["nvidia_runtime"].as_bool());
    let cap = node["gpu_compute_cap"].as_str().or_else(|| caps["gpu_compute_cap"].as_str()).and_then(compute_cap);
    LLAMACPP_HAS_GPU_BUILD
        && Hardware::of(node).vram_gb.is_some()
        && runtime == Some(true)
        && cap.zip(compute_cap(LLAMACPP_MIN_COMPUTE_CAP)).is_some_and(|(have, need)| have >= need)
}

/// `backend` on `target` would run on the CPU whatever the target says:
/// llamacpp on `gpu` on a node that cannot use the CUDA image.
pub fn runs_on_cpu_regardless(backend: &str, target: &str, node: &Value) -> bool {
    crate::backend_key::is_kind(backend, "llamacpp") && target == "gpu" && !llamacpp_gpu_usable(node)
}

/// `<backend> <model>` of every placement in a desired-config `placements`
/// list that [`runs_on_cpu_regardless`] on `node`: placed on gpu, runs on cpu.
pub fn gpu_targets_on_cpu_builds(placements: &Value, node: &Value) -> Vec<String> {
    placements
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|p| runs_on_cpu_regardless(p["backend"].as_str().unwrap_or(""), p["target"].as_str().unwrap_or(""), node))
                .map(|p| format!("{} {}", p["backend"].as_str().unwrap_or(""), p["model"].as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default()
}

/// The hardware target for a placement, or the refusal.
///
/// `on` is `--on`; `stored` is the target the placement already has for this
/// model; `env` is the env it would carry (stored merged with `--env`).
pub fn resolve_target(
    on: Option<&str>,
    backend: &str,
    hw: &Hardware,
    stored: Option<&str>,
    env: &Value,
) -> Result<&'static str, String> {
    let has_gpu = hw.has_gpu();
    let t = match on {
        Some("cpu") => "cpu",
        Some("gpu") => "gpu",
        Some(other) => return Err(format!("--on must be cpu or gpu, not {other:?}")),
        None => match stored {
            Some("cpu") => "cpu",
            Some("gpu") if has_gpu != Some(false) => "gpu",
            _ if env_str(env, "N_GPU_LAYERS").is_some_and(|v| v.trim() == "0") => "cpu",
            _ if has_gpu == Some(false) => "cpu",
            _ => "gpu",
        },
    };
    if t == "cpu" && is_vllm(backend) {
        return Err("vLLM runs on a GPU only; to run on cpu, place the model on llamacpp or ollama".into());
    }
    if t == "gpu" && has_gpu == Some(false) {
        return Err("this node reports no GPU; place it with --on cpu".into());
    }
    Ok(t)
}

/// The env changes a target implies for a backend (see the module docs).
/// `current` is the env the placement would otherwise carry.
pub fn target_env(backend: &str, target: &str, current: &Value) -> Vec<(String, Option<String>)> {
    if !crate::backend_key::is_kind(backend, "llamacpp") {
        return Vec::new();
    }
    match target {
        "cpu" => vec![("N_GPU_LAYERS".into(), Some("0".into()))],
        _ if env_str(current, "N_GPU_LAYERS").is_some_and(|v| v.trim() == "0") => vec![("N_GPU_LAYERS".into(), None)],
        _ => Vec::new(),
    }
}

/// Everything a tuning decision reads.
#[derive(Clone, Debug)]
pub struct TuneInput<'a> {
    pub backend: &'a str,
    pub role: &'a str,
    pub target: &'a str,
    /// `shared` | `dedicated`
    pub usage: &'a str,
    pub cpu_cores: Option<u64>,
    /// The model's weights, GB (from the fit report).
    pub weights_gb: Option<f64>,
    /// What the target's pool has left for this placement's KV cache, GB:
    /// usable minus everything else on it, minus the weights and overhead.
    pub free_gb: Option<f64>,
    /// The fit report's KV per token for this row and its basis ([`kv_in`]);
    /// `None` from an older gateway (the estimate from the weights is used).
    pub kv: Option<(f64, String)>,
}

/// One tuned value and the reason, printed by `noo cluster place`.
#[derive(Clone, Debug, PartialEq)]
pub struct Choice {
    pub key: &'static str,
    pub value: String,
    pub why: String,
}

/// Threads for a CPU placement under a usage profile.
pub fn threads_for(usage: &str, cores: u64) -> (u64, String) {
    if usage == "shared" {
        let n = (cores / 4).max(2).min(cores.max(1));
        (n, format!("shared node: about 25% of {cores} cores, at least 2"))
    } else {
        let n = cores.saturating_sub(2).max(1);
        (n, format!("dedicated node: {cores} cores minus 2 for the system"))
    }
}

/// Parallel request slots under a usage profile.
pub fn parallel_for(usage: &str, role: &str, target: &str) -> (u64, String) {
    if usage == "shared" {
        return (1, "shared node: one request at a time".into());
    }
    match role {
        "embed" => (4, "dedicated node: embeddings are short; 4 at once".into()),
        "rerank" => (1, "rerank: one request at a time".into()),
        _ if target == "gpu" => (2, "dedicated GPU: 2 requests at once".into()),
        _ => (1, "dedicated CPU: one request at a time (CPU decode is memory-bound)".into()),
    }
}

/// Batch size for llama.cpp.
pub fn batch_for(usage: &str, target: &str) -> u64 {
    match (usage, target) {
        ("shared", "cpu") => 256,
        ("shared", _) => 512,
        (_, "cpu") => 512,
        _ => 2048,
    }
}

/// The KV cache per token per slot the fit report gives this placement's
/// row (`models[].kv_per_token_bytes` and `kv_basis`: the gateway's ONE KV
/// figure, `placement_fit::kv_per_token`: measured, else the reported
/// architecture, else the estimate). `None` from an older gateway.
pub fn kv_in(fit: &Value, backend: &str, role: &str) -> Option<(f64, String)> {
    let row = fit["models"].as_array()?.iter().find(|m| m["backend"] == backend && m["role"] == role)?;
    let b = row["kv_per_token_bytes"].as_f64().filter(|b| *b > 0.0)?;
    Some((b, row["kv_basis"].as_str().unwrap_or("estimate").to_string()))
}

/// Context size sized from free memory: half of `free_gb` for KV, at `kv`
/// (the fit report's figure and its basis; from an older gateway, this
/// crate's estimate from the weights), over `parallel` slots; a power of
/// two in [`MIN_CTX`, `MAX_CTX`]. The reason line names the basis.
pub fn ctx_for(weights_gb: Option<f64>, free_gb: Option<f64>, parallel: u64, kv: Option<(f64, String)>) -> (u64, String) {
    let (Some(w), Some(free)) = (weights_gb.filter(|w| *w > 0.0), free_gb) else {
        return (DEFAULT_CTX, "model size or free memory unknown: the backend default".into());
    };
    let (per_token, basis) = kv.unwrap_or_else(|| (kv_bytes_per_token(w), "an estimate from the weights (older gateway)".into()));
    let basis = match basis.as_str() {
        "measured" => "measured for this model".to_string(),
        "architecture" => "from the model's architecture".to_string(),
        "estimate" => "an estimate: never measured for this model".to_string(),
        other => other.to_string(),
    };
    let per_token_gb = per_token / 1e9;
    let kv_budget = (free * 0.5).max(0.0);
    let raw = kv_budget / (per_token_gb * parallel.max(1) as f64);
    if raw < MIN_CTX as f64 {
        return (MIN_CTX, format!("only {free:.1} GB free after the model: the minimum (fit will say if it is too tight)"));
    }
    let mut ctx = MIN_CTX;
    while ctx * 2 <= MAX_CTX && ((ctx * 2) as f64) <= raw {
        ctx *= 2;
    }
    (ctx, format!("half of the {free:.1} GB left after the declared models, at ~{:.0} KB/token ({basis}) x {parallel} slot(s)", per_token_gb * 1e6))
}

/// Whether the placement's context is sized here: a role asked over the chat
/// API, whose requests carry no context of their own.
fn sizes_context(role: &str) -> bool {
    matches!(role, "chat" | "decision")
}

/// The tuned values for a placement (before `--env` and stored keys are
/// applied - see [`apply_choices`]).
pub fn tune(i: &TuneInput) -> Vec<Choice> {
    let mut out = Vec::new();
    match i.backend {
        "llamacpp" => {
            if i.target == "cpu" {
                if let Some(c) = i.cpu_cores {
                    let (n, why) = threads_for(i.usage, c);
                    out.push(Choice { key: "N_THREADS", value: n.to_string(), why });
                }
            }
            let (p, why) = parallel_for(i.usage, i.role, i.target);
            out.push(Choice { key: "N_PARALLEL", value: p.to_string(), why });
            let mut ctx = None;
            if sizes_context(i.role) {
                let (c, why) = ctx_for(i.weights_gb, i.free_gb, p, i.kv.clone());
                out.push(Choice { key: "N_CTX", value: c.to_string(), why });
                ctx = Some(c);
            }
            let b = batch_for(i.usage, i.target).min(ctx.unwrap_or(u64::MAX));
            out.push(Choice { key: "N_BATCH", value: b.to_string(), why: format!("{} node on {}", i.usage, i.target) });
        }
        "ollama" => {
            let (p, why) = parallel_for(i.usage, i.role, i.target);
            out.push(Choice { key: "OLLAMA_NUM_PARALLEL", value: p.to_string(), why: format!("{why} (daemon-wide: the max over the node's ollama roles)") });
            // Pinned, never left to the daemon: unset, Ollama picks 4k, 32k or
            // 256k from the total VRAM it sees, and fit cannot know which.
            // An outside tester's qwen3:4b measured 7.1 GB resident on a 6 GB
            // GPU unpinned (the 32768 tier's size), 3.2 GB at 4096 (0.6.21
            // retest, finding 126). Embed and rerank requests carry their own
            // num_ctx, so only a chat or decision row pins it.
            if sizes_context(i.role) {
                let (c, why) = ctx_for(i.weights_gb, i.free_gb, p, i.kv.clone());
                let (c, why) = if c < OLLAMA_MIN_CHAT_CTX {
                    (OLLAMA_MIN_CHAT_CTX, format!("{why}; raised to the {OLLAMA_MIN_CHAT_CTX} floor for an ollama chat model (fit judges it)"))
                } else {
                    (c, why)
                };
                out.push(Choice { key: "OLLAMA_CONTEXT_LENGTH", value: c.to_string(), why });
            }
        }
        _ => {}
    }
    out
}

/// What happened to one tuned key.
#[derive(Clone, Debug, PartialEq)]
pub enum Applied {
    /// Written into the placement env.
    Set(Choice),
    /// `--env` named the key; the operator's value stands.
    Explicit(&'static str),
    /// The placement already carries it for this model and target.
    Kept(&'static str, String),
}

/// Merge tuned choices under the explicit `--env` changes and the stored env.
/// `retune` is true when the target changed (stored tuning was sized for the
/// other hardware and is replaced).
pub fn apply_choices(
    choices: Vec<Choice>,
    explicit: &[(String, Option<String>)],
    stored: &Value,
    retune: bool,
) -> Vec<Applied> {
    choices
        .into_iter()
        .map(|c| {
            if explicit.iter().any(|(k, _)| k == c.key) {
                Applied::Explicit(c.key)
            } else if let (false, Some(v)) = (retune, env_str(stored, c.key)) {
                Applied::Kept(c.key, v)
            } else {
                Applied::Set(c)
            }
        })
        .collect()
}

/// Free memory, GB, the fit report leaves for this placement's KV cache in
/// `target`'s pool, on the DECLARED basis: usable - the controller's stack
/// reserve - every declared row (weights at their file size, never a live
/// resident figure) + this row's own KV, which the tuning is about to size.
/// The same box with the same placements therefore tunes the same context
/// whether or not a model is loaded (0.6.25-rc.2: two identical cells tuned
/// 16384 and 32768). The gateway's decided context uses the same figure
/// (`placement_fit::declared_kv_room_gb`). An older gateway (no
/// `declared_used_gb`) falls back to its live `used_gb`. `None` when the
/// report has no such pool or no row for the placement.
pub fn free_for_kv(fit: &Value, backend: &str, role: &str, target: &str) -> Option<f64> {
    let pool = fit["budgets"].as_array()?.iter().find(|b| b["target"] == target)?;
    let usable = pool["usable_gb"].as_f64()?;
    let row = fit["models"].as_array()?.iter().find(|m| m["backend"] == backend && m["role"] == role)?;
    if let Some(declared) = pool["declared_used_gb"].as_f64() {
        let reserve = pool["stack_reserve_gb"].as_f64().unwrap_or(0.0);
        return Some(usable - reserve - declared + row["kv_gb"].as_f64().unwrap_or(0.0));
    }
    let used = pool["used_gb"].as_f64()?;
    // A measured row has no separable KV; treat its whole size as fixed.
    let kv = if row["source"] == "measured" { 0.0 } else { row["kv_gb"].as_f64().unwrap_or(0.0) };
    Some(usable - used + kv)
}

/// The weights of this placement's row in a fit report.
pub fn weights_in(fit: &Value, backend: &str, role: &str) -> Option<f64> {
    fit["models"].as_array()?.iter().find(|m| m["backend"] == backend && m["role"] == role)?["weights_gb"].as_f64()
}

/// The controller model store: `MODELS_DIR`, else `<NOO_DATA_ROOT>/models`
/// (the resolution `noo cluster sync-model-files` uses).
pub fn model_store() -> std::path::PathBuf {
    let store = std::env::var("MODELS_DIR").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
        let root = std::env::var("NOO_DATA_ROOT")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| crate::commands::data_root::DEFAULT_DATA_ROOT.into());
        format!("{}/models", root.trim_end_matches('/'))
    });
    std::path::PathBuf::from(store)
}

/// The size of `model`'s file in the controller store, if there is one: the
/// GGUF a llama.cpp placement names (`x.gguf` or `/models/x.gguf`), or a
/// published `<name>.gguf` for an ollama import.
pub fn store_size_bytes(store: &std::path::Path, model: &str) -> Option<u64> {
    let base = std::path::Path::new(model).file_name()?.to_str()?;
    if base.is_empty() || base.contains("..") {
        return None;
    }
    let mut candidates = vec![store.join(base)];
    if !base.ends_with(".gguf") {
        candidates.push(store.join(format!("{}.gguf", base.replace(':', "-"))));
    }
    candidates
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .find(|m| m.is_file() && m.len() > 0)
        .map(|m| m.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A node record as `GET /api/cluster/nodes` carries it: a 6 GB GPU and
    /// the heartbeat's nvidia runtime and compute capability.
    fn gpu_node(runtime: Option<bool>, cap: Option<&str>) -> Value {
        let mut n = json!({"capabilities": {"vram_gb": 6.0, "ram_gb": 32.0, "cpu_cores": 8}});
        if let Some(r) = runtime {
            n["nvidia_runtime"] = json!(r);
        }
        if let Some(c) = cap {
            n["gpu_compute_cap"] = json!(c);
        }
        n
    }

    /// llamacpp on gpu is swapped to cpu ONLY on a node that cannot use the
    /// CUDA image (compute below 6.1 or unknown, no nvidia runtime, no GPU);
    /// on one that can it stays gpu. Every other pair is honoured as declared.
    #[test]
    fn runs_on_cpu_regardless_only_on_a_node_that_cannot_use_the_cuda_image() {
        let usable = gpu_node(Some(true), Some("6.1"));
        assert!(llamacpp_gpu_usable(&usable) && llamacpp_gpu_usable(&gpu_node(Some(true), Some("12.0"))));
        assert!(!runs_on_cpu_regardless("llamacpp", "gpu", &usable), "a usable node runs llamacpp on its GPU");
        for unusable in [
            gpu_node(Some(true), Some("5.2")),
            gpu_node(Some(true), Some("6.0")),
            gpu_node(Some(true), None),
            gpu_node(Some(false), Some("8.6")),
            gpu_node(None, Some("8.6")),
            json!({"ram_gb": 16.0, "nvidia_runtime": true, "gpu_compute_cap": "8.6"}),
        ] {
            assert!(runs_on_cpu_regardless("llamacpp", "gpu", &unusable), "{unusable}");
        }
        let unusable = gpu_node(Some(true), Some("5.2"));
        assert!(!runs_on_cpu_regardless("llamacpp", "cpu", &unusable));
        for b in ["ollama", "vllm", "vllm-secondary"] {
            assert!(!runs_on_cpu_regardless(b, "gpu", &unusable), "{b}");
        }
        let placements = json!([
            {"backend": "llamacpp", "model": "a.gguf", "target": "gpu"},
            {"backend": "llamacpp", "model": "b.gguf", "target": "cpu"},
            {"backend": "ollama", "model": "c", "target": "gpu"},
            {"backend": "llamacpp", "model": "d.gguf"}
        ]);
        assert_eq!(gpu_targets_on_cpu_builds(&placements, &unusable), vec!["llamacpp a.gguf".to_string()]);
        assert!(gpu_targets_on_cpu_builds(&placements, &usable).is_empty());
        assert!(gpu_targets_on_cpu_builds(&json!(null), &unusable).is_empty());
    }

    /// N_BATCH for llamacpp: 256 cpu / 512 gpu shared, 512 cpu / 2048 gpu
    /// dedicated (the module doc's row), and `tune` writes the gpu value for a
    /// gpu placement.
    #[test]
    fn llamacpp_n_batch_is_512_shared_and_2048_dedicated_on_gpu() {
        assert_eq!(batch_for("shared", "gpu"), 512);
        assert_eq!(batch_for("dedicated", "gpu"), 2048);
        assert_eq!(batch_for("shared", "cpu"), 256);
        assert_eq!(batch_for("dedicated", "cpu"), 512);
        let input = TuneInput { backend: "llamacpp", role: "rerank", target: "gpu", usage: "dedicated", cpu_cores: Some(8), weights_gb: None, free_gb: None, kv: None };
        let b = tune(&input).into_iter().find(|c| c.key == "N_BATCH").expect("an N_BATCH choice");
        assert_eq!(b.value, "2048", "a gpu llamacpp placement on a dedicated node");
        let doc = include_str!("cluster_tune.rs");
        assert!(doc.contains("//! | `N_BATCH` (llamacpp) | 256 cpu / 512 gpu | 512 cpu / 2048 gpu |"), "the module doc's N_BATCH row");
    }

    fn hw(cores: u64, ram: f64, vram: Option<f64>) -> Hardware {
        Hardware { cpu_cores: Some(cores), ram_gb: Some(ram), vram_gb: vram }
    }

    #[test]
    fn hardware_reads_capabilities_then_the_registry_row() {
        let live = json!({"capabilities": {"cpu_cores": 16, "ram_gb": 32.0, "vram_gb": 6.0}});
        assert_eq!(Hardware::of(&live), hw(16, 32.0, Some(6.0)));
        let offline = json!({"cpu_cores": 4, "ram_gb": 8.0, "vram_gb": 0.0});
        assert_eq!(Hardware::of(&offline), hw(4, 8.0, None));
        assert_eq!(Hardware::of(&offline).has_gpu(), Some(false));
        assert_eq!(Hardware::of(&json!({})).has_gpu(), None, "reports nothing: unknown, not no-GPU");
    }

    #[test]
    fn the_target_defaults_to_gpu_where_there_is_one_and_refuses_the_impossible() {
        let gpu = hw(16, 32.0, Some(6.0));
        let cpu_only = hw(4, 8.0, None);
        let none = json!({});
        assert_eq!(resolve_target(None, "llamacpp", &gpu, None, &none), Ok("gpu"));
        assert_eq!(resolve_target(None, "ollama", &cpu_only, None, &none), Ok("cpu"));
        assert_eq!(resolve_target(Some("cpu"), "llamacpp", &gpu, None, &none), Ok("cpu"));
        assert!(resolve_target(Some("cpu"), "vllm", &gpu, None, &none).unwrap_err().contains("vLLM runs on a GPU only"));
        assert!(resolve_target(Some("gpu"), "ollama", &cpu_only, None, &none).unwrap_err().contains("no GPU"));
        assert!(resolve_target(Some("tpu"), "ollama", &gpu, None, &none).is_err());
        // Unknown hardware is not refused.
        assert_eq!(resolve_target(Some("gpu"), "ollama", &Hardware::default(), None, &none), Ok("gpu"));
    }

    /// A re-place without --on must not flip an existing CPU placement to GPU.
    #[test]
    fn with_no_flag_the_stored_target_or_a_pinned_n_gpu_layers_wins() {
        let gpu = hw(16, 32.0, Some(6.0));
        assert_eq!(resolve_target(None, "llamacpp", &gpu, Some("cpu"), &json!({})), Ok("cpu"));
        assert_eq!(resolve_target(None, "llamacpp", &gpu, None, &json!({"N_GPU_LAYERS": "0"})), Ok("cpu"));
        assert_eq!(resolve_target(None, "llamacpp", &gpu, None, &json!({"N_GPU_LAYERS": "999"})), Ok("gpu"));
    }

    #[test]
    fn cpu_maps_to_backend_settings() {
        assert_eq!(target_env("llamacpp", "cpu", &json!({})), vec![("N_GPU_LAYERS".to_string(), Some("0".to_string()))]);
        assert_eq!(target_env("llamacpp", "gpu", &json!({"N_GPU_LAYERS": "0"})), vec![("N_GPU_LAYERS".to_string(), None)], "gpu clears a stored cpu pin");
        assert!(target_env("llamacpp", "gpu", &json!({"N_GPU_LAYERS": "20"})).is_empty(), "a partial offload is the operator's");
        assert!(target_env("ollama", "cpu", &json!({})).is_empty(), "ollama's device is the agent's to withhold, not an env key");
    }

    #[test]
    fn threads_follow_the_usage_profile() {
        assert_eq!(threads_for("shared", 16).0, 4);
        assert_eq!(threads_for("shared", 4).0, 2, "at least 2");
        assert_eq!(threads_for("shared", 1).0, 1, "never more than the cores");
        assert_eq!(threads_for("dedicated", 16).0, 14);
        assert_eq!(threads_for("dedicated", 2).0, 1);
    }

    #[test]
    fn parallel_and_batch_follow_the_profile_role_and_target() {
        assert_eq!(parallel_for("shared", "embed", "gpu").0, 1);
        assert_eq!(parallel_for("dedicated", "embed", "cpu").0, 4);
        assert_eq!(parallel_for("dedicated", "chat", "gpu").0, 2);
        assert_eq!(parallel_for("dedicated", "chat", "cpu").0, 1);
        assert_eq!(batch_for("shared", "cpu"), 256);
        assert_eq!(batch_for("dedicated", "gpu"), 2048);
    }

    #[test]
    fn context_is_sized_from_free_memory_and_clamped() {
        // 15.8 GB weights: ~259 KB/token. 20 GB free -> 10 GB for KV -> ~38.6k tokens -> 32768.
        assert_eq!(ctx_for(Some(15.8), Some(20.0), 1, None).0, 32768);
        // Two slots halve it: ~19.3k -> 16384.
        assert_eq!(ctx_for(Some(15.8), Some(20.0), 2, None).0, 16384);
        // 2 GB free -> 1 GB KV -> ~3.9k -> 2048.
        assert_eq!(ctx_for(Some(15.8), Some(2.0), 1, None).0, 2048);
        // Nearly full: the minimum, and says so.
        let (c, why) = ctx_for(Some(15.8), Some(0.1), 1, None);
        assert!(c == MIN_CTX && why.contains("minimum"), "{why}");
        // Unknown: the default.
        assert_eq!(ctx_for(None, Some(20.0), 1, None).0, DEFAULT_CTX);
        assert_eq!(ctx_for(Some(4.0), None, 1, None).0, DEFAULT_CTX);
    }

    #[test]
    fn a_shared_16_core_cpu_placement_tunes_threads_slots_ctx_and_batch() {
        let i = TuneInput { backend: "llamacpp", role: "chat", target: "cpu", usage: "shared", cpu_cores: Some(16), weights_gb: Some(15.8), free_gb: Some(10.0), kv: None };
        let got: Vec<(&str, String)> = tune(&i).into_iter().map(|c| (c.key, c.value)).collect();
        assert_eq!(got, vec![
            ("N_THREADS", "4".to_string()),
            ("N_PARALLEL", "1".to_string()),
            ("N_CTX", "16384".to_string()),
            ("N_BATCH", "256".to_string()),
        ]);
        // On a GPU no thread count is chosen; ollama only gets its slot count.
        let g = TuneInput { target: "gpu", usage: "dedicated", ..i.clone() };
        assert!(tune(&g).iter().all(|c| c.key != "N_THREADS"));
        let o = TuneInput { backend: "ollama", role: "embed", usage: "dedicated", ..i };
        let keys: Vec<_> = tune(&o).into_iter().map(|c| (c.key, c.value)).collect();
        assert_eq!(keys, vec![("OLLAMA_NUM_PARALLEL", "4".to_string())]);
    }

    /// Finding 126: an ollama chat placement pins its context instead of
    /// leaving the daemon's VRAM-tier default (4k/32k/256k) to chance.
    /// qwen3:4b, 2.4 GB of weights, on a 6 GB RTX 3060 Laptop GPU.
    #[test]
    fn an_ollama_chat_placement_pins_its_context() {
        let i = TuneInput { backend: "ollama", role: "chat", target: "gpu", usage: "shared", cpu_cores: Some(16), weights_gb: Some(2.4), free_gb: Some(2.8), kv: None };
        let got: Vec<(&str, String)> = tune(&i).into_iter().map(|c| (c.key, c.value)).collect();
        assert_eq!(got[0], ("OLLAMA_NUM_PARALLEL", "1".to_string()));
        assert_eq!(got[1].0, "OLLAMA_CONTEXT_LENGTH");
        // 2.8 GB free -> 1.4 GB for KV at 144 KiB a token -> ~9.5k -> 8192.
        assert_eq!(got[1].1, "8192", "a 6 GB GPU must not get the 32k tier the tester's daemon chose");
        // Nearly full: the 4096 floor, not llama.cpp's 2048; fit judges it.
        let tight = TuneInput { free_gb: Some(0.3), ..i.clone() };
        let c = tune(&tight).into_iter().find(|c| c.key == "OLLAMA_CONTEXT_LENGTH").unwrap();
        assert!(c.value == "4096" && c.why.contains("floor"), "{c:?}");
        // Unknown size: the default, still pinned.
        let u = TuneInput { weights_gb: None, ..i.clone() };
        assert!(tune(&u).iter().any(|c| c.key == "OLLAMA_CONTEXT_LENGTH" && c.value == DEFAULT_CTX.to_string()));
        // Embed and rerank send num_ctx per request: nothing pinned.
        for role in ["embed", "rerank"] {
            let e = TuneInput { role, ..i.clone() };
            assert!(tune(&e).iter().all(|c| c.key != "OLLAMA_CONTEXT_LENGTH"), "{role}");
        }
        // A decision model is asked over the chat API: sized as chat is.
        for backend in ["ollama", "llamacpp"] {
            let chat = TuneInput { backend, ..i.clone() };
            let decision = TuneInput { role: "decision", ..chat.clone() };
            assert_eq!(tune(&decision), tune(&chat), "{backend}");
        }
    }

    /// The KV floor (finding 126) must not shrink a big model's tuned
    /// context: gemma-4-26B's 15.8 GB gives 253 KiB a token, above it.
    #[test]
    fn the_kv_floor_leaves_a_big_models_n_ctx_unchanged() {
        assert_eq!(kv_bytes_per_token(15.8), 15.8 * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS);
        assert_eq!(ctx_for(Some(15.8), Some(20.0), 1, None).0, 32768);
        assert_eq!(ctx_for(Some(15.8), Some(10.0), 1, None).0, 16384);
        assert_eq!(ctx_for(Some(15.8), Some(2.0), 1, None).0, 2048);
        // A small model takes the floor: qwen3-4b's real 144 KiB, not 38.
        assert_eq!(kv_bytes_per_token(2.4), KV_BYTES_PER_TOKEN_FLOOR);
    }

    #[test]
    fn explicit_env_wins_and_stored_keys_are_kept_unless_the_target_changed() {
        let choices = vec![
            Choice { key: "N_THREADS", value: "4".into(), why: String::new() },
            Choice { key: "N_CTX", value: "8192".into(), why: String::new() },
            Choice { key: "N_BATCH", value: "256".into(), why: String::new() },
        ];
        let explicit = vec![("N_THREADS".to_string(), Some("12".to_string()))];
        let stored = json!({"N_CTX": "4096"});
        let a = apply_choices(choices.clone(), &explicit, &stored, false);
        assert_eq!(a[0], Applied::Explicit("N_THREADS"));
        assert_eq!(a[1], Applied::Kept("N_CTX", "4096".into()));
        assert!(matches!(&a[2], Applied::Set(c) if c.key == "N_BATCH"));
        let retuned = apply_choices(choices, &explicit, &stored, true);
        assert!(matches!(&retuned[1], Applied::Set(c) if c.value == "8192"), "a target change re-tunes");
        assert_eq!(retuned[0], Applied::Explicit("N_THREADS"), "explicit still wins");
    }

    /// The stable basis (0.6.25-rc.2: two identical 16 GB cells tuned 16384
    /// and 32768). The same declared placements tune the same context
    /// whatever the live `used_gb` says: loaded (gemma4:e2b's trusted
    /// resident figure) or not.
    #[test]
    fn a_loaded_model_does_not_change_the_tuned_context() {
        let fit = |used: f64, source: &str| json!({
            "budgets": [{"target": "cpu", "usable_gb": 14.04, "used_gb": used, "declared_used_gb": 5.724, "stack_reserve_gb": 2.5}],
            "models": [{"backend": "ollama", "role": "chat", "target": "cpu", "weights_gb": 4.587, "kv_gb": 0.537, "total_gb": used,
                        "source": source, "kv_per_token_bytes": 16384.0, "kv_basis": "measured"}]});
        let (cold, warm) = (fit(5.724, "estimated"), fit(2.6, "measured"));
        let free = free_for_kv(&cold, "ollama", "chat", "cpu").unwrap();
        assert!((free - (14.04 - 2.5 - 5.724 + 0.537)).abs() < 1e-9, "{free}");
        assert_eq!(free_for_kv(&warm, "ollama", "chat", "cpu"), Some(free), "a live reading must not move it");
        let tune = |f: &Value| ctx_for(weights_in(f, "ollama", "chat"), free_for_kv(f, "ollama", "chat", "cpu"), 1, kv_in(f, "ollama", "chat"));
        let (c, why) = tune(&cold);
        assert_eq!(c, 32768);
        assert!(why.contains("measured for this model") && why.contains("declared models"), "{why}");
        assert_eq!(tune(&warm), (c, why));
        // No measured figure: the fit report's estimate, named as one.
        let est = json!({"budgets": cold["budgets"].clone(), "models": [{"backend": "ollama", "role": "chat", "target": "cpu",
            "weights_gb": 4.587, "kv_gb": 4.83, "kv_per_token_bytes": 147456.0, "kv_basis": "estimate"}]});
        assert!(tune(&est).1.contains("an estimate: never measured"), "{:?}", tune(&est));
    }

    #[test]
    fn free_memory_comes_from_the_fit_reports_pool_and_row() {
        let fit = json!({
            "budgets": [{"target": "cpu", "usable_gb": 28.8, "used_gb": 19.0}],
            "models": [
                {"backend": "ollama", "role": "embed", "target": "cpu", "kv_gb": 0.1, "total_gb": 1.0, "source": "estimated"},
                {"backend": "llamacpp", "role": "chat", "target": "cpu", "weights_gb": 15.8, "kv_gb": 1.06, "total_gb": 18.0, "source": "estimated"}]});
        let free = free_for_kv(&fit, "llamacpp", "chat", "cpu").unwrap();
        assert!((free - (28.8 - 19.0 + 1.06)).abs() < 1e-9, "{free}");
        assert_eq!(weights_in(&fit, "llamacpp", "chat"), Some(15.8));
        assert_eq!(free_for_kv(&fit, "llamacpp", "chat", "gpu"), None);
    }

    #[test]
    fn the_store_size_is_the_gguf_files() {
        let dir = std::env::temp_dir().join(format!("noo-tune-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("m-Q4_K_M.gguf"), vec![0u8; 1234]).unwrap();
        std::fs::write(dir.join("published-1b.gguf"), vec![0u8; 99]).unwrap();
        assert_eq!(store_size_bytes(&dir, "m-Q4_K_M.gguf"), Some(1234));
        assert_eq!(store_size_bytes(&dir, "/models/m-Q4_K_M.gguf"), Some(1234), "the in-container path names the same file");
        assert_eq!(store_size_bytes(&dir, "published:1b"), Some(99), "an ollama name finds its published gguf");
        assert_eq!(store_size_bytes(&dir, "absent.gguf"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
