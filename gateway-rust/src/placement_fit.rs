// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Will these placements FIT on this node's memory? (multi-role placements)
//!
//! One ollama can host a chat model and an embedder, so a node's placements
//! now compete for one pool of memory. This module is the single place that
//! decides whether a set of placements fits - `PUT .../placements`,
//! `POST .../fit` (`noo cluster fit`), and the placement suggestion all call
//! [`evaluate`].
//!
//! ## Budget (where the memory comes from): one pool per hardware target
//!
//! Read from what the node already reports (`vram_gb`, `ram_gb`, `capabilities`
//! on its heartbeat); nothing is probed. A placement runs on a hardware TARGET
//! (`cpu` | `gpu`, `noo cluster place --on`), and each target draws on its own
//! pool:
//!
//! * the GPU pool - `unified` when the node reports
//!   `capabilities.unified_memory` (Apple Silicon, Jetson, GB10): `vram_gb` IS
//!   the usable GPU share of RAM (host6: 18 of 24 GB); else `vram`, a
//!   discrete GPU's `vram_gb` (ONE card). When a placement on it splits a
//!   model across GPUs (`ollama`, `llamacpp`: [`splits_across_gpus`]) or a
//!   vLLM one runs tensor-parallel, the pool spans every card
//!   ([`gpu_pool_spanning`]): each card's `gpu_vram_gb` with the headroom
//!   applied per card and summed; else the reported `vram_total_gb` as one
//!   pool ("per-card margin unknown"); else one card, as before;
//! * the CPU pool - `ram`: `ram_gb`. On a unified-memory node the GPU share is
//!   carved out of the same RAM, so the CPU pool is `ram_gb - vram_gb` (host6:
//!   6 GB).
//!
//! A placement's target is the one it declares (the `target` column); with none
//! declared, `N_GPU_LAYERS=0` in its env means CPU (a llama.cpp placement made
//! with `--env N_GPU_LAYERS=0` before `--on` existed), and a node with no GPU
//! puts everything on CPU. Before this, a CPU placement was budgeted against
//! VRAM ("Budget 6.0 GB vram" for a model that would never touch the GPU).
//!
//! Headroom is reserved from each pool: `max(10% of the pool, 1 GB)`
//! ([`HEADROOM_FRAC`], [`HEADROOM_MIN_GB`]). A node whose usage profile is
//! `shared` (someone also uses it as a desktop: `noo cluster set-config
//! --usage shared`) reserves more of its GPU: `max(20%, 2 GB)`
//! ([`SHARED_GPU_HEADROOM_FRAC`], [`SHARED_GPU_HEADROOM_MIN_GB`]).
//!
//! ## Per-model resident size
//!
//! `weights + KV cache + runtime overhead`, or - preferred - what the node
//! MEASURED for that model (`model_stats[].resident_bytes`, ollama `/api/ps`
//! `size` while the model is loaded), reported with `source = "measured"`.
//!
//! * weights, first that answers: the node's own `model_stats[].size_bytes`
//!   (ollama `/api/tags`); the GGUF file's size in the controller model store
//!   (`model_size_hints`, sent by the CLI, which can see `MODELS_DIR`); any
//!   OTHER node's reported `size_bytes` for the same model
//!   (`fleet_model_stats`); [`KNOWN_WEIGHTS_GB`]; the parameter count parsed
//!   from the tag (`26b` x [`GB_PER_BILLION_PARAMS`]); else unknown;
//! * KV = layers x kv_heads x head_dim x 2 (K and V) x bytes_per_elem x num_ctx
//!   x num_parallel. The architecture comes from `model_stats[].arch` when the
//!   node reports it; otherwise the documented conservative figure
//!   [`kv_bytes_per_token`]: [`KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS`] x weights_gb
//!   per token per slot (the full-attention ratio of a 27B GQA model, so models
//!   with sliding-window attention are over- not under-estimated), at least
//!   [`KV_BYTES_PER_TOKEN_FLOOR`] for a chat model (small models carry more KV
//!   per GB: qwen3-4b is 144 KiB a token on 2.4 GB of weights, finding 126;
//!   embedders and rerankers are small encoders and take the per-GB figure);
//! * `num_ctx`: embed = `EMBED_NUM_CTX` (the gateway sends it on every embed);
//!   chat = the placement's `OLLAMA_CONTEXT_LENGTH` / `N_CTX`; else, for
//!   ollama, the daemon's own default ([`ollama_default_ctx`]: 4096, 32768 or
//!   262144 by the VRAM it sees - the gateway sends NO `num_ctx` for ollama
//!   chat, so that is what is allocated; `noo cluster place` pins one), else
//!   [`DEFAULT_CHAT_CTX`]; rerank = [`RERANK_CTX`];
//! * `num_parallel` is DAEMON-wide: the max `OLLAMA_NUM_PARALLEL` over every
//!   ollama placement on the node (the same merge the node agent applies), so a
//!   4-slot embedder also gives the chat model 4 KV slots;
//! * KV bytes per element follow `OLLAMA_KV_CACHE_TYPE` (f16 2, q8_0 1, q4_0 0.5);
//! * overhead: [`RUNTIME_OVERHEAD_GB`] per loaded model.
//!
//! vLLM reserves a fraction of the GPU: `GPU_MEMORY_UTILIZATION` (default
//! [`VLLM_DEFAULT_UTIL`]) x one card x its tensor-parallel degree
//! ([`vllm_tp`]), never more than the node's total. vLLM has no CPU target.
//!
//! ## Verdict
//!
//! Per pool: `fits` (sum <= pool - headroom), `tight` (sum <= pool: eats into
//! the headroom; succeeds with a warning), `does_not_fit` (sum > pool; refused
//! with a 409 unless `force`), `unknown` ("can't judge") when the node reports
//! no memory for the pool or a model's size cannot be found anywhere - an
//! unknown is never dressed up as `tight`. The node's verdict is the worst
//! pool's: does_not_fit, then unknown, then tight, then fits.

use serde_json::{json, Map, Value};

pub const HEADROOM_FRAC: f64 = 0.10;
pub const HEADROOM_MIN_GB: f64 = 1.0;
/// GPU headroom on a `shared` node: a desktop session (compositor, browser,
/// a game) holds GPU memory the node agent never sees.
pub const SHARED_GPU_HEADROOM_FRAC: f64 = 0.20;
pub const SHARED_GPU_HEADROOM_MIN_GB: f64 = 2.0;
pub const RUNTIME_OVERHEAD_GB: f64 = 0.6;
/// Conservative KV bytes per token per slot per GB of weights (16 KiB).
pub const KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS: f64 = 16.0 * 1024.0;
/// The floor under that figure (144 KiB, f16): qwen3-4b's real KV a token.
pub const KV_BYTES_PER_TOKEN_FLOOR: f64 = 144.0 * 1024.0;
pub const DEFAULT_CHAT_CTX: u64 = 4096;
/// A measured resident size below this share of the model's weights is not
/// taken as a measurement (i655). Half, not all: an unloaded projector or a
/// lazily mapped tail can leave a real figure a little under the file size.
pub const MEASURED_FLOOR_OF_WEIGHTS: f64 = 0.5;

/// RAM a controller's own stack holds beside the models it declares
/// (Postgres, NATS, the gateway, the worker, trellion, the embedder's daemon
/// when no placement declares it). Measured on the 0.6.25-rc.2 matrix (run
/// 43673987828): 1.8-2.3 GB used on four one-box cells with the stack up and
/// no chat model loaded. The declared basis charges it to a controller's
/// CPU pool so a tune or a decision never spends it on cache.
pub const CONTROLLER_STACK_RESERVE_GB: f64 = 2.5;

/// The conservative fallback: f16 KV bytes per token per slot for a model
/// with no measured figure and no reported architecture, 16 KiB per GB of
/// weights, at least 144 KiB. Only [`kv_per_token`] calls it; a reason line
/// names it "an estimate".
pub fn kv_bytes_per_token(weights_gb: f64) -> f64 {
    (weights_gb * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS).max(KV_BYTES_PER_TOKEN_FLOOR)
}

/// The KV cache per token per slot for `model` in `role`, f16, and what it
/// rests on: `measured` (config/model-capabilities.json `kv_bytes_per_token`,
/// a chat model's own measured figure), `architecture` (the node reported
/// layers x kv_heads x head_dim), or `estimate` ([`kv_bytes_per_token`] from
/// the weights; an embedder or reranker takes the per-GB figure without the
/// chat floor). `None` when nothing is known. THE one KV figure: the fit
/// rows, the gateway's decided context (`chat_context`) and `noo cluster
/// place`'s tuner (through the fit report's `kv_per_token_bytes`) all read
/// it, so they cannot disagree.
pub fn kv_per_token(model: &str, role: &str, weights_gb: Option<f64>, arch: Option<&Value>) -> Option<(f64, &'static str)> {
    let encoder = matches!(role, "embed" | "rerank");
    if !encoder {
        if let Some(b) = crate::model_capabilities::lookup(model).and_then(|r| r.kv_bytes_per_token).filter(|b| *b > 0) {
            return Some((b as f64, "measured"));
        }
    }
    // An embedder or reranker keeps its weights-based row even when its node
    // reports an architecture. WHY: it holds no growing per-slot KV for a
    // conversation; it encodes one input at a fixed short context (EMBED_NUM_CTX,
    // RERANK_CTX), so the per-GB figure, calibrated on a measured harrier, is the
    // truth. The agent reports an arch for EVERY model it holds, and a decoder
    // style layers x kv_heads x head_dim x num_ctx would over-charge an encoder
    // (harrier: about 0.1 GB to about 0.9 GB).
    if let Some(a) = arch.filter(|a| !encoder && a.is_object()) {
        if let (Some(l), Some(h), Some(d)) = (a["layers"].as_f64(), a["kv_heads"].as_f64(), a["head_dim"].as_f64()) {
            // K and V, f16 (2 bytes each element).
            return Some((l * h * d * 2.0 * 2.0, "architecture"));
        }
    }
    weights_gb.filter(|w| *w > 0.0).map(|w| (if encoder { w * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS } else { kv_bytes_per_token(w) }, "estimate"))
}

/// A running, non-harness placement as `noo cluster show` serves it
/// (`{backend, role, model, env, desired_state, target, keep_warm}`), as a
/// [`Spec`]. `None` for a stopped one, the harness, or one with no model.
pub fn spec_from_json(p: &Value) -> Option<Spec> {
    if p["desired_state"].as_str() != Some("running") || p["backend"].as_str() == Some("harness") {
        return None;
    }
    let model = p["model"].as_str().map(str::trim).filter(|m| !m.is_empty())?;
    Some(Spec {
        backend: p["backend"].as_str()?.to_string(),
        role: p["role"].as_str().unwrap_or("chat").to_string(),
        model: model.to_string(),
        env: p["env"].as_object().cloned().unwrap_or_default(),
        target: p["target"].as_str().map(str::to_string),
        keep_warm: p["keep_warm"].as_bool().unwrap_or(false),
        gpu_devices: p["gpu_devices"].as_array().map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect()).unwrap_or_default(),
    })
}

/// The stack reserve charged to `target`'s pool on `node`: a controller's
/// own node (`controller_stack: true`, set by the fit route and by
/// `chat_context`), CPU pool only. 0 elsewhere.
pub fn stack_reserve_gb(node: &Value, target: &str) -> f64 {
    if target == "cpu" && node["controller_stack"].as_bool() == Some(true) {
        CONTROLLER_STACK_RESERVE_GB
    } else {
        0.0
    }
}

/// Ollama's context when nothing sets one (`OLLAMA_CONTEXT_LENGTH` unset, no
/// per-request `num_ctx`): picked from the total VRAM the daemon sees, 4096
/// under 23 GiB, 32768 under 47 GiB, else 262144 (Ollama 0.40.5,
/// server/routes.go), summed over every GPU. The node's `vram_gb` is one
/// GPU's nvidia-smi MiB / 1024, i.e. GiB, so it is multiplied by
/// `gpu_count`. A CPU placement's daemon is given no GPU, so it sees none.
pub fn ollama_default_ctx(node: &Value, target: &str) -> u64 {
    let caps = &node["capabilities"];
    let count = node["gpu_count"].as_f64().or_else(|| caps["gpu_count"].as_f64()).filter(|c| *c >= 1.0).unwrap_or(1.0);
    let gib = if target == "gpu" { node_vram_ram(node).0 * count } else { 0.0 };
    if gib >= 47.0 {
        262144
    } else if gib >= 23.0 {
        32768
    } else {
        4096
    }
}
pub const RERANK_CTX: u64 = 512;
pub const GB_PER_BILLION_PARAMS: f64 = 0.6; // Q4_K_M ~ 4.8 bits/param
pub const VLLM_DEFAULT_UTIL: f64 = 0.90;
const GB: f64 = 1_000_000_000.0;

/// The hardware targets a placement may declare (`noo cluster place --on`).
pub const TARGETS: &[&str] = &["cpu", "gpu"];

/// The node usage profiles (`noo cluster set-config --usage`).
pub const USAGE_PROFILES: &[&str] = &["shared", "dedicated"];

/// A node's usage profile and where it came from.
///
/// Unset means: `dedicated` on the controller's own node (the box the
/// operator built to run the stack, already sized for it) and `shared`
/// everywhere else (a worker is often someone's desktop or laptop that joined
/// the fleet). What `shared` costs: a larger GPU headroom here, and fewer
/// threads and parallel slots when `noo cluster place` tunes a placement. The
/// extra headroom can turn `fits` into `tight`, never into `does_not_fit`
/// (that is judged against the whole pool).
pub fn effective_usage(stored: Option<&str>, is_controller: bool) -> (&'static str, &'static str) {
    match stored.map(str::trim) {
        Some("shared") => ("shared", "set"),
        Some("dedicated") => ("dedicated", "set"),
        _ if is_controller => ("dedicated", "default for the controller"),
        _ => ("shared", "default for a worker"),
    }
}

/// Weights sizes (GB) for models whose size is known to the repo when the node
/// has not reported one. `harrier`: measured on host8 (596M params, Q4_K_M).
/// `gemma4:26b-a4b-it-qat`: ASSUMED ~15.8 GB (26B params, int4 QAT) - not
/// verified; any node that holds the model reports the real figure, which
/// then wins.
pub const KNOWN_WEIGHTS_GB: &[(&str, f64)] = &[("harrier", 0.4), ("gemma4:26b-a4b-it-qat", 15.8)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Fits,
    Tight,
    DoesNotFit,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Fits => "fits",
            Verdict::Tight => "tight",
            Verdict::DoesNotFit => "does_not_fit",
            Verdict::Unknown => "unknown",
        }
    }

    /// Worse-first order for combining pools.
    fn severity(self) -> u8 {
        match self {
            Verdict::Fits => 0,
            Verdict::Tight => 1,
            Verdict::Unknown => 2,
            Verdict::DoesNotFit => 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Budget {
    /// `vram` | `unified` | `ram`
    pub kind: &'static str,
    /// The hardware target this pool serves: `gpu` | `cpu`.
    pub target: &'static str,
    pub total_gb: f64,
    pub headroom_gb: f64,
    /// The GPUs a pool spans when it is more than one card
    /// ([`gpu_pool_spanning`]); `None` for one card or a CPU pool.
    pub span: Option<GpuSpan>,
}

/// What a multi-GPU pool spans.
#[derive(Clone, Debug)]
pub struct GpuSpan {
    /// GPUs in the pool: the per-card list's length, else `gpu_count` when
    /// it is more than one; `None` when not reported.
    pub gpus: Option<u64>,
    /// Each card's memory and the headroom reserved on it (GB), from
    /// `gpu_vram_gb`. Empty when only `vram_total_gb` was reported: the
    /// per-card margin is unknown and the headroom is the total's.
    pub cards: Vec<(f64, f64)>,
}

impl Budget {
    pub fn usable_gb(&self) -> f64 {
        self.total_gb - self.headroom_gb
    }

    /// A multi-GPU pool's parts, for a message: "across 2 GPUs (24.0 + 24.0
    /// GB, 2.4 GB reserved each, 43.2 GB usable)". The usable figure is the
    /// cards less their reserves, so the printed parts add up; cards with
    /// different reserves print each one ("reserved 2.4 + 1.2 GB"). `None`
    /// for one card or a CPU pool.
    pub fn span_text(&self) -> Option<String> {
        let span = self.span.as_ref()?;
        let across = match span.gpus {
            Some(n) => format!("across {n} GPUs"),
            None => "across the node's GPUs".to_string(),
        };
        let Some(&(_, first)) = span.cards.first() else {
            return Some(format!(
                "{across} ({:.1} GB in all, per-card margin unknown, {:.1} GB reserved, {:.1} GB usable)",
                self.total_gb,
                self.headroom_gb,
                self.usable_gb()
            ));
        };
        let sizes: Vec<String> = span.cards.iter().map(|(c, _)| format!("{c:.1}")).collect();
        let reserved = if span.cards.iter().all(|(_, h)| (h - first).abs() < 0.05) {
            format!("{first:.1} GB reserved each")
        } else {
            let each: Vec<String> = span.cards.iter().map(|(_, h)| format!("{h:.1}")).collect();
            format!("reserved {} GB", each.join(" + "))
        };
        Some(format!("{across} ({} GB, {reserved}, {:.1} GB usable)", sizes.join(" + "), self.usable_gb()))
    }
}

/// One placement to judge.
#[derive(Clone, Debug)]
pub struct Spec {
    pub backend: String,
    pub role: String,
    pub model: String,
    pub env: Map<String, Value>,
    /// The declared hardware target (`cpu` | `gpu`), if any.
    pub target: Option<String>,
    /// `--keep-warm`: the node agent keeps it loaded, so it is resident ALL
    /// the time, never "loaded when asked" - always charged to its pool.
    pub keep_warm: bool,
    /// The GPU UUIDs a vLLM placement is bound to (`gpu_devices`); empty is
    /// every placement before lanes: one card, or `GPU_COUNT` of them.
    pub gpu_devices: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub backend: String,
    pub role: String,
    pub model: String,
    /// The pool this row is charged to: `gpu` | `cpu`.
    pub target: &'static str,
    pub weights_gb: Option<f64>,
    /// Where the weights figure came from (`node-reported`, `controller-store`,
    /// `fleet-reported`, `known`, `from-name`, `unknown`).
    pub weights_source: &'static str,
    pub kv_gb: f64,
    pub overhead_gb: f64,
    pub total_gb: f64,
    /// `measured` | `estimated`
    pub source: &'static str,
    /// Declared warm (`--keep-warm`): resident whether or not it is in use.
    pub keep_warm: bool,
    pub notes: Vec<String>,
    /// The row's size on the DECLARED basis: weights at their file size +
    /// KV at the declared context and slots + overhead, never a live
    /// reading. Ollama's resident figure leaves the memory-mapped weights
    /// out (gemma4:e2b: 1.16-1.19 GB resident against 4.59 GB of weights on
    /// the rc.2 matrix; i802 follow-up D), so a live row would read the box
    /// emptier the moment a model loads. Tuning and the decided context use
    /// this, so a loaded model changes neither.
    pub declared_gb: f64,
    /// [`kv_per_token`] at the row's cache type, and its basis.
    pub kv_per_token_bytes: Option<f64>,
    pub kv_basis: &'static str,
}

/// One pool's judgement.
#[derive(Clone, Debug)]
pub struct PoolReport {
    pub budget: Option<Budget>,
    pub target: &'static str,
    pub used_gb: f64,
    /// Σ rows' [`Row::declared_gb`]: the stable basis.
    pub declared_used_gb: f64,
    /// [`stack_reserve_gb`] for this pool.
    pub stack_reserve_gb: f64,
    pub verdict: Verdict,
    pub shortfall_gb: f64,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub verdict: Verdict,
    /// The pool the report leads with: the GPU pool when anything is charged
    /// to it, else the CPU pool. Kept for clients that read one `budget`.
    pub budget: Option<Budget>,
    pub pools: Vec<PoolReport>,
    pub usage: &'static str,
    pub rows: Vec<Row>,
    pub total_gb: f64,
    pub shortfall_gb: f64,
    pub warnings: Vec<String>,
    /// What the vLLM placements claim of each card ([`card_ledger`]). Empty
    /// unless a placement is bound to named cards: a node with none judges
    /// exactly as it always did, with no per-card figure.
    pub cards: Vec<CardUse>,
    /// The index of the card whose shortfall `shortfall_gb` is, when a card's
    /// own shortfall is the larger of it and the pools' (the figure is the
    /// larger of the two, never their sum: the card is part of the pool).
    pub shortfall_card: Option<u64>,
}

/// One GPU card of the node and what the vLLM placements claim of it.
#[derive(Clone, Debug)]
pub struct CardUse {
    pub index: u64,
    pub uuid: String,
    pub name: String,
    /// 0 when the card reports no memory: it is kept in the ledger with its
    /// claims listed but is never judged (`size_known` is false).
    pub vram_gb: f64,
    pub size_known: bool,
    /// `(backend key, GB)`: each placement's `GPU_MEMORY_UTILIZATION` share of
    /// this card.
    pub claims: Vec<(String, f64)>,
    pub used_gb: f64,
    pub verdict: Verdict,
    pub shortfall_gb: f64,
}

impl CardUse {
    /// `card 1 (GPU-1a2b3c4d, T4, 24.0 GB)`.
    pub fn label(&self) -> String {
        let short: String = self.uuid.trim_start_matches("GPU-").chars().take(8).collect();
        let name = if self.name.is_empty() { String::new() } else { format!(" {},", self.name) };
        if !self.size_known {
            return format!("card {} (GPU-{short},{name} size not reported)", self.index);
        }
        format!("card {} (GPU-{short},{name} {:.1} GB)", self.index, self.vram_gb)
    }
}

fn reported(v: &Value) -> Option<f64> {
    // A top-level 0 means "not reported", not "no GPU": an Apple Silicon node
    // sends `vram_gb: 0` beside `capabilities.vram_gb: 18` (the unified share),
    // and taking the 0 sized host6 against its 24 GB of RAM (live 2026-10-09).
    v.as_f64().filter(|g| *g > 0.0)
}

fn node_vram_ram(node: &Value) -> (f64, f64, bool) {
    let caps = node.get("capabilities").cloned().unwrap_or_else(|| json!({}));
    let vram = reported(&node["vram_gb"]).or_else(|| reported(&caps["vram_gb"])).unwrap_or(0.0);
    let ram = reported(&node["ram_gb"]).or_else(|| reported(&caps["ram_gb"])).unwrap_or(0.0);
    let unified = caps["unified_memory"].as_bool().unwrap_or(false);
    (vram, ram, unified)
}

/// Does the node report a GPU (discrete VRAM or a unified GPU share)?
pub fn node_has_gpu(node: &Value) -> bool {
    node_vram_ram(node).0 > 0.0
}

/// Does the node report any memory at all? A node that reports nothing is
/// "unknown", never "has no GPU".
pub fn node_reports_memory(node: &Value) -> bool {
    let (v, r, _) = node_vram_ram(node);
    v > 0.0 || r > 0.0
}

fn usage_of(node: &Value) -> &'static str {
    match node["usage_profile"].as_str() {
        Some("shared") => "shared",
        _ => "dedicated",
    }
}

/// The pool a `target` draws on, with the node's usage profile applied.
pub fn pool_for(node: &Value, target: &str) -> Option<Budget> {
    let (vram, ram, unified) = node_vram_ram(node);
    let shared = usage_of(node) == "shared";
    let headroom = |total: f64, frac: f64, min: f64| (total * frac).max(min);
    if target == "gpu" && vram > 0.0 {
        let (frac, min) = if shared { (SHARED_GPU_HEADROOM_FRAC, SHARED_GPU_HEADROOM_MIN_GB) } else { (HEADROOM_FRAC, HEADROOM_MIN_GB) };
        return Some(Budget { kind: if unified { "unified" } else { "vram" }, target: "gpu", total_gb: vram, headroom_gb: headroom(vram, frac, min), span: None });
    }
    if target == "cpu" && ram > 0.0 {
        // Unified memory: the GPU share is carved out of the same RAM.
        let total = if unified && vram > 0.0 { (ram - vram).max(0.0) } else { ram };
        if total <= 0.0 {
            return None;
        }
        return Some(Budget { kind: "ram", target: "cpu", total_gb: total, headroom_gb: headroom(total, HEADROOM_FRAC, HEADROOM_MIN_GB), span: None });
    }
    None
}

/// Backends whose engine spreads one model over every GPU the node has:
/// llama.cpp's layer split and Ollama's scheduler. `ollama` and `llamacpp`,
/// whatever the role (chat, embed and rerank run on the same engines).
pub fn splits_across_gpus(backend: &str) -> bool {
    crate::backend_key::is_kind(backend, "ollama") || crate::backend_key::is_kind(backend, "llamacpp")
}

fn is_vllm(backend: &str) -> bool {
    crate::backend_key::is_vllm(backend)
}

/// Each GPU's memory (`gpu_vram_gb`, top level else `capabilities`), when
/// every entry is a positive number. `None` when absent (an older agent, a
/// configured VRAM_GB, a unified node) or malformed.
fn node_gpu_cards(node: &Value) -> Option<Vec<f64>> {
    let caps = &node["capabilities"];
    let listed = node["gpu_vram_gb"]
        .as_array()
        .or_else(|| caps["gpu_vram_gb"].as_array())
        .and_then(|list| list.iter().map(|c| c.as_f64().filter(|g| *g > 0.0)).collect::<Option<Vec<f64>>>())
        .filter(|c| !c.is_empty());
    // An agent that reports its cards (`gpus`) but no per-card memory list.
    listed.or_else(|| {
        let cards = node["gpus"].as_array()?.iter().map(|c| c["vram_gb"].as_f64().filter(|g| *g > 0.0)).collect::<Option<Vec<f64>>>()?;
        Some(cards).filter(|c| !c.is_empty())
    })
}

/// The memory of each card in `uuids`, from the node's reported cards
/// (`gpus`). `None` when any UUID is not on the record (a stale or missing
/// list): the placement is then judged as an unpinned one.
pub fn named_cards_gb(node: &Value, uuids: &[String]) -> Option<Vec<f64>> {
    if uuids.is_empty() {
        return None;
    }
    let cards = node["gpus"].as_array()?;
    uuids
        .iter()
        .map(|u| cards.iter().find(|c| c["uuid"].as_str() == Some(u.as_str())).and_then(|c| c["vram_gb"].as_f64()).filter(|g| *g > 0.0))
        .collect()
}

/// A vLLM placement bound to cards whose weights are known to be larger than
/// the share vLLM may take of THOSE cards (GPU_MEMORY_UTILIZATION x their
/// memory): the sentence that says so. `None` when it fits, when the weights
/// are not known, or when the placement names no cards the node reports. The
/// minimal per-card check: no ledger of what else sits on each card.
pub fn pinned_cards_refusal(node: &Value, spec: &Spec) -> Option<String> {
    if !is_vllm(&spec.backend) {
        return None;
    }
    let cards = named_cards_gb(node, &spec.gpu_devices)?;
    let util = env_str(&spec.env, "GPU_MEMORY_UTILIZATION").and_then(|v| v.parse::<f64>().ok()).filter(|u| *u > 0.0).unwrap_or(VLLM_DEFAULT_UTIL);
    let have: f64 = cards.iter().sum::<f64>() * util;
    let (weights, source) = weights_gb(node, &spec.model);
    let w = weights?;
    (w > have).then(|| {
        let listed = cards.iter().map(|c| format!("{c:.1} GB")).collect::<Vec<_>>().join(" + ");
        format!(
            "{} needs about {w:.1} GB of weights ({source}) and {} gives vLLM {have:.1} GB ({listed} x GPU_MEMORY_UTILIZATION {util}): name more or larger cards (--gpu), or place a smaller model",
            spec.model, spec.backend
        )
    })
}

/// `vram_total_gb` (every GPU summed), top level else `capabilities`.
fn node_vram_total(node: &Value) -> Option<f64> {
    let caps = &node["capabilities"];
    reported(&node["vram_total_gb"]).or_else(|| reported(&caps["vram_total_gb"]))
}

/// `gpu_count`, top level else `capabilities`, when at least 1.
fn node_gpu_count(node: &Value) -> Option<u64> {
    let caps = &node["capabilities"];
    node["gpu_count"].as_f64().or_else(|| caps["gpu_count"].as_f64()).filter(|c| *c >= 1.0).map(|c| c as u64)
}

/// How many NVIDIA cards the node's last heartbeat shows: the length of its
/// per-card list (`gpu_vram_gb`), else its `gpu_count`. `None` when it reports
/// neither (an older agent, no heartbeat yet): unknown, never "none".
pub fn node_card_count(node: &Value) -> Option<u64> {
    node_gpu_cards(node).map(|c| c.len() as u64).or_else(|| node_gpu_count(node))
}

/// The GPU headroom [`pool_for`] reserves, for `gb` of GPU memory.
fn gpu_headroom(node: &Value, gb: f64) -> f64 {
    let (frac, min) = if usage_of(node) == "shared" { (SHARED_GPU_HEADROOM_FRAC, SHARED_GPU_HEADROOM_MIN_GB) } else { (HEADROOM_FRAC, HEADROOM_MIN_GB) };
    (gb * frac).max(min)
}

/// The GPU pool for placements whose engine spreads across GPUs: every card
/// the node reports (`gpu_vram_gb`), with the GPU headroom applied PER CARD
/// and summed, so two 24 GB cards never get more than one 48 GB card would;
/// else the reported `vram_total_gb` as one pool with one headroom (the
/// per-card margin unknown); else [`pool_for`]'s one card. A unified pool,
/// and anything that would come out no larger than one card, is that one
/// card: an agent that reports no total budgets exactly as before.
pub fn gpu_pool_spanning(node: &Value) -> Option<Budget> {
    let one = pool_for(node, "gpu")?;
    if one.kind != "vram" {
        return Some(one);
    }
    if let Some(cards) = node_gpu_cards(node).filter(|c| c.len() >= 2) {
        let total: f64 = cards.iter().sum();
        if total > one.total_gb {
            let per: Vec<(f64, f64)> = cards.iter().map(|c| (*c, gpu_headroom(node, *c))).collect();
            let headroom: f64 = per.iter().map(|(_, h)| *h).sum();
            let gpus = Some(per.len() as u64);
            return Some(Budget { kind: "vram", target: "gpu", total_gb: total, headroom_gb: headroom, span: Some(GpuSpan { gpus, cards: per }) });
        }
    }
    if let Some(total) = node_vram_total(node).filter(|t| *t > one.total_gb) {
        let gpus = node_gpu_count(node).filter(|n| *n >= 2);
        return Some(Budget { kind: "vram", target: "gpu", total_gb: total, headroom_gb: gpu_headroom(node, total), span: Some(GpuSpan { gpus, cards: Vec::new() }) });
    }
    Some(one)
}

/// A vLLM placement's tensor-parallel degree: its `TENSOR_PARALLEL_SIZE`,
/// else its `GPU_COUNT` (the node agent sets both when a placement asks for
/// more than one GPU), at least 1, and at most the node's `gpu_count` when
/// it reports one.
pub fn vllm_tp(spec: &Spec, node: &Value) -> u64 {
    let tp = env_u64(&spec.env, "TENSOR_PARALLEL_SIZE").or_else(|| env_u64(&spec.env, "GPU_COUNT")).unwrap_or(1).max(1);
    match node_gpu_count(node) {
        Some(n) => tp.min(n),
        None => tp,
    }
}

/// The GPU memory a vLLM placement reserves its fraction of, and its
/// tensor-parallel degree: one card (`vram_gb`) x [`vllm_tp`], never more
/// than the node's total ([`gpu_pool_spanning`]'s, which is one card when
/// no total is reported). Without tensor-parallel it is one card, as before.
fn vllm_budget_gb(spec: &Spec, node: &Value) -> (f64, u64) {
    let Some(card) = pool_for(node, "gpu").map(|b| b.total_gb) else {
        return (0.0, 1);
    };
    let tp = vllm_tp(spec, node);
    if tp <= 1 {
        return (card, 1);
    }
    let total = gpu_pool_spanning(node).map(|b| b.total_gb).unwrap_or(card);
    ((card * tp as f64).min(total), tp)
}

/// The llama.cpp container's floor on a GPU placement: the agent's old fixed
/// limit. The resident estimate counts weights + KV + overhead, which on a GPU
/// live in VRAM; the host side (CUDA host buffers, the mmapped file while it
/// loads) is not in it, so a GPU container never gets LESS than it had.
pub const LLAMACPP_GPU_FLOOR_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// A CPU container's floor: a model that small still needs a runtime.
pub const LLAMACPP_CPU_FLOOR_BYTES: u64 = 1024 * 1024 * 1024;
/// Shared nodes: the container may take at most this share of RAM.
pub const SHARED_RAM_CAP_FRAC: f64 = 0.5;
/// Dedicated nodes: RAM minus this much for the OS and the agent.
pub const DEDICATED_RAM_RESERVE_GB: f64 = 4.0;

/// The memory limit for a llama.cpp container, from the same resident
/// estimate `fit` makes for it (`row_total_gb` = weights + KV + overhead, or
/// the measured size), rounded up to a half GB and capped at the node's RAM
/// budget for its usage profile: shared at most half the RAM, dedicated RAM
/// minus 4 GB. `None` when the size is unknown (the agent keeps its default)
/// or the node reports no RAM to cap against.
pub fn llamacpp_memory_limit(node: &Value, row_total_gb: f64, size_known: bool, target: &str) -> Option<(u64, String)> {
    if !size_known || row_total_gb <= 0.0 {
        return None;
    }
    let (_, ram, _) = node_vram_ram(node);
    if ram <= 0.0 {
        return None;
    }
    let half_gb = 500_000_000.0;
    let est = ((row_total_gb * GB) / half_gb).ceil() * half_gb;
    let (cap_gb, cap_why) = if usage_of(node) == "shared" {
        (ram * SHARED_RAM_CAP_FRAC, format!("shared node: at most half of {ram:.0} GB RAM"))
    } else {
        ((ram - DEDICATED_RAM_RESERVE_GB).max(1.0), format!("dedicated node: {ram:.0} GB RAM minus {DEDICATED_RAM_RESERVE_GB:.0} GB"))
    };
    let cap = cap_gb * GB;
    let floor = if target == "gpu" { LLAMACPP_GPU_FLOOR_BYTES } else { LLAMACPP_CPU_FLOOR_BYTES } as f64;
    let wanted = est.max(floor);
    let (bytes, why) = if wanted > cap {
        (cap, format!("{:.1} GB wanted, capped: {cap_why}", wanted / GB))
    } else if wanted > est {
        (wanted, format!("the {} floor ({:.1} GB) over the {:.1} GB estimate", target, floor / GB, est / GB))
    } else {
        (est, format!("model + KV + overhead, {:.1} GB (the fit estimate)", est / GB))
    };
    Some((bytes as u64, why))
}

/// The node's headline budget: its GPU pool, else its RAM. What a single
/// placement with no declared target would be judged against.
pub fn budget_for(node: &Value) -> Option<Budget> {
    pool_for(node, "gpu").or_else(|| pool_for(node, "cpu"))
}

/// A GPU build of llama.cpp exists: since 0.6.28 the CUDA image
/// (`docker/Dockerfile.llamacpp-cuda`, CUDA 12.9), beside the OpenBLAS CPU
/// image. The same claim as noo-cli's `cluster_tune::LLAMACPP_HAS_GPU_BUILD`
/// and the node agent's `docker.LlamacppHasGPUBuild`;
/// tests/test_llamacpp_gpu_build_claim.py holds all three to the CUDA
/// Dockerfile's `-DGGML_CUDA=ON`.
pub const LLAMACPP_HAS_GPU_BUILD: bool = true;

/// The lowest compute capability the CUDA image carries code for (its lowest
/// cubin and its PTX fallback are compute_61; PTX only runs forward). The
/// node agent's `docker.LlamacppMinComputeCap` and noo-cli's
/// `cluster_tune::LLAMACPP_MIN_COMPUTE_CAP`.
pub const LLAMACPP_MIN_COMPUTE_CAP: &str = "6.1";

/// Can this node run llama.cpp on its GPU, from the facts its heartbeat
/// reports: a GPU build exists, it reports a GPU, the nvidia runtime is
/// registered (`nvidia_runtime`) and its lowest GPU is at least
/// [`LLAMACPP_MIN_COMPUTE_CAP`] (`gpu_compute_cap`). A fact not reported is
/// "no". The node agent's `docker.LlamacppGPUUsable` decides the same from
/// the same probes, so the fit and the container agree on the pool.
pub fn llamacpp_gpu_usable(node: &Value) -> bool {
    LLAMACPP_HAS_GPU_BUILD
        && node_has_gpu(node)
        && node.get("nvidia_runtime").and_then(Value::as_bool) == Some(true)
        && node
            .get("gpu_compute_cap")
            .and_then(Value::as_str)
            .and_then(|have| crate::node_workloads::compute_cap_at_least(have, LLAMACPP_MIN_COMPUTE_CAP))
            == Some(true)
}

/// Does a llamacpp placement with this declared `target` run on the node's
/// GPU: not declared `cpu`, on a node that can use the GPU build. What the
/// place route stages (the CUDA image or the CPU one) follows this too.
pub fn llamacpp_runs_on_gpu(target: Option<&str>, node: &Value) -> bool {
    target != Some("cpu") && llamacpp_gpu_usable(node)
}

/// The target a placement runs on: `cpu` for llamacpp on a node that cannot
/// use its GPU build ([`llamacpp_gpu_usable`]); else the declared one; else
/// `cpu` when its env pins `N_GPU_LAYERS=0`; else `gpu`. A node without a GPU
/// runs everything on CPU, whatever was declared (the place route refuses
/// `gpu` there, so this only reaches rows from before the node lost its GPU).
pub fn resolve_target(spec: &Spec, node: &Value) -> &'static str {
    let has_gpu = node_has_gpu(node);
    if !has_gpu && node_reports_memory(node) {
        return "cpu";
    }
    if spec.backend == "llamacpp" && !llamacpp_gpu_usable(node) {
        return "cpu";
    }
    match spec.target.as_deref() {
        Some("cpu") => "cpu",
        Some("gpu") => "gpu",
        _ if env_str(&spec.env, "N_GPU_LAYERS").is_some_and(|v| v.trim() == "0") => "cpu",
        _ if !has_gpu => "cpu",
        _ => "gpu",
    }
}

fn norm(m: &str) -> String {
    m.trim().strip_suffix(":latest").unwrap_or(m.trim()).to_string()
}

fn stat_in<'a>(list: Option<&'a Value>, model: &str) -> Option<&'a Value> {
    let want = norm(model);
    list?.as_array()?.iter().find(|s| s["name"].as_str().map(norm) == Some(want.clone()))
}

fn stat<'a>(node: &'a Value, model: &str) -> Option<&'a Value> {
    stat_in(node.get("model_stats"), model)
}

fn env_u64(env: &Map<String, Value>, key: &str) -> Option<u64> {
    match env.get(key)? {
        Value::String(s) => s.trim().parse().ok(),
        v => v.as_u64(),
    }
}

fn env_str(env: &Map<String, Value>, key: &str) -> Option<String> {
    env.get(key).and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

/// Parameter count (billions) parsed from a model name: the first token
/// (split on anything but letters, digits and `.`) of the form `<n>b`
/// (`qwen3:8b`, `gemma4:26b-a4b-it-qat` → 26, `google/gemma-4-12B-it-qat-w4a16-ct`
/// → 12) or Gemma's effective-size `e<n>b` (`gemma4:e2b-it-qat` → 2,
/// `gemma-4-E4B-it` → 4). Also the quality key of the dynamic chat default
/// (`coordinator::classes::quality_of`).
pub(crate) fn params_b(model: &str) -> Option<f64> {
    for tok in model.to_lowercase().split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
        if let Some(n) = tok.strip_suffix('b') {
            let n = n.strip_prefix('e').unwrap_or(n);
            if let Ok(v) = n.parse::<f64>() {
                if v > 0.0 && v.is_finite() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// The weights size of `model`, and where it came from. The order is the
/// module doc's: this node, the controller store, another node, the registry,
/// the tag's parameter count.
fn weights_gb(node: &Value, model: &str) -> (Option<f64>, &'static str) {
    let size = |s: Option<&Value>| s.and_then(|s| s["size_bytes"].as_u64()).filter(|b| *b > 0);
    if let Some(b) = size(stat(node, model)) {
        return (Some(b as f64 / GB), "node-reported");
    }
    if let Some(b) = size(stat_in(node.get("model_size_hints"), model)) {
        return (Some(b as f64 / GB), "controller-store");
    }
    if let Some(b) = size(stat_in(node.get("fleet_model_stats"), model)) {
        return (Some(b as f64 / GB), "fleet-reported");
    }
    let n = norm(model);
    if let Some((_, g)) = KNOWN_WEIGHTS_GB.iter().find(|(m, _)| norm(m) == n) {
        return (Some(*g), "known");
    }
    if let Some(p) = params_b(model) {
        return (Some(p * GB_PER_BILLION_PARAMS), "from-name");
    }
    (None, "unknown")
}

/// The node's cards, by index: `(index, uuid, name, vram_gb)`. A card that
/// reports no memory is kept with 0.0 (unknown size: its claims are listed, it
/// is never judged); one with no index takes its place in the list.
fn listed_cards(node: &Value) -> Vec<(u64, String, String, f64)> {
    let mut cards: Vec<(u64, String, String, f64)> = node["gpus"]
        .as_array()
        .map(|a| {
            a.iter()
                .enumerate()
                .filter(|(_, c)| c.is_object())
                .map(|(pos, c)| {
                    (
                        c["index"].as_u64().unwrap_or(pos as u64),
                        c["uuid"].as_str().unwrap_or("").to_string(),
                        c["name"].as_str().unwrap_or("").to_string(),
                        c["vram_gb"].as_f64().filter(|g| *g > 0.0).unwrap_or(0.0),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    cards.sort_by_key(|c| c.0);
    cards
}

/// Positions in `cards` of the cards `spec` is pinned to, when it is pinned and
/// the node reports every one of them; `None` when it names none, and `Some`
/// of an empty list when it names a card the node does not report (it then
/// claims no card: it is judged in the pool, as an unpinned one is).
fn pinned_positions(spec: &Spec, cards: &[(u64, String, String, f64)]) -> Option<Vec<usize>> {
    if spec.gpu_devices.is_empty() {
        return None;
    }
    let pos: Vec<usize> = spec.gpu_devices.iter().filter_map(|u| cards.iter().position(|c| &c.1 == u)).collect();
    Some(if pos.len() == spec.gpu_devices.len() { pos } else { Vec::new() })
}

/// The cards a vLLM placement holds, as positions in `cards` (index order): the
/// cards it is pinned to, none when it names a card the node does not report,
/// else the first N (`GPU_COUNT`, else `TENSOR_PARALLEL_SIZE`, a whole number
/// above one; otherwise one card: the rule `lane_devices` and the node agent
/// apply to an unpinned placement).
fn held_positions(spec: &Spec, cards: &[(u64, String, String, f64)]) -> Vec<usize> {
    if let Some(pos) = pinned_positions(spec, cards) {
        return pos;
    }
    let ask = env_str(&spec.env, "GPU_COUNT").or_else(|| env_str(&spec.env, "TENSOR_PARALLEL_SIZE"));
    let n = ask.as_deref().and_then(|a| a.trim().parse::<usize>().ok()).filter(|n| *n >= 1).unwrap_or(1);
    (0..n.min(cards.len())).collect()
}

/// The per-card ledger: each card's memory against the share every vLLM
/// placement takes of it (`GPU_MEMORY_UTILIZATION` x the card), the placements
/// bound to named cards on their cards and the unbound ones on cards 0..N-1
/// (`all`: every card). Empty (no ledger) unless some vLLM placement is bound
/// to cards the node reports: a node with no pinned placement is judged on its
/// pool alone, as it always was. A card claimed beyond its memory does not fit,
/// beyond its usable memory (memory less the GPU headroom) is tight.
pub fn card_ledger(node: &Value, specs: &[Spec]) -> Vec<CardUse> {
    let cards = listed_cards(node);
    let bound = specs.iter().any(|s| is_vllm(&s.backend) && pinned_positions(s, &cards).is_some_and(|p| !p.is_empty()));
    if !bound {
        return Vec::new();
    }
    let mut out: Vec<CardUse> = cards
        .iter()
        .map(|(index, uuid, name, vram)| CardUse {
            index: *index, uuid: uuid.clone(), name: name.clone(), vram_gb: *vram, size_known: *vram > 0.0,
            claims: Vec::new(), used_gb: 0.0, verdict: Verdict::Fits, shortfall_gb: 0.0,
        })
        .collect();
    for s in specs.iter().filter(|s| is_vllm(&s.backend)) {
        let util = env_str(&s.env, "GPU_MEMORY_UTILIZATION").and_then(|v| v.parse::<f64>().ok()).filter(|u| *u > 0.0).unwrap_or(VLLM_DEFAULT_UTIL);
        for pos in held_positions(s, &cards) {
            let gb = util * out[pos].vram_gb;
            out[pos].claims.push((s.backend.clone(), gb));
        }
    }
    for c in &mut out {
        c.used_gb = c.claims.iter().map(|(_, gb)| gb).sum();
        if !c.size_known {
            // Claims are listed; nothing can be said against an unknown size.
            c.verdict = if c.claims.is_empty() { Verdict::Fits } else { Verdict::Unknown };
        } else if c.used_gb > c.vram_gb + 1e-9 {
            c.verdict = Verdict::DoesNotFit;
            c.shortfall_gb = c.used_gb - c.vram_gb;
        } else if c.used_gb > c.vram_gb - gpu_headroom(node, c.vram_gb) + 1e-9 {
            c.verdict = Verdict::Tight;
        }
    }
    out
}

/// Judge `specs` (every running placement that would exist on the node) against
/// the node's memory. `embed_ctx` is the gateway's `EMBED_NUM_CTX`.
///
/// `node` is the heartbeat record topped up by the route: `usage_profile`
/// (effective), `model_size_hints` and `fleet_model_stats` (lists of
/// `{name, size_bytes}`) are read when present.
pub fn evaluate(node: &Value, specs: &[Spec], embed_ctx: u64) -> Report {
    let usage = usage_of(node);
    let mut warnings: Vec<String> = Vec::new();
    // Daemon-wide parallelism: max OLLAMA_NUM_PARALLEL across ollama placements.
    let parallel = specs
        .iter()
        .filter(|s| s.backend == "ollama")
        .filter_map(|s| env_u64(&s.env, "OLLAMA_NUM_PARALLEL"))
        .max()
        .unwrap_or(1)
        .max(1);
    // The GPU pool spans every card when a placement on it splits a model
    // across GPUs (ollama, llamacpp) or a vLLM one runs tensor-parallel;
    // otherwise it is one card, as before.
    let gpu_spans = specs.iter().any(|s| {
        (is_vllm(&s.backend) && (vllm_tp(s, node) > 1 || named_cards_gb(node, &s.gpu_devices).is_some()))
            || (splits_across_gpus(&s.backend) && resolve_target(s, node) == "gpu")
    });
    let pool_of = |target: &str| -> Option<Budget> {
        if target == "gpu" && gpu_spans {
            gpu_pool_spanning(node)
        } else {
            pool_for(node, target)
        }
    };
    let mut rows = Vec::new();
    for s in specs {
        let mut notes = Vec::new();
        let target = resolve_target(s, node);
        if is_vllm(&s.backend) {
            let util = env_str(&s.env, "GPU_MEMORY_UTILIZATION").and_then(|v| v.parse::<f64>().ok()).unwrap_or(VLLM_DEFAULT_UTIL);
            // Bound to named cards: its share is of THOSE cards' memory.
            let named = named_cards_gb(node, &s.gpu_devices);
            let (total_budget, tp) = match &named {
                Some(c) => (c.iter().sum::<f64>(), c.len() as u64),
                None => vllm_budget_gb(s, node),
            };
            let mut vnotes = vec![format!("vLLM reserves GPU_MEMORY_UTILIZATION {util} of the GPU")];
            if named.is_some() {
                vnotes.push(format!("bound to {} named card(s): {total_budget:.1} GB", s.gpu_devices.len()));
            }
            if tp > 1 {
                vnotes.push(format!("tensor-parallel over {tp} GPUs: {total_budget:.1} GB"));
            }
            rows.push(Row {
                backend: s.backend.clone(), role: s.role.clone(), model: s.model.clone(), target: "gpu",
                weights_gb: None, weights_source: "vllm", kv_gb: 0.0, overhead_gb: 0.0,
                total_gb: util * total_budget, source: "estimated", keep_warm: s.keep_warm,
                notes: vnotes,
                declared_gb: util * total_budget, kv_per_token_bytes: None, kv_basis: "vllm",
            });
            continue;
        }
        let (w, wsrc) = weights_gb(node, &s.model);
        let st = stat(node, &s.model);
        let measured = st.and_then(|x| x["resident_bytes"].as_u64()).filter(|b| *b > 0);
        // i655: a "measured" resident size below half the model's own weights
        // is not a measurement of the model. Ollama 0.40.16 on a Mac reported
        // gemma4:e4b-it-qat (6.1 GB of weights) as 0.58 GB resident; trusted,
        // the node read nearly empty and nothing it could not hold was refused.
        let measured = match (measured, w) {
            (Some(b), Some(wg)) if (b as f64 / GB) < wg * MEASURED_FLOOR_OF_WEIGHTS => {
                notes.push(format!(
                    "the node reports {:.1} GB resident, below half its {wg:.1} GB of weights, so that is not a measurement of the model; using the estimate",
                    b as f64 / GB
                ));
                None
            }
            (m, _) => m,
        };
        let pinned = env_u64(&s.env, "OLLAMA_CONTEXT_LENGTH").or_else(|| env_u64(&s.env, "N_CTX"));
        let ctx = match s.role.as_str() {
            "embed" => embed_ctx,
            "rerank" => RERANK_CTX,
            _ => match pinned {
                Some(c) => c,
                None if s.backend == "ollama" => {
                    let c = ollama_default_ctx(node, target);
                    notes.push(format!("num_ctx unpinned: the daemon's VRAM-tier default ({c}); `noo cluster place <node> ollama {}` pins one", s.model));
                    c
                }
                None => DEFAULT_CHAT_CTX,
            },
        };
        let slots = if s.backend == "ollama" { parallel } else { env_u64(&s.env, "N_PARALLEL").unwrap_or(1).max(1) };
        let elem_bytes = match env_str(&s.env, "OLLAMA_KV_CACHE_TYPE").as_deref() {
            Some("q8_0") => 1.0,
            Some("q4_0") => 0.5,
            _ => 2.0,
        };
        // The one KV figure (measured, else the reported architecture, else
        // the estimate), at this row's cache type.
        let kv = kv_per_token(&s.model, &s.role, w, st.and_then(|x| x.get("arch")));
        let kv_basis = kv.map(|(_, b)| b).unwrap_or("unknown");
        notes.push(match kv_basis {
            "measured" => "KV per token from this model's row in config/model-capabilities.json (measured, or derived from its own metadata)".into(),
            "architecture" => "KV from model architecture".into(),
            "estimate" => "KV from the conservative per-token estimate (no measured figure, architecture not reported)".into(),
            _ => "KV unknown (no size known)".into(),
        });
        let per_token = kv.map(|(f16, _)| f16 * (elem_bytes / 2.0));
        let kv_gb = per_token.map(|p| p * ctx as f64 * slots as f64 / GB).unwrap_or(0.0);
        let est_total = w.unwrap_or(0.0) + kv_gb + RUNTIME_OVERHEAD_GB;
        if w.is_none() && measured.is_none() {
            warnings.push(format!(
                "can't judge {}: no node reports its size, the controller model store has no file for it, and its tag names no parameter count",
                s.model
            ));
        }
        // Finding 126: measured far above the estimate means the daemon
        // allocated more than fit assumed - an ollama chat model whose context
        // nobody pinned. Say why and what to do; the verdict (from the
        // measured size) says whether it fits.
        if let Some(b) = measured {
            let m = b as f64 / GB;
            let budget = pool_of(target).map(|p| p.total_gb);
            let over_budget = budget.is_some_and(|t| m > t);
            if s.backend == "ollama" && s.role != "embed" && s.role != "rerank" && (over_budget || m > est_total * 1.5) {
                let mut msg = format!("{} measured {m:.1} GB resident, estimated {est_total:.1} GB at num_ctx {ctx}", s.model);
                if let (true, Some(t)) = (over_budget, budget) {
                    msg.push_str(&format!(": over the {t:.1} GB {target} budget, so part of it runs on CPU"));
                }
                if pinned.is_none() {
                    msg.push_str(&format!(". Its context is unpinned (the daemon picks it from the VRAM it sees); pin it: `noo cluster place <node> ollama {} --env OLLAMA_CONTEXT_LENGTH={DEFAULT_CHAT_CTX}`", s.model));
                } else {
                    msg.push_str(". Lower its OLLAMA_CONTEXT_LENGTH or OLLAMA_NUM_PARALLEL");
                }
                warnings.push(msg);
            }
        }
        let (total, source) = match measured {
            Some(b) => {
                notes.push(format!("resident size measured on the node (ollama /api/ps); the estimate would be {est_total:.1} GB"));
                (b as f64 / GB, "measured")
            }
            None => (est_total, "estimated"),
        };
        notes.push(format!("weights {wsrc}; num_ctx {ctx} x {slots} slot(s); on {target}"));
        if s.keep_warm {
            // Every running placement is charged in full already (the check
            // never assumes ollama will swap one out); a warm one is the
            // placement for which that is literally true, so say it.
            notes.push("declared warm (--keep-warm): held resident, never unloaded when idle".into());
        }
        rows.push(Row {
            backend: s.backend.clone(), role: s.role.clone(), model: s.model.clone(), target,
            weights_gb: w, weights_source: wsrc, kv_gb, overhead_gb: RUNTIME_OVERHEAD_GB, total_gb: total, source,
            keep_warm: s.keep_warm, notes,
            declared_gb: est_total, kv_per_token_bytes: per_token, kv_basis,
        });
    }

    // One verdict per pool that has rows charged to it.
    let mut pools = Vec::new();
    for target in ["gpu", "cpu"] {
        let mine: Vec<&Row> = rows.iter().filter(|r| r.target == target).collect();
        if mine.is_empty() {
            continue;
        }
        let used: f64 = mine.iter().map(|r| r.total_gb).sum();
        let declared_used: f64 = mine.iter().map(|r| r.declared_gb).sum();
        let unknown_size = mine.iter().any(|r| r.weights_gb.is_none() && r.source == "estimated" && r.weights_source != "vllm");
        let budget = pool_of(target);
        let (verdict, shortfall) = match &budget {
            None => {
                warnings.push(format!(
                    "can't judge the {target} placements: the node reports no {} (vram_gb / ram_gb)",
                    if target == "gpu" { "GPU memory" } else { "RAM" }
                ));
                (Verdict::Unknown, 0.0)
            }
            // What is known already does not fit: that stands, unknowns or not.
            Some(b) if used > b.total_gb => (Verdict::DoesNotFit, used - b.total_gb),
            Some(_) if unknown_size => (Verdict::Unknown, 0.0),
            Some(b) if used <= b.usable_gb() => (Verdict::Fits, 0.0),
            Some(b) => {
                warnings.push(format!(
                    "tight: {:.1} GB needed leaves {:.1} GB of the {:.1} GB {} budget{}, inside the {:.1} GB headroom",
                    used,
                    b.total_gb - used,
                    b.total_gb,
                    b.kind,
                    b.span_text().map(|t| format!(" {t}")).unwrap_or_default(),
                    b.headroom_gb
                ));
                (Verdict::Tight, 0.0)
            }
        };
        pools.push(PoolReport { budget, target, used_gb: used, declared_used_gb: declared_used, stack_reserve_gb: stack_reserve_gb(node, target), verdict, shortfall_gb: shortfall });
    }
    let verdict = if pools.is_empty() {
        // Nothing holds memory: judged against nothing, it fits - unless the
        // node reports no memory at all, which is unknown as before.
        if node_reports_memory(node) {
            Verdict::Fits
        } else {
            warnings.push("the node reports no memory (vram_gb / ram_gb): cannot judge the fit".into());
            Verdict::Unknown
        }
    } else {
        pools.iter().map(|p| p.verdict).max_by_key(|v| v.severity()).unwrap_or(Verdict::Fits)
    };
    let budget = pools.first().and_then(|p| p.budget.clone()).or_else(|| budget_for(node));
    let total: f64 = rows.iter().map(|r| r.total_gb).sum();
    let mut shortfall: f64 = pools.iter().map(|p| p.shortfall_gb).sum();
    let mut shortfall_card = None;
    // The per-card ledger can only make the verdict worse: a card claimed
    // beyond its memory is a placement that does not fit, whatever the pool says.
    let cards = card_ledger(node, specs);
    let mut verdict = verdict;
    for c in &cards {
        // A card is part of the pool: the shortfall is the larger of the two
        // figures, not their sum (the per-card figures are in `cards`).
        if c.shortfall_gb > shortfall + 1e-9 {
            shortfall = c.shortfall_gb;
            shortfall_card = Some(c.index);
        }
        if c.verdict == Verdict::Tight {
            warnings.push(format!(
                "tight: {} is claimed {:.1} of {:.1} GB by {}, inside its {:.1} GB headroom",
                c.label(),
                c.used_gb,
                c.vram_gb,
                c.claims.iter().map(|(b, _)| b.as_str()).collect::<Vec<_>>().join(" + "),
                gpu_headroom(node, c.vram_gb)
            ));
        }
        if !c.size_known && !c.claims.is_empty() {
            warnings.push(format!("{} reports no memory: its claims are listed ({}), not judged", c.label(), c.claims.iter().map(|(b, _)| b.as_str()).collect::<Vec<_>>().join(" + ")));
        }
        if c.size_known && c.verdict.severity() > verdict.severity() {
            verdict = c.verdict;
        }
    }
    // A pin naming a card the node does not report claims no card: say so.
    for s in specs.iter().filter(|s| is_vllm(&s.backend) && !s.gpu_devices.is_empty()) {
        if named_cards_gb(node, &s.gpu_devices).is_none() && pinned_positions(s, &listed_cards(node)).is_some_and(|p| p.is_empty()) {
            warnings.push(format!(
                "{} is bound to a card the node does not report: it is judged in the memory pool, on no card",
                s.backend
            ));
        }
    }
    // Card figures count vLLM only: another engine on the GPU names no card.
    if specs.iter().any(|s| is_vllm(&s.backend) && !s.gpu_devices.is_empty()) {
        for s in specs.iter().filter(|s| !is_vllm(&s.backend) && resolve_target(s, node) == "gpu") {
            warnings.push(format!("{} may load on any card; card figures count vLLM only", s.backend));
        }
    }
    Report { verdict, budget, pools, usage, rows, total_gb: total, shortfall_gb: shortfall, warnings, cards, shortfall_card }
}

/// Memory, GB, the DECLARED basis leaves for one row's KV cache: its pool's
/// usable memory, less the stack reserve, less every declared row, plus
/// this row's own KV (the thing being sized). Never a live reading, so the
/// same box with the same placements always gives the same figure, loaded
/// or not. `noo cluster place`'s tuner reads the same three numbers from the
/// fit report (`budgets[].declared_used_gb`, `stack_reserve_gb`,
/// `models[].kv_gb`).
pub fn declared_kv_room_gb<'a>(report: &'a Report, backend: &str, role: &str, model: &str) -> Option<(f64, &'a Row)> {
    let row = report.rows.iter().find(|r| r.backend == backend && r.role == role && r.model == model)?;
    let pool = report.pools.iter().find(|p| p.target == row.target)?;
    let usable = pool.budget.as_ref()?.usable_gb();
    Some(((usable - pool.stack_reserve_gb - pool.declared_used_gb + row.kv_gb).max(0.0), row))
}

impl Report {
    /// A one-paragraph refusal naming each over-budget pool, its models and
    /// the shortfall.
    pub fn refusal_message(&self, node_id: &str) -> String {
        let over: Vec<String> = self
            .pools
            .iter()
            .filter(|p| p.verdict == Verdict::DoesNotFit)
            .map(|p| {
                let per: Vec<String> = self
                    .rows
                    .iter()
                    .filter(|r| r.target == p.target)
                    .map(|r| format!("{} [{}] {:.1} GB ({})", r.model, r.role, r.total_gb, r.source))
                    .collect();
                let b = p.budget.as_ref();
                // A multi-GPU pool names its cards and their reserves.
                let room = b
                    .and_then(|b| b.span_text())
                    .unwrap_or_else(|| format!("({:.1} GB headroom reserved)", b.map(|b| b.headroom_gb).unwrap_or(0.0)));
                format!(
                    "on {}: {} need {:.1} GB, the {} budget is {:.1} GB {}: short by {:.1} GB",
                    p.target,
                    per.join(" + "),
                    p.used_gb,
                    b.map(|b| b.kind).unwrap_or("?"),
                    b.map(|b| b.total_gb).unwrap_or(0.0),
                    room,
                    p.shortfall_gb
                )
            })
            .chain(self.cards.iter().filter(|c| c.verdict == Verdict::DoesNotFit).map(|c| {
                let per: Vec<String> = c.claims.iter().map(|(b, gb)| format!("{b} {gb:.1} GB")).collect();
                format!("on {}: {} claim {:.1} GB of it: short by {:.1} GB", c.label(), per.join(" + "), c.used_gb, c.shortfall_gb)
            }))
            .collect();
        format!(
            "these placements do not fit on {node_id}: {}. Free memory (unplace a role, a smaller model, \
             fewer OLLAMA_NUM_PARALLEL slots, another --on target) or pass force=true / --force to place anyway.",
            over.join("; ")
        )
    }

    pub fn to_json(&self) -> Value {
        let budget_json = |b: &Budget| json!({
            "kind": b.kind, "target": b.target, "total_gb": b.total_gb, "headroom_gb": b.headroom_gb, "usable_gb": b.usable_gb(),
            // A multi-GPU pool: null for one card or a CPU pool.
            "gpus": b.span.as_ref().and_then(|s| s.gpus),
            "cards_gb": b.span.as_ref().filter(|s| !s.cards.is_empty()).map(|s| s.cards.iter().map(|(c, _)| *c).collect::<Vec<f64>>()),
            "card_headroom_gb": b.span.as_ref().filter(|s| !s.cards.is_empty()).map(|s| s.cards.iter().map(|(_, h)| *h).collect::<Vec<f64>>()),
            "span": b.span_text(),
        });
        let mut out = json!({
            "verdict": self.verdict.as_str(),
            "budget": self.budget.as_ref().map(budget_json),
            "budgets": self.pools.iter().map(|p| {
                let mut v = p.budget.as_ref().map(budget_json).unwrap_or_else(|| json!({"target": p.target}));
                v["used_gb"] = json!(p.used_gb);
                v["declared_used_gb"] = json!(p.declared_used_gb);
                v["stack_reserve_gb"] = json!(p.stack_reserve_gb);
                v["verdict"] = json!(p.verdict.as_str());
                v["shortfall_gb"] = json!(p.shortfall_gb);
                v
            }).collect::<Vec<_>>(),
            "usage_profile": self.usage,
            "total_gb": self.total_gb,
            "shortfall_gb": self.shortfall_gb,
            // The card whose own shortfall is `shortfall_gb`, else null (the pools').
            "shortfall_card": self.shortfall_card,
            "warnings": self.warnings,
            "models": self.rows.iter().map(|r| json!({
                "backend": r.backend, "role": r.role, "model": r.model, "target": r.target,
                "weights_gb": r.weights_gb, "weights_source": r.weights_source,
                "kv_gb": r.kv_gb, "overhead_gb": r.overhead_gb,
                "total_gb": r.total_gb, "source": r.source, "keep_warm": r.keep_warm, "notes": r.notes,
                "declared_gb": r.declared_gb, "kv_per_token_bytes": r.kv_per_token_bytes, "kv_basis": r.kv_basis,
            })).collect::<Vec<_>>(),
        });
        // Per-card figures ride along only when a placement is bound to cards.
        if !self.cards.is_empty() {
            out["cards"] = json!(self.cards.iter().map(|c| json!({
                "index": c.index, "uuid": c.uuid, "name": c.name, "vram_gb": c.vram_gb, "size_known": c.size_known,
                "claims": c.claims.iter().map(|(b, gb)| json!({"backend": b, "gb": gb})).collect::<Vec<_>>(),
                "used_gb": c.used_gb, "verdict": c.verdict.as_str(), "shortfall_gb": c.shortfall_gb,
            })).collect::<Vec<_>>());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names the fleet serves, in every spelling the parser must read
    /// (`e<N>b` was unreadable before, so a 2B model ranked as "unknown").
    #[test]
    fn params_parse_every_fleet_spelling() {
        assert_eq!(params_b("gemma4:e2b-it-qat"), Some(2.0));
        assert_eq!(params_b("google/gemma-4-12B-it-qat-w4a16-ct"), Some(12.0));
        assert_eq!(params_b("gemma4:26b-a4b-it-qat"), Some(26.0), "total, not the a4b active count");
        assert_eq!(params_b("gemma4:12b"), Some(12.0));
        assert_eq!(params_b("google/gemma-4-E4B-it"), Some(4.0));
        assert_eq!(params_b("qwen3:0.6b"), Some(0.6));
        assert_eq!(params_b("harrier"), None);
        assert_eq!(params_b("gemma4:latest"), None);
    }

    const GEMMA: &str = "gemma4:26b-a4b-it-qat";

    fn host6() -> Value {
        json!({"vram_gb": 18.0, "ram_gb": 24.0, "capabilities": {"unified_memory": true, "gpu_api": "metal"}})
    }

    fn spec(role: &str, model: &str, parallel: Option<&str>) -> Spec {
        let mut env = Map::new();
        if let Some(p) = parallel {
            env.insert("OLLAMA_NUM_PARALLEL".into(), json!(p));
        }
        Spec { backend: "ollama".into(), role: role.into(), model: model.into(), env, target: None, keep_warm: false, gpu_devices: Vec::new() }
    }

    fn spec_env(role: &str, model: &str, env: &[(&str, &str)]) -> Spec {
        let env = env.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        Spec { backend: "ollama".into(), role: role.into(), model: model.into(), env, target: None, keep_warm: false, gpu_devices: Vec::new() }
    }

    fn llama(model: &str, target: Option<&str>, env: &[(&str, &str)]) -> Spec {
        let env = env.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        Spec { backend: "llamacpp".into(), role: "chat".into(), model: model.into(), env, target: target.map(str::to_string), keep_warm: false, gpu_devices: Vec::new() }
    }

    /// host8-shaped: a 6 GB discrete GPU and 32 GB of RAM.
    fn gpu6_ram32() -> Value {
        json!({"vram_gb": 6.0, "ram_gb": 32.0, "cpu_cores": 16})
    }

    /// The bug this pins: `noo cluster fit host8 --with llamacpp <26b> --env
    /// N_GPU_LAYERS=0` said "Budget 6.0 GB vram". A CPU placement draws on RAM.
    #[test]
    fn a_cpu_placement_is_budgeted_against_ram_not_vram() {
        let declared = evaluate(&gpu6_ram32(), &[llama(GEMMA, Some("cpu"), &[])], 1024);
        assert_eq!(declared.rows[0].target, "cpu");
        let b = declared.budget.as_ref().expect("a budget");
        assert_eq!((b.kind, b.target, b.total_gb), ("ram", "cpu", 32.0));
        assert_eq!(declared.verdict, Verdict::Fits, "{declared:#?}");
        // The pre-`--on` spelling: N_GPU_LAYERS=0 with no declared target.
        let legacy = evaluate(&gpu6_ram32(), &[llama(GEMMA, None, &[("N_GPU_LAYERS", "0")])], 1024);
        assert_eq!(legacy.rows[0].target, "cpu");
        assert_eq!(legacy.budget.as_ref().unwrap().kind, "ram");
        // Declared on gpu on a node that cannot use the CUDA image (this
        // one reports no nvidia runtime and no compute capability), it runs
        // on the CPU, so it is budgeted against RAM and fits.
        let gpu = evaluate(&gpu6_ram32(), &[llama(GEMMA, Some("gpu"), &[])], 1024);
        assert_eq!(gpu.rows[0].target, "cpu");
        assert_eq!(gpu.verdict, Verdict::Fits, "{gpu:#?}");
        // On a node that can, the same placement is judged in VRAM: 6 GB
        // does not hold it.
        let usable = evaluate(&usable_gpu6_ram32("6.1"), &[llama(GEMMA, Some("gpu"), &[])], 1024);
        assert_eq!(usable.rows[0].target, "gpu");
        assert_eq!(usable.verdict, Verdict::DoesNotFit, "{usable:#?}");
    }

    /// The same 6 GB GPU node, reporting what the agent's heartbeat does
    /// (i300 facts): the nvidia runtime registered and its compute capability.
    fn usable_gpu6_ram32(cap: &str) -> Value {
        let mut n = gpu6_ram32();
        n["nvidia_runtime"] = json!(true);
        n["gpu_compute_cap"] = json!(cap);
        n
    }

    /// A llamacpp placement on a node that can use the CUDA image (NVIDIA
    /// runtime, compute >= 6.1) is fitted in the GPU pool, declared gpu or
    /// declaring nothing; cpu stays cpu. vllm and ollama are unchanged.
    #[test]
    fn llamacpp_on_a_usable_gpu_node_resolves_to_the_gpu_pool() {
        let n = usable_gpu6_ram32("6.1");
        assert!(llamacpp_gpu_usable(&n));
        assert_eq!(resolve_target(&llama("m:7b", Some("gpu"), &[]), &n), "gpu");
        assert_eq!(resolve_target(&llama("m:7b", None, &[]), &n), "gpu");
        assert_eq!(resolve_target(&llama("m:7b", Some("cpu"), &[]), &n), "cpu");
        assert!(llamacpp_runs_on_gpu(Some("gpu"), &n) && llamacpp_runs_on_gpu(None, &n) && !llamacpp_runs_on_gpu(Some("cpu"), &n));
        let vllm = Spec { backend: "vllm".into(), ..llama("m:7b", Some("gpu"), &[]) };
        assert_eq!(resolve_target(&vllm, &n), "gpu");
        assert_eq!(resolve_target(&spec("chat", "m:7b", None), &n), "gpu");
    }

    /// A node that cannot use the CUDA image (compute below 6.1, unknown, no
    /// nvidia runtime, or not reported) fits llamacpp in the CPU pool, the
    /// pool the agent's CPU image runs in.
    #[test]
    fn llamacpp_below_the_compute_floor_or_without_the_runtime_resolves_to_the_cpu_pool() {
        let mut no_runtime = usable_gpu6_ram32("8.6");
        no_runtime["nvidia_runtime"] = json!(false);
        let mut unreported = usable_gpu6_ram32("8.6");
        unreported.as_object_mut().unwrap().remove("nvidia_runtime");
        for n in [usable_gpu6_ram32("5.2"), usable_gpu6_ram32("6.0"), usable_gpu6_ram32("eight"), no_runtime, unreported, gpu6_ram32()] {
            assert!(!llamacpp_gpu_usable(&n), "{n}");
            assert_eq!(resolve_target(&llama("m:7b", Some("gpu"), &[]), &n), "cpu", "{n}");
            assert_eq!(resolve_target(&llama("m:7b", None, &[]), &n), "cpu", "{n}");
        }
    }

    #[test]
    fn gpu_and_cpu_placements_are_judged_in_their_own_pools() {
        let r = evaluate(&gpu6_ram32(), &[spec("embed", "harrier", None), llama(GEMMA, Some("cpu"), &[])], 1024);
        assert_eq!(r.pools.len(), 2);
        let gpu = r.pools.iter().find(|p| p.target == "gpu").unwrap();
        let cpu = r.pools.iter().find(|p| p.target == "cpu").unwrap();
        assert!(gpu.used_gb < 2.0 && cpu.used_gb > 15.0, "{r:#?}");
        let j = r.to_json();
        assert_eq!(j["budgets"].as_array().unwrap().len(), 2);
        assert_eq!(j["models"][1]["target"], "cpu");
    }

    #[test]
    fn unified_memory_leaves_the_cpu_pool_what_the_gpu_share_does_not_take() {
        let b = pool_for(&host6(), "cpu").unwrap();
        assert_eq!((b.kind, b.total_gb), ("ram", 6.0));
    }

    #[test]
    fn a_node_without_a_gpu_runs_everything_on_cpu() {
        let cpu_only = json!({"ram_gb": 16.0});
        assert_eq!(resolve_target(&llama("m:7b", Some("gpu"), &[]), &cpu_only), "cpu");
        assert!(!node_has_gpu(&cpu_only) && node_reports_memory(&cpu_only));
    }

    #[test]
    fn a_shared_node_reserves_more_gpu_headroom() {
        let mut n = gpu6_ram32();
        assert!((pool_for(&n, "gpu").unwrap().headroom_gb - 1.0).abs() < 1e-9);
        n["usage_profile"] = json!("shared");
        assert!((pool_for(&n, "gpu").unwrap().headroom_gb - 2.0).abs() < 1e-9);
        // RAM headroom is the same either way.
        assert!((pool_for(&n, "cpu").unwrap().headroom_gb - 3.2).abs() < 1e-9);
        // Extra headroom turns fits into tight, never into does-not-fit.
        // Context pinned: unpinned, a 24 GiB GPU's daemon picks 32768.
        let pinned = spec_env("chat", "m:x", &[("OLLAMA_CONTEXT_LENGTH", "4096")]);
        let mut node = json!({"vram_gb": 24.0, "model_stats": [{"name": "m:x", "size_bytes": 19_000_000_000u64}]});
        assert_eq!(evaluate(&node, std::slice::from_ref(&pinned), 1024).verdict, Verdict::Fits);
        node["usage_profile"] = json!("shared");
        assert_eq!(evaluate(&node, &[pinned], 1024).verdict, Verdict::Tight);
    }

    #[test]
    fn the_llamacpp_memory_limit_follows_the_estimate_and_the_usage_cap() {
        let gb = |b: u64| b as f64 / 1e9;
        // 17.46 GB on cpu, dedicated 32 GB: the estimate rounded up to 17.5.
        let n = gpu6_ram32();
        let (b, why) = llamacpp_memory_limit(&n, 17.46, true, "cpu").unwrap();
        assert!((gb(b) - 17.5).abs() < 1e-9 && why.contains("fit estimate"), "{} {why}", gb(b));
        // Shared: at most half of 32 GB.
        let mut shared = n.clone();
        shared["usage_profile"] = json!("shared");
        let (b, why) = llamacpp_memory_limit(&shared, 17.46, true, "cpu").unwrap();
        assert!((gb(b) - 16.0).abs() < 1e-9 && why.contains("capped"), "{} {why}", gb(b));
        // Dedicated: RAM minus 4 GB.
        let (b, _) = llamacpp_memory_limit(&n, 40.0, true, "cpu").unwrap();
        assert!((gb(b) - 28.0).abs() < 1e-9);
        // A GPU placement never gets less than the old fixed 8 GiB.
        let (b, why) = llamacpp_memory_limit(&n, 3.0, true, "gpu").unwrap();
        assert_eq!(b, LLAMACPP_GPU_FLOOR_BYTES, "{why}");
        // A small CPU model gets its estimate.
        let (b, _) = llamacpp_memory_limit(&n, 2.2, true, "cpu").unwrap();
        assert!((gb(b) - 2.5).abs() < 1e-9);
        // Unknown size or unknown RAM: no limit, the agent keeps its default.
        assert!(llamacpp_memory_limit(&n, 0.6, false, "cpu").is_none());
        assert!(llamacpp_memory_limit(&json!({"vram_gb": 6.0}), 5.0, true, "cpu").is_none());
    }

    #[test]
    fn usage_defaults_dedicated_on_the_controller_and_shared_elsewhere() {
        assert_eq!(effective_usage(None, true).0, "dedicated");
        assert_eq!(effective_usage(None, false).0, "shared");
        assert_eq!(effective_usage(Some("shared"), true), ("shared", "set"));
        assert_eq!(effective_usage(Some("dedicated"), false), ("dedicated", "set"));
    }

    /// Weights come from this node, then the controller's store, then another
    /// node, then the name; with none of them the verdict is "can't judge",
    /// not "tight".
    #[test]
    fn weights_sources_in_order_and_an_unknown_size_is_cant_judge() {
        let file = "Mystery-Q4_K_M.gguf";
        // RAM too: llamacpp is fitted in the CPU pool on a node that does
        // not report the nvidia runtime and its compute capability.
        let bare = json!({"vram_gb": 24.0, "ram_gb": 32.0});
        let r = evaluate(&bare, &[llama(file, None, &[])], 1024);
        assert_eq!(r.verdict, Verdict::Unknown, "{r:#?}");
        assert!(r.warnings.iter().any(|w| w.contains("can't judge") && w.contains(file)), "{:?}", r.warnings);

        let mut fleet = bare.clone();
        fleet["fleet_model_stats"] = json!([{"name": file, "size_bytes": 5_000_000_000u64}]);
        let r = evaluate(&fleet, &[llama(file, None, &[])], 1024);
        assert_eq!((r.rows[0].weights_source, r.verdict), ("fleet-reported", Verdict::Fits));

        let mut store = fleet.clone();
        store["model_size_hints"] = json!([{"name": file, "size_bytes": 4_000_000_000u64}]);
        let r = evaluate(&store, &[llama(file, None, &[])], 1024);
        assert_eq!(r.rows[0].weights_source, "controller-store");
        assert!((r.rows[0].weights_gb.unwrap() - 4.0).abs() < 1e-9);

        let mut own = store.clone();
        own["model_stats"] = json!([{"name": file, "size_bytes": 3_000_000_000u64}]);
        assert_eq!(evaluate(&own, &[llama(file, None, &[])], 1024).rows[0].weights_source, "node-reported");

        // Known parts that already overflow stay does-not-fit.
        let small = json!({"vram_gb": 6.0});
        let r = evaluate(&small, &[llama(file, Some("gpu"), &[]), spec("chat", GEMMA, None)], 1024);
        assert_eq!(r.verdict, Verdict::DoesNotFit);
    }

    #[test]
    fn a_zero_top_level_vram_falls_back_to_the_reported_unified_share() {
        // the live host6 record: top-level vram_gb 0, the GPU share only in capabilities
        let node = json!({"vram_gb": 0, "ram_gb": 24,
            "capabilities": {"unified_memory": true, "vram_gb": 18, "ram_gb": 24, "gpu_api": "metal"}});
        let b = budget_for(&node).expect("a budget");
        assert_eq!((b.kind, b.total_gb), ("unified", 18.0));
        // a CPU-only node that reports 0 VRAM everywhere still budgets RAM
        let cpu = json!({"vram_gb": 0, "ram_gb": 16, "capabilities": {"vram_gb": 0}});
        assert_eq!(budget_for(&cpu).map(|b| (b.kind, b.total_gb)), Some(("ram", 16.0)));
    }

    #[test]
    fn budget_is_the_unified_gpu_share_with_ten_percent_headroom() {
        let b = budget_for(&host6()).unwrap();
        assert_eq!((b.kind, b.total_gb), ("unified", 18.0));
        assert!((b.headroom_gb - 1.8).abs() < 1e-9);
        let small = budget_for(&json!({"vram_gb": 4.0})).unwrap();
        assert_eq!(small.headroom_gb, 1.0, "headroom floor is 1 GB");
        assert_eq!(budget_for(&json!({"ram_gb": 16.0})).unwrap().kind, "ram");
        assert!(budget_for(&json!({})).is_none());
    }

    #[test]
    fn host6_chat_plus_harrier_does_not_fit_18gb_unified() {
        // The worked example: 15.8 GB (assumed) weights + KV at 4096 ctx + 0.6
        // overhead, plus harrier 0.4 GB + KV at 1024 ctx + 0.6 overhead.
        let r = evaluate(&host6(), &[spec("chat", GEMMA, None), spec("embed", "harrier", None)], 1024);
        assert_eq!(r.verdict, Verdict::DoesNotFit, "{:#?}", r);
        assert!(r.shortfall_gb > 0.0 && r.total_gb > 18.0);
        let msg = r.refusal_message("host6");
        assert!(msg.contains("host6") && msg.contains("18.0 GB") && msg.contains("short by") && msg.contains(GEMMA) && msg.contains("harrier"), "{msg}");
    }

    /// The embed-capacity runbook's table, pinned.
    #[test]
    fn the_host6_worked_example_numbers_are_the_runbooks() {
        let close = |a: f64, b: f64| (a - b).abs() < 0.01;
        let chat_only = evaluate(&host6(), &[spec("chat", GEMMA, None)], 1024);
        assert!(close(chat_only.total_gb, 17.46) && chat_only.verdict == Verdict::Tight, "{chat_only:#?}");
        let one = evaluate(&host6(), &[spec("chat", GEMMA, None), spec("embed", "harrier", None)], 1024);
        assert!(close(one.total_gb, 18.47) && close(one.shortfall_gb, 0.47) && one.verdict == Verdict::DoesNotFit, "{one:#?}");
        let four = evaluate(&host6(), &[spec("chat", GEMMA, None), spec("embed", "harrier", Some("4"))], 1024);
        assert!(close(four.rows[0].total_gb, 20.64) && close(four.total_gb, 21.67) && close(four.shortfall_gb, 3.67), "{four:#?}");
        let mut trimmed = spec("chat", GEMMA, None);
        trimmed.env.insert("OLLAMA_CONTEXT_LENGTH".into(), json!("2048"));
        let t = evaluate(&host6(), &[trimmed, spec("embed", "harrier", None)], 1024);
        assert!(close(t.total_gb, 17.94) && t.verdict == Verdict::Tight, "{t:#?}");
    }

    #[test]
    fn four_embed_slots_charge_the_chat_model_four_kv_slots_too() {
        let one = evaluate(&host6(), &[spec("chat", GEMMA, None)], 1024);
        let four = evaluate(&host6(), &[spec("chat", GEMMA, None), spec("embed", "harrier", Some("4"))], 1024);
        assert!(four.rows[0].kv_gb > one.rows[0].kv_gb * 3.9, "daemon-wide OLLAMA_NUM_PARALLEL");
    }

    #[test]
    fn a_small_pair_fits_a_tight_pair_warns_an_oversized_pair_is_refused() {
        let big = json!({"vram_gb": 24.0});
        let fits = evaluate(&big, &[spec("chat", "qwen3:8b", None), spec("embed", "harrier", None)], 1024);
        assert_eq!(fits.verdict, Verdict::Fits);
        // 7 GB budget, 0.7 headroom: a 5 GB-weights model with KV+overhead lands in the headroom.
        let node = json!({"vram_gb": 7.0, "model_stats": [{"name": "m:1b", "size_bytes": 5_400_000_000u64}]});
        let tight = evaluate(&node, &[spec("chat", "m:1b", None)], 1024);
        assert_eq!(tight.verdict, Verdict::Tight, "{tight:#?}");
        assert!(tight.warnings.iter().any(|w| w.contains("tight")));
        let over = evaluate(&json!({"vram_gb": 6.0}), &[spec("chat", GEMMA, None)], 1024);
        assert_eq!(over.verdict, Verdict::DoesNotFit);
    }

    #[test]
    fn measured_resident_size_beats_the_estimate() {
        let mut node = host6();
        node["model_stats"] = json!([{"name": "harrier:latest", "size_bytes": 400_000_000u64, "resident_bytes": 1_100_000_000u64}]);
        let r = evaluate(&node, &[spec("embed", "harrier", Some("4"))], 1024);
        assert_eq!(r.rows[0].source, "measured");
        assert!((r.rows[0].total_gb - 1.1).abs() < 1e-9);
        let est = evaluate(&host6(), &[spec("embed", "harrier", Some("4"))], 1024);
        assert_eq!(est.rows[0].source, "estimated");
        assert!((est.rows[0].total_gb - 1.1).abs() < 0.15, "harrier estimate {} is near the 1.1 GB measured on host8", est.rows[0].total_gb);
    }

    #[test]
    fn an_embedder_is_priced_from_its_weights_not_its_reported_architecture() {
        let a = json!({"layers": 28, "kv_heads": 8, "head_dim": 128});
        assert_eq!(kv_per_token("harrier", "embed", Some(0.4), Some(&a)), Some((0.4 * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS, "estimate")));
        assert_eq!(kv_per_token("bge-reranker", "rerank", Some(0.4), Some(&a)), Some((0.4 * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS, "estimate")), "a reranker too");
        assert_eq!(kv_per_token("m:7b", "chat", Some(4.0), Some(&a)).map(|k| k.1), Some("architecture"));
    }

    #[test]
    fn architecture_metadata_replaces_the_conservative_figure() {
        let node = json!({"vram_gb": 24.0, "model_stats": [{"name": "m:7b", "size_bytes": 4_000_000_000u64,
            "arch": {"layers": 32, "kv_heads": 8, "head_dim": 128}}]});
        let r = evaluate(&node, &[spec_env("chat", "m:7b", &[("OLLAMA_CONTEXT_LENGTH", "4096")])], 1024);
        // 32 * 8 * 128 * 2 * 2 bytes = 131072 B/token * 4096 ctx = 0.537 GB
        assert!((r.rows[0].kv_gb - 0.536870912).abs() < 1e-6, "{}", r.rows[0].kv_gb);
    }

    /// Finding 126 (outside tester, 0.6.21 retest): qwen3:4b on a 6 GB RTX
    /// 3060 Laptop GPU. fit said 3.2 GB (from-name weights 2.4, KV 0.2 at an
    /// assumed 4096); unpinned it measured 7.1 GB resident, at
    /// OLLAMA_CONTEXT_LENGTH=4096 3.2 GB and at 8192 3.9 GB.
    const QWEN3_4B: &str = "qwen3:4b";

    #[test]
    fn the_kv_floor_covers_a_small_model_and_leaves_a_big_one() {
        // qwen3-4b's real KV: 36 layers x 8 kv_heads x 128 head_dim x 2 x 2 B.
        let real = 36.0 * 8.0 * 128.0 * 2.0 * 2.0;
        assert_eq!(real, KV_BYTES_PER_TOKEN_FLOOR);
        assert_eq!(kv_bytes_per_token(2.4), real, "the old per-GB figure gave {}", 2.4 * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS);
        // gemma-4-26B's 15.8 GB: unchanged.
        assert_eq!(kv_bytes_per_token(15.8), 15.8 * KV_BYTES_PER_TOKEN_PER_GB_WEIGHTS);
        // At the tester's 4096 and 8192 the from-name KV now matches the
        // measured step (3.2 -> 3.9 GB: ~0.6 GB a 4096).
        let node = json!({"vram_gb": 6.0, "ram_gb": 32.0});
        let at = |c: &str| evaluate(&node, &[spec_env("chat", QWEN3_4B, &[("OLLAMA_CONTEXT_LENGTH", c)])], 1024).rows[0].kv_gb;
        assert!((at("4096") - 0.604).abs() < 0.01, "{}", at("4096"));
        assert!((at("8192") - at("4096") - 0.604).abs() < 0.01);
    }

    #[test]
    fn an_unpinned_ollama_chat_context_is_the_daemons_vram_tier() {
        let six = json!({"vram_gb": 6.0, "ram_gb": 32.0});
        assert_eq!(ollama_default_ctx(&six, "gpu"), 4096);
        // nvidia-smi 24564 MiB / 1024 = 24.0 GiB: Ollama's 32k tier.
        assert_eq!(ollama_default_ctx(&json!({"vram_gb": 24.0}), "gpu"), 32768);
        // Ollama sums every GPU; vram_gb is one GPU's.
        assert_eq!(ollama_default_ctx(&json!({"vram_gb": 24.0, "gpu_count": 2}), "gpu"), 262144);
        assert_eq!(ollama_default_ctx(&json!({"vram_gb": 12.0, "capabilities": {"gpu_count": 2}}), "gpu"), 32768);
        // A CPU placement's daemon sees no GPU.
        assert_eq!(ollama_default_ctx(&json!({"vram_gb": 24.0}), "cpu"), 4096);
        // fit charges the unpinned row that tier and says so; a pinned row
        // keeps its own.
        let big = json!({"vram_gb": 24.0, "ram_gb": 64.0});
        let r = evaluate(&big, &[spec("chat", QWEN3_4B, None)], 1024);
        assert!(r.rows[0].notes.iter().any(|n| n.contains("unpinned") && n.contains("32768")), "{:?}", r.rows[0].notes);
        assert!((r.rows[0].kv_gb - 32768.0 * KV_BYTES_PER_TOKEN_FLOOR / GB).abs() < 1e-6);
        let pinned = evaluate(&big, &[spec_env("chat", QWEN3_4B, &[("OLLAMA_CONTEXT_LENGTH", "4096")])], 1024);
        assert!(pinned.rows[0].notes.iter().all(|n| !n.contains("unpinned")));
    }

    #[test]
    fn measured_over_the_budget_warns_with_the_cause_and_the_fix() {
        let mut node = json!({"vram_gb": 6.0, "ram_gb": 32.0});
        node["model_stats"] = json!([{"name": QWEN3_4B, "resident_bytes": 7_100_000_000u64}]);
        let r = evaluate(&node, &[spec("chat", QWEN3_4B, None)], 1024);
        assert_eq!(r.verdict, Verdict::DoesNotFit);
        let w = r.warnings.iter().find(|w| w.contains("measured 7.1 GB")).unwrap_or_else(|| panic!("{:?}", r.warnings));
        assert!(w.contains("over the 6.0 GB gpu budget") && w.contains("runs on CPU"), "{w}");
        assert!(w.contains("unpinned") && w.contains("OLLAMA_CONTEXT_LENGTH=4096"), "{w}");
        // Pinned at 4096 it measured 3.2 GB: no warning.
        node["model_stats"] = json!([{"name": QWEN3_4B, "resident_bytes": 3_200_000_000u64}]);
        let ok = evaluate(&node, &[spec_env("chat", QWEN3_4B, &[("OLLAMA_CONTEXT_LENGTH", "4096")])], 1024);
        assert!(ok.warnings.iter().all(|w| !w.contains("measured")), "{:?}", ok.warnings);
        // An embed row is never blamed on the chat context.
        node["model_stats"] = json!([{"name": "harrier", "resident_bytes": 7_100_000_000u64}]);
        let e = evaluate(&node, &[spec("embed", "harrier", None)], 1024);
        assert!(e.warnings.iter().all(|w| !w.contains("OLLAMA_CONTEXT_LENGTH")), "{:?}", e.warnings);
    }

    /// i655, node-mac's real figures (Ollama 0.40.16, 2026-11-11): e4b's
    /// /api/ps size (0.58 GB) is below its 6.1 GB of weights, so fit uses the
    /// estimate and says why; harrier's (0.57 GB over 0.40 GB of weights) is a
    /// real measurement and stays one.
    #[test]
    fn a_measured_size_below_the_weights_is_not_a_measurement() {
        let node = json!({"vram_gb": 18.0, "ram_gb": 24.0, "capabilities": {"unified_memory": true, "gpu_api": "metal"},
            "model_stats": [
                {"name": "gemma4:e4b-it-qat", "size_bytes": 6_146_501_801u64, "resident_bytes": 577_387_887u64},
                {"name": "harrier:latest", "size_bytes": 396_705_831u64, "resident_bytes": 571_400_519u64},
            ]});
        let r = evaluate(&node, &[spec_env("chat", "gemma4:e4b-it-qat", &[("OLLAMA_CONTEXT_LENGTH", "8192")]), spec("embed", "harrier", Some("2"))], 1024);
        let chat = &r.rows[0];
        assert_eq!(chat.source, "estimated", "{:?}", chat.notes);
        assert!(chat.total_gb > 6.1, "the estimate counts the weights: {}", chat.total_gb);
        assert!(chat.notes.iter().any(|n| n.contains("not a measurement")), "{:?}", chat.notes);
        let embed = &r.rows[1];
        assert_eq!(embed.source, "measured");
        assert!((embed.total_gb - 0.5714).abs() < 1e-3, "{}", embed.total_gb);
    }

    #[test]
    fn no_reported_memory_is_unknown_not_refused() {
        let r = evaluate(&json!({}), &[spec("chat", GEMMA, None)], 1024);
        assert_eq!(r.verdict, Verdict::Unknown);
    }

    // ── Multi-GPU: a node with two 24 GB cards (Tesla P40s, compute 6.1) ──

    /// 38 GB of weights: with a 2048 context, about 40 GB resident.
    const BIG40: &str = "p40-split-test:70b";

    /// Two 24 GB cards; `reported` adds what a newer agent sends
    /// (`vram_total_gb`, `gpu_vram_gb`).
    fn p40x2(reported: &[(&str, Value)]) -> Value {
        let mut n = json!({"vram_gb": 24.0, "gpu_count": 2, "ram_gb": 64.0, "nvidia_runtime": true, "gpu_compute_cap": "6.1",
            "model_stats": [{"name": BIG40, "size_bytes": 38_000_000_000u64}]});
        for (k, v) in reported {
            n[*k] = v.clone();
        }
        n
    }

    /// The 40 GB model as a llamacpp and as an ollama placement.
    fn big40_split_specs() -> Vec<Spec> {
        vec![llama(BIG40, Some("gpu"), &[("N_CTX", "2048")]), spec_env("chat", BIG40, &[("OLLAMA_CONTEXT_LENGTH", "2048")])]
    }

    /// Rule 2: llama.cpp (layer split) and Ollama spread a model across the
    /// GPUs, so their pool is every card: 40 GB fits on 2 x 24 GB.
    #[test]
    fn multi_gpu_split_backends_fit_across_the_cards() {
        let node = p40x2(&[("vram_total_gb", json!(48.0)), ("gpu_vram_gb", json!([24.0, 24.0]))]);
        for s in big40_split_specs() {
            let r = evaluate(&node, std::slice::from_ref(&s), 1024);
            assert_eq!(r.rows[0].target, "gpu", "{}", s.backend);
            assert!(r.rows[0].total_gb > 39.0 && r.rows[0].total_gb < 41.0, "{} {}", s.backend, r.rows[0].total_gb);
            assert_eq!(r.verdict, Verdict::Fits, "{} {r:#?}", s.backend);
            let b = r.budget.as_ref().expect("a budget");
            assert!((b.total_gb - 48.0).abs() < 1e-9 && (b.usable_gb() - 43.2).abs() < 1e-6, "{b:?}");
        }
    }

    /// Rule 2, the fallback: an agent that sends no total (or no list) is
    /// one card, refused exactly as today; gpu_count is never multiplied in.
    #[test]
    fn multi_gpu_without_a_total_is_one_card_as_today() {
        let node = p40x2(&[]);
        for s in big40_split_specs() {
            let r = evaluate(&node, std::slice::from_ref(&s), 1024);
            assert_eq!(r.verdict, Verdict::DoesNotFit, "{} {r:#?}", s.backend);
            let b = r.budget.as_ref().expect("a budget");
            assert!(b.total_gb == 24.0 && b.span.is_none(), "{b:?}");
            assert!(!r.refusal_message("node_a").contains("across"), "{}", r.refusal_message("node_a"));
        }
        assert_eq!(gpu_pool_spanning(&node).expect("a pool").total_gb, 24.0);
    }

    /// Only `vram_total_gb` (no per-card list): one pool with one headroom,
    /// and the message says the per-card margin is unknown.
    #[test]
    fn multi_gpu_total_without_the_list_is_one_pool_margin_unknown() {
        let node = p40x2(&[("vram_total_gb", json!(48.0))]);
        let b = gpu_pool_spanning(&node).expect("a pool");
        assert_eq!(b.total_gb, 48.0);
        assert!((b.headroom_gb - 4.8).abs() < 1e-9, "{b:?}");
        let span = b.span_text().expect("a multi-GPU span");
        assert!(span.contains("across 2 GPUs") && span.contains("per-card margin unknown"), "{span}");
    }

    /// The headroom is reserved PER CARD and summed: two cards never get more
    /// than one card of their combined size, and less where the minimum bites.
    #[test]
    fn multi_gpu_headroom_is_per_card() {
        let usable = |n: Value| gpu_pool_spanning(&n).expect("a pool").usable_gb();
        // Dedicated: 1 GB minimum on each 6 GB card.
        let two6 = usable(json!({"vram_gb": 6.0, "gpu_count": 2, "gpu_vram_gb": [6.0, 6.0]}));
        let one12 = usable(json!({"vram_gb": 12.0}));
        assert!((two6 - 10.0).abs() < 1e-9, "{two6}");
        assert!(two6 < one12, "2 x 6 GB {two6} must be below 1 x 12 GB {one12}");
        // Shared: 2 GB minimum on each 8 GB card.
        let two8 = usable(json!({"vram_gb": 8.0, "gpu_vram_gb": [8.0, 8.0], "usage_profile": "shared"}));
        let one16 = usable(json!({"vram_gb": 16.0, "usage_profile": "shared"}));
        assert!((two8 - 12.0).abs() < 1e-9 && two8 < one16, "{two8} vs {one16}");
        // The fraction is linear: 2 x 24 GB equals, never exceeds, 1 x 48 GB.
        let two24 = usable(json!({"vram_gb": 24.0, "gpu_vram_gb": [24.0, 24.0]}));
        let one48 = usable(json!({"vram_gb": 48.0}));
        assert!(two24 <= one48 + 1e-9, "{two24} vs {one48}");
    }

    fn vllm_spec(env: &[(&str, &str)]) -> Spec {
        Spec { backend: "vllm".into(), ..llama("m:7b", Some("gpu"), env) }
    }

    fn first_row(node: &Value, s: Spec) -> Row {
        let mut r = evaluate(node, &[s], 1024);
        r.rows.remove(0)
    }

    /// The cards a node shows: its per-card list, else gpu_count; unknown when it reports neither.
    #[test]
    fn a_nodes_card_count_is_its_card_list_else_its_gpu_count_else_unknown() {
        assert_eq!(node_card_count(&json!({"gpu_vram_gb": [24.0, 24.0], "gpu_count": 1})), Some(2));
        assert_eq!(node_card_count(&json!({"capabilities": {"gpu_vram_gb": [12.0]}})), Some(1));
        assert_eq!(node_card_count(&json!({"gpu_count": 4})), Some(4));
        assert_eq!(node_card_count(&json!({"gpu_count": 0})), None);
        assert_eq!(node_card_count(&json!({"vram_gb": 24.0})), None);
    }

    /// Rule 3: vLLM is one card unless tensor-parallel is configured; then
    /// one card x TP, TP capped at the node's gpu_count, never past the total.
    #[test]
    fn vllm_budget_is_one_card_unless_tensor_parallel() {
        let node = p40x2(&[("vram_total_gb", json!(48.0)), ("gpu_vram_gb", json!([24.0, 24.0]))]);
        let one = first_row(&node, vllm_spec(&[]));
        assert!((one.total_gb - 0.9 * 24.0).abs() < 1e-9, "{}", one.total_gb);
        for env in [[("TENSOR_PARALLEL_SIZE", "2")], [("GPU_COUNT", "2")]] {
            let two = first_row(&node, vllm_spec(&env));
            assert!((two.total_gb - 0.9 * 48.0).abs() < 1e-9, "{env:?}: {}", two.total_gb);
        }
        let tp4 = vllm_spec(&[("TENSOR_PARALLEL_SIZE", "4")]);
        assert_eq!(vllm_tp(&tp4, &node), 2, "TP 4 on a 2-GPU node is capped at 2");
        let four = first_row(&node, tp4);
        assert!((four.total_gb - 0.9 * 48.0).abs() < 1e-9, "{}", four.total_gb);
        assert!(four.notes.iter().any(|n| n.contains("tensor-parallel over 2 GPUs")), "{:?}", four.notes);
        // An agent that reports no total: one card, whatever TP says.
        let bare = first_row(&json!({"vram_gb": 24.0}), vllm_spec(&[("TENSOR_PARALLEL_SIZE", "2")]));
        assert!((bare.total_gb - 0.9 * 24.0).abs() < 1e-9, "{}", bare.total_gb);
    }

    /// (cards, reserves, usable) out of "across N GPUs (a + b GB, r GB
    /// reserved each, u GB usable)" or "(a + b GB, reserved r1 + r2 GB, ...)".
    fn parse_span(msg: &str) -> (Vec<f64>, Vec<f64>, f64) {
        let start = msg.find("GPUs (").expect("a span") + "GPUs (".len();
        let end = start + msg[start..].find(')').expect("a closed span");
        let parts: Vec<&str> = msg[start..end].split(", ").collect();
        assert_eq!(parts.len(), 3, "{msg}");
        let nums = |s: &str| -> Vec<f64> {
            s.split(|c: char| !(c.is_ascii_digit() || c == '.')).filter(|t| !t.is_empty()).map(|t| t.parse::<f64>().expect("a number")).collect()
        };
        let cards = nums(parts[0]);
        let mut reserves = nums(parts[1]);
        if parts[1].ends_with("each") {
            reserves = vec![reserves[0]; cards.len()];
        }
        (cards, reserves, nums(parts[2])[0])
    }

    /// Rule 4: a multi-GPU pool's message names the cards, each card's
    /// reserve and the usable sum, and the printed parts add up.
    #[test]
    fn multi_gpu_message_names_the_cards_and_adds_up() {
        let cases = [
            (json!([24.0, 24.0]), "across 2 GPUs (24.0 + 24.0 GB, 2.4 GB reserved each, 43.2 GB usable)"),
            (json!([24.0, 12.0]), "across 2 GPUs (24.0 + 12.0 GB, reserved 2.4 + 1.2 GB, 32.4 GB usable)"),
        ];
        for (cards, want) in cases {
            let node = json!({"vram_gb": 24.0, "gpu_count": 2, "gpu_vram_gb": cards});
            let b = gpu_pool_spanning(&node).expect("a pool");
            assert_eq!(b.span_text().as_deref(), Some(want));
            let pool = PoolReport { budget: Some(b.clone()), target: "gpu", used_gb: 60.0, declared_used_gb: 60.0, stack_reserve_gb: 0.0, verdict: Verdict::DoesNotFit, shortfall_gb: 60.0 - b.total_gb };
            let report = Report { verdict: Verdict::DoesNotFit, budget: Some(b), pools: vec![pool], usage: "dedicated", rows: Vec::new(), total_gb: 60.0, shortfall_gb: 12.0, warnings: Vec::new(), cards: Vec::new(), shortfall_card: None };
            let msg = report.refusal_message("node_a");
            assert!(msg.contains(want), "{msg}");
            let (c, r, usable) = parse_span(&msg);
            assert_eq!(c.len(), r.len(), "{msg}");
            let parts: f64 = c.iter().sum::<f64>() - r.iter().sum::<f64>();
            assert!((usable - parts).abs() < 0.05, "printed usable {usable} != cards - reserves {parts}: {msg}");
        }
    }

    /// A single-GPU node (and a unified one) is unchanged by reporting a
    /// total and a one-card list.
    #[test]
    fn a_single_gpu_node_is_unchanged() {
        let plain = json!({"vram_gb": 24.0, "ram_gb": 64.0, "nvidia_runtime": true, "gpu_compute_cap": "6.1"});
        let mut reported = plain.clone();
        reported["gpu_count"] = json!(1);
        reported["vram_total_gb"] = json!(24.0);
        reported["gpu_vram_gb"] = json!([24.0]);
        let a = gpu_pool_spanning(&reported).expect("a pool");
        let b = pool_for(&plain, "gpu").expect("a pool");
        assert_eq!((a.kind, a.total_gb, a.headroom_gb), (b.kind, b.total_gb, b.headroom_gb));
        assert!(a.span.is_none() && a.span_text().is_none(), "{a:?}");
        for s in [spec("chat", GEMMA, None), llama("m:7b", Some("gpu"), &[])] {
            let x = evaluate(&plain, std::slice::from_ref(&s), 1024);
            let y = evaluate(&reported, &[s], 1024);
            assert_eq!(x.to_json(), y.to_json());
        }
        let mut mac = host6();
        mac["capabilities"]["vram_total_gb"] = json!(18.0);
        let u = gpu_pool_spanning(&mac).expect("a pool");
        assert!(u.kind == "unified" && u.total_gb == 18.0 && u.span.is_none(), "{u:?}");
    }

    /// ollama_default_ctx keeps vram_gb x gpu_count; a reported total does
    /// not change it.
    #[test]
    fn ollama_default_ctx_is_unchanged_with_a_reported_total() {
        let cases = [
            (json!({"vram_gb": 24.0, "gpu_count": 2, "vram_total_gb": 48.0, "gpu_vram_gb": [24.0, 24.0]}), 262144),
            (json!({"vram_gb": 12.0, "gpu_count": 2, "vram_total_gb": 24.0}), 32768),
            (json!({"vram_gb": 12.0, "capabilities": {"gpu_count": 2, "vram_total_gb": 24.0}}), 32768),
            (json!({"vram_gb": 24.0, "vram_total_gb": 24.0}), 32768),
            (json!({"vram_gb": 6.0, "vram_total_gb": 6.0}), 4096),
        ];
        for (node, want) in cases {
            assert_eq!(ollama_default_ctx(&node, "gpu"), want, "{node}");
        }
    }

    const CARD_A: &str = "GPU-00000000-0000-0000-0000-00000000000a";
    const CARD_B: &str = "GPU-00000000-0000-0000-0000-00000000000b";

    fn two_card_node() -> Value {
        json!({
            "vram_gb": 24.0, "ram_gb": 64.0, "gpu_count": 2,
            "gpus": [
                {"index": 0, "uuid": CARD_A, "name": "T", "vram_gb": 24.0},
                {"index": 1, "uuid": CARD_B, "name": "T", "vram_gb": 24.0},
            ],
            "model_size_hints": [{"name": "big-model", "size_bytes": 40_000_000_000u64}, {"name": "small-model", "size_bytes": 8_000_000_000u64}],
        })
    }

    fn pinned(backend: &str, model: &str, cards: &[&str]) -> Spec {
        Spec { backend: backend.into(), model: model.into(), gpu_devices: cards.iter().map(|c| c.to_string()).collect(), ..llama("m:7b", Some("gpu"), &[]) }
    }

    #[test]
    fn named_cards_are_sized_from_the_nodes_reported_cards() {
        let node = two_card_node();
        assert_eq!(named_cards_gb(&node, &[CARD_B.to_string()]), Some(vec![24.0]));
        assert_eq!(named_cards_gb(&node, &[CARD_A.to_string(), CARD_B.to_string()]), Some(vec![24.0, 24.0]));
        assert_eq!(named_cards_gb(&node, &["GPU-00000000-0000-0000-0000-0000000000ff".to_string()]), None, "a card the record lacks is not sized");
        assert_eq!(named_cards_gb(&node, &[]), None);
        assert_eq!(named_cards_gb(&json!({"vram_gb": 24.0}), &[CARD_A.to_string()]), None);
        // The card list alone gives a per-card pool.
        assert_eq!(node_gpu_cards(&node), Some(vec![24.0, 24.0]));
        assert_eq!(node_card_count(&node), Some(2));
    }

    /// Two lanes on two cards each take 0.9 of THEIR card: the pool spans both
    /// cards, so the pair fits; unpinned, the same two would be charged to one.
    #[test]
    fn lanes_on_separate_cards_are_charged_to_their_own_cards() {
        let node = two_card_node();
        let lanes = [pinned("vllm", "small-model", &[CARD_A]), pinned("vllm:b", "small-model", &[CARD_B])];
        let r = evaluate(&node, &lanes, 1024);
        assert_ne!(r.verdict, Verdict::DoesNotFit, "{:?}", r.warnings);
        for row in &r.rows {
            assert!((row.total_gb - 0.9 * 24.0).abs() < 1e-9, "{}: {}", row.backend, row.total_gb);
            assert!(row.notes.iter().any(|n| n.contains("bound to 1 named card(s): 24.0 GB")), "{:?}", row.notes);
        }
        let unpinned = [pinned("vllm", "small-model", &[]), pinned("vllm:b", "small-model", &[])];
        assert_eq!(evaluate(&node, &unpinned, 1024).verdict, Verdict::DoesNotFit, "two unpinned engines share one card's budget");
        // Two cards under one placement: 0.9 of both.
        let both = evaluate(&node, &[pinned("vllm", "small-model", &[CARD_A, CARD_B])], 1024);
        assert!((both.rows[0].total_gb - 0.9 * 48.0).abs() < 1e-9, "{}", both.rows[0].total_gb);
    }

    /// The minimal per-card check: the model against the named cards' share.
    #[test]
    fn a_model_larger_than_its_named_cards_is_refused_and_a_smaller_one_is_not() {
        let node = two_card_node();
        let why = pinned_cards_refusal(&node, &pinned("vllm:b", "big-model", &[CARD_B])).expect("40 GB does not fit 0.9 x 24 GB");
        assert!(why.contains("big-model") && why.contains("40.0 GB") && why.contains("21.6 GB") && why.contains("vllm:b"), "{why}");
        assert!(pinned_cards_refusal(&node, &pinned("vllm:b", "big-model", &[CARD_A, CARD_B])).is_none(), "two cards give 43.2 GB");
        assert!(pinned_cards_refusal(&node, &pinned("vllm:b", "small-model", &[CARD_B])).is_none());
        let mut half = pinned("vllm:b", "small-model", &[CARD_B]);
        half.env.insert("GPU_MEMORY_UTILIZATION".into(), json!("0.2"));
        assert!(pinned_cards_refusal(&node, &half).is_some(), "8 GB over 0.2 x 24 GB");
        // Unknown weights, no named cards, another engine: nothing to judge.
        assert!(pinned_cards_refusal(&node, &pinned("vllm:b", "unknown-thing", &[CARD_B])).is_none());
        assert!(pinned_cards_refusal(&node, &pinned("vllm", "big-model", &[])).is_none());
        assert!(pinned_cards_refusal(&node, &pinned("ollama", "big-model", &[CARD_B])).is_none());
    }

    /// A placement that names no cards is judged as it always was.
    #[test]
    fn an_unpinned_vllm_placement_is_unchanged() {
        let plain = json!({"vram_gb": 24.0, "ram_gb": 64.0, "gpu_vram_gb": [24.0, 24.0], "vram_total_gb": 48.0});
        let with_cards = two_card_node();
        let a = first_row(&plain, vllm_spec(&[]));
        let b = first_row(&with_cards, vllm_spec(&[]));
        assert_eq!((a.total_gb, a.target), (b.total_gb, b.target));
    }

    fn lane_on(backend: &str, cards: &[&str], env: &[(&str, &str)]) -> Spec {
        let mut s = pinned(backend, "small-model", cards);
        s.env = env.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        s
    }

    /// Per-card fit: a card carries the share every placement takes of IT.
    /// Expected numbers are 0.9 x 24 = 21.6 GB per default claim, read from the
    /// pool's own `util x card` formula above (`vllm_budget_gb`).
    #[test]
    fn a_card_is_judged_against_its_own_memory_and_the_other_placements_on_it() {
        let node = two_card_node();
        // Two lanes on two cards: each card carries one claim.
        let apart = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_B], &[])], 1024);
        assert_ne!(apart.verdict, Verdict::DoesNotFit, "{:?}", apart.warnings);
        assert_eq!(apart.cards.len(), 2);
        assert!(apart.cards.iter().all(|c| (c.used_gb - 21.6).abs() < 1e-9 && c.verdict == Verdict::Fits && c.claims.len() == 1));
        // Two lanes on one card: the pool (48 GB) would hold 43.2 GB, the card does not.
        let same = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_A], &[])], 1024);
        assert_eq!(same.verdict, Verdict::DoesNotFit);
        assert!((same.cards[0].shortfall_gb - (43.2 - 24.0)).abs() < 1e-9, "{}", same.cards[0].shortfall_gb);
        assert_eq!(same.cards[1].used_gb, 0.0);
        let msg = same.refusal_message("node-a");
        assert!(msg.contains("card 0 (GPU-00000000, T, 24.0 GB)") && msg.contains("vllm 21.6 GB + vllm:b 21.6 GB") && msg.contains("short by 19.2 GB"), "{msg}");
        assert!(!msg.contains("card 1"), "only the over-claimed card is named: {msg}");
        assert!((same.shortfall_gb - 19.2).abs() < 1e-9);
        // Sharing a card by agreement: 0.5 + 0.4 fits, 0.5 + 0.5 sums to the whole card (tight).
        let fits = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[("GPU_MEMORY_UTILIZATION", "0.5")]), lane_on("vllm:b", &[CARD_A], &[("GPU_MEMORY_UTILIZATION", "0.4")])], 1024);
        assert_eq!(fits.verdict, Verdict::Fits, "{:?}", fits.warnings);
        let tight = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[("GPU_MEMORY_UTILIZATION", "0.5")]), lane_on("vllm:b", &[CARD_A], &[("GPU_MEMORY_UTILIZATION", "0.5")])], 1024);
        assert_eq!(tight.verdict, Verdict::Tight);
        assert!(tight.warnings.iter().any(|w| w.contains("card 0") && w.contains("vllm + vllm:b")), "{:?}", tight.warnings);
    }

    /// An unpinned engine with count N holds cards 0..N-1 (the rule `lane_devices`
    /// and the agent apply); a count that is not a whole number holds one card.
    #[test]
    fn an_unpinned_engine_holds_cards_zero_to_n_minus_one() {
        let node = two_card_node();
        let lane_b = lane_on("vllm:b", &[CARD_B], &[]);
        // Count 1 (the default): card 0 only, beside a lane on card 1.
        let one = evaluate(&node, &[lane_on("vllm", &[], &[]), lane_b.clone()], 1024);
        assert_ne!(one.verdict, Verdict::DoesNotFit, "{:?}", one.warnings);
        assert_eq!(one.cards[0].claims.len(), 1);
        assert_eq!(one.cards[1].claims.len(), 1);
        // Count 2 reaches card 1, where the lane already is.
        for env in [("GPU_COUNT", "2"), ("TENSOR_PARALLEL_SIZE", "2")] {
            let two = evaluate(&node, &[lane_on("vllm", &[], &[env]), lane_b.clone()], 1024);
            assert_eq!(two.verdict, Verdict::DoesNotFit, "{env:?}");
            assert_eq!(two.cards[0].verdict, Verdict::Fits, "{env:?}");
            assert_eq!(two.cards[1].verdict, Verdict::DoesNotFit, "{env:?}");
            let msg = two.refusal_message("node-a");
            assert!(msg.contains("card 1 (GPU-00000000, T, 24.0 GB)") && msg.contains("vllm:b 21.6 GB"), "{msg}");
        }
        // `all` is not a vLLM count (the place path refuses it): one card.
        let all = evaluate(&node, &[lane_on("vllm", &[], &[("GPU_COUNT", "all")]), lane_b], 1024);
        assert_ne!(all.verdict, Verdict::DoesNotFit, "{:?}", all.warnings);
        assert_eq!(all.cards[1].claims.len(), 1);
    }

    /// A pin naming a card the node does not report claims no card: it is
    /// judged in the pool as an unpinned one is, and the report says so.
    #[test]
    fn a_pin_on_a_card_the_node_does_not_report_claims_no_card() {
        let node = two_card_node();
        let gone = "GPU-00000000-0000-0000-0000-0000000000ff";
        // vllm -> A, vllm:b -> B, vllm:c -> a card that is gone: no refusal on card 0.
        let r = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_B], &[]), lane_on("vllm:c", &[gone], &[])], 1024);
        assert_eq!(r.cards.len(), 2);
        assert_eq!(r.cards[0].claims.len(), 1, "card 0 carries only vllm: {:?}", r.cards[0].claims);
        assert!(r.cards.iter().all(|c| c.verdict != Verdict::DoesNotFit), "{:?}", r.cards);
        assert!(r.warnings.iter().any(|w| w.contains("vllm:c is bound to a card the node does not report")), "{:?}", r.warnings);
        assert!(!r.refusal_message("node-a").contains("on card 0"));
        // The scenario of two pinned lanes where B is gone: nothing is charged to card 0 for vllm:b.
        let mut one_card = node.clone();
        one_card["gpus"] = json!([one_card["gpus"][0].clone()]);
        let r = evaluate(&one_card, &[lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_B], &[])], 1024);
        assert_eq!(r.cards[0].claims.len(), 1, "{:?}", r.cards[0].claims);
        assert!(r.warnings.iter().any(|w| w.contains("bound to a card the node does not report")));
    }

    /// A card that reports no memory stays in the ledger: its claims are listed,
    /// and nothing is judged against an unknown size.
    #[test]
    fn a_card_with_no_memory_figure_is_kept_as_unknown_size() {
        let mut node = two_card_node();
        node["gpus"][1]["vram_gb"] = json!(0.0);
        let r = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_B], &[]), lane_on("vllm:c", &[CARD_B], &[])], 1024);
        assert_eq!(r.cards.len(), 2, "the card is kept");
        let b = &r.cards[1];
        assert!(!b.size_known && b.claims.len() == 2 && b.shortfall_gb == 0.0, "{b:?}");
        assert!(r.warnings.iter().any(|w| w.contains("reports no memory") && w.contains("vllm:b + vllm:c")), "{:?}", r.warnings);
        assert!(r.to_json()["cards"][1]["size_known"] == json!(false));
    }

    /// The shortfall is the larger of the pool's and the largest card's, not
    /// their sum: 64.8 GB claimed on 48 GB is short 16.8, card 0 holds 43.2 of
    /// 24 GB, short 19.2 (0.9 x 24 = 21.6 per claim).
    #[test]
    fn the_shortfall_is_the_larger_of_pool_and_card_not_their_sum() {
        let node = two_card_node();
        let r = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_A], &[]), lane_on("vllm:c", &[CARD_B], &[])], 1024);
        assert!((r.pools[0].shortfall_gb - 16.8).abs() < 1e-9, "{}", r.pools[0].shortfall_gb);
        assert!((r.cards[0].shortfall_gb - 19.2).abs() < 1e-9);
        assert!((r.shortfall_gb - 19.2).abs() < 1e-9, "{}", r.shortfall_gb);
        assert_eq!(r.shortfall_card, Some(0));
        assert_eq!(r.to_json()["shortfall_card"], json!(0));
        // No card over its memory: no card is named as the shortfall.
        let big = evaluate(&node, &[lane_on("vllm", &[CARD_A], &[("GPU_MEMORY_UTILIZATION", "0.5")]), lane_on("vllm:b", &[CARD_B], &[("GPU_MEMORY_UTILIZATION", "0.5")])], 1024);
        assert!(big.shortfall_card.is_none());
    }

    /// Card figures count vLLM only: another GPU engine on a node with a pinned
    /// placement may load on any card, and the report says so (a note, not a refusal).
    #[test]
    fn another_gpu_engine_beside_a_pinned_placement_is_noted() {
        let node = two_card_node();
        let oll = |t: &str| Spec { backend: "ollama".into(), ..llama("m:7b", Some(t), &[]) };
        let pinned_b = lane_on("vllm:b", &[CARD_B], &[]);
        let r = evaluate(&node, &[pinned_b.clone(), oll("gpu")], 1024);
        assert!(r.warnings.iter().any(|w| w.contains("ollama may load on any card; card figures count vLLM only")), "{:?}", r.warnings);
        // Not on the GPU, or no pinned placement: no note.
        let cpu = evaluate(&node, &[pinned_b, oll("cpu")], 1024);
        assert!(!cpu.warnings.iter().any(|w| w.contains("may load on any card")), "{:?}", cpu.warnings);
        let plain = evaluate(&node, &[oll("gpu")], 1024);
        assert!(!plain.warnings.iter().any(|w| w.contains("may load on any card")));
    }

    /// A node with no placement bound to cards has no ledger: its report, its
    /// verdict and its JSON are the pool's alone, as before cards existed.
    #[test]
    fn a_node_with_no_pinned_placement_has_no_card_ledger() {
        for node in [two_card_node(), json!({"vram_gb": 24.0, "ram_gb": 64.0}), json!({"vram_gb": 24.0, "gpu_vram_gb": [24.0, 24.0]})] {
            for specs in [vec![], vec![vllm_spec(&[])], vec![vllm_spec(&[("GPU_COUNT", "2")]), vllm_spec(&[])], vec![llama("m:7b", Some("gpu"), &[])]] {
                let r = evaluate(&node, &specs, 1024);
                assert!(r.cards.is_empty(), "{node} {specs:?}");
                assert!(r.to_json().get("cards").is_none());
                assert!((r.shortfall_gb - r.pools.iter().map(|p| p.shortfall_gb).sum::<f64>()).abs() < 1e-12);
            }
        }
        // A pinned placement whose card the record no longer lists is not bound.
        let gone = lane_on("vllm:b", &["GPU-00000000-0000-0000-0000-0000000000ff"], &[]);
        assert!(evaluate(&two_card_node(), &[gone], 1024).cards.is_empty());
        // The ledger only ever worsens a verdict: with cards apart it equals the pool's.
        let node = two_card_node();
        let lanes = [lane_on("vllm", &[CARD_A], &[]), lane_on("vllm:b", &[CARD_B], &[])];
        let with = evaluate(&node, &lanes, 1024);
        let pool_only: Vec<Verdict> = with.pools.iter().map(|p| p.verdict).collect();
        assert_eq!(pool_only.len(), 1);
        assert_eq!(with.verdict, pool_only[0], "cards apart leave the pool's verdict alone");
    }

    /// The JSON carries `cards` only with a ledger, each card with its claims.
    #[test]
    fn the_report_json_lists_the_cards_when_a_placement_is_bound() {
        let r = evaluate(&two_card_node(), &[lane_on("vllm:b", &[CARD_B], &[])], 1024);
        let j = r.to_json();
        let cards = j["cards"].as_array().expect("cards");
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[1]["claims"][0]["backend"], "vllm:b");
        assert_eq!(cards[0]["claims"].as_array().map(Vec::len), Some(0));
    }
}
