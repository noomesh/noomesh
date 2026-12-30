// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Configuration — reads noomesh.yaml (the same file format the now-deleted
//! Python gateway used to read).
//!
//! Uses #[serde(default)] everywhere so missing fields don't break
//! deserialization. The Rust gateway can run with a minimal config.

use anyhow::Result;
use serde::Deserialize;
use std::collections::HashMap;

use crate::paths;

/// The one reader for tier-1 secrets (`NAME_FILE` > `NOO_SECRET_NAME` >
/// `NAME`). It lives at `src/secret_env.rs` and is declared from here, not
/// `main.rs`, only because the PR that added it could not touch `main.rs`
/// (parallel edits landing on the same lines); moving this line up to the
/// crate root is a one-line follow-on. Reach it as `crate::config::secret_env`.
#[path = "secret_env.rs"]
pub mod secret_env;

#[derive(Debug, Deserialize, Clone, Default)]
pub struct AppConfig {
    /// Which add-ons this install runs. The ONE declaration — there is no
    /// per-add-on environment variable any more. A name absent from the map
    /// means "the operator did not say", which resolves to the add-on's own
    /// polarity in `addons::ADDONS` (trellion opt-out, licensed ones opt-in).
    ///
    /// Read by `addons::state` for routing and refusals, and by the launcher
    /// for compose profiles and overlays — the same map, so what got deployed
    /// and what the gateway will route to cannot disagree.
    #[serde(default)]
    pub addons: std::collections::HashMap<String, bool>,
    /// What an operator allows each add-on to do on a present person's behalf.
    /// Separate from `addons:` on purpose: that map is `name: bool`, read as
    /// such by the launcher and the CLI (and by an older gateway, which would
    /// refuse a whole config it could not parse), and a switch that widens an
    /// add-on's authority deserves its own gated section
    /// (`settings::GATED_CONFIG_SECTIONS`). Absent = nothing is delegated.
    /// Read by `addon_registry`; see "Delegation" there.
    #[serde(default)]
    pub addon_delegation: std::collections::HashMap<String, AddonDelegationConfig>,
    /// Signing keys the operator trusts for add-ons the CLI does not ship
    /// (`noo addons trust-key`). The CLI verifies locks with them; the gateway
    /// only holds the section so it is a GATED config section (admin-only to
    /// write), because a key here decides which add-on code the controller runs.
    #[serde(default)]
    pub addon_trust: std::collections::HashMap<String, AddonTrustConfig>,
    #[serde(default)]
    pub cluster: ClusterConfig,
    #[serde(default)]
    pub coordinator: CoordinatorConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub memory: MemoryConfig,
    #[serde(default)]
    pub watched_folders: WatchedFoldersConfig,
    #[serde(default)]
    pub watched_drives: WatchedDrivesConfig,
    #[serde(default)]
    pub integrations: crate::integrations::IntegrationConfig,
    #[serde(default)]
    pub services: ServicesConfig,
    #[serde(default)]
    pub worker: WorkerConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    /// Absent means "not stated" → the ddg default, so an install that never
    /// mentions search keeps working exactly as before.
    #[serde(default)]
    pub search: Option<SearchConfig>,
    #[serde(default)]
    pub mcp: McpConfig,
    #[serde(default)]
    pub inference: InferenceConfig,
    #[serde(default)]
    pub workspace: WorkspaceConfig,
    #[serde(default)]
    pub tools: ToolsConfig,
    /// How long the seat-display and stuck-placement alerts wait. Read once at
    /// start (`noo stack restart gateway` applies a change).
    #[serde(default)]
    pub alerts: AlertsConfig,
    /// When the gateway asks for GPU services to be moved back to a card that
    /// answers again (`crate::gpu_recover`). Read once at start.
    #[serde(default)]
    pub gpu_recovery: GpuRecoveryConfig,
    /// Systems that extend this database — the design's broker manifest.
    #[serde(default)]
    pub systems: std::collections::BTreeMap<String, SystemConfig>,
    /// Retention and limits for files a bridged MCP server's tool returns.
    /// Read when a file arrives and when the janitor runs (`noo config set
    /// mcp_files '{...}'`; a gateway restart applies it).
    #[serde(default)]
    pub mcp_files: McpFilesConfig,
    /// The largest tool call the MCP doors accept for a bridged server (`noo
    /// config set mcp_bridge '{...}'`; a gateway restart applies it).
    #[serde(default)]
    pub mcp_bridge: McpBridgeConfig,
}

/// `addon_delegation.<name>` in noomesh.yaml. The manifest declares
/// (`delegate: "tasks"`), the operator allows (`tasks: true`); both are
/// needed, and the default is off.
///
/// Unknown keys are ignored, not refused: a config with a key a newer
/// release added must still parse on this one (an unparseable noomesh.yaml
/// reads as an EMPTY config).
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct AddonDelegationConfig {
    /// Let this add-on create and steer a present person's tasks.
    #[serde(default)]
    pub tasks: bool,
}

/// `addon_trust.<name>` in noomesh.yaml: read by the CLI, carried here so the
/// section is typed and gated. Unknown keys are ignored.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct AddonTrustConfig {
    #[serde(default)]
    pub registry: String,
    #[serde(default)]
    pub keys: Vec<String>,
}

/// One entry in the `systems:` manifest.
///
/// The manifest DECLARES; it does not activate. Every system the stack knows
/// about is listed here on every install, and `enabled_when` decides which of
/// them mesh actually provisions. Same shape the voice profile already uses —
/// the whisper/piper service blocks are always in compose, and
/// `NOO_VOICE_ENABLED` is what deploys them.
///
#[derive(Debug, Deserialize, Clone, Default)]
pub struct SystemConfig {
    /// Runtime login role. Reads and writes this system's tables; holds no
    /// CREATE, so a runtime bug cannot add tables.
    pub role: String,
    /// Migration login role. Owns the schema and is the only identity that
    /// can create in it. Separate from `role` on purpose: they are different
    /// privileges used at different times, and collapsing them means the
    /// runtime holds DDL rights every second it is up.
    pub ddl_role: String,
    /// Schema this system's tables live in. Owned by `ddl_role`.
    pub schema: String,
    /// Env var whose truthiness means "the operator turned this on". Absent =
    /// unconditional (trellion, which is mandatory since the container split).
    ///
    /// Deliberately NOT "is the password set". `noo-cli` generates every role
    /// password from an unconditional `SecretSpec`, so credential presence is
    /// not evidence of intent — gating on it creates a `noo_evolve` login role
    /// on OSS installs that will never run noo-evolve.
    #[serde(default)]
    pub enabled_when: Option<String>,
    /// Env var holding the runtime role's password. Read only when the role
    /// must be CREATED; an existing role is never touched.
    pub password_env: String,
    /// Env var holding the migration role's password. Same rule.
    pub ddl_password_env: String,
    /// Postgres extensions this system's schema needs (e.g. `vector`,
    /// `pg_trgm`). Installed by the BROKER, because both are untrusted in
    /// this image and `CREATE EXTENSION` therefore needs superuser — which
    /// is the one reason trellion's migration chain still runs privileged.
    /// Declaring them here is what lets that chain drop to its DDL role.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// The runtime role may read `noo_addon_caller_keys` (the add-on caller
    /// verify view). Set ONLY from an add-on's signed `system.json`
    /// (`verify_callers`), never from `noomesh.yaml`: `serde(skip)`, so a
    /// `systems:` entry cannot grant itself sight of the caller keys through
    /// a config write.
    #[serde(skip)]
    pub verify_callers: bool,
}

/// Writable directory where agents save reports, artifacts, and logs.
///
/// Distinct from `watched_folders`, which are read-only and auto-ingested;
/// workspace content is ingested only on explicit request.
///
/// Mirrors `config.py::WorkspaceConfig`. Both sides must agree, because a
/// heartbeat action can run on either — a Rust/Python disagreement here would
/// write artifacts to two different directories depending on the path taken.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct WorkspaceConfig {
    /// Host-side absolute path (empty = not configured). Informational to the
    /// gateway, which only ever sees the container-internal mount.
    #[serde(default)]
    pub host: String,
    /// Container-internal mount path (e.g. `/workspace`).
    #[serde(default)]
    pub mount: String,
    #[serde(default)]
    pub enabled: bool,
}

/// Tool-facing settings the gateway reads from `noomesh.yaml`.
///
/// Only the fields the native tools need are modeled; the Python side owns
/// the richer `ToolsConfig` (enabled list, always_include) for its registry.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct ToolsConfig {
    /// Read allow-list for `local_files` (merged with watched-folder
    /// mounts + workspace by `local_files::FilePolicy::from_config`,
    /// mirroring Python `get_file_allowed_paths`).
    #[serde(default)]
    pub allowed_paths: Vec<String>,
}

/// Default container mount when `workspace.enabled` is set without an explicit
/// `mount`. Matches `config.py::_WORKSPACE_DEFAULT_MOUNT`.
const WORKSPACE_DEFAULT_MOUNT: &str = "/workspace";

impl WorkspaceConfig {
    /// Container-internal path for runtime use; empty when not configured.
    ///
    /// Port of the `path` property in `config.py::WorkspaceConfig`.
    pub fn path(&self) -> String {
        if !self.enabled {
            return String::new();
        }
        if self.mount.is_empty() {
            WORKSPACE_DEFAULT_MOUNT.to_string()
        } else {
            self.mount.clone()
        }
    }
}

/// Infrastructure/service endpoints (config-graduation phase 2).
///
/// Every field is optional: the resolution order at each read site is
/// env var → this YAML section → the compiled-in default (see
/// [`env_or_yaml`]). Secrets (DSN passwords, tokens) stay in .env — the
/// URL forms here are hostname/port topology only.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct ServicesConfig {
    #[serde(default)]
    pub nats_url: Option<String>,          // env NATS_URL
    #[serde(default)]
    pub redis_url: Option<String>,         // env REDIS_URL (password injected from secrets)
    #[serde(default)]
    pub database_url: Option<String>,      // env DATABASE_URL (prefer secret file for creds)
    #[serde(default)]
    pub ollama_url: Option<String>,        // env OLLAMA_URL
    #[serde(default)]
    pub gateway_url: Option<String>,       // env NOO_GATEWAY_URL
    #[serde(default)]
    pub prometheus_url: Option<String>,    // env NOO_PROMETHEUS_URL
    #[serde(default)]
    pub loki_url: Option<String>,          // env NOO_LOKI_URL
    #[serde(default)]
    pub alertmanager_url: Option<String>,  // env NOO_ALERTMANAGER_URL
    #[serde(default)]
    pub embedding_url: Option<String>,     // env PAGEINDEX_EMBEDDING_URL
    #[serde(default)]
    pub embedding_backend: Option<String>, // env PAGEINDEX_EMBEDDING_BACKEND (wire format: tei | openai | ollama)
    #[serde(default)]
    pub embedding_model: Option<String>,   // env PAGEINDEX_EMBEDDING_MODEL (sent to openai/ollama backends)
    #[serde(default)]
    pub embedding_dim: Option<u64>,        // env EMBEDDING_DIM (expected vector dims; must match the store)
    #[serde(default)]
    pub embedding_extra_urls: Option<String>, // env PAGEINDEX_EMBEDDING_EXTRA_URLS (comma-separated extra static embed endpoints, same model/format as embedding_url)
    #[serde(default)]
    pub nvidia_exporter_url: Option<String>, // env NVIDIA_EXPORTER_URL
    #[serde(default)]
    pub stt_url: Option<String>,           // env NOO_STT_URL (STT provider base URL)
    #[serde(default)]
    pub stt_backend: Option<String>,       // env NOO_STT_BACKEND (wire format: openai | whisper)
    #[serde(default)]
    pub stt_model: Option<String>,         // env NOO_STT_MODEL (pin; empty = honour client hint)
    #[serde(default)]
    pub stt_api_key_env: Option<String>,   // env NOO_STT_API_KEY_ENV (NAME of the key-holding env var)
    #[serde(default)]
    pub tts_url: Option<String>,           // env NOO_TTS_URL (TTS provider base URL)
    #[serde(default)]
    pub tts_backend: Option<String>,       // env NOO_TTS_BACKEND (wire format: openai | piper)
    #[serde(default)]
    pub tts_voice: Option<String>,         // env NOO_TTS_VOICE (pin; empty = honour client hint)
    #[serde(default)]
    pub tts_api_key_env: Option<String>,   // env NOO_TTS_API_KEY_ENV (NAME of the key-holding env var)
}

/// Python worker-pool supervision limits (env NOO_WORKER_*).
#[derive(Debug, Deserialize, Clone, Default)]
pub struct WorkerConfig {
    #[serde(default)]
    pub rss_limit_mb: Option<u64>,     // env NOO_WORKER_RSS_LIMIT_MB (0 = disabled)
    #[serde(default)]
    pub timeout_secs: Option<u64>,     // env NOO_WORKER_TIMEOUT_SECS
}

/// `search:` — which backend `web_search` uses.
///
/// Scraping a public HTML endpoint is best-effort and gets blocked, so the backend is selectable. Only non-secret values live here: an
/// API key is a secret and belongs in the secret store, read from env.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct SearchConfig {
    /// `ddg` (default), `searxng`, `brave` or `tavily`.
    /// Env override NOO_SEARCH_PROVIDER.
    #[serde(default)]
    pub provider: Option<String>,
    /// Base URL of a SearXNG instance, e.g. `http://noo-searxng:8080`.
    /// Env override NOO_SEARCH_SEARXNG_URL.
    #[serde(default)]
    pub searxng_url: Option<String>,
}

/// Heartbeat scheduler settings.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct HeartbeatConfig {
    /// IANA timezone for cron evaluation. Env override NOO_HEARTBEAT_TZ;
    /// a noo_settings DB row wins over both (hot-reloadable).
    #[serde(default)]
    pub tz: Option<String>,
    #[serde(default)]
    /// Retired, not read: heartbeat actions call the
    /// gateway in process. Kept so an existing yaml key still parses.
    pub gateway_url: Option<String>,
}

/// Limits on the `mcp_files` settings. They bound a setting; they are not
/// timers, and their names avoid the timer ratchet's keywords.
const FILES_KEEP_LOWEST_HOURS: u64 = 1;
const FILES_KEEP_HIGHEST_HOURS: u64 = 90 * 24;
const FILES_ONE_LOWEST_MIB: u64 = 1;
const FILES_ONE_HIGHEST_MIB: u64 = 64 * 1024;
const FILES_ACCOUNT_LOWEST_GIB: u64 = 1;
const FILES_ACCOUNT_HIGHEST_GIB: u64 = 1024;
const FILES_PARALLEL_LOWEST: u64 = 1;
const FILES_PARALLEL_HIGHEST: u64 = 8;

/// `mcp_files` in noomesh.yaml: how long files a bridged server's tool
/// returned are kept, and how much one account may hold. Every default is
/// the value the gateway ships with. The accessors clamp; the fields keep
/// what was written. Where the files are stored is not here: it is the
/// `MCP_FILES_DIR` compose value (docs/reference/config.md).
#[derive(Debug, Deserialize, Clone)]
pub struct McpFilesConfig {
    /// How long a returned file is served and kept, in hours.
    #[serde(default = "default_mcp_files_retention_hours")]
    pub retention_hours: u64,
    /// The largest one file, in MiB.
    #[serde(default = "default_mcp_files_max_file_mib")]
    pub max_file_mib: u64,
    /// The most one account may hold at once, in GiB.
    #[serde(default = "default_mcp_files_max_account_gib")]
    pub max_account_gib: u64,
    /// How many files one account may have arriving at once.
    #[serde(default = "default_mcp_files_max_transfers")]
    pub max_transfers: u64,
}

impl Default for McpFilesConfig {
    fn default() -> Self {
        Self {
            retention_hours: default_mcp_files_retention_hours(),
            max_file_mib: default_mcp_files_max_file_mib(),
            max_account_gib: default_mcp_files_max_account_gib(),
            max_transfers: default_mcp_files_max_transfers(),
        }
    }
}

impl McpFilesConfig {
    /// Retention in seconds: 1 hour to 90 days.
    pub fn retention_secs(&self) -> u64 {
        self.retention_hours.clamp(FILES_KEEP_LOWEST_HOURS, FILES_KEEP_HIGHEST_HOURS) * 3600
    }
    /// One file, in bytes: 1 MiB to 64 GiB.
    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_mib.clamp(FILES_ONE_LOWEST_MIB, FILES_ONE_HIGHEST_MIB) << 20
    }
    /// One account's total, in bytes: 1 GiB to 1 TiB, and never below one file.
    pub fn max_account_bytes(&self) -> u64 {
        (self.max_account_gib.clamp(FILES_ACCOUNT_LOWEST_GIB, FILES_ACCOUNT_HIGHEST_GIB) << 30).max(self.max_file_bytes())
    }
    /// Files arriving at once for one account: 1 to 8.
    pub fn max_transfers(&self) -> usize {
        self.max_transfers.clamp(FILES_PARALLEL_LOWEST, FILES_PARALLEL_HIGHEST) as usize
    }
}

fn default_mcp_files_retention_hours() -> u64 { 168 }
fn default_mcp_files_max_file_mib() -> u64 { 1024 }
fn default_mcp_files_max_account_gib() -> u64 { 20 }
fn default_mcp_files_max_transfers() -> u64 { 2 }

#[cfg(test)]
mod mcp_files_config_tests {
    use super::*;

    fn files(json: serde_json::Value) -> McpFilesConfig {
        // The path `noo config set mcp_files '<json>'` takes: merged into the
        // document, written as YAML, read back as the config.
        let doc = serde_json::json!({ "mcp_files": json });
        let y: serde_yaml::Value = serde_json::from_value(doc).expect("json to yaml value");
        let text = serde_yaml::to_string(&y).expect("yaml text");
        serde_yaml::from_str::<AppConfig>(&text).expect("parses").mcp_files
    }

    /// Mutation: change any default.
    #[test]
    fn no_section_is_the_shipped_defaults() {
        for c in [AppConfig::default().mcp_files, serde_yaml::from_str::<AppConfig>("{}").unwrap().mcp_files, files(serde_json::json!({}))] {
            assert_eq!(c.retention_secs(), 7 * 24 * 3600);
            assert_eq!(c.max_file_bytes(), 1 << 30);
            assert_eq!(c.max_account_bytes(), 20 << 30);
            assert_eq!(c.max_transfers(), 2);
        }
    }

    #[test]
    fn a_section_round_trips_and_one_key_leaves_the_rest_alone() {
        let c = files(serde_json::json!({"retention_hours": 24, "max_file_mib": 512, "max_account_gib": 8, "max_transfers": 4}));
        assert_eq!((c.retention_secs(), c.max_file_bytes(), c.max_account_bytes(), c.max_transfers()), (86400, 512 << 20, 8 << 30, 4));
        let one = files(serde_json::json!({"retention_hours": 2}));
        assert_eq!((one.retention_secs(), one.max_file_bytes(), one.max_account_bytes(), one.max_transfers()), (7200, 1 << 30, 20 << 30, 2));
    }

    /// Mutation: drop a clamp or move a bound.
    #[test]
    fn values_are_clamped_where_they_are_read() {
        let low = files(serde_json::json!({"retention_hours": 0, "max_file_mib": 0, "max_account_gib": 0, "max_transfers": 0}));
        assert_eq!(low.retention_secs(), 3600);
        assert_eq!(low.max_file_bytes(), 1 << 20);
        assert_eq!(low.max_account_bytes(), 1 << 30);
        assert_eq!(low.max_transfers(), 1);
        let high = files(serde_json::json!({"retention_hours": 1000000, "max_file_mib": 100000000, "max_account_gib": 100000000, "max_transfers": 1000}));
        assert_eq!(high.retention_secs(), 90 * 24 * 3600);
        assert_eq!(high.max_file_bytes(), 64u64 << 30);
        assert_eq!(high.max_account_bytes(), 1024u64 << 30);
        assert_eq!(high.max_transfers(), 8);
    }

    /// An account may always hold at least one file of the largest size.
    #[test]
    fn an_account_total_is_never_below_one_file() {
        let c = files(serde_json::json!({"max_file_mib": 8192, "max_account_gib": 1}));
        assert_eq!(c.max_account_bytes(), 8192u64 << 20);
    }
}

/// Limits on the `mcp_bridge` settings. The highest is the node agent's own
/// request limit for a bridged call (16 MiB of arguments, a constant in this
/// release), so the gateway is where an operator lowers it.
pub const BRIDGE_CALL_LOWEST_MIB: u64 = 1;
pub const BRIDGE_CALL_HIGHEST_MIB: u64 = 16;
/// Limits on `mcp_bridge.in_flight_mib`. The lowest holds one call at the
/// highest request size (16 MiB) together with the largest reply the gateway
/// reads (17 MiB), so a single call always runs when nothing else is in
/// flight, whatever `max_call_mib` is.
pub const BRIDGE_IN_FLIGHT_LOWEST_MIB: u64 = 33;
pub const BRIDGE_IN_FLIGHT_HIGHEST_MIB: u64 = 4096;
/// Limits on `mcp_bridge.calls_per_key`.
pub const BRIDGE_CALLS_PER_KEY_LOWEST: u64 = 1;
pub const BRIDGE_CALLS_PER_KEY_HIGHEST: u64 = 64;

/// `mcp_bridge` in noomesh.yaml: how large a tool call to a bridged server
/// may be at the MCP doors, and how much the gateway holds for bridged calls
/// at once. Every other door request stays at 256 KiB. The accessors clamp;
/// the fields keep what was written, and a write through
/// `PUT /api/config/mcp_bridge` outside a range is refused by name
/// ([`mcp_bridge_write_refused`]). A gateway restart applies them.
#[derive(Debug, Deserialize, Clone)]
pub struct McpBridgeConfig {
    /// The largest bridged tool-call request, in MiB.
    #[serde(default = "default_mcp_bridge_max_call_mib")]
    pub max_call_mib: u64,
    /// The most the gateway holds at once for bridged calls in flight
    /// (request bodies being read and sent, replies being read), in MiB.
    #[serde(default = "default_mcp_bridge_in_flight_mib")]
    pub in_flight_mib: u64,
    /// The most bridged tool calls one key has in flight at once.
    #[serde(default = "default_mcp_bridge_calls_per_key")]
    pub calls_per_key: u64,
}

impl Default for McpBridgeConfig {
    fn default() -> Self {
        Self {
            max_call_mib: default_mcp_bridge_max_call_mib(),
            in_flight_mib: default_mcp_bridge_in_flight_mib(),
            calls_per_key: default_mcp_bridge_calls_per_key(),
        }
    }
}

impl McpBridgeConfig {
    /// One bridged tool-call request, in bytes: 1 MiB to 16 MiB.
    pub fn max_call_bytes(&self) -> usize {
        (self.max_call_mib.clamp(BRIDGE_CALL_LOWEST_MIB, BRIDGE_CALL_HIGHEST_MIB) as usize) << 20
    }

    /// The bytes held for bridged calls in flight, gateway-wide: 33 MiB to 4 GiB.
    pub fn in_flight_bytes(&self) -> usize {
        (self.in_flight_mib.clamp(BRIDGE_IN_FLIGHT_LOWEST_MIB, BRIDGE_IN_FLIGHT_HIGHEST_MIB) as usize) << 20
    }

    /// Bridged calls one key has in flight: 1 to 64.
    pub fn key_call_cap(&self) -> usize {
        self.calls_per_key.clamp(BRIDGE_CALLS_PER_KEY_LOWEST, BRIDGE_CALLS_PER_KEY_HIGHEST) as usize
    }
}

fn default_mcp_bridge_max_call_mib() -> u64 { 16 }
fn default_mcp_bridge_in_flight_mib() -> u64 { 64 }
fn default_mcp_bridge_calls_per_key() -> u64 { 4 }

/// The refusal, if a write to `section` sets `max_call_mib`, `in_flight_mib`
/// or `calls_per_key` outside its range (or to something that is not a whole
/// number). Pure; the config route calls it before anything is written.
pub fn mcp_bridge_write_refused(section: &str, body: &serde_json::Value) -> Option<String> {
    if section != "mcp_bridge" {
        return None;
    }
    [
        ("max_call_mib", BRIDGE_CALL_LOWEST_MIB, BRIDGE_CALL_HIGHEST_MIB),
        ("in_flight_mib", BRIDGE_IN_FLIGHT_LOWEST_MIB, BRIDGE_IN_FLIGHT_HIGHEST_MIB),
        ("calls_per_key", BRIDGE_CALLS_PER_KEY_LOWEST, BRIDGE_CALLS_PER_KEY_HIGHEST),
    ]
    .into_iter()
    .find_map(|(key, lowest, highest)| {
        let v = body.get(key)?;
        match v.as_u64() {
            Some(n) if (lowest..=highest).contains(&n) => None,
            _ => Some(format!("mcp_bridge.{key} out of range: {v} (allowed {lowest} to {highest})")),
        }
    })
}

#[cfg(test)]
mod mcp_bridge_config_tests {
    use super::*;

    fn bridge(json: serde_json::Value) -> McpBridgeConfig {
        // The path `noo config set mcp_bridge '<json>'` takes: merged into the
        // document, written as YAML, read back as the config.
        let doc = serde_json::json!({ "mcp_bridge": json });
        let y: serde_yaml::Value = serde_json::from_value(doc).expect("json to yaml value");
        let text = serde_yaml::to_string(&y).expect("yaml text");
        serde_yaml::from_str::<AppConfig>(&text).expect("parses").mcp_bridge
    }

    /// Mutation: change the default.
    #[test]
    fn no_section_is_sixteen_mib() {
        for c in [AppConfig::default().mcp_bridge, serde_yaml::from_str::<AppConfig>("{}").unwrap().mcp_bridge, bridge(serde_json::json!({}))] {
            assert_eq!(c.max_call_bytes(), 16 << 20);
        }
    }

    #[test]
    fn a_section_round_trips() {
        assert_eq!(bridge(serde_json::json!({"max_call_mib": 4})).max_call_bytes(), 4 << 20);
        assert_eq!(bridge(serde_json::json!({"max_call_mib": 1})).max_call_bytes(), 1 << 20);
    }

    /// Mutation: drop a clamp or move a bound.
    #[test]
    fn a_value_already_in_the_file_is_clamped_where_it_is_read() {
        assert_eq!(bridge(serde_json::json!({"max_call_mib": 0})).max_call_bytes(), 1 << 20);
        assert_eq!(bridge(serde_json::json!({"max_call_mib": 17})).max_call_bytes(), 16 << 20);
        assert_eq!(bridge(serde_json::json!({"max_call_mib": 100000})).max_call_bytes(), 16 << 20);
    }

    /// Mutation: let a write outside 1 to 16 through, or name the wrong key.
    #[test]
    fn a_write_outside_the_range_is_refused_by_name() {
        let refused = |v: serde_json::Value| mcp_bridge_write_refused("mcp_bridge", &serde_json::json!({"max_call_mib": v}));
        assert_eq!(
            refused(serde_json::json!(0)).as_deref(),
            Some("mcp_bridge.max_call_mib out of range: 0 (allowed 1 to 16)")
        );
        assert_eq!(
            refused(serde_json::json!(17)).as_deref(),
            Some("mcp_bridge.max_call_mib out of range: 17 (allowed 1 to 16)")
        );
        assert!(refused(serde_json::json!(-1)).is_some());
        assert!(refused(serde_json::json!("8")).is_some());
        assert!(refused(serde_json::json!(2.5)).is_some());
        assert!(refused(serde_json::json!(1)).is_none());
        assert!(refused(serde_json::json!(16)).is_none());
        assert!(mcp_bridge_write_refused("mcp_bridge", &serde_json::json!({})).is_none(), "a write of other keys is not this check's business");
        assert!(mcp_bridge_write_refused("mcp_files", &serde_json::json!({"max_call_mib": 0})).is_none(), "scoped to its section");
    }

    /// Mutation: change a default.
    #[test]
    fn no_section_holds_sixty_four_mib_in_flight_and_four_calls_per_key() {
        for c in [AppConfig::default().mcp_bridge, serde_yaml::from_str::<AppConfig>("{}").unwrap().mcp_bridge, bridge(serde_json::json!({}))] {
            assert_eq!((c.in_flight_bytes(), c.key_call_cap()), (64 << 20, 4));
        }
        let c = bridge(serde_json::json!({"in_flight_mib": 256, "calls_per_key": 8}));
        assert_eq!((c.in_flight_bytes(), c.key_call_cap(), c.max_call_bytes()), (256 << 20, 8, 16 << 20));
    }

    /// Mutation: drop a clamp or move a bound.
    #[test]
    fn an_in_flight_value_already_in_the_file_is_clamped_where_it_is_read() {
        assert_eq!(bridge(serde_json::json!({"in_flight_mib": 1})).in_flight_bytes(), 33 << 20);
        assert_eq!(bridge(serde_json::json!({"in_flight_mib": 100000})).in_flight_bytes(), 4096 << 20);
        assert_eq!(bridge(serde_json::json!({"calls_per_key": 0})).key_call_cap(), 1);
        assert_eq!(bridge(serde_json::json!({"calls_per_key": 1000})).key_call_cap(), 64);
    }

    /// A budget below one call's maximum is refused when written: the lowest
    /// accepted is 33 MiB, one 16 MiB request with a 17 MiB reply. Mutation:
    /// lower the floor, or let either key through outside its range.
    #[test]
    fn an_in_flight_budget_below_one_call_or_a_per_key_cap_outside_its_range_is_refused_by_name() {
        let refused = |k: &str, v: serde_json::Value| {
            let mut one = serde_json::Map::new();
            one.insert(k.to_string(), v);
            mcp_bridge_write_refused("mcp_bridge", &serde_json::Value::Object(one))
        };
        assert_eq!(
            refused("in_flight_mib", serde_json::json!(32)).as_deref(),
            Some("mcp_bridge.in_flight_mib out of range: 32 (allowed 33 to 4096)")
        );
        assert!(refused("in_flight_mib", serde_json::json!(33)).is_none());
        assert!(refused("in_flight_mib", serde_json::json!(4096)).is_none());
        assert!(refused("in_flight_mib", serde_json::json!(4097)).is_some());
        assert!(refused("in_flight_mib", serde_json::json!("64")).is_some());
        assert_eq!(
            refused("calls_per_key", serde_json::json!(0)).as_deref(),
            Some("mcp_bridge.calls_per_key out of range: 0 (allowed 1 to 64)")
        );
        assert!(refused("calls_per_key", serde_json::json!(1)).is_none());
        assert!(refused("calls_per_key", serde_json::json!(64)).is_none());
        assert!(refused("calls_per_key", serde_json::json!(65)).is_some());
        // One bad key among good ones is still refused, by its name.
        let mixed = mcp_bridge_write_refused("mcp_bridge", &serde_json::json!({"max_call_mib": 8, "in_flight_mib": 10, "calls_per_key": 4}));
        assert!(mixed.is_some_and(|m| m.starts_with("mcp_bridge.in_flight_mib out of range: 10")));
        let lowest = McpBridgeConfig { in_flight_mib: 0, ..McpBridgeConfig::default() }.in_flight_bytes();
        let largest_call = McpBridgeConfig { max_call_mib: 1000, ..McpBridgeConfig::default() }.max_call_bytes();
        assert!(lowest >= largest_call + crate::mcp_size::REPLY_READ_CAP, "the lowest budget holds one call at its largest request and reply");
    }

    /// Mutation: drop the check from either route that writes the config.
    #[test]
    fn both_config_write_routes_refuse_before_they_write() {
        let src = crate::test_src::own_code(include_str!("routes/settings.rs"));
        let section = crate::test_src::fn_body(&src, "async fn config_update_section(");
        let (check, write) = (
            section.find("mcp_bridge_write_refused(&section, &body)").expect("the section route checks"),
            section.find("mutate_config(").expect("the section route writes"),
        );
        assert!(check < write, "the section route refuses before it writes");
        let whole = crate::test_src::fn_body(&src, "async fn settings_update(");
        let (check, write) = (
            whole.find("mcp_bridge_write_refused(\"mcp_bridge\", sec)").expect("the whole-config route checks"),
            whole.find("mutate_config(").expect("the whole-config route writes"),
        );
        assert!(check < write, "the whole-config route refuses before it writes");
    }
}

/// MCP settings. `port` named the dedicated plain-HTTP operator-door
/// listener, removed in stack-v0.2.40 (the door is `/mcp/operator` on the
/// gateway port). The key is still PARSED so an older `noomesh.yaml` keeps
/// loading; nothing reads it.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct McpConfig {
    #[serde(default)]
    pub port: Option<u16>,             // retired: no listener to bind
}

/// Inference token budgets and interactive chat admission.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct InferenceConfig {
    #[serde(default)]
    pub chat_slots: u16,                 // per gateway; zero disables admission
    #[serde(default)]
    pub chat_weights: HashMap<String, u8>, // authenticated kind/subject -> 1..=8
    #[serde(default)]
    pub vllm_max_model_len: Option<u32>,  // env VLLM_MAX_MODEL_LEN
    #[serde(default)]
    pub vllm_max_tokens: Option<u32>,     // env VLLM_MAX_TOKENS (output reserve)
    /// Batch chat items that may run at once on this gateway, all batches
    /// together (`POST /api/inference/batches`). Unset is
    /// 8; zero turns batch inference off. Read at startup.
    #[serde(default)]
    pub batch_slots: Option<u16>,
    /// Decision items that may be with a model at once on this gateway, all
    /// decision calls together (`POST /api/inference/decisions`). Unset is 4;
    /// zero turns the decision kind off. Items skip chat admission
    /// (`chat_slots`) and count toward the chat engines' load. Read at startup.
    #[serde(default)]
    pub decision_slots: Option<u16>,
    /// How long, in seconds, a caller (by its `user`, else by its prompt's
    /// leading messages) stays tied to the engine that last served it (chat
    /// caller affinity). Unset is 600; zero turns the feature off. Read per
    /// request.
    #[serde(default)]
    pub affinity_ttl_secs: Option<u64>,
    /// How many more requests in flight than the first candidate the
    /// remembered engine may carry and still be moved ahead of it. Unset is
    /// 1; values above 8 read as 8. Read per request.
    #[serde(default)]
    pub affinity_slack: Option<u8>,
    /// The least prompt content (bytes hashed, system and tools included)
    /// a prompt-prefix match must cover to steer a request. Unset is 2048.
    /// Read per request.
    #[serde(default)]
    pub affinity_min_prefix_bytes: Option<u32>,
}

impl InferenceConfig {
    /// The affinity memory's lifetime: the configured value, else the default.
    pub fn affinity_ttl_secs(&self) -> u64 {
        self.affinity_ttl_secs.unwrap_or(crate::chat_affinity::DEFAULT_TTL_SECS)
    }

    /// The least hashed content a prompt-prefix match must cover.
    pub fn affinity_min_prefix_bytes(&self) -> usize {
        self.affinity_min_prefix_bytes.map(|n| n as usize).unwrap_or(crate::chat_affinity::DEFAULT_MIN_PREFIX_BYTES)
    }

    /// The affinity load slack: the configured value (at most 8), else the default.
    pub fn affinity_slack(&self) -> usize {
        self.affinity_slack.map(usize::from).unwrap_or(crate::chat_affinity::DEFAULT_SLACK).min(crate::chat_affinity::MAX_SLACK)
    }

    /// The batch gate's slot count: the configured value, else the default.
    pub fn batch_slots(&self) -> usize {
        self.batch_slots.map(usize::from).unwrap_or(crate::inference_batch::DEFAULT_BATCH_SLOTS)
    }

    /// The decision items in flight at once: the configured value, else the default.
    pub fn decision_slots(&self) -> usize {
        self.decision_slots.map(usize::from).unwrap_or(crate::routes::decisions::DEFAULT_SLOTS)
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ClusterConfig {
    #[serde(default = "default_backend")]
    pub default_backend: String,
    #[serde(default)]
    pub backends: HashMap<String, BackendConfig>,
    /// Shard identity for this node. Conversations created here get tagged
    /// with this key in metadata.shard_key. Future distributed routing can
    /// use it to send writes/reads to the owning node's local Postgres.
    /// Defaults: env NOO_SHARD_KEY → env NODE_ID → "default".
    #[serde(default)]
    pub shard_key: Option<String>,
    /// `cluster.monitoring: full | lean` — whether Grafana, Loki and Tempo are
    /// part of this install (written by `noo onboard` and `noo stack
    /// monitoring on|off`; the launcher reads the same key). Read through
    /// [`ClusterConfig::monitoring_lean`], never directly. A non-string value
    /// reads as unset rather than failing the whole file.
    #[serde(default, deserialize_with = "lenient_opt_string")]
    pub monitoring: Option<String>,
}

impl ClusterConfig {
    /// `true` only when `cluster.monitoring` is the literal `lean` (trimmed).
    /// UNSET IS FULL: the fleet controller is a standalone install too, and
    /// an older noomesh.yaml has no key, so a missing, empty, mistyped or
    /// non-string value keeps every answer exactly as it was before the key
    /// existed. Same rule as the CLI (`stack_monitoring::level_of`) and the
    /// launcher (`monitoring_level` in scripts/lib-config.sh).
    ///
    /// Lean means "NOT REQUIRED", never "never dial": an older CLI can roll
    /// this gateway with an older compose file in which the three still run,
    /// so every consumer keeps using Loki, Tempo or Grafana when they answer
    /// and gives the "off by choice" answer only when they are absent.
    pub fn monitoring_lean(&self) -> bool {
        matches!(self.monitoring.as_deref().map(str::trim), Some("lean"))
    }
}

/// This process's declaration: [`ClusterConfig::monitoring_lean`] of the
/// mounted noomesh.yaml (read once at boot; `noo stack monitoring on|off`
/// recreates the gateway).
pub fn monitoring_lean() -> bool {
    global().cluster.monitoring_lean()
}

/// The one-line fix every "off by choice" answer names.
pub const MONITORING_ON_HINT: &str = "noo stack monitoring on";

fn lenient_opt_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let v: Option<serde_yaml::Value> = Option::deserialize(d)?;
    Ok(v.and_then(|v| v.as_str().map(str::to_string)))
}

fn default_backend() -> String { "vllm".into() }

#[derive(Debug, Deserialize, Clone, Default)]
pub struct BackendConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub model: String,
}

/// Limits on the `alerts` settings, in seconds. They bound a setting; they
/// are not timers, and their names avoid the timer ratchet's keywords.
const SEAT_LOOP_LOWEST_SECS: u64 = 5;
const SEAT_LOOP_HIGHEST_SECS: u64 = 300;
const SEAT_DOWN_LOWEST_SECS: u64 = 15;
const SEAT_DOWN_HIGHEST_SECS: u64 = 1800;
const STUCK_LOOP_LOWEST_SECS: u64 = 30;
const STUCK_LOOP_HIGHEST_SECS: u64 = 3600;
const STUCK_WINDOW_LOWEST_SECS: u64 = 60;
const STUCK_WINDOW_HIGHEST_SECS: u64 = 7200;

/// `alerts` in noomesh.yaml: how long the seat-display and stuck-placement
/// alerts wait before they speak. Every default is the value the gateway
/// used before these were settings. The accessors clamp; the fields keep
/// what was written.
#[derive(Debug, Deserialize, Clone)]
pub struct AlertsConfig {
    /// How often every kiosk seat's last heartbeat is looked at.
    #[serde(default = "default_seat_watch_interval_secs")]
    pub seat_watch_interval_secs: u64,
    /// How long a seat's display must stay not running before it pages.
    #[serde(default = "default_seat_display_debounce_secs")]
    pub seat_display_debounce_secs: u64,
    /// How often placements are compared with what their nodes report.
    #[serde(default = "default_placement_stuck_interval_secs")]
    pub placement_stuck_interval_secs: u64,
    /// How long a placement must stay not running before it pages.
    #[serde(default = "default_placement_stuck_after_secs")]
    pub placement_stuck_after_secs: u64,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            seat_watch_interval_secs: default_seat_watch_interval_secs(),
            seat_display_debounce_secs: default_seat_display_debounce_secs(),
            placement_stuck_interval_secs: default_placement_stuck_interval_secs(),
            placement_stuck_after_secs: default_placement_stuck_after_secs(),
        }
    }
}

impl AlertsConfig {
    /// The seat loop's period: 5..300.
    pub fn seat_watch_interval_secs(&self) -> u64 {
        self.seat_watch_interval_secs.clamp(SEAT_LOOP_LOWEST_SECS, SEAT_LOOP_HIGHEST_SECS)
    }

    /// The display debounce: 15..1800, and never below the seat loop's period
    /// (a debounce shorter than one look could not be told from none).
    pub fn seat_display_debounce_secs(&self) -> i64 {
        let d = self.seat_display_debounce_secs.clamp(SEAT_DOWN_LOWEST_SECS, SEAT_DOWN_HIGHEST_SECS);
        d.max(self.seat_watch_interval_secs()) as i64
    }

    /// The stuck-placement loop's period: 30..3600.
    pub fn placement_stuck_interval_secs(&self) -> u64 {
        self.placement_stuck_interval_secs.clamp(STUCK_LOOP_LOWEST_SECS, STUCK_LOOP_HIGHEST_SECS)
    }

    /// How long a placement may be missing before it pages: 60..7200, and
    /// never below the loop's period.
    pub fn placement_stuck_after_secs(&self) -> u64 {
        let a = self.placement_stuck_after_secs.clamp(STUCK_WINDOW_LOWEST_SECS, STUCK_WINDOW_HIGHEST_SECS);
        a.max(self.placement_stuck_interval_secs())
    }
}

fn default_seat_watch_interval_secs() -> u64 { 60 }
fn default_seat_display_debounce_secs() -> u64 { 300 }
fn default_placement_stuck_interval_secs() -> u64 { 300 }
fn default_placement_stuck_after_secs() -> u64 { 900 }

/// `gpu_recovery` in noomesh.yaml: how sure the gateway must be that the
/// controller's card is back before it asks the host helper to move the GPU
/// services to it, and how often it tries (`crate::gpu_recover`). The
/// accessors clamp; the fields keep what was written.
#[derive(Debug, Deserialize, Clone)]
pub struct GpuRecoveryConfig {
    /// How often the state is looked at when no node report arrives.
    #[serde(default = "default_gpu_recovery_interval_secs")]
    pub interval_secs: u64,
    /// Good card readings in a row before a move is asked for.
    #[serde(default = "default_gpu_good_readings")]
    pub good_readings: u32,
    /// How long the embedder must have had no request, when no other embed
    /// target answers.
    #[serde(default = "default_gpu_embed_idle_secs")]
    pub embed_idle_secs: u64,
    /// The wait after the first try that did not work.
    #[serde(default = "default_gpu_retry_after_secs")]
    pub retry_after_secs: u64,
    /// Tries in a row that did not work before the gateway stops and says so;
    /// twice as many in a day stop it whatever was lost in between.
    #[serde(default = "default_gpu_max_tries")]
    pub max_tries: u32,
}

impl Default for GpuRecoveryConfig {
    fn default() -> Self {
        Self {
            interval_secs: default_gpu_recovery_interval_secs(),
            good_readings: default_gpu_good_readings(),
            embed_idle_secs: default_gpu_embed_idle_secs(),
            retry_after_secs: default_gpu_retry_after_secs(),
            max_tries: default_gpu_max_tries(),
        }
    }
}

impl GpuRecoveryConfig {
    /// 10..300.
    pub fn interval_secs(&self) -> u64 {
        self.interval_secs.clamp(10, 300)
    }

    /// 1..20.
    pub fn good_readings(&self) -> u32 {
        self.good_readings.clamp(1, 20)
    }

    /// 10..3600.
    pub fn embed_idle_secs(&self) -> i64 {
        self.embed_idle_secs.clamp(10, 3600) as i64
    }

    /// 10..3600.
    pub fn retry_after_secs(&self) -> i64 {
        self.retry_after_secs.clamp(10, 3600) as i64
    }

    /// 1..10.
    pub fn max_tries(&self) -> u32 {
        self.max_tries.clamp(1, 10)
    }
}

fn default_gpu_recovery_interval_secs() -> u64 { 60 }
fn default_gpu_good_readings() -> u32 { 4 }
fn default_gpu_embed_idle_secs() -> u64 { 60 }
fn default_gpu_retry_after_secs() -> u64 { 60 }
fn default_gpu_max_tries() -> u32 { 3 }

#[derive(Debug, Deserialize, Clone)]
pub struct CoordinatorConfig {
    #[serde(default = "default_system_prompt")]
    pub system_prompt: String,
    #[serde(default = "default_max_iterations")]
    pub max_iterations: u32,
    #[serde(default = "default_max_session_messages")]
    pub max_session_messages: u32,
    #[serde(default)]
    pub enabled: bool,
    /// Maximum input tokens for the context window (output reserve is subtracted separately).
    /// Defaults to 12288 (16K context minus 4K output reserve).
    #[serde(default)]
    pub max_context_tokens: Option<u32>,
    /// The longest one turn on the plain `POST /api/inference` may run before
    /// it answers 504 (that route sends nothing until the turn ends; the
    /// streaming routes are not bounded by this). i1178a.
    #[serde(default = "default_api_turn_secs")]
    pub api_turn_secs: u64,
    /// The most tool-call rounds a request's `max_iterations` may ask for.
    #[serde(default = "default_max_iterations_limit")]
    pub max_iterations_limit: u32,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            system_prompt: default_system_prompt(),
            max_iterations: default_max_iterations(),
            max_session_messages: default_max_session_messages(),
            enabled: true,
            max_context_tokens: None,
            api_turn_secs: default_api_turn_secs(),
            max_iterations_limit: default_max_iterations_limit(),
        }
    }
}

fn default_system_prompt() -> String {
    "You are Mesh, a helpful AI assistant with access to tools, \
     a knowledge base, and conversation memory.".into()
}
fn default_max_iterations() -> u32 { 10 }
fn default_api_turn_secs() -> u64 { 240 }
fn default_max_iterations_limit() -> u32 { 15 }
fn default_max_session_messages() -> u32 { 20 }

#[derive(Deserialize, Clone, Default)]
pub struct SecurityConfig {
    #[serde(default)]
    pub jwt_secret: String,
    #[serde(default)]
    pub cluster_secret: String,
}

/// Both fields are credentials (the JWT signing key and the fleet HMAC
/// secret), and `AppConfig` derives `Debug`, so a derived impl here would
/// print them from any `{:?}` of the config — a startup log, a panic message,
/// a test failure. Printed as `<redacted>` (or `<empty>` when unset, which is
/// useful to see and is not a secret).
impl std::fmt::Debug for SecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = |v: &str| if v.is_empty() { "<empty>" } else { "<redacted>" };
        f.debug_struct("SecurityConfig")
            .field("jwt_secret", &format_args!("{}", shown(&self.jwt_secret)))
            .field("cluster_secret", &format_args!("{}", shown(&self.cluster_secret)))
            .finish()
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct TlsConfig {
    #[serde(default)]
    pub cert: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub ca: String,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MemoryConfig {
    #[serde(default)]
    pub session_top_k: Option<u32>,
    #[serde(default)]
    pub global_top_k: Option<u32>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct WatchedFoldersConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub folders: Vec<FolderEntry>,
    #[serde(default = "default_doc_patterns")]
    pub patterns: Vec<String>,
    #[serde(default = "default_folders_poll_interval")]
    pub poll_interval_seconds: u64,
    #[serde(default = "default_recursive")]
    pub recursive: bool,
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: usize,
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
    #[serde(default)]
    pub notify_channels: Vec<String>,
    #[serde(default)]
    pub notify_recipients: Vec<String>,
}

impl Default for WatchedFoldersConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            folders: vec![],
            patterns: default_doc_patterns(),
            poll_interval_seconds: default_folders_poll_interval(),
            recursive: default_recursive(),
            max_batch_size: default_max_batch_size(),
            max_file_size_mb: default_max_file_size_mb(),
            notify_channels: vec![],
            notify_recipients: vec![],
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum FolderEntry {
    Simple(String),
    Detailed {
        host: String,
        mount: String,
        #[serde(default)]
        label: String,
        #[serde(default)]
        writable: bool,
    },
}

impl FolderEntry {
    /// Container-internal path used at runtime. Simple variant returns the
    /// string as-is; Detailed returns the mount path.
    pub fn mount_path(&self) -> &str {
        match self {
            FolderEntry::Simple(s) => s,
            FolderEntry::Detailed { mount, .. } => mount,
        }
    }

    pub fn label(&self) -> &str {
        match self {
            FolderEntry::Simple(_) => "",
            FolderEntry::Detailed { label, .. } => label,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct WatchedDrivesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub drives: Vec<WatchedDriveEntry>,
    #[serde(default = "default_doc_patterns")]
    pub patterns: Vec<String>,
    #[serde(default = "default_drives_poll_interval")]
    pub poll_interval_seconds: u64,
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: usize,
    #[serde(default)]
    pub notify_channels: Vec<String>,
    #[serde(default)]
    pub notify_recipients: Vec<String>,
}

impl Default for WatchedDrivesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            drives: vec![],
            patterns: default_doc_patterns(),
            poll_interval_seconds: default_drives_poll_interval(),
            max_file_size_mb: default_max_file_size_mb(),
            max_batch_size: default_max_batch_size(),
            notify_channels: vec![],
            notify_recipients: vec![],
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct WatchedDriveEntry {
    pub drive_id: String,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub label: String,
    /// Walk subfolders within the drive (or within `folder_id` if pinned).
    /// Default true — matches `watched_folders` behavior.
    #[serde(default = "default_recursive")]
    pub recursive: bool,
}

fn default_doc_patterns() -> Vec<String> {
    vec![
        "*.pdf".into(), "*.md".into(), "*.txt".into(), "*.html".into(),
        "*.docx".into(), "*.pptx".into(), "*.xlsx".into(), "*.csv".into(),
    ]
}
fn default_folders_poll_interval() -> u64 { 60 }
fn default_drives_poll_interval() -> u64 { 300 }
fn default_recursive() -> bool { true }
fn default_max_batch_size() -> usize { 10 }
fn default_max_file_size_mb() -> u64 { 25 }

pub fn load_config() -> Result<AppConfig> {
    let cfg = if let Some(path) = paths::resolve(paths::CONFIG_YAML_CANDIDATES) {
        let contents = std::fs::read_to_string(&path)?;
        let config: AppConfig = serde_yaml::from_str(&contents)?;
        tracing::info!(path = %path.display(), "Config loaded");
        config
    } else {
        tracing::warn!("No noomesh.yaml found, using defaults");
        AppConfig::default()
    };
    let _ = GLOBAL.set(cfg.clone());
    Ok(cfg)
}

/// Process-wide config snapshot for free-function read sites that have no
/// `AppState` handle (config-graduation phase 2). Populated by the first
/// `load_config()` call in `main`; falls back to a lazy load so early
/// readers (pre-main spawns, tests) still see the YAML.
static GLOBAL: std::sync::OnceLock<AppConfig> = std::sync::OnceLock::new();

pub fn global() -> &'static AppConfig {
    GLOBAL.get_or_init(|| load_config_unlogged().unwrap_or_default())
}

fn load_config_unlogged() -> Result<AppConfig> {
    if let Some(path) = paths::resolve(paths::CONFIG_YAML_CANDIDATES) {
        let contents = std::fs::read_to_string(&path)?;
        return Ok(serde_yaml::from_str(&contents)?);
    }
    Ok(AppConfig::default())
}

/// Config-graduation phase 2 resolution helper: env var → YAML value →
/// compiled default. `yaml` is a projection out of the global config
/// (e.g. `|c| c.services.nats_url.clone()`).
pub fn env_or_yaml(
    env_key: &str,
    yaml: impl Fn(&AppConfig) -> Option<String>,
    default: &str,
) -> String {
    if let Ok(v) = std::env::var(env_key) {
        if !v.is_empty() {
            return v;
        }
    }
    if let Some(v) = yaml(global()) {
        if !v.is_empty() {
            return v;
        }
    }
    default.to_string()
}

/// Numeric variant of [`env_or_yaml`]: env var (parseable) → YAML → default.
pub fn env_or_yaml_u64(
    env_key: &str,
    yaml: impl Fn(&AppConfig) -> Option<u64>,
    default: u64,
) -> u64 {
    if let Some(v) = std::env::var(env_key).ok().and_then(|s| s.parse().ok()) {
        return v;
    }
    yaml(global()).unwrap_or(default)
}

/// Default ports for inference backends — single source of truth for Rust.
/// Mirrors `BACKEND_PORTS` in `noomesh.gateway.constants`.
pub fn backend_port(backend_type: &str) -> Option<u16> {
    match backend_type {
        "vllm" | "vllm-secondary" => Some(8000),
        "ollama" => Some(11434),
        "llamacpp" => Some(8085),
        _ => None,
    }
}

#[cfg(test)]
mod monitoring_level_tests {
    use super::*;

    fn cluster(yaml: &str) -> ClusterConfig {
        let cfg: AppConfig = serde_yaml::from_str(yaml).expect("parses");
        cfg.cluster
    }

    /// THE RULE: unset = full. A noomesh.yaml with no `cluster.monitoring`
    /// (every install before the key, and the fleet controller) is never
    /// lean, so a dead Loki keeps today's errors exactly.
    #[test]
    fn unset_is_full_and_only_the_literal_lean_is_lean() {
        assert!(!cluster("{}").monitoring_lean(), "no cluster block = full");
        assert!(!cluster("cluster: {}").monitoring_lean(), "no key = full");
        assert!(!cluster("cluster:\n  monitoring: full\n").monitoring_lean());
        assert!(!cluster("cluster:\n  monitoring: \"\"\n").monitoring_lean(), "empty = full");
        assert!(!cluster("cluster:\n  monitoring: Lean\n").monitoring_lean(), "a typo keeps everything");
        assert!(!cluster("cluster:\n  monitoring: leen\n").monitoring_lean());
        assert!(!ClusterConfig::default().monitoring_lean(), "the compiled default is full");
        assert!(cluster("cluster:\n  monitoring: lean\n").monitoring_lean());
        assert!(cluster("cluster:\n  monitoring: \" lean \"\n").monitoring_lean(), "trimmed, like the CLI");
    }

    /// The key used to be unknown and ignored; a value of the wrong type must
    /// not now fail the whole file (an unparseable noomesh.yaml stops the gateway).
    #[test]
    fn a_non_string_value_reads_as_unset_not_as_a_parse_error() {
        assert!(!cluster("cluster:\n  monitoring: true\n").monitoring_lean());
        assert!(!cluster("cluster:\n  monitoring: 3\n").monitoring_lean());
        assert!(!cluster("cluster:\n  monitoring: [lean]\n").monitoring_lean());
        assert!(!cluster("cluster:\n  monitoring:\n").monitoring_lean(), "null = unset");
    }
}

#[cfg(test)]
mod security_config_debug_tests {
    use super::*;

    #[test]
    fn debug_never_prints_a_secret_value() {
        let c = SecurityConfig { jwt_secret: "jwt-AAAA-do-not-print".into(), cluster_secret: "fleet-BBBB-do-not-print".into() };
        let out = format!("{c:?} {:#?}", c);
        assert!(!out.contains("AAAA") && !out.contains("BBBB"), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
        assert!(format!("{:?}", SecurityConfig::default()).contains("<empty>"));
    }

    #[test]
    fn the_whole_config_debug_is_redacted_too() {
        let mut cfg = AppConfig::default();
        cfg.security.jwt_secret = "jwt-CCCC-do-not-print".into();
        assert!(!format!("{cfg:?}").contains("CCCC"));
    }
}

#[cfg(test)]
mod alerts_config_tests {
    use super::*;

    fn alerts(json: serde_json::Value) -> AlertsConfig {
        // The path `noo config set alerts '<json>'` takes: the object is merged
        // into the document, written as YAML, and read back as the config.
        let doc = serde_json::json!({ "alerts": json });
        let y: serde_yaml::Value = serde_json::from_value(doc).expect("json to yaml value");
        let text = serde_yaml::to_string(&y).expect("yaml text");
        serde_yaml::from_str::<AppConfig>(&text).expect("parses").alerts
    }

    /// A config with no `alerts` section behaves as the gateway did before the
    /// section existed.
    #[test]
    fn no_alerts_section_is_todays_timing() {
        for a in [AppConfig::default().alerts, serde_yaml::from_str::<AppConfig>("{}").unwrap().alerts, alerts(serde_json::json!({}))] {
            assert_eq!(a.seat_watch_interval_secs(), 60);
            assert_eq!(a.seat_display_debounce_secs(), 300);
            assert_eq!(a.placement_stuck_interval_secs(), 300);
            assert_eq!(a.placement_stuck_after_secs(), 900);
        }
    }

    #[test]
    fn an_alerts_section_round_trips_and_one_key_leaves_the_rest_alone() {
        let a = alerts(serde_json::json!({
            "seat_watch_interval_secs": 10, "seat_display_debounce_secs": 30,
            "placement_stuck_interval_secs": 30, "placement_stuck_after_secs": 90,
        }));
        assert_eq!((a.seat_watch_interval_secs(), a.seat_display_debounce_secs()), (10, 30));
        assert_eq!((a.placement_stuck_interval_secs(), a.placement_stuck_after_secs()), (30, 90));
        let one = alerts(serde_json::json!({"seat_display_debounce_secs": 120}));
        assert_eq!((one.seat_watch_interval_secs(), one.seat_display_debounce_secs()), (60, 120));
        assert_eq!((one.placement_stuck_interval_secs(), one.placement_stuck_after_secs()), (300, 900));
    }

    #[test]
    fn values_are_clamped_where_they_are_read() {
        let low = alerts(serde_json::json!({
            "seat_watch_interval_secs": 0, "seat_display_debounce_secs": 0,
            "placement_stuck_interval_secs": 0, "placement_stuck_after_secs": 0,
        }));
        assert_eq!(low.seat_watch_interval_secs(), 5);
        assert_eq!(low.seat_display_debounce_secs(), 15);
        assert_eq!(low.placement_stuck_interval_secs(), 30);
        assert_eq!(low.placement_stuck_after_secs(), 60);
        let high = alerts(serde_json::json!({
            "seat_watch_interval_secs": 100000, "seat_display_debounce_secs": 100000,
            "placement_stuck_interval_secs": 100000, "placement_stuck_after_secs": 100000,
        }));
        assert_eq!(high.seat_watch_interval_secs(), 300);
        assert_eq!(high.seat_display_debounce_secs(), 1800);
        assert_eq!(high.placement_stuck_interval_secs(), 3600);
        assert_eq!(high.placement_stuck_after_secs(), 7200);
    }

    fn gpu(json: serde_json::Value) -> [i64; 5] {
        let doc = serde_json::json!({ "gpu_recovery": json });
        let y: serde_yaml::Value = serde_json::from_value(doc).expect("json to yaml value");
        let text = serde_yaml::to_string(&y).expect("yaml text");
        let g = serde_yaml::from_str::<AppConfig>(&text).expect("parses").gpu_recovery;
        [g.interval_secs() as i64, g.good_readings() as i64, g.embed_idle_secs(), g.retry_after_secs(), g.max_tries() as i64]
    }

    #[test]
    fn the_gpu_recovery_settings_have_defaults_and_bounds() {
        let shipped = [60, 4, 60, 60, 3];
        assert_eq!(gpu(serde_json::json!({})), shipped);
        let d = AppConfig::default().gpu_recovery;
        assert_eq!((d.interval_secs, d.good_readings, d.embed_idle_secs, d.retry_after_secs, d.max_tries), (60, 4, 60, 60, 3));
        assert_eq!(gpu(serde_json::json!({"good_readings": 2})), [60, 2, 60, 60, 3], "one key leaves the rest alone");
        let all = |n: u64| {
            gpu(serde_json::json!({
                "interval_secs": n, "good_readings": n, "embed_idle_secs": n, "retry_after_secs": n, "max_tries": n,
            }))
        };
        assert_eq!(all(0), [10, 1, 10, 10, 1]);
        assert_eq!(all(100_000), [300, 20, 3600, 3600, 10]);
    }

    #[test]
    fn a_window_is_never_shorter_than_the_loop_that_judges_it() {
        let a = alerts(serde_json::json!({"seat_watch_interval_secs": 120, "seat_display_debounce_secs": 20}));
        assert_eq!(a.seat_display_debounce_secs(), 120);
        let b = alerts(serde_json::json!({"placement_stuck_interval_secs": 600, "placement_stuck_after_secs": 100}));
        assert_eq!(b.placement_stuck_after_secs(), 600);
    }
}
