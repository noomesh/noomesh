# Contract changes

## 2027-01-02

`GET /api/cluster/engines` lists the engine `decider` (not placeable) and gains
`constrained_choice_kind` on each engine: `json_schema`, `native` or `none`.
`constrained_choice` is true for the first two. `schema` stays 1.

On the decision routes an item that a decider answered has a `confidence` from 0
to 1 and `confidence_source: native`, and, when the call asked with
`probabilities: true`, `probabilities`: `id` and `p` per listed option. Without
a decider serving what the call asks for, `probabilities: true` is `400
not_available`. In the `decision` block of `GET /api/external/capabilities`,
`method` can be `native` and `probabilities` can be true. Additive.

## 2026-12-30

`GET /api/cluster/engines` gains `constrained_choice` on each engine: whether
it can hold a chat answer to a JSON schema. `schema` stays 1. Additive.

Added `POST /api/external/decisions` (service key, scope `decision`) and
`POST /api/inference/decisions` (User tier and up): one of the caller's listed
options per item, with `results`, `counts`, `spec_id`, `usage` and
`elapsed_ms`. `POST /api/external/inference` takes `kind: "decision"`, and `GET
/api/external/capabilities` gains `decision`. An item's `error.code` is one of
`invalid_choice`, `context_too_small`, `deadline` and `backend_error`. Service
keys take the scope `decision` only by name: a key issued without `scopes` does
not get it, and `GET /api/security/service-keys/scopes` lists it with
`default: false`. Additive.

## 2026-12-29

`POST /api/autonomy/locations/{name}/dry-run` takes an optional
`"switch_on": true` with `{"dry_run": false}`: a switched-off rule is switched
on, armed and taken out of preview in one update. Without it a switched-off
rule still answers 409; with `{"dry_run": true}` it answers 400. Additive.

## 2026-12-23

`POST /api/tasks/stop` cuts the loops in flight of the tasks it stopped and
answers with `sweep`: `state` (`done`, `pending` or `failed`) and, when `done`,
`loops_cut` and `cuts_unconfirmed`. Additive.

## 2026-12-22

`GET /api/security/service-keys` gains `reserved_prefix` on each key: the
reserved prefix its consumer name begins with, or null (null too for a key the
prefix's owner minted). `POST /api/security/service-keys` and
`/{consumer}/rotate` answer `400 {"code": "consumer_name_reserved"}` for a
consumer name that begins with a reserved prefix. Additive.

`POST /api/security/users/{username}/disable`, `POST /api/users/disable` (when it
disables), `POST /api/security/service-keys/{consumer}/revoke-and-disable` and an
approved `disable` proposal answer with `sweep`: `state` (`done`, `pending` or
`failed`) and, when `done`, `complete`, `failed`, `tasks_stopped`, `loops_cut`,
`cuts_unconfirmed` and `door_keys_revoked`. Additive.

`reserved_prefix` is `malformed` for a stored name outside the form a name is
issued in, and each key gains `rotatable`: whether `/{consumer}/rotate` takes
its name. `POST /api/security/service-keys` and `/{consumer}/rotate` answer
`400 {"code": "consumer_name_invalid"}` for a name outside that form. Each key
also carries its `id`, and `POST /api/security/service-key-ids/{id}/revoke`
revokes that one key. `/{consumer}/rotate` answers `409` when the current key
changed during the call, and every key write answers `409` when the database
ended it in favour of a concurrent one; nothing is written. Issuing under a name with active keys takes authority
over every account they are bound to (`403` otherwise).

## 2026-12-21

Added `POST /api/mcp/servers/{id}/upgrade` (operator only): confirm, or with
`reject: true` reject, the changed tool list waiting for a bridged MCP server.
`expect` (required) is the digest of the pending list; any other digest is
refused with 409 and nothing changes. `GET /api/mcp/servers` gains
`pending_changes` and `pending_digest` on each server; `GET
/api/mcp/servers/{id}` gains `approval` (the approved list's digest, who
approved it and when, and the pending change with its diff). Additive.

## 2026-12-20

Added `GET /api/security/signing-keys` (operator only): the ES256 key set the
gateway publishes at `/.well-known/jwks.json`, by `kid` only: the signing key,
the verification-only keys of a rolling rotation, how many are published, and
the code naming a refused value. No key material. Additive.

## 2026-12-19

Added `GET /api/cluster/wait?node=&until=&backend=&wait=` (User tier and up,
the same readers as `/api/cluster/nodes`): hold one call until a node is
`ready`, `serving` a backend, or `down`, for at most 25 s. Answers `met`,
`waited_s`, `status` (`absent` when the node is not listed), `status_reason`
and `running`. `400` for a missing node or a condition that does not fit,
`429` when the account holds 8 open waits. Additive.

Added `GET /api/cluster/engines` (operator tier): the engines the gateway
knows, read-only. Answers `{schema: 1, engines: [{name, placeable, removed,
serves_chat, user_job_backend, agent_probed, exposes_vllm_metrics,
harness_probe_wire}]}`. A field may be added without a new `schema`; it
changes only if a field's meaning does. Additive.

Added `GET /api/security/mcp-file-store` (operator only): whether the
directory that keeps files a bridged MCP server returns takes a private file,
whether the gateway's uid owns it, the account-directory count and how many
are not private, the bytes held and the largest account's, and the size,
account and retention limits. Counts and sizes only. Additive.

## 2026-12-15

Added `POST /api/cluster/nodes/{node_id}/gpu/cards/hold` and
`POST /api/cluster/nodes/{node_id}/gpu/cards/release` (operator only): the
GPU hold and release for single cards. The body is the whole-node route's plus
`gpu`, a required list of card indices and `GPU-...` UUIDs. Refusals carry a
`code`: `gpu_not_on_node`, `node_reports_no_cards`, `gpu_selector_invalid`,
`gpu_duplicate` (400) and `gpu_card_hold_unsupported` (409). `gpu_contention`
on a node gains `card_hold_capable`, `held_cards` and `backend_cards`. The
whole-node routes are unchanged and refuse a body that carries `gpu`.
Additive.

## 2026-12-14

Added batch chat inference: `POST /api/inference/batches` and
`GET`, `DELETE /api/inference/batches/{batch_id}` (User tier and up), and the
service-key (scope `chat`) twins under `/api/external/inference/batches`. One
call takes an array of chat items; the answer is `200` with every item when
they finish inside `wait` seconds, else `202` with a handle to poll. Additive.

## 2026-11-26

Added `GET /api/v1/docs/{doc_id}/pages/{page_no}`: the full text of one page
of a document (numbered from 1), read-only, with the same audience as
`GET /api/v1/docs/{doc_id}`. Answers `{doc_id, page_no, page_count, title,
char_count, text, truncated}`; text over 20,000 characters is cut and
`truncated` is true and `char_count` stays the page's real length. 404 for a missing or unreadable document (identical) and,
for a readable one, for a page outside 1..page_count (0 and negatives included, the 404 names the page count); 400 for a non-UUID id or a
non-numeric page. Additive.

## 2026-11-23

`POST /api/external/rerank`: `results[].score` is now nullable. When the
chat-model fallback ranks nothing (every score 0, or no answer), the
results are the input order with `score: null` (they were invented
descending scores 1.0, 0.9, …), and the response's `noo` (now in the
contract: `served_by`, `model`, `fallback`, `requested_model`) adds
`degraded: "identity"` and `degraded_reason`. A real ranking is unchanged.

## 2026-11-15

Added `POST /api/security/service-keys/{consumer}/context-overflow`
(operator or admin, a person only: any key, exchanged token, harness door or
delegated credential gets 403): body `{"mode": "flag" | "refuse"}`, answers
`{status, consumer, context_overflow, updated_keys}`; 400 for another word,
404 with no active key. `GET /api/security/service-keys` rows carry
`context_overflow` (`flag` on every existing key). With `refuse`, that
consumer's `/v1/chat/completions` and `/api/external/chat/completions` answer
413 `context_too_small` instead of sending a prompt no candidate's context
holds. Additive.

## 2026-11-14

Added `GET /api/monitoring/status` (every signed-in tier):
`{monitoring, grafana, log_search, traces, message?}`, which optional
monitoring parts run. With `cluster.monitoring: lean` and no Grafana,
`POST /api/monitoring/grafana-session` answers 409 (was 503) naming
`noo stack monitoring on`; with no Loki, `POST /api/logs/search` answers 200
`{"lines": [], "backend": "off", "message": …}` (was 503). Unset or `full`
is unchanged. Additive.

Added `POST /api/inference/chat` (a signed-in person): one coordinator turn
as Server-Sent Events (`data: {"type": …}` events, the console socket's
shape) with the caller's retrieval, memory and tools; what `noo chat` uses.
`POST /api/inference/stream` is unchanged (a plain model call). Additive.

Added `POST /api/autonomy/locations/{name}/dry-run` (operator or admin):
`{"dry_run": false}` takes a rule with a dry-run gate (`disk_watermark`,
`cert_auto_rotate`) live, `{"dry_run": true}` puts it back into preview;
400 for any other rule. Answers `{name, dry_run, config, live_means}`.
`POST /api/autonomy/locations/{name}/toggle` now MERGES a sent `config`
into the stored one (as its description already said) instead of replacing
it, so arming or disarming keeps `dry_run` and tunables. Additive.

`POST /api/autonomy/locations/{name}/dry-run`, later the same day: going
live (`{"dry_run": false}`) now also arms the rule (`enabled_action: true`)
in the same update, and a switched-off rule answers 409. The answer adds
`enabled` and `armed`, read back after the write. Additive for clients.

## 2026-11-09

Added `POST /api/cluster/nodes/{node_id}/model-set-retry` (operator): ends a
refused model-set backoff on one node. Body `{"set": "<id>@<rev>"}` or `{}`.
No placement changes. Additive.

## 2026-11-05

Added `GET /voice-space`, a public HTML shell. The voice session handoff and all
add-on data remain authenticated. The shell embeds the isolated voice origin;
it does not expose add-on scripts or console tokens across origins.
