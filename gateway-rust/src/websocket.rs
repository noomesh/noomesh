// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! WebSocket connection management + auth.
//!
//! Handles upgrade, JWT verification, connection registry,
//! and keepalive for both chat and collab WebSockets.

use axum::extract::ws::{Message, WebSocket};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth;

#[derive(Debug, Deserialize)]
pub struct WsParams {
    /// A JWT in the URL. Only `/ws/agent` (a peer token) still takes one;
    /// the console sockets refuse it (i515c).
    pub token: Option<String>,
    /// A single-use ticket from `POST /api/ws-ticket` (console sockets).
    pub ticket: Option<String>,
}

/// The console's sockets: opened with a single-use ticket, never a JWT in the
/// URL, where it would land in proxy logs and browser history (i515c).
pub const TICKET_SOCKETS: &[&str] = &["/ws/coordinator", "/ws/collab"];
/// Where a browser mints a ticket for one of [`TICKET_SOCKETS`].
pub const WS_TICKET_PATH: &str = "/api/ws-ticket";
/// How long a ticket may wait to be used.
pub const WS_TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(30);
/// Unredeemed tickets kept at most: a flood of mints cannot grow memory.
const MAX_WS_TICKETS: usize = 10_000;

struct CoreTicket {
    claims: auth::Claims,
    socket: String,
    expires: std::time::Instant,
}

static CORE_TICKETS: std::sync::Mutex<Option<std::collections::HashMap<String, CoreTicket>>> =
    std::sync::Mutex::new(None);

/// Mint a single-use ticket for `socket`, standing for the verified `claims`.
/// 244 random bits (two v4 UUIDs), valid [`WS_TICKET_TTL`].
pub fn mint_ws_ticket(claims: auth::Claims, socket: &str) -> String {
    let id = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    let mut guard = CORE_TICKETS.lock().unwrap_or_else(|p| p.into_inner());
    let map = guard.get_or_insert_with(std::collections::HashMap::new);
    let now = std::time::Instant::now();
    map.retain(|_, t| t.expires > now);
    if map.len() >= MAX_WS_TICKETS {
        // The closed answer: outstanding tickets fail, their pages mint again.
        map.clear();
    }
    map.insert(id.clone(), CoreTicket { claims, socket: socket.to_string(), expires: now + WS_TICKET_TTL });
    id
}

/// Mint a ticket only when it cannot outlive the access token behind it: the
/// bearer check carries a 60 s leeway, but [`verify_ws_ticket`] re-checks `exp`
/// strictly, so a token that is expired, or ends within [`WS_TICKET_TTL`], would
/// be minted a ticket the socket refuses with 4401 ("do not reconnect") while
/// the client, never shown a 401, never refreshes. Refusing here is the 401
/// that makes it refresh. `now` is Unix seconds.
pub fn mint_ws_ticket_checked(claims: auth::Claims, socket: &str, now: u64) -> Result<String, String> {
    if (claims.exp as u64) <= now.saturating_add(WS_TICKET_TTL.as_secs()) {
        return Err("the access token has expired (or ends within the ticket's life): refresh it and mint again".into());
    }
    Ok(mint_ws_ticket(claims, socket))
}

/// Redeem a ticket for `socket`. Single use: the ticket is removed whether or
/// not it matches, so it can be tried exactly once.
fn redeem_ws_ticket(ticket: &str, socket: &str) -> Option<auth::Claims> {
    let mut guard = CORE_TICKETS.lock().unwrap_or_else(|p| p.into_inner());
    let t = guard.as_mut()?.remove(ticket)?;
    (t.expires > std::time::Instant::now() && t.socket == socket).then_some(t.claims)
}

/// Authenticate a console socket handshake (`/ws/coordinator`, `/ws/collab`)
/// from its single-use ticket. A JWT in the URL is refused with the way to
/// do it instead: there is no fallback to `?token=` (i515c).
pub fn verify_ws_ticket(params: &WsParams, socket: &str, jwt_secret: &str) -> Result<auth::Claims, String> {
    if auth::jwt_secret_is_insecure(jwt_secret) {
        return Err("WebSocket auth unavailable: JWT secret not configured".into());
    }
    let Some(ticket) = params.ticket.as_deref().filter(|t| !t.is_empty()) else {
        return Err(if params.token.is_some() {
            format!("{socket} no longer takes ?token=: mint a single-use ticket (POST {WS_TICKET_PATH}) and connect with ?ticket=")
        } else {
            "No ticket provided".into()
        });
    };
    let claims = redeem_ws_ticket(ticket, socket).ok_or("ticket unknown, already used, expired, or for another socket")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(u64::MAX);
    if (claims.exp as u64) <= now {
        return Err("the access token behind this ticket has expired".into());
    }
    Ok(claims)
}

/// The service-key scope a console socket's inference needs from an exchanged
/// add-on token: `/ws/coordinator` runs chat turns, `/ws/collab` only relays.
fn socket_inference_scope(socket: &str) -> Option<&'static str> {
    (socket == "/ws/coordinator").then_some("chat")
}

#[derive(Debug, Deserialize)]
pub struct WsTicketBody {
    pub socket: String,
}

/// POST /api/ws-ticket — `{socket}`: a single-use ticket for opening one of the console's sockets (`/ws/coordinator`, `/ws/collab`) from a browser, which cannot send an Authorization header on a WebSocket. Send the access token as `Authorization: Bearer`; open `<socket>?ticket=<ticket>` within 30 seconds. The ticket is bound to this person and this socket and is consumed by the first handshake that presents it. A delegated or harness credential cannot mint one. An add-on's exchanged token needs its key's `chat` scope for `/ws/coordinator` (403 without it).
pub async fn ws_ticket(
    headers: axum::http::HeaderMap,
    ctx: Option<axum::Extension<auth::RequesterCtx>>,
    axum::Json(body): axum::Json<WsTicketBody>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    let refuse = |code: StatusCode, msg: String| (code, axum::Json(json!({ "error": msg }))).into_response();
    let Some(axum::Extension(r)) = ctx else {
        return refuse(StatusCode::UNAUTHORIZED, "a socket ticket is for a signed-in person; no verified caller".into());
    };
    if r.act.is_some() || r.harness.is_some() {
        return refuse(StatusCode::FORBIDDEN, "a delegated or harness credential cannot mint a socket ticket".into());
    }
    if !TICKET_SOCKETS.contains(&body.socket.as_str()) {
        return refuse(StatusCode::BAD_REQUEST, format!("socket must be one of {TICKET_SOCKETS:?}"));
    }
    if let Some(scope) = auth::addon_token_lacks(&r.sub, &r.scopes, socket_inference_scope(&body.socket)) {
        return auth::direct_key_forbidden(scope);
    }
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return refuse(StatusCode::UNAUTHORIZED, "send the access token as Authorization: Bearer".into());
    };
    let Ok(claims) = auth::verify_token(token, &auth::jwt_secret()) else {
        return refuse(StatusCode::UNAUTHORIZED, "not an access token".into());
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(u64::MAX);
    let ticket = match mint_ws_ticket_checked(claims, &body.socket, now) {
        Ok(t) => t,
        Err(why) => return refuse(StatusCode::UNAUTHORIZED, why),
    };
    let mut resp = axum::Json(json!({
        "ticket": ticket,
        "param": "ticket",
        "expires_in": WS_TICKET_TTL.as_secs(),
    }))
    .into_response();
    resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    resp
}

/// Extract and verify a JWT from WebSocket query params: `/ws/agent` only,
/// where it is a peer token (the console sockets use [`verify_ws_ticket`]).
///
/// Fails CLOSED when the JWT secret is unconfigured (empty or the well-known
/// dev default): previously an empty secret granted an anonymous session to
/// every connection, and the default secret let anyone forge a valid token —
/// so `/ws/agent` peers and chat sockets were unauthenticated. We now reject
/// rather than trust a public secret. Configure `NOO_JWT_SECRET` to accept
/// WebSocket connections — there is no auth-disable bypass (auth is always
/// on; mint a dev token with the existing helpers instead).
pub fn verify_ws_auth(params: &WsParams, jwt_secret: &str) -> Result<auth::Claims, String> {
    if auth::jwt_secret_is_insecure(jwt_secret) {
        return Err("WebSocket auth unavailable: JWT secret not configured".into());
    }

    let token = params.token.as_deref().ok_or("No token provided")?;
    auth::verify_token(token, jwt_secret)
}

/// Clone-able, channel-backed writer for a WebSocket.
///
/// `run_streaming` used to hold `&mut WebSocket` for the whole turn, which
/// meant NOTHING else could write to the client mid-turn — exactly when an
/// exec-approval request needs to reach the originating dashboard tab
/// (#606's alert broadcast only ever reached OTHER tabs, whose select
/// loops were idle). Writes now flow through an unbounded mpsc into a
/// dedicated forwarder task that owns the sink; any holder of a clone
/// (the agent loop, the alert forwarder, `notify_exec_approval` via its
/// task-local) can emit frames concurrently, in send order.
#[derive(Clone)]
pub struct WsWriter {
    tx: tokio::sync::mpsc::UnboundedSender<Message>,
    /// `(stored, shown)`: see [`WsWriter::showing`].
    shown: Option<std::sync::Arc<(String, String)>>,
}

impl WsWriter {
    /// Split `socket` into a writer + forwarder. The returned JoinHandle
    /// finishes when every `WsWriter` clone is dropped or the peer goes
    /// away; the stream half is returned for the caller's read loop.
    pub fn spawn(
        socket: WebSocket,
    ) -> (
        Self,
        futures::stream::SplitStream<WebSocket>,
        tokio::task::JoinHandle<()>,
    ) {
        use futures::{SinkExt, StreamExt};
        let (mut sink, stream) = socket.split();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Message>();
        let handle = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if sink.send(msg).await.is_err() {
                    break; // peer gone — drain-and-drop the rest
                }
            }
        });
        (WsWriter { tx, shown: None }, stream, handle)
    }

    /// A writer with no socket behind it: its frames go to the returned
    /// receiver. `POST /api/inference/chat` turns them into Server-Sent
    /// Events, so the coordinator turn, its approval card and the outcome
    /// echo reach a CLI client exactly as they reach the console socket.
    /// Dropping the receiver makes every send return false (advisory, as
    /// for a closed socket).
    pub fn detached() -> (Self, tokio::sync::mpsc::UnboundedReceiver<Message>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Message>();
        (WsWriter { tx, shown: None }, rx)
    }

    /// This writer for one turn: a frame that names the turn's stored
    /// conversation carries the id the client knows it by
    /// (`conversation_owner::TurnConversation`).
    pub(crate) fn showing(&self, turn: &crate::conversation_owner::TurnConversation) -> Self {
        let shown = (turn.stored != turn.shown).then(|| std::sync::Arc::new((turn.stored.clone(), turn.shown.clone())));
        WsWriter { tx: self.tx.clone(), shown }
    }

    /// Queue a JSON value as a text frame. Returns false when the
    /// connection is gone (forwarder ended). Queueing is synchronous;
    /// these are `async fn` purely so call sites keep the exact shape of
    /// the old socket helpers (`.await` on every send).
    pub async fn send_json(&self, value: &Value) -> bool {
        let text = serde_json::to_string(value).and_then(|text| match self.shown.as_deref() {
            Some((stored, shown)) if text.contains(stored.as_str()) => {
                let mut v = value.clone();
                crate::conversation_owner::show_in(&mut v, stored, shown);
                serde_json::to_string(&v)
            }
            _ => Ok(text),
        });
        match text {
            Ok(text) => self.tx.send(Message::Text(text.into())).is_ok(),
            Err(_) => false,
        }
    }

    /// Typed event with the same shaping rules as [`send_event`].
    pub async fn send_event(&self, event_type: &str, data: Value) -> bool {
        self.send_json(&shape_event(event_type, &data)).await
    }

    /// Queue a close frame with code 4401 behind whatever is already in
    /// flight, so a mid-turn session end still delivers the turn's frames.
    pub async fn send_close(&self, reason: &str) -> bool {
        self.tx.send(session_close_frame(reason)).is_ok()
    }

    pub async fn send_keepalive(&self) -> bool {
        self.send_json(&json!({"type": "keepalive"})).await
    }
}

/// Where a streaming turn's events go. The loop
/// emits `type`-discriminated JSON objects — `metadata`, `content`,
/// `thinking`, `tool_call`, `tool_result`, `done`, `error` — and never
/// cares what carries them. [`WsWriter`] is the dashboard socket;
/// [`NatsTurnSink`] is a node-hosted harness publishing to the gateway,
/// which relays onto the socket with [`relay_turn`].
#[allow(async_fn_in_trait)]
pub trait TurnSink: Sync {
    /// Queue one event. `false` = the far side is gone; the loop treats
    /// that as advisory, exactly as it treated a closed socket.
    async fn send_event(&self, event_type: &str, data: Value) -> bool;
}

impl TurnSink for WsWriter {
    async fn send_event(&self, event_type: &str, data: Value) -> bool {
        WsWriter::send_event(self, event_type, data).await
    }
}

/// The NATS subject a turn's events travel on: `harness.turn.<node>.<conversation>`.
///
/// The node comes FIRST, and it is the publisher's own id: the harness
/// puts its `NODE_ID` there, and the gateway subscribes to the subject of
/// the node it dispatched to ([`TurnEvents`]). That is what makes the
/// subject checkable by the bus: the node grant is `harness.turn.<id>.>`.
/// Turns are accepted only on this subject.
///
/// Both tokens go through the same replacement `ready_subject` uses. A `.`
/// in a node id is not cosmetic here: it would split the token and widen
/// what the grant written against `<id>` actually covers.
pub fn turn_subject(node: &str, conversation_id: &str) -> String {
    format!("harness.turn.{}.{}", subject_token(node), subject_token(conversation_id))
}

fn subject_token(s: &str) -> String {
    s.replace(['.', '*', '>', ' '], "_")
}

/// A turn sink that publishes each shaped event on a NATS subject.
pub struct NatsTurnSink {
    nats: async_nats::Client,
    subject: String,
}

impl NatsTurnSink {
    /// `node` is the publisher's OWN id (`NODE_ID` on the harness), never
    /// something the request told it — the subject has to name who is
    /// speaking, and the grant is what holds it to the truth.
    pub fn new(nats: async_nats::Client, node: &str, conversation_id: &str) -> Self {
        Self { nats, subject: turn_subject(node, conversation_id) }
    }
}

impl TurnSink for NatsTurnSink {
    async fn send_event(&self, event_type: &str, data: Value) -> bool {
        let bytes = match serde_json::to_vec(&shape_event(event_type, &data)) {
            Ok(b) => b,
            Err(_) => return false,
        };
        self.nats.publish(self.subject.clone(), bytes.into()).await.is_ok()
    }
}

/// The event a node-hosted harness publishes last: the whole
/// `CoordinatorResult`, for the gateway's non-streaming callers. Never
/// forwarded to a sink — the loop's own `done` already was.
pub const HARNESS_RESULT_EVENT: &str = "harness_result";

/// What the relay does with one event. Pure, so it is testable without a
/// bus: forward it, forward it and stop, swallow it and stop, or ignore.
#[derive(Debug, PartialEq)]
pub enum RelayStep {
    Forward,
    /// `error`: forward, then stop — there will be no result.
    ForwardAndStop,
    /// `harness_result`: keep, do not forward, stop.
    KeepAndStop,
}

pub fn relay_step(kind: &str, event: &Value) -> RelayStep {
    match kind {
        HARNESS_RESULT_EVENT => RelayStep::KeepAndStop,
        // A harness that says the turn never reached its model is asking
        // the gateway to run it instead: kept, so the socket sees the
        // answer, not a failure followed by an answer (i233).
        "error" if retry_safe(event) => RelayStep::KeepAndStop,
        "error" => RelayStep::ForwardAndStop,
        _ => RelayStep::Forward,
    }
}

/// `retry_safe: true` on a harness `error` event: the CLI was killed before
/// its first model call, so no tool ran and the gateway may run the turn.
pub fn retry_safe(event: &Value) -> bool {
    event.get("retry_safe").and_then(Value::as_bool) == Some(true)
}

/// How long to keep listening for the `harness_result` after `done` has
/// been forwarded: the harness sends it immediately after the loop
/// returns, so a longer wait only delays reporting a crashed harness.
const RESULT_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// The one source a turn's events are relayed from: the subject of the node
/// the turn was handed to. [`relay_turn`] takes nothing else, and
/// [`TurnEvents::subscribe`] is the only way to make one.
pub struct TurnEvents(async_nats::Subscriber);

impl TurnEvents {
    /// `node` is the node the turn is dispatched to. Subscribe BEFORE the
    /// handoff, so no event can slip past.
    pub async fn subscribe(nats: &async_nats::Client, node: &str, conversation_id: &str) -> anyhow::Result<Self> {
        Ok(Self(nats.subscribe(turn_subject(node, conversation_id)).await?))
    }
}

/// Forward a turn's events from its NATS subject onto `sink` until the
/// harness's result (or an `error`) arrives, the subscription ends, or
/// `deadline` passes. Returns the terminal event when there was one:
/// the `harness_result` event (with `result`) or the `error` event.
pub async fn relay_turn<S: TurnSink>(
    mut events: TurnEvents,
    sink: &S,
    deadline: std::time::Duration,
) -> Option<Value> {
    use futures::StreamExt;
    let mut until = tokio::time::Instant::now() + deadline;
    loop {
        let msg = match tokio::time::timeout_at(until, events.0.next()).await {
            Ok(Some(m)) => m,
            Ok(None) | Err(_) => return None,
        };
        let Ok(event) = serde_json::from_slice::<Value>(&msg.payload) else { continue };
        let kind = event.get("type").and_then(|t| t.as_str()).unwrap_or("").to_string();
        let step = relay_step(&kind, &event);
        if step != RelayStep::KeepAndStop {
            // Re-shape without the discriminator so `shape_event` adds it
            // back exactly once, whatever the transport did to key order.
            let mut body = event.clone();
            if let Some(obj) = body.as_object_mut() {
                obj.remove("type");
            }
            let _ = sink.send_event(&kind, body).await;
        }
        match step {
            RelayStep::Forward => {
                if kind == "done" {
                    until = until.min(tokio::time::Instant::now() + RESULT_GRACE);
                }
            }
            RelayStep::ForwardAndStop | RelayStep::KeepAndStop => return Some(event),
        }
    }
}

/// A sink that keeps nothing: for turns whose caller wants only the
/// result (`coordinator::run` and friends dispatched to a node).
pub struct NullSink;

impl TurnSink for NullSink {
    async fn send_event(&self, _event_type: &str, _data: Value) -> bool {
        true
    }
}

/// Shared event shaping (see [`send_event`] for the contract).
fn shape_event(event_type: &str, data: &Value) -> Value {
    match data {
        Value::String(s) => json!({"type": event_type, "text": s}),
        Value::Object(map) => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!(event_type));
            for (k, v) in map {
                obj.insert(k.clone(), v.clone());
            }
            Value::Object(obj)
        }
        other => json!({"type": event_type, "data": other}),
    }
}

/// Send a JSON message over WebSocket.
/// The close code both browser sockets use for "your credential is not
/// good here": a bad token at the handshake, the token's `exp` passing while
/// the socket is open, or a logout. The console refreshes once on it and
/// otherwise stops reconnecting (ws-protocol.md.
pub const CLOSE_SESSION_ENDED: u16 = 4401;

pub fn session_close_frame(reason: &str) -> Message {
    Message::Close(Some(axum::extract::ws::CloseFrame {
        code: CLOSE_SESSION_ENDED,
        reason: reason.to_string().into(),
    }))
}

/// When the token's `exp` (unix seconds) passes, as a tokio instant. An
/// already-expired token yields "now".
pub fn session_deadline(exp: usize) -> tokio::time::Instant {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let left = (exp as u64).saturating_sub(now);
    tokio::time::Instant::now() + std::time::Duration::from_secs(left)
}

/// Resolves when this socket's session is over: the token's `exp` passes,
/// or a logout ends every session for `sub`. A WebSocket authenticates
/// once, at the handshake; without this an open chat socket outlived the
/// 15-minute access token and the account's logout alike.
/// Returns the close reason.
pub async fn session_ended(
    exp: usize,
    sub: &str,
    mut ends: tokio::sync::broadcast::Receiver<String>,
) -> &'static str {
    let deadline = tokio::time::sleep_until(session_deadline(exp));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return "Token expired",
            ended = ends.recv() => match ended {
                Ok(who) if who == sub => return "Logged out",
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                // The hub is gone with the process; the deadline still applies.
                Err(_) => { deadline.as_mut().await; return "Token expired"; }
            },
        }
    }
}

/// Keeps a token-expiry close from landing in the middle of a turn.
///
/// The chat socket authenticates once, with a 15-minute access token, and
/// closes 4401 when it expires; the console refreshes and reconnects. Closing
/// on the dot cut off a turn that was still streaming, and the `error` frame
/// that preceded the close was written into whatever reply was last on
/// screen: a tab left open collected one "Token expired" line every 15
/// minutes (2026-10-16). Expiry now waits for the turn in flight, up to
/// [`TURN_GRACE`], and refuses to start a new one. A logout, or an admin
/// ending the account's sessions (`AlertHub::end_sessions`, same broadcast),
/// does not wait: it refuses new turns and [`revoked`] fires, which the
/// socket uses to drop the running turn — a disabled account does not get
/// to finish a long one.
///
/// [`revoked`]: TurnGate::revoked
#[derive(Default)]
pub struct TurnGate {
    /// (a turn is running, the session is ending, the session was revoked)
    state: std::sync::Mutex<(bool, bool, bool)>,
    idle: tokio::sync::Notify,
    revoke: tokio::sync::Notify,
}

/// The longest an expired session waits for the turn in flight.
pub const TURN_GRACE: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Held for the length of one turn; dropping it ends the turn.
pub struct TurnHeld<'a>(&'a TurnGate);

impl Drop for TurnHeld<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner()).0 = false;
        self.0.idle.notify_one();
    }
}

impl TurnGate {
    /// Start a turn. `None`: the session is ending, start nothing.
    pub fn begin(&self) -> Option<TurnHeld<'_>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.1 {
            return None;
        }
        st.0 = true;
        Some(TurnHeld(self))
    }

    /// Mark the session ending and wait (at most `max`) for the running
    /// turn, if any, to finish.
    pub async fn finish_then_end(&self, max: std::time::Duration) {
        let deadline = tokio::time::Instant::now() + max;
        loop {
            let notified = self.idle.notified();
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.1 = true;
                if !st.0 {
                    return;
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return;
            }
        }
    }

    /// End the session now (a logout or an admin end): no new turns, and
    /// [`TurnGate::revoked`] fires for the turn in flight.
    pub fn end_now(&self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.1 = true;
            st.2 = true;
        }
        self.revoke.notify_waiters();
    }

    /// Resolves once [`TurnGate::end_now`] has run (never on expiry).
    pub async fn revoked(&self) {
        let notified = self.revoke.notified();
        if self.state.lock().unwrap_or_else(|e| e.into_inner()).2 {
            return;
        }
        notified.await;
    }
}

/// How often a socket with a turn in flight sends a `keepalive` frame. The
/// turn's own frames can be minutes apart (a long prefill, a slow tool), and
/// the console gives up on a turn after TURN_IDLE_MS (95 s) with no frame at
/// all, so the keepalive is what tells it the turn is still running.
pub const TURN_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(30);

/// Run one turn to its end, calling `keepalive` every `every` while it runs.
/// `None` when `revoked` resolved first (a logout drops the turn). Generic so
/// the loop is tested with paused time, without a socket.
pub async fn run_turn_with_keepalive<T, K, KF>(
    run: impl std::future::Future<Output = T>,
    revoked: impl std::future::Future<Output = ()>,
    every: std::time::Duration,
    mut keepalive: K,
) -> Option<T>
where
    K: FnMut() -> KF,
    KF: std::future::Future<Output = ()>,
{
    tokio::pin!(run);
    tokio::pin!(revoked);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    // After a runtime stall, one keepalive, not a burst of them.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // Biased, in this order: a revoke that lands as the turn finishes
        // still wins (a signed-out session gets no reply, P1), and a tick due
        // at the turn's end cannot put a keepalive after its last frame.
        tokio::select! {
            biased;
            _ = &mut revoked => return None,
            r = &mut run => return Some(r),
            _ = tick.tick() => keepalive().await,
        }
    }
}

/// How a console turn ended, from the socket's side.
#[derive(Debug, PartialEq, Eq)]
pub enum TurnEnd<T> {
    /// The turn ran to its end.
    Done(T),
    /// The session was revoked first; the turn was dropped.
    Revoked,
    /// The client went away (a `Close`, the stream ended or failed, or a
    /// keepalive could not be sent); the turn was dropped and nothing more
    /// is to be written to this socket.
    ClientGone,
}

/// Most inbound messages held while a turn runs. Past it the socket is not
/// read until the turn ends, which is the backpressure it had before.
pub const TURN_HELD_MAX: usize = 16;

/// Most bytes held while a turn runs, on top of [`TURN_HELD_MAX`]. Once the
/// held messages total this much the socket is not read until the turn ends,
/// so a `Close` queued behind them is seen when the turn ends.
pub const TURN_HELD_MAX_BYTES: usize = 1024 * 1024;

/// What the console loop does with an inbound message that arrives mid-turn.
#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    /// The client is leaving.
    Close,
    /// Nothing to act on (a ping or pong): discarded, as the main loop does.
    Ignore,
    /// A message the main loop acts on after the turn; its size in bytes.
    Hold(usize),
}

/// [`run_turn_with_keepalive`] that also reads the client while the turn
/// runs. Dropping `run` cancels the turn (its model call included), which is
/// what the HTTP chat route's `AbortTurnOnDrop` does to its spawned task: a
/// client that has left must not keep a model slot busy. A message that is
/// not a close is classified by `classify`: a ping or pong is discarded (it
/// would only fill the hold), anything else is pushed on `held`, in arrival
/// order, for the caller to handle after the turn; none of those is dropped.
/// `keepalive` returns false when the frame could not be queued (the client
/// is gone).
pub async fn run_turn_watching_client<T, K, KF, S, M, E>(
    run: impl std::future::Future<Output = T>,
    revoked: impl std::future::Future<Output = ()>,
    every: std::time::Duration,
    mut keepalive: K,
    inbound: &mut S,
    classify: impl Fn(&M) -> Inbound,
    held: &mut std::collections::VecDeque<M>,
) -> TurnEnd<T>
where
    K: FnMut() -> KF,
    KF: std::future::Future<Output = bool>,
    S: futures::Stream<Item = Result<M, E>> + Unpin,
{
    use futures::StreamExt;
    tokio::pin!(run);
    tokio::pin!(revoked);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut held_bytes = 0usize;
    loop {
        // Same order as `run_turn_with_keepalive`: revoke, then the turn's
        // result, then the client, then the tick.
        tokio::select! {
            biased;
            _ = &mut revoked => return TurnEnd::Revoked,
            r = &mut run => return TurnEnd::Done(r),
            item = inbound.next(), if held.len() < TURN_HELD_MAX && held_bytes < TURN_HELD_MAX_BYTES => match item {
                Some(Ok(m)) => match classify(&m) {
                    Inbound::Close => return TurnEnd::ClientGone,
                    Inbound::Ignore => {}
                    Inbound::Hold(n) => {
                        held_bytes = held_bytes.saturating_add(n);
                        held.push_back(m);
                    }
                },
                Some(Err(_)) | None => return TurnEnd::ClientGone,
            },
            _ = tick.tick() => {
                if !keepalive().await {
                    return TurnEnd::ClientGone;
                }
            }
        }
    }
}

pub async fn send_json(socket: &mut WebSocket, value: &Value) -> bool {
    let text = match serde_json::to_string(value) {
        Ok(t) => t,
        Err(_) => return false,
    };
    socket.send(Message::Text(text.into())).await.is_ok()
}

/// Send a typed event over WebSocket (matches Python StreamEvent format).
pub async fn send_event(socket: &mut WebSocket, event_type: &str, data: Value) -> bool {
    // Chat.js expects flat events: {"type":"content","text":"..."} not {"type":"content","data":"..."}
    // For string data (content, error, thinking): put in "text" field
    // For object data (metadata, done, tool_call, tool_result): spread fields at top level
    send_json(socket, &shape_event(event_type, &data)).await
}

/// Send a keepalive ping.
pub async fn send_keepalive(socket: &mut WebSocket) -> bool {
    send_json(socket, &json!({"type": "keepalive"})).await
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[test]
    fn relay_forwards_everything_but_the_result_and_stops_on_it_or_error() {
        assert_eq!(relay_step("content", &json!({})), RelayStep::Forward);
        assert_eq!(relay_step("done", &json!({})), RelayStep::Forward);
        assert_eq!(relay_step("tool_call", &json!({})), RelayStep::Forward);
        assert_eq!(relay_step("error", &json!({"text": "boom"})), RelayStep::ForwardAndStop);
        assert_eq!(relay_step("error", &json!({"text": "stalled", "retry_safe": true})), RelayStep::KeepAndStop, "a retry-safe error is kept for the gateway to run the turn");
        assert_eq!(relay_step("error", &json!({"text": "x", "retry_safe": false})), RelayStep::ForwardAndStop);
        assert_eq!(relay_step(HARNESS_RESULT_EVENT, &json!({})), RelayStep::KeepAndStop);
    }

    #[test]
    fn turn_subjects_never_carry_subject_syntax() {
        assert_eq!(turn_subject("host3", "abc-123"), "harness.turn.host3.abc-123");
        assert_eq!(turn_subject("host3", "a.b*c>d e"), "harness.turn.host3.a_b_c_d_e");
    }

    /// The node token is what the grant is written against. A node id with
    /// a `.` in it must not become two tokens, or `harness.turn.<id>.>`
    /// would cover a different subject than the one actually published.
    #[test]
    fn a_dot_in_the_node_id_cannot_widen_the_grant() {
        let subj = turn_subject("edge.a", "conv");
        assert_eq!(subj, "harness.turn.edge_a.conv");
        assert_eq!(subj.split('.').count(), 4, "node and conversation are exactly one token each");
    }

    /// The node comes first so the bus can check it; the conversation can be
    /// anything and it is not the publisher's identity.
    #[test]
    fn the_node_is_the_first_token_after_the_prefix() {
        let subj = turn_subject("host3", "conv-1");
        assert_eq!(subj.strip_prefix("harness.turn.").and_then(|r| r.split('.').next()), Some("host3"));
    }

    /// NATS subject matching: `*` is one token, a trailing `>` is the rest.
    fn subject_matches(pattern: &str, subject: &str) -> bool {
        let mut have = subject.split('.');
        for want in pattern.split('.') {
            match (want, have.next()) {
                (">", Some(_)) => return true,
                ("*", Some(_)) => {}
                (w, Some(h)) if w == h => {}
                _ => return false,
            }
        }
        have.next().is_none()
    }

    /// A bus for one client, in process: enough of the NATS text protocol to
    /// deliver what is published to what is subscribed. Also returns every
    /// subject the client subscribed to, in order.
    async fn loopback_bus() -> (async_nats::Client, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let subscribed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = subscribed.clone();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rd, mut wr) = sock.into_split();
            let mut rd = BufReader::new(rd);
            wr.write_all(crate::test_bus::info_line(addr.port()).as_bytes()).await.unwrap();
            let mut subs: Vec<(String, String)> = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                if rd.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let words: Vec<&str> = line.split_whitespace().collect();
                match words.as_slice() {
                    ["PING"] => wr.write_all(b"PONG\r\n").await.unwrap(),
                    ["SUB", subject, sid] => {
                        subs.push((subject.to_string(), sid.to_string()));
                        record.lock().unwrap().push(subject.to_string());
                    }
                    ["PUB", subject, len] => {
                        let len: usize = len.parse().unwrap();
                        let mut payload = vec![0u8; len + 2]; // with its CRLF
                        rd.read_exact(&mut payload).await.unwrap();
                        for (_, sid) in subs.iter().filter(|(pattern, _)| subject_matches(pattern, subject)) {
                            wr.write_all(format!("MSG {subject} {sid} {len}\r\n").as_bytes()).await.unwrap();
                            wr.write_all(&payload).await.unwrap();
                        }
                    }
                    _ => {} // CONNECT, UNSUB, PONG
                }
            }
        });
        (async_nats::connect(format!("nats://{addr}")).await.expect("connect to the loopback bus"), subscribed)
    }

    #[derive(Default)]
    struct RecordingSink(std::sync::Mutex<Vec<(String, Value)>>);

    impl TurnSink for RecordingSink {
        async fn send_event(&self, event_type: &str, data: Value) -> bool {
            self.0.lock().unwrap().push((event_type.to_string(), data));
            true
        }
    }

    /// Turns are accepted only on the node-scoped subject: a turn handed to
    /// `node_a` is relayed, and ended, by what `node_a` publishes for that
    /// conversation, and by nothing on any other subject.
    #[tokio::test]
    async fn turns_are_accepted_only_on_the_node_scoped_subject() {
        let (nats, subscribed) = loopback_bus().await;
        let events = TurnEvents::subscribe(&nats, "node_a", "c1").await.unwrap();

        // One connection, so the bus sees these before node_a's own events.
        for subject in ["harness.turn.c1", "harness.turn.node_b.c1", "harness.turn.node_a.c2"] {
            for event in [json!({"type": "content", "text": subject}), json!({"type": HARNESS_RESULT_EVENT, "result": subject})] {
                nats.publish(subject.to_string(), serde_json::to_vec(&event).unwrap().into()).await.unwrap();
            }
        }
        let harness = NatsTurnSink::new(nats.clone(), "node_a", "c1");
        assert!(harness.send_event("content", json!("hello")).await);
        assert!(harness.send_event(HARNESS_RESULT_EVENT, json!({"result": "node_a"})).await);

        let sink = RecordingSink::default();
        let terminal = relay_turn(events, &sink, std::time::Duration::from_secs(10)).await.expect("node_a's result ends the turn");
        assert_eq!(terminal["result"], "node_a");
        assert_eq!(*sink.0.lock().unwrap(), vec![("content".to_string(), json!({"text": "hello"}))]);
        assert_eq!(*subscribed.lock().unwrap(), vec!["harness.turn.node_a.c1".to_string()], "one subscription per turn");
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;

    fn now() -> usize {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize
    }

    /// 0.6.15 console bug: a turn sent no frame between its last token and
    /// `done`, so the console could not tell a slow turn from a lost one.
    #[tokio::test(start_paused = true)]
    async fn a_running_turn_sends_a_keepalive_every_period_and_returns_its_result() {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = n.clone();
        let run = async {
            tokio::time::sleep(std::time::Duration::from_secs(70)).await;
            42
        };
        let got = run_turn_with_keepalive(run, std::future::pending(), TURN_KEEPALIVE, move || {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async {}
        })
        .await;
        assert_eq!(got, Some(42));
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 2, "keepalives at 30 s and 60 s, none before");
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_session_drops_the_turn() {
        let run = std::future::pending::<u32>();
        let revoked = tokio::time::sleep(std::time::Duration::from_secs(5));
        assert_eq!(run_turn_with_keepalive(run, revoked, TURN_KEEPALIVE, || async {}).await, None);
    }

    /// Biased: a turn that finishes as the session is revoked delivers nothing.
    #[tokio::test(start_paused = true)]
    async fn a_revoke_ready_with_the_turns_result_wins() {
        let run = std::future::ready(7u32);
        let revoked = std::future::ready(());
        assert_eq!(run_turn_with_keepalive(run, revoked, TURN_KEEPALIVE, || async {}).await, None);
    }

    /// Sets its flag when dropped: the turn future was cancelled.
    struct DropFlag(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    type Item = Result<&'static str, ()>;

    /// A turn that would run for an hour of simulated time unless dropped.
    async fn hour_long_turn(flag: DropFlag) -> u32 {
        let _held = flag;
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        1
    }

    /// "close" closes, "ping" is ignored, anything else is held (1 byte each
    /// unless it is "big", which is the byte cap).
    fn is_close(m: &&'static str) -> Inbound {
        match *m {
            "close" => Inbound::Close,
            "ping" => Inbound::Ignore,
            "big" => Inbound::Hold(TURN_HELD_MAX_BYTES),
            _ => Inbound::Hold(1),
        }
    }

    /// One inbound item after `secs`, then a socket that stays open.
    fn after(secs: u64, item: Item) -> std::pin::Pin<Box<dyn futures::Stream<Item = Item> + Send>> {
        use futures::StreamExt;
        Box::pin(
            futures::stream::once(async move {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                item
            })
            .chain(futures::stream::pending()),
        )
    }

    /// i1379: a client that closes mid-turn drops the turn at once.
    #[tokio::test(start_paused = true)]
    async fn a_client_close_mid_turn_drops_the_turn() {
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut inbound = after(5, Ok("close"));
        let mut held = std::collections::VecDeque::new();
        let start = tokio::time::Instant::now();
        let end = run_turn_watching_client(
            hour_long_turn(DropFlag(dropped.clone())),
            std::future::pending(),
            TURN_KEEPALIVE,
            || async { true },
            &mut inbound,
            is_close,
            &mut held,
        )
        .await;
        assert_eq!(end, TurnEnd::ClientGone);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst), "the turn future was not dropped");
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(5), "dropped when the close arrived, not later");
        assert!(held.is_empty(), "the close is not held for the loop to write to");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_keepalive_mid_turn_drops_the_turn() {
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut inbound = after(100_000, Ok("late"));
        let mut held = std::collections::VecDeque::new();
        let start = tokio::time::Instant::now();
        let end = run_turn_watching_client(
            hour_long_turn(DropFlag(dropped.clone())),
            std::future::pending(),
            TURN_KEEPALIVE,
            || async { false },
            &mut inbound,
            is_close,
            &mut held,
        )
        .await;
        assert_eq!(end, TurnEnd::ClientGone);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(start.elapsed(), TURN_KEEPALIVE, "ended at the first keepalive that could not be sent");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_ends_or_fails_mid_turn_drops_the_turn() {
        for ended in [after_end(), after_err()] {
            let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut inbound = ended;
            let mut held = std::collections::VecDeque::new();
            let end = run_turn_watching_client(
                hour_long_turn(DropFlag(dropped.clone())),
                std::future::pending(),
                TURN_KEEPALIVE,
                || async { true },
                &mut inbound,
                is_close,
                &mut held,
            )
            .await;
            assert_eq!(end, TurnEnd::ClientGone);
            assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        }
    }

    fn after_end() -> std::pin::Pin<Box<dyn futures::Stream<Item = Item> + Send>> {
        Box::pin(futures::stream::empty())
    }

    fn after_err() -> std::pin::Pin<Box<dyn futures::Stream<Item = Item> + Send>> {
        Box::pin(futures::stream::iter(vec![Err(())]))
    }

    /// A client that stays: same result, same keepalive cadence, nothing held.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_stays_gets_the_turn_and_the_keepalives_as_before() {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = n.clone();
        let run = async {
            tokio::time::sleep(std::time::Duration::from_secs(70)).await;
            42
        };
        let mut inbound = after(100_000, Ok("late"));
        let mut held = std::collections::VecDeque::new();
        let end = run_turn_watching_client(
            run,
            std::future::pending(),
            TURN_KEEPALIVE,
            move || {
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { true }
            },
            &mut inbound,
            is_close,
            &mut held,
        )
        .await;
        assert_eq!(end, TurnEnd::Done(42));
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 2, "keepalives at 30 s and 60 s, none before");
        assert!(held.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoke_still_ends_the_turn_while_the_client_is_watched() {
        let mut inbound = after(100_000, Ok("late"));
        let mut held = std::collections::VecDeque::new();
        let end = run_turn_watching_client(
            std::future::pending::<u32>(),
            tokio::time::sleep(std::time::Duration::from_secs(5)),
            TURN_KEEPALIVE,
            || async { true },
            &mut inbound,
            is_close,
            &mut held,
        )
        .await;
        assert_eq!(end, TurnEnd::Revoked);
    }

    /// A message that is not a close, sent while a turn runs, is kept in
    /// order for the loop to handle after it; the turn is unaffected.
    #[tokio::test(start_paused = true)]
    async fn a_message_sent_mid_turn_is_held_not_lost() {
        use futures::StreamExt;
        let run = async {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            5
        };
        let mut inbound = futures::stream::iter(vec![Ok::<_, ()>("first"), Ok("second")]).chain(futures::stream::pending());
        let mut held = std::collections::VecDeque::new();
        let end = run_turn_watching_client(run, std::future::pending(), TURN_KEEPALIVE, || async { true }, &mut inbound, is_close, &mut held).await;
        assert_eq!(end, TurnEnd::Done(5));
        assert_eq!(held.into_iter().collect::<Vec<_>>(), vec!["first", "second"]);
    }

    /// At most TURN_HELD_MAX messages are held; the rest wait in the socket.
    #[tokio::test(start_paused = true)]
    async fn the_hold_is_bounded_and_the_rest_waits_in_the_socket() {
        use futures::StreamExt;
        let run = async {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            5
        };
        let msgs: Vec<Item> = vec![Ok("m"); TURN_HELD_MAX + 4];
        let mut inbound = futures::stream::iter(msgs).chain(futures::stream::pending());
        let mut held = std::collections::VecDeque::new();
        let end = run_turn_watching_client(run, std::future::pending(), TURN_KEEPALIVE, || async { true }, &mut inbound, is_close, &mut held).await;
        assert_eq!(end, TurnEnd::Done(5));
        assert_eq!(held.len(), TURN_HELD_MAX);
        assert_eq!(inbound.next().await, Some(Ok("m")), "the rest was not read");
    }

    /// Pings are discarded, not held: they cannot fill the hold, so a later
    /// close is still seen.
    #[tokio::test(start_paused = true)]
    async fn pings_mid_turn_are_not_held_and_a_later_close_is_seen() {
        use futures::StreamExt;
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut items: Vec<Item> = vec![Ok("ping"); 100];
        items.push(Ok("close"));
        let mut inbound = futures::stream::iter(items).chain(futures::stream::pending());
        let mut held = std::collections::VecDeque::new();
        let end = run_turn_watching_client(
            hour_long_turn(DropFlag(dropped.clone())),
            std::future::pending(),
            TURN_KEEPALIVE,
            || async { true },
            &mut inbound,
            is_close,
            &mut held,
        )
        .await;
        assert_eq!(end, TurnEnd::ClientGone);
        assert!(held.is_empty(), "pings were held");
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Past the byte cap the socket is not read: the close behind it is seen
    /// when the turn ends.
    #[tokio::test(start_paused = true)]
    async fn the_hold_is_bounded_by_bytes_too() {
        use futures::StreamExt;
        let run = async {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            5
        };
        let items: Vec<Item> = vec![Ok("big"), Ok("after"), Ok("close")];
        let mut inbound = futures::stream::iter(items).chain(futures::stream::pending());
        let mut held = std::collections::VecDeque::new();
        let end = run_turn_watching_client(run, std::future::pending(), TURN_KEEPALIVE, || async { true }, &mut inbound, is_close, &mut held).await;
        assert_eq!(end, TurnEnd::Done(5), "the close behind a full hold was not read");
        assert_eq!(held.into_iter().collect::<Vec<_>>(), vec!["big"]);
        assert_eq!(inbound.next().await, Some(Ok("after")));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_token_ends_the_session_at_once() {
        let (tx, rx) = tokio::sync::broadcast::channel(4);
        let _keep = tx;
        assert_eq!(session_ended(now() - 1, "alice", rx).await, "Token expired");
    }

    #[tokio::test(start_paused = true)]
    async fn a_logout_for_this_subject_ends_it_and_another_subjects_does_not() {
        let (tx, rx) = tokio::sync::broadcast::channel(4);
        let fut = tokio::spawn(session_ended(now() + 3600, "alice", rx));
        tx.send("bob".to_string()).unwrap();
        tokio::task::yield_now().await;
        assert!(!fut.is_finished(), "bob's logout must not close alice's socket");
        tx.send("alice".to_string()).unwrap();
        assert_eq!(fut.await.unwrap(), "Logged out");
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_waits_for_the_turn_in_flight() {
        let gate = std::sync::Arc::new(TurnGate::default());
        let held = gate.begin().expect("a turn starts");
        let g = gate.clone();
        let ending = tokio::spawn(async move { g.finish_then_end(TURN_GRACE).await });
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert!(!ending.is_finished(), "the close must not cut a running turn off");
        assert!(gate.begin().is_none(), "no new turn once the session is ending");
        drop(held);
        ending.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_with_no_turn_ends_at_once_and_a_stuck_turn_is_capped() {
        let idle = TurnGate::default();
        idle.finish_then_end(TURN_GRACE).await;
        assert!(idle.begin().is_none());

        let stuck = TurnGate::default();
        let _held = stuck.begin().unwrap();
        let t0 = tokio::time::Instant::now();
        stuck.finish_then_end(TURN_GRACE).await;
        assert_eq!(t0.elapsed(), TURN_GRACE);
    }

    #[tokio::test]
    async fn a_logout_refuses_new_turns_and_revokes_the_running_one() {
        let gate = std::sync::Arc::new(TurnGate::default());
        let _held = gate.begin().unwrap();
        let g = gate.clone();
        let watcher = tokio::spawn(async move { g.revoked().await });
        tokio::task::yield_now().await;
        assert!(!watcher.is_finished());
        gate.end_now();
        watcher.await.unwrap();
        assert!(gate.begin().is_none());
        // Already revoked: resolves at once.
        gate.revoked().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_never_revokes() {
        let gate = TurnGate::default();
        gate.finish_then_end(TURN_GRACE).await;
        let r = tokio::time::timeout(std::time::Duration::from_secs(1), gate.revoked()).await;
        assert!(r.is_err(), "expiry lets the turn finish; only a logout revokes");
    }

    #[test]
    fn the_close_frame_carries_4401() {
        match session_close_frame("Token expired") {
            Message::Close(Some(f)) => {
                assert_eq!(f.code, 4401);
                assert_eq!(f.reason.as_str(), "Token expired");
            }
            other => panic!("not a close frame: {other:?}"),
        }
    }
}

#[cfg(test)]
mod ws_ticket_tests {
    use super::*;

    const SECRET: &str = "ws-ticket-test-secret-0123456789abcdef";

    fn claims(exp_in: i64) -> auth::Claims {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        serde_json::from_value(json!({"sub": "alice", "exp": now + exp_in, "role": "user", "scopes": ["read"]})).unwrap()
    }

    fn params(ticket: Option<&str>, token: Option<&str>) -> WsParams {
        WsParams { ticket: ticket.map(str::to_string), token: token.map(str::to_string) }
    }

    /// i515c: a console socket opens with a single-use ticket bound to that
    /// socket; the same ticket never opens a second socket or another path.
    #[test]
    fn a_ticket_opens_one_socket_once() {
        let t = mint_ws_ticket(claims(600), "/ws/coordinator");
        assert!(verify_ws_ticket(&params(Some(&t), None), "/ws/collab", SECRET).is_err(), "bound to its socket");
        let t = mint_ws_ticket(claims(600), "/ws/coordinator");
        assert_eq!(verify_ws_ticket(&params(Some(&t), None), "/ws/coordinator", SECRET).unwrap().sub, "alice");
        assert!(verify_ws_ticket(&params(Some(&t), None), "/ws/coordinator", SECRET).is_err(), "single use");
        let stale = mint_ws_ticket(claims(-1), "/ws/coordinator");
        assert!(verify_ws_ticket(&params(Some(&stale), None), "/ws/coordinator", SECRET).unwrap_err().contains("expired"));
    }

    /// rc.3 finding, fixed: the bearer check's 60 s leeway let an expired token
    /// be minted a ticket the socket then refused (4401, no reconnect, no
    /// refresh). The mint now refuses it with the expiry reason (the handler
    /// answers 401), and mints nothing. Function level (verify_token, then
    /// `mint_ws_ticket_checked`, then `verify_ws_ticket`).
    #[test]
    fn a_token_inside_the_leeway_is_refused_at_the_mint_not_at_the_socket() {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        for ago in [1u64, 30, 59] {
            let body = json!({"sub": "alice", "exp": now - ago, "role": "user", "scopes": ["read"],
                              "iss": auth::JWT_ISSUER, "aud": auth::JWT_AUDIENCE});
            let tok = encode(&Header::new(Algorithm::HS256), &body, &EncodingKey::from_secret(SECRET.as_bytes())).unwrap();
            let claims = auth::verify_token(&tok, SECRET).expect("inside the 60 s leeway the bearer still verifies");
            let e = mint_ws_ticket_checked(claims, "/ws/coordinator", now).unwrap_err();
            assert!(e.contains("expired"), "{ago} s ago: {e}");
        }
    }

    /// The mint refuses any token that ends within the ticket's own life, so a
    /// ticket never outlives its token; one second beyond is minted, and that
    /// ticket redeems.
    #[test]
    fn the_mint_refuses_a_token_that_ends_within_the_ticket_life() {
        let now = 1_900_000_000u64;
        let ttl = WS_TICKET_TTL.as_secs() as i64;
        let at = |exp_in: i64| auth::Claims { exp: (now as i64 + exp_in) as usize, ..claims(0) };
        assert!(mint_ws_ticket_checked(at(-1), "/ws/coordinator", now).is_err(), "already expired");
        assert!(mint_ws_ticket_checked(at(0), "/ws/coordinator", now).is_err(), "expires now");
        assert!(mint_ws_ticket_checked(at(ttl), "/ws/coordinator", now).is_err(), "ends exactly at the ticket's end");
        assert!(mint_ws_ticket_checked(at(ttl + 1), "/ws/coordinator", now).is_ok(), "outlives the ticket by 1 s");
    }

    /// Redeem stays strict, never loosened to the leeway: a ticket whose token
    /// has expired (minted past the check, as only a bug could) is refused.
    #[test]
    fn redeem_refuses_an_expired_token_strictly() {
        let t = mint_ws_ticket(claims(-1), "/ws/coordinator");
        let e = verify_ws_ticket(&params(Some(&t), None), "/ws/coordinator", SECRET).unwrap_err();
        assert!(e.contains("has expired"), "{e}");
    }

    /// The route answers the refusal as a 401, from the checked mint, never
    /// from the bare `mint_ws_ticket`.
    #[test]
    fn the_ticket_route_answers_an_expiring_token_with_401() {
        let own = crate::test_src::own_code(include_str!("websocket.rs"));
        let handler = crate::test_src::fn_body(&own, "pub async fn ws_ticket(");
        assert!(handler.contains("mint_ws_ticket_checked(claims"), "the route must mint through the check");
        assert!(!handler.contains(" mint_ws_ticket("), "the route must not call the unchecked mint");
        assert!(handler.contains("Err(why) => return refuse(StatusCode::UNAUTHORIZED, why)"));
    }

    /// The status the ticket route answers `sub` holding `scope` for `socket`.
    /// No bearer is sent, so a caller past the scope check gets its 401.
    async fn ticket_status(sub: &str, scope: &str, socket: &str) -> axum::http::StatusCode {
        let ctx = auth::RequesterCtx {
            sub: sub.into(),
            scopes: vec![scope.into()],
            role: auth::Role::User,
            harness: None,
            act: None,
        };
        let body = axum::Json(WsTicketBody { socket: socket.into() });
        ws_ticket(axum::http::HeaderMap::new(), Some(axum::Extension(ctx)), body).await.status()
    }

    #[tokio::test]
    async fn a_chat_socket_ticket_needs_chat_from_an_addon_token() {
        use axum::http::StatusCode;
        let addon = "addon:svc:rhaddon";
        assert_eq!(ticket_status(addon, "embeddings", "/ws/coordinator").await, StatusCode::FORBIDDEN);
        assert_eq!(ticket_status(addon, "chat", "/ws/coordinator").await, StatusCode::UNAUTHORIZED);
        assert_eq!(ticket_status(addon, "embeddings", "/ws/collab").await, StatusCode::UNAUTHORIZED);
        assert_eq!(ticket_status("alice", "read", "/ws/coordinator").await, StatusCode::UNAUTHORIZED);
    }

    /// i515c: a JWT in a console socket URL is refused, with the way to do it
    /// instead; there is no fallback to `?token=`.
    #[test]
    fn a_console_socket_refuses_a_token_in_its_url() {
        for socket in TICKET_SOCKETS {
            let e = verify_ws_ticket(&params(None, Some("a.jwt.here")), socket, SECRET).unwrap_err();
            assert!(e.contains("no longer takes ?token=") && e.contains(WS_TICKET_PATH), "{socket}: {e}");
        }
        assert_eq!(verify_ws_ticket(&params(None, None), "/ws/coordinator", SECRET).unwrap_err(), "No ticket provided");
    }

    /// The console's socket handlers authenticate through the ticket, never
    /// through `verify_ws_auth` (the peer socket's JWT-in-URL path).
    #[test]
    fn the_console_handlers_redeem_tickets() {
        for (src, socket) in [(include_str!("ws_coordinator.rs"), "/ws/coordinator"), (include_str!("ws_collab.rs"), "/ws/collab")] {
            let own = crate::test_src::own_code(src);
            let handler = crate::test_src::fn_body(&own, "pub async fn ws_handler(");
            assert!(handler.contains(&format!("verify_ws_ticket(&params, \"{socket}\"")), "{socket}");
            assert!(!handler.contains("verify_ws_auth("), "{socket} must not take a JWT from its URL");
        }
    }
}

#[cfg(test)]
mod shown_conversation_tests {
    use super::*;

    /// A turn's frames name the conversation by the id the client presented.
    #[tokio::test]
    async fn a_turns_frames_carry_the_id_the_client_presented() {
        let (w, mut rx) = WsWriter::detached();
        let turn = crate::conversation_owner::TurnConversation { shown: "cli-1".into(), stored: "stored-1".into(), account: None };
        let t = w.showing(&turn);
        t.send_event("metadata", json!({"conversation_id": "stored-1", "model": "m"})).await;
        t.clone().send_event("content", json!("hi")).await;
        t.send_event("tool_call", json!({"name": "noo_coding_task", "arguments": {"conversation_id": "stored-1", "channel": "dashboard"}})).await;
        t.send_event("tool_result", json!({"output": "{\"conversation_id\": \"stored-1\"}"})).await;
        w.send_event("metadata", json!({"conversation_id": "other"})).await;
        let mut got = Vec::new();
        while let Ok(Message::Text(x)) = rx.try_recv() {
            got.push(serde_json::from_str::<Value>(&x).unwrap());
        }
        assert_eq!(got[0], json!({"type": "metadata", "conversation_id": "cli-1", "model": "m"}));
        assert_eq!(got[1], json!({"type": "content", "text": "hi"}));
        assert_eq!(got[2]["arguments"], json!({"conversation_id": "cli-1", "channel": "dashboard"}));
        assert_eq!(got[3]["output"], "{\"conversation_id\": \"cli-1\"}");
        assert_eq!(got[4]["conversation_id"], "other");
    }
}
