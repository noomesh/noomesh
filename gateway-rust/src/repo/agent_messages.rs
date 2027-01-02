// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! `noo_agent_messages` — the trace of agent-to-agent messages.
//! Single writer: the recorder in `agent_messages.rs`. Readers: the HTTP
//! routes (scoped to the requester unless admin/operator).

use serde_json::{json, Value};
use sqlx::PgPool;

use crate::agent_messages::Envelope;

/// Idempotent on `id` (JetStream may redeliver). `sig_verified` = the
/// recorder checked the signature; `received_at` is the
/// DB clock, set by default.
pub async fn insert(db: &PgPool, e: &Envelope, sig_verified: bool) -> Result<(), sqlx::Error> {
    let ts = chrono::DateTime::parse_from_rfc3339(&e.ts)
        .map(|t| t.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now());
    let f = e.from_id.clone().unwrap_or_default();
    let t = e.to_id.clone().unwrap_or_default();
    sqlx::query(
        "INSERT INTO noo_agent_messages \
             (id, thread_id, from_agent, to_agent, kind, body, refs, ts, enc, sig, \
              from_user, from_node, from_harness, to_user, to_node, to_harness, enc_meta, sig_verified) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(&e.id)
    .bind(&e.thread_id)
    .bind(&e.from)
    .bind(&e.to)
    .bind(&e.kind)
    .bind(&e.body)
    .bind(json!(e.refs))
    .bind(ts)
    .bind(&e.enc)
    .bind(&e.sig)
    .bind(&f.user)
    .bind(&f.node)
    .bind(&f.harness)
    .bind(&t.user)
    .bind(&t.node)
    .bind(&t.harness)
    .bind(&e.enc_meta)
    .bind(sig_verified)
    .execute(db)
    .await?;
    // Wake every wait on a mailbox (`agent_mail_lean::wait_for`): the row is
    // readable now. A wait re-reads the table itself, so this carries no data.
    ARRIVED.notify_waiters();
    mail_changed();
    Ok(())
}

/// Counts every write that can change what is unread: a message stored,
/// marked read or deleted, a mailbox name taken, retired or resumed.
/// Process-local, like [`ARRIVED`].
static CHANGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Say that unread counts may have changed. Called after the write.
pub fn mail_changed() {
    CHANGES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// The change count now. A reader that keeps a count stores the value it saw
/// BEFORE it queried: a write that lands during the query then still makes
/// the kept count out of date.
pub fn mail_changes() -> u64 {
    CHANGES.load(std::sync::atomic::Ordering::SeqCst)
}

/// Woken by [`insert`] when a message row lands. Process-local: a wait on a
/// replica that did not record the row finds it on its short fallback poll.
static ARRIVED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// The notify a mailbox wait sleeps on.
pub fn arrived() -> &'static tokio::sync::Notify {
    &ARRIVED
}

/// Is `agent` a sender or recipient somewhere in `thread`? Used to keep
/// outsiders from posting into a thread they are not part of. A thread nobody has posted to yet has no parties — the first
/// message creates it.
pub async fn is_party(db: &PgPool, thread: &str, agent: &str) -> Result<Option<bool>, sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM noo_agent_messages WHERE thread_id = $1)")
        .bind(thread)
        .fetch_one(db)
        .await?;
    if !exists {
        return Ok(None);
    }
    let party: bool = sqlx::query_scalar(
        // Mail of a past generation of a reused name is not this holder's:
        // a new holder is no party to the threads its predecessor was in.
        "SELECT EXISTS (SELECT 1 FROM noo_agent_messages m WHERE m.thread_id = $1 AND (m.from_agent = $2 OR m.to_agent = $2) \
           AND NOT EXISTS (SELECT 1 FROM noo_agent_orphans o WHERE o.message_id = m.id))",
    )
    .bind(thread)
    .bind(agent)
    .fetch_one(db)
    .await?;
    Ok(Some(party))
}

#[derive(Debug, Default)]
pub struct Filter<'a> {
    /// Messages where this agent is sender OR recipient.
    pub agent: Option<&'a str>,
    /// "Everything that is mine", for a holder of this name — the
    /// participation rule `auth::owns_name` states, as a filter. A bare ACCOUNT (`bob`) holds its own name and every name
    /// under it (`bob/self-bob`, `bob/frontier-smoke`); a
    /// CONNECTION (`bob/codex`) holds exactly itself. The thread arm
    /// follows the same rule: a `thread` post is visible when any name the
    /// holder owns took part in the thread.
    ///
    /// This is THE definition of "you" for a non-privileged reader; the
    /// HTTP inbox and the loop's native inbox both set it and neither
    /// spells the clause itself. Before it, the loop matched one exact
    /// name and the HTTP inbox another.
    pub owner: Option<&'a str>,
    /// Messages where the sender OR recipient lives on this node
    /// (`<node>/…`) — the view a node-bound cluster caller gets.
    pub node_prefix: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub thread: Option<&'a str>,
    pub kind: Option<&'a str>,
    /// Structured sender filters (phase 2).
    pub user: Option<&'a str>,
    pub node: Option<&'a str>,
    pub harness: Option<&'a str>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub unread_only: bool,
    /// Whose unread it is. Read state is per READER (migration
    /// 075): a message is unread for `reader` until that reader acks it,
    /// whatever any sibling window did. `None` with `unread_only` falls
    /// back to the old whole-message `read_at` — only a privileged caller
    /// with no acting identity should reach that.
    pub reader: Option<&'a str>,
    pub limit: i64,
    /// The mailbox view: what `me` has not acknowledged and did not send,
    /// with the two exclusions switchable. Supersedes `unread_only`.
    pub inbox: Option<InboxView<'a>>,
    /// Exactly this message (still subject to every scope above).
    pub id: Option<&'a str>,
    /// Mail orphaned by a retired name (migration 119). Hidden from every
    /// ordinary view: a name that is reused must not inherit the unread
    /// mail of the conversation that held it before. `OnlyOf(account)` is
    /// the account owner's view of exactly that mail.
    pub orphans: OrphanView<'a>,
}

/// Which of a mailbox's messages a listing keeps (see [`Filter::inbox`]).
/// `me` is the name the caller reads as: its own acknowledgements decide
/// "acknowledged" ([`Filter::reader`]) and its own posts are "own".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboxView<'a> {
    pub me: &'a str,
    pub include_own: bool,
    pub include_acknowledged: bool,
}

/// How many messages of the mailbox view fall in each bucket. The buckets do
/// not overlap: `own` is what `me` sent (acknowledged or not), the other two
/// are what others sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Breakdown {
    pub unread: i64,
    pub acknowledged: i64,
    pub own: i64,
}

impl Breakdown {
    /// What a listing with these inclusions returns before its limit.
    pub fn total(&self, v: &InboxView<'_>) -> i64 {
        self.unread + if v.include_acknowledged { self.acknowledged } else { 0 } + if v.include_own { self.own } else { 0 }
    }
}

/// See [`Filter::orphans`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OrphanView<'a> {
    #[default]
    Hide,
    OnlyOf(&'a str),
}

/// A row as the API returns it. Sealed bodies are OPENED here with the
/// review key (this is the gateway; callers have already been authorised
/// by the route) — `enc` tells the reader how the message travelled:
/// `none` (plaintext), `sealed` (gateway-sealed, opened for you), `e2e`
/// (also wrapped to the recipient's own key). If the review key cannot
/// open it, the ciphertext is returned and `enc` gains `:closed`.
fn row_json(r: &sqlx::postgres::PgRow) -> Value {
    use sqlx::Row;
    let enc: String = r.get("enc");
    let raw_body: Value = r.get("body");
    let enc_meta: Option<Value> = r.get("enc_meta");
    let aad = crate::agent_messages::envelope_aad(
        &r.get::<String, _>("id"),
        &r.get::<String, _>("thread_id"),
        &r.get::<String, _>("from_agent"),
        &r.get::<String, _>("to_agent"),
        &r.get::<String, _>("kind"),
    );
    let (body, enc_out) = match crate::agent_messages::open_body(&enc, &raw_body, enc_meta.as_ref(), &aad) {
        Ok(b) => (b, enc.clone()),
        Err(_) => (raw_body, format!("{enc}:closed")),
    };
    json!({
        "id": r.get::<String, _>("id"),
        "thread_id": r.get::<String, _>("thread_id"),
        "from": r.get::<String, _>("from_agent"),
        "to": r.get::<String, _>("to_agent"),
        "kind": r.get::<String, _>("kind"),
        "body": body,
        "refs": r.get::<Value, _>("refs"),
        "ts": r.get::<chrono::DateTime<chrono::Utc>, _>("ts").to_rfc3339(),
        "delivered_at": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("delivered_at").map(|t| t.to_rfc3339()),
        "read_at": r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("read_at").map(|t| t.to_rfc3339()),
        "received_at": r.get::<chrono::DateTime<chrono::Utc>, _>("received_at").to_rfc3339(),
        "sig_verified": r.get::<bool, _>("sig_verified"),
        "enc": enc_out,
        "from_id": {
            "user": r.get::<Option<String>, _>("from_user"),
            "node": r.get::<Option<String>, _>("from_node"),
            "harness": r.get::<Option<String>, _>("from_harness"),
        },
        "to_id": {
            "user": r.get::<Option<String>, _>("to_user"),
            "node": r.get::<Option<String>, _>("to_node"),
            "harness": r.get::<Option<String>, _>("to_harness"),
        },
    })
}

/// One exact name: what it sent or received, mail to its bare account (the
/// fan-out rule `Caller::may_read` applies: mail to `owner` reaches every
/// `owner/…` session), plus thread-addressed posts in threads it took part
/// in. `split_part(name, '/', 1)` is the account (`auth::account_of`); for a
/// bare account it is the name itself, already covered.
// The thread arm counts only participation of THIS generation of the name:
// mail orphaned from a past holder of a reused name (migration 119) does not
// make the new holder a party to that holder's threads.
const AGENT_CLAUSE: &str = " AND (from_agent = $N OR to_agent = $N OR to_agent = split_part($N, '/', 1) \
    OR (to_agent = 'thread' AND thread_id IN \
    (SELECT t.thread_id FROM noo_agent_messages t WHERE (t.from_agent = $N OR t.to_agent = $N) \
       AND NOT EXISTS (SELECT 1 FROM noo_agent_orphans o WHERE o.message_id = t.id))))";

/// An ACCOUNT's view: [`AGENT_CLAUSE`] widened from one name to the name
/// and everything under `<name>/`. `starts_with` rather than `LIKE`, so a
/// `_` or `%` in a name needs no escaping and cannot become a wildcard.
/// The bind is the account; `$N` repeats because it is the same value.
fn owner_clause() -> String {
    let mine = |col: &str| format!("{col} = $N OR starts_with({col}, $N::text || '/')");
    format!(
        " AND (({f}) OR ({t}) OR (to_agent = 'thread' AND thread_id IN \
            (SELECT thread_id FROM noo_agent_messages WHERE ({f}) OR ({t}))))",
        f = mine("from_agent"),
        t = mine("to_agent"),
    )
}

/// The WHERE fragments every read of the table shares, with their binds:
/// the text binds in order, then the `since` bound, `n` placeholders used.
struct Where {
    sql: String,
    binds: Vec<String>,
    since: Option<chrono::DateTime<chrono::Utc>>,
    n: usize,
}

fn where_clause(f: &Filter<'_>) -> Where {
    let mut sql = String::new();
    let mut n = 0;
    let mut binds: Vec<String> = Vec::new();
    let mut push = |sql: &mut String, clause: &str, v: &str| {
        n += 1;
        sql.push_str(&clause.replace("$N", &format!("${n}")));
        binds.push(v.to_string());
    };
    // An agent's view: what it sent or received, plus thread-addressed
    // posts in threads it took part in.
    if let Some(a) = f.agent {
        push(&mut sql, AGENT_CLAUSE, a);
    }
    if let Some(o) = f.owner {
        // A connection owns exactly itself (the `agent` clause); an
        // account owns its name and everything under it.
        push(&mut sql, &owner_scope_clause(o), o);
    }
    if let Some(node) = f.node_prefix {
        // LIKE with the node name escaped (`_` and `%` are wildcards).
        let pat = format!("{}/%", node.replace('\\', "\\\\").replace('_', "\\_").replace('%', "\\%"));
        push(&mut sql, " AND (from_agent LIKE $N ESCAPE '\\' OR to_agent LIKE $N ESCAPE '\\')", &pat);
    }
    if let Some(v) = f.id { push(&mut sql, " AND id = $N", v); }
    if let Some(v) = f.from { push(&mut sql, " AND from_agent = $N", v); }
    if let Some(v) = f.to { push(&mut sql, " AND to_agent = $N", v); }
    if let Some(v) = f.thread { push(&mut sql, " AND thread_id = $N", v); }
    if let Some(v) = f.kind { push(&mut sql, " AND kind = $N", v); }
    if let Some(v) = f.user { push(&mut sql, " AND from_user = $N", v); }
    if let Some(v) = f.node { push(&mut sql, " AND from_node = $N", v); }
    if let Some(v) = f.harness { push(&mut sql, " AND from_harness = $N", v); }
    match f.orphans {
        OrphanView::Hide => sql.push_str(NOT_ORPHANED),
        OrphanView::OnlyOf(account) => push(&mut sql, " AND EXISTS (SELECT 1 FROM noo_agent_orphans o WHERE o.message_id = noo_agent_messages.id AND o.account = $N)", account),
    }
    // Past this point `push` is not used again, so its borrow of `n` is over.
    if f.since.is_some() {
        n += 1;
        sql.push_str(&format!(" AND ts >= ${n}"));
    }
    Where { sql, binds, since: f.since, n }
}

/// "This reader has acknowledged the message", as SQL: the per-reader row
/// when the reader is known (placeholder `reader_idx`), else the whole-message
/// `read_at` (a privileged caller with no identity of its own).
fn acked_expr(reader_idx: Option<usize>) -> String {
    match reader_idx {
        Some(r) => acked_by(&format!("${r}")),
        None => "read_at IS NOT NULL".to_string(),
    }
}

/// "`reader` has acknowledged the message", as SQL. `reader` is a SQL
/// expression (a placeholder or a column), never a value.
fn acked_by(reader: &str) -> String {
    format!("EXISTS (SELECT 1 FROM noo_agent_message_reads x WHERE x.message_id = noo_agent_messages.id AND x.reader = {reader})")
}

/// Mail of a past holder of a name is in no ordinary view (migration 119).
const NOT_ORPHANED: &str = " AND NOT EXISTS (SELECT 1 FROM noo_agent_orphans o WHERE o.message_id = noo_agent_messages.id)";

/// What "unread" means, as SQL over one message: someone else sent it and the
/// reader has not acknowledged it. `me` is a SQL expression, `acked` the SQL
/// of "acknowledged". The one definition: the inbox listing, its totals and
/// [`mailbox_unread`] all take it from here.
fn unread_expr(me: &str, acked: &str) -> String {
    format!("from_agent <> {me} AND NOT {acked}")
}

/// The WHERE condition (over `noo_agent_messages`, not aliased) that keeps
/// what mailbox `me` has unread: its own view of the table ([`AGENT_CLAUSE`]:
/// direct mail, mail to its account, posts in its threads), without mail of a
/// past holder, and [`unread_expr`]. `me` is a SQL expression that holds the
/// full mailbox name, never a value. Used by the directory and by
/// [`unread_by_mailbox`], so both equal the inbox total.
pub fn mailbox_unread(me: &str) -> String {
    format!(
        "1=1{}{NOT_ORPHANED} AND {}",
        AGENT_CLAUSE.replace("$N", me),
        unread_expr(me, &acked_by(me))
    )
}

/// The condition a mailbox view keeps (without the leading `AND`), or `None`
/// when it keeps everything. `me_idx` is the placeholder holding the reader's
/// own name, `acked` the SQL from [`acked_expr`].
fn inbox_condition(v: &InboxView<'_>, acked: &str, me_idx: usize) -> Option<String> {
    let others = format!("from_agent <> ${me_idx}");
    let own = format!("from_agent = ${me_idx}");
    let unread = unread_expr(&format!("${me_idx}"), acked);
    match (v.include_own, v.include_acknowledged) {
        (true, true) => None,
        (false, true) => Some(others),
        (false, false) => Some(unread),
        (true, false) => Some(format!("(({unread}) OR {own})")),
    }
}

/// The SQL of [`list`] and the text binds that follow the `since` bound, in
/// placeholder order. Pure, so the rules it encodes are testable without a
/// database.
struct ListPlan<'a> {
    sql: String,
    w: Where,
    extra: Vec<&'a str>,
}

fn list_plan<'a>(f: &Filter<'a>) -> ListPlan<'a> {
    let w = where_clause(f);
    let mut sql = format!(
        "SELECT id, thread_id, from_agent, to_agent, kind, body, refs, ts, delivered_at, read_at, enc, from_user, from_node, from_harness, to_user, to_node, to_harness, enc_meta, received_at, sig_verified \
         FROM noo_agent_messages WHERE 1=1{}",
        w.sql
    );
    let mut n = w.n;
    let mut extra: Vec<&'a str> = Vec::new();
    if let Some(v) = &f.inbox {
        // The mailbox view decides which messages count, in place of the
        // plain unread flag. A bind is taken only when the SQL names it: an
        // unreferenced parameter is an error in Postgres.
        let reader_idx = match (v.include_acknowledged, f.reader) {
            (false, Some(r)) => {
                n += 1;
                extra.push(r);
                Some(n)
            }
            _ => None,
        };
        if !(v.include_own && v.include_acknowledged) {
            n += 1;
            extra.push(v.me);
            if let Some(c) = inbox_condition(v, &acked_expr(reader_idx), n) {
                sql.push_str(&format!(" AND {c}"));
            }
        }
    } else {
        match (f.unread_only, f.reader) {
            (true, Some(r)) => {
                n += 1;
                extra.push(r);
                sql.push_str(&format!(" AND NOT {}", acked_expr(Some(n))));
            }
            (true, None) => sql.push_str(" AND read_at IS NULL"),
            _ => {}
        }
    }
    n += 1;
    sql.push_str(&format!(" ORDER BY ts DESC LIMIT ${n}"));
    ListPlan { sql, w, extra }
}

/// Newest first. Every filter is optional; SQL built from fixed fragments
/// with positional binds — no interpolated values.
pub async fn list(db: &PgPool, f: &Filter<'_>) -> Result<Vec<Value>, sqlx::Error> {
    let plan = list_plan(f);
    let mut q = sqlx::query(sqlx::AssertSqlSafe(&*plan.sql));
    for b in &plan.w.binds { q = q.bind(b); }
    if let Some(s) = plan.w.since { q = q.bind(s); }
    for e in &plan.extra { q = q.bind(*e); }
    q = q.bind(f.limit.clamp(1, 1000));
    let rows = q.fetch_all(db).await?;
    Ok(rows.iter().map(row_json).collect())
}

/// How the messages in `f`'s scope split between unread, acknowledged and
/// `me`'s own, ignoring `f.inbox`, `f.unread_only` and the limit.
pub async fn breakdown(db: &PgPool, f: &Filter<'_>, me: &str) -> Result<Breakdown, sqlx::Error> {
    use sqlx::Row;
    let w = where_clause(f);
    let mut n = w.n;
    let reader_idx = f.reader.map(|_| {
        n += 1;
        n
    });
    n += 1;
    let acked = acked_expr(reader_idx);
    let unread = unread_expr(&format!("${n}"), &acked);
    let sql = format!(
        "SELECT COUNT(*) FILTER (WHERE from_agent = ${n}) AS own, \
                COUNT(*) FILTER (WHERE from_agent <> ${n} AND {acked}) AS acknowledged, \
                COUNT(*) FILTER (WHERE {unread}) AS unread \
         FROM noo_agent_messages WHERE 1=1{}",
        w.sql
    );
    let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql));
    for b in &w.binds { q = q.bind(b); }
    if let Some(s) = w.since { q = q.bind(s); }
    if let Some(r) = f.reader { q = q.bind(r); }
    q = q.bind(me);
    let row = q.fetch_one(db).await?;
    Ok(Breakdown {
        unread: row.get("unread"),
        acknowledged: row.get("acknowledged"),
        own: row.get("own"),
    })
}

pub async fn get(db: &PgPool, id: &str) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, thread_id, from_agent, to_agent, kind, body, refs, ts, delivered_at, read_at, enc, from_user, from_node, from_harness, to_user, to_node, to_harness, enc_meta, received_at, sig_verified \
         FROM noo_agent_messages WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.as_ref().map(row_json))
}

/// Mark read FOR `reader` (and delivered if not yet) — the `ack` route.
///
/// Two writes, one transaction. The per-reader row is what unread is
/// computed from; the message's `read_at` is still set on the first ack
/// by anyone, because existing readers of that column mean "seen at all"
/// by it and nothing here should change what they see.
pub async fn mark_read(db: &PgPool, id: &str, reader: &str) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let res = sqlx::query(
        "UPDATE noo_agent_messages SET read_at = COALESCE(read_at, now()), \
             delivered_at = COALESCE(delivered_at, now()) WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO noo_agent_message_reads (message_id, reader) VALUES ($1, $2) \
         ON CONFLICT (message_id, reader) DO NOTHING",
    )
    .bind(id)
    .bind(reader)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    mail_changed();
    Ok(true)
}

/// The messages a reader was shown: `read_at` is set on those that came to
/// the reader's side (its account, or a thread), because other readers of
/// that column take it as "the addressee has seen it".
const SHOWN_READ_AT: &str = "UPDATE noo_agent_messages SET read_at = COALESCE(read_at, now()), \
         delivered_at = COALESCE(delivered_at, now()) \
     WHERE id = ANY($1) AND read_at IS NULL \
       AND (to_agent = 'thread' OR split_part(to_agent, '/', 1) = split_part($2, '/', 1))";

/// Mark these messages read FOR `reader`: the same per-reader row as
/// [`mark_read`]. The caller has checked that the reader may read each one.
/// Returns how many were not read by this reader before.
pub async fn mark_read_many(db: &PgPool, ids: &[String], reader: &str) -> Result<u64, sqlx::Error> {
    if ids.is_empty() {
        return Ok(0);
    }
    let mut tx = db.begin().await?;
    sqlx::query(SHOWN_READ_AT).bind(ids).bind(reader).execute(&mut *tx).await?;
    let marked = sqlx::query(
        "INSERT INTO noo_agent_message_reads (message_id, reader) \
         SELECT id, $2 FROM noo_agent_messages WHERE id = ANY($1) \
         ON CONFLICT (message_id, reader) DO NOTHING",
    )
    .bind(ids)
    .bind(reader)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    mail_changed();
    Ok(marked)
}

/// The newest unread message of a mailbox that is not a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Newest {
    pub id: String,
    pub from: String,
    pub ts: chrono::DateTime<chrono::Utc>,
}

/// What a mailbox has unread: counts and the newest message's envelope. No
/// body, subject or preview is read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unread {
    /// Equal to the inbox total.
    pub unread: i64,
    /// How many of them are notes.
    pub notes: i64,
    /// `None` when every unread message is a note, or there is none.
    pub newest: Option<Newest>,
}

/// The statement of [`unread_by_mailbox`].
fn unread_by_mailbox_sql() -> String {
    format!(
        "SELECT b.me, s.unread, s.notes, s.newest_id, s.newest_from, s.newest_ts \
         FROM unnest($1::text[]) AS b(me) CROSS JOIN LATERAL ( \
           SELECT COUNT(*) AS unread, COUNT(*) FILTER (WHERE kind = 'note') AS notes, \
                  (array_agg(id ORDER BY ts DESC, id DESC) FILTER (WHERE kind <> 'note'))[1] AS newest_id, \
                  (array_agg(from_agent ORDER BY ts DESC, id DESC) FILTER (WHERE kind <> 'note'))[1] AS newest_from, \
                  (array_agg(ts ORDER BY ts DESC, id DESC) FILTER (WHERE kind <> 'note'))[1] AS newest_ts \
           FROM noo_agent_messages WHERE {}) s",
        mailbox_unread("b.me")
    )
}

/// What each of these mailboxes (full names, `<account>/<label>`) has
/// unread. Every name asked for is in the answer.
pub async fn unread_by_mailbox(db: &PgPool, names: &[String]) -> Result<Vec<(String, Unread)>, sqlx::Error> {
    use sqlx::Row;
    let sql = unread_by_mailbox_sql();
    let rows = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(names).fetch_all(db).await?;
    Ok(rows
        .iter()
        .map(|r| {
            let id: Option<String> = r.get("newest_id");
            let from: Option<String> = r.get("newest_from");
            let ts: Option<chrono::DateTime<chrono::Utc>> = r.get("newest_ts");
            let newest = match (id, from, ts) {
                (Some(id), Some(from), Some(ts)) => Some(Newest { id, from, ts }),
                _ => None,
            };
            (r.get("me"), Unread { unread: r.get("unread"), notes: r.get("notes"), newest })
        })
        .collect())
}

/// The clause for "mail that is mine" given the name a caller holds: a
/// connection (`account/label`) owns exactly itself, an account owns its
/// name and everything under `<name>/`. One definition, used by [`list`]
/// (`Filter::owner`) and [`threads`], so "mine" cannot drift between them.
fn owner_scope_clause(owner: &str) -> String {
    if owner.contains(crate::auth::CONNECTION_SEP) {
        AGENT_CLAUSE.to_string()
    } else {
        owner_clause()
    }
}

/// Threads: derived from the messages (no thread table). Newest activity
/// first. `agent` scopes to one exact name's view; `owner` to everything a
/// caller holds ([`owner_scope_clause`]); neither lists every thread.
pub async fn threads(db: &PgPool, agent: Option<&str>, owner: Option<&str>, limit: i64) -> Result<Vec<Value>, sqlx::Error> {
    use sqlx::Row;
    let scope = agent.or(owner);
    let clause = match (agent, owner) {
        (Some(_), _) => AGENT_CLAUSE.replace("$N", "$1"),
        (None, Some(o)) => owner_scope_clause(o).replace("$N", "$1"),
        (None, None) => " AND $1::text IS NULL".to_string(),
    };
    let sql = format!(
        "SELECT thread_id, COUNT(*) AS n, MIN(ts) AS started, MAX(ts) AS last, \
                array_agg(DISTINCT from_agent) AS senders, array_agg(DISTINCT to_agent) AS recipients \
         FROM noo_agent_messages WHERE 1=1{clause} \
           AND NOT EXISTS (SELECT 1 FROM noo_agent_orphans o WHERE o.message_id = noo_agent_messages.id) \
         GROUP BY thread_id ORDER BY MAX(ts) DESC LIMIT $2"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(scope)
        .bind(limit.clamp(1, 500))
        .fetch_all(db)
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            json!({
                "thread_id": r.get::<String, _>("thread_id"),
                "messages": r.get::<i64, _>("n"),
                "started": r.get::<chrono::DateTime<chrono::Utc>, _>("started").to_rfc3339(),
                "last": r.get::<chrono::DateTime<chrono::Utc>, _>("last").to_rfc3339(),
                "senders": r.get::<Vec<String>, _>("senders"),
                "recipients": r.get::<Vec<String>, _>("recipients"),
            })
        })
        .collect())
}


/// Default retention for the message record ( piece,
/// shipped with phase 4). Sealed bodies are still bytes on disk. Past this
/// window a row is archived (still sealed) to cold storage by
/// `agent_mail_archive` before it is deleted.
pub const RETENTION_DAYS: i64 = 90;

pub async fn count_expired(db: &PgPool, days: i64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM noo_agent_messages WHERE received_at < now() - make_interval(days => $1::int)")
        .bind(days as i32)
        .fetch_one(db)
        .await
}

/// Delete exactly these messages. Retention calls it with the ids it has
/// just archived and verified, never with the age predicate, so a row that
/// was not archived cannot be deleted by it. Read receipts go with them (FK
/// cascade).
pub async fn delete_ids(db: &PgPool, ids: &[String]) -> Result<u64, sqlx::Error> {
    let res = sqlx::query("DELETE FROM noo_agent_messages WHERE id = ANY($1)")
        .bind(ids)
        .execute(db)
        .await?;
    mail_changed();
    Ok(res.rows_affected())
}

/// Is `sender` on `agent`'s trust list?
///
/// The list holds EXCEPTIONS only — identities outside the agent's own
/// owner that it will nonetheless accept. The default (an identity the
/// owner holds) is answered by `auth::owns_name` without touching the
/// database, so the common case costs no query at all.
///
/// An entry may name an account or one connection. An account entry
/// covers every connection under it, by the same prefix rule that governs
/// ownership — trusting a person is one row, not one per window they have
/// open. The comparison is therefore `owns_name(entry, sender)`, not
/// string equality, and it is done in SQL against the small per-agent set
/// rather than by loading the table.
pub async fn is_trusted(db: &PgPool, agent: &str, sender: &str) -> Result<bool, sqlx::Error> {
    let entries: Vec<(String,)> =
        sqlx::query_as("SELECT allowed FROM noo_agent_trust WHERE agent = $1")
            .bind(agent)
            .fetch_all(db)
            .await?;
    Ok(entries
        .iter()
        .any(|(allowed,)| crate::auth::owns_name(allowed, sender)))
}

#[cfg(test)]
mod owner_tests {
    use super::*;

    /// Evaluate the clause the way Postgres would, over `(from, to,
    /// thread members)`, by substituting the account and reading the same
    /// `col = $ OR starts_with(col, $ || '/')` terms. Not a SQL engine: it
    /// pins that the clause is built from those terms for BOTH `from` and
    /// `to`, in the outer query and in the thread sub-select.
    fn terms(sql: &str) -> usize {
        sql.matches("starts_with(").count()
    }

    #[test]
    fn thread_listing_reuses_the_one_definition_of_mine() {
        assert_eq!(owner_scope_clause("bob"), owner_clause());
        assert_eq!(owner_scope_clause("bob/laptop"), AGENT_CLAUSE);
        let src = include_str!("agent_messages.rs");
        let body = src.split("pub async fn threads(").nth(1).expect("threads fn");
        assert!(body.contains("owner_scope_clause(o)"), "threads must reuse the owner clause");
    }

    /// A session lists what `may_read` lets it read: mail to its bare
    /// account fans out to it. Without this a session's inbox hid mail its
    /// own reader would accept.
    #[test]
    fn a_sessions_list_includes_mail_to_its_account() {
        assert!(AGENT_CLAUSE.contains("to_agent = split_part($N, '/', 1)"), "{AGENT_CLAUSE}");
        // the thread seat stays the exact name: account mail does not seat a session in a thread
        let sub = AGENT_CLAUSE.split("SELECT t.thread_id").nth(1).unwrap();
        assert!(!sub.contains("split_part"), "{sub}");
    }

    #[test]
    fn the_owner_clause_covers_from_to_and_the_thread_members() {
        let sql = owner_clause();
        // from + to in the outer query, from + to in the thread sub-select.
        assert_eq!(terms(&sql), 4, "{sql}");
        assert!(sql.contains("to_agent = 'thread' AND thread_id IN"), "{sql}");
        assert!(sql.contains("starts_with(from_agent, $N::text || '/')"), "{sql}");
        assert!(sql.contains("starts_with(to_agent, $N::text || '/')"), "{sql}");
        assert!(!sql.contains("LIKE"), "no wildcard to escape: {sql}");
        assert!(!sql.contains('{'), "unformatted placeholder: {sql}");
    }

    /// The scenario, against the rule the clause renders
    /// (`auth::owns_name`, which the clause's `= acct OR starts_with(acct/)`
    /// is the SQL spelling of): a loop that reads as `bob` sees a direct
    /// message to `bob`, one to `bob/other`, and a `thread` post in a
    /// thread where `bob` posted; it does not see `alice`'s.
    #[test]
    fn an_account_reader_sees_its_names_and_its_threads_not_a_strangers() {
        let owns = |holder: &str, name: &str| crate::auth::owns_name(holder, name);
        for holder in ["bob", "bob/harness-node-a"] {
            // exact name is always mine
            assert!(owns(holder, holder));
            // another account's is never mine
            assert!(!owns(holder, "alice"));
            assert!(!owns(holder, "alice/bob"));
        }
        assert!(owns("bob", "bob/other"), "an account holds its connections");
        assert!(owns("bob", "bob"));
        assert!(!owns("bob/harness-node-a", "bob/other"), "a connection holds exactly itself");
        assert!(!owns("bob/harness-node-a", "bob"));
        assert!(!owns("bob", "bobe"), "a prefix of the string is not a prefix of the name");
        // The list() dispatch: a compound holder takes the exact clause.
        assert!("bob/harness-node-a".contains(crate::auth::CONNECTION_SEP));
        assert!(!"bob".contains(crate::auth::CONNECTION_SEP));
    }
}

#[cfg(test)]
mod inbox_view_tests {
    use super::*;

    fn view(include_own: bool, include_acknowledged: bool) -> InboxView<'static> {
        InboxView { me: "alice/claude-a", include_own, include_acknowledged }
    }

    /// The four inclusions, as the SQL each one adds. The lean default hides
    /// what the reader sent and what it has acknowledged; each flag lifts one
    /// of the two; lifting both adds no condition at all (and binds nothing).
    #[test]
    fn each_inclusion_is_its_own_condition() {
        let acked = acked_expr(Some(3));
        assert_eq!(inbox_condition(&view(true, true), &acked, 4), None);
        assert_eq!(inbox_condition(&view(false, true), &acked, 4).as_deref(), Some("from_agent <> $4"));
        assert_eq!(
            inbox_condition(&view(false, false), &acked, 4).as_deref(),
            Some(format!("from_agent <> $4 AND NOT {acked}").as_str())
        );
        assert_eq!(
            inbox_condition(&view(true, false), &acked, 4).as_deref(),
            Some(format!("((from_agent <> $4 AND NOT {acked}) OR from_agent = $4)").as_str())
        );
    }

    #[test]
    fn acknowledged_is_this_readers_row_else_the_whole_message_flag() {
        let per_reader = acked_expr(Some(2));
        assert!(per_reader.contains("noo_agent_message_reads") && per_reader.contains("x.reader = $2"), "{per_reader}");
        assert_eq!(acked_expr(None), "read_at IS NOT NULL");
    }

    #[test]
    fn the_breakdown_totals_follow_the_inclusions() {
        let b = Breakdown { unread: 2, acknowledged: 1, own: 1 };
        assert_eq!(b.total(&view(false, false)), 2);
        assert_eq!(b.total(&view(true, false)), 3);
        assert_eq!(b.total(&view(false, true)), 3);
        assert_eq!(b.total(&view(true, true)), 4);
    }

    #[test]
    fn the_listing_and_the_counts_share_one_scope() {
        let src = crate::test_src::own_code(include_str!("agent_messages.rs"));
        for f in ["fn list_plan<'a>(", "pub async fn breakdown("] {
            assert!(crate::test_src::fn_body(&src, f).contains("where_clause(f)"), "{f} must build its scope with where_clause");
        }
    }

    // ── the same rules, with no database ──

    fn plan(f: &Filter<'_>) -> (String, usize) {
        let p = list_plan(f);
        // text binds, the since bound, the later text binds, the limit
        let binds = p.w.binds.len() + usize::from(p.w.since.is_some()) + p.extra.len() + 1;
        (p.sql, binds)
    }

    /// The highest `$n` the SQL names: every bind must be named and every
    /// name bound, or Postgres refuses the statement.
    fn highest_placeholder(sql: &str) -> usize {
        let mut best = 0;
        let b = sql.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'$' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
                let mut j = i + 1;
                while j < b.len() && b[j].is_ascii_digit() { j += 1; }
                best = best.max(sql[i + 1..j].parse::<usize>().unwrap());
                i = j;
            } else {
                i += 1;
            }
        }
        best
    }

    fn mailbox(own: bool, ack: bool) -> Filter<'static> {
        Filter {
            owner: Some("alice/claude-a"),
            reader: Some("alice/claude-a"),
            limit: 20,
            inbox: Some(InboxView { me: "alice/claude-a", include_own: own, include_acknowledged: ack }),
            ..Default::default()
        }
    }

    /// The default view, as the statement that runs: others' mail only, not
    /// acknowledged by this reader, in the caller's own scope, newest first.
    #[test]
    fn the_default_view_statement_omits_acknowledged_and_own() {
        let (sql, binds) = plan(&mailbox(false, false));
        assert!(sql.contains("from_agent <> $3 AND NOT EXISTS (SELECT 1 FROM noo_agent_message_reads x"), "{sql}");
        assert!(sql.contains("x.reader = $2"), "acknowledged is this reader's row: {sql}");
        assert!(sql.contains("starts_with") || sql.contains("from_agent = $1"), "scoped to the caller: {sql}");
        assert!(sql.ends_with(&format!("ORDER BY ts DESC LIMIT ${binds}")), "{sql}");
        assert_eq!(highest_placeholder(&sql), binds, "every bind is named and every name bound: {sql}");
        // the body is not selected away: previews are made from rows in Rust
        assert!(sql.contains("noo_agent_messages WHERE 1=1"));
    }

    #[test]
    fn each_flag_changes_the_statement_by_exactly_its_exclusion() {
        let (def, _) = plan(&mailbox(false, false));
        let (own, own_binds) = plan(&mailbox(true, false));
        let (ack, ack_binds) = plan(&mailbox(false, true));
        let (all, all_binds) = plan(&mailbox(true, true));
        assert!(own.contains("OR from_agent = $") && own.contains("NOT EXISTS (SELECT 1 FROM noo_agent_message_reads"), "own kept, acknowledged still hidden: {own}");
        assert!(ack.contains("from_agent <> $") && !ack.contains("NOT EXISTS (SELECT 1 FROM noo_agent_message_reads"), "acknowledged kept, own hidden: {ack}");
        assert!(!all.contains("from_agent <> $") && !all.contains("noo_agent_message_reads"), "both kept: nothing is excluded: {all}");
        for (sql, binds) in [(&own, own_binds), (&ack, ack_binds), (&all, all_binds)] {
            assert_eq!(highest_placeholder(sql), binds, "{sql}");
        }
        assert_ne!(def, own);
        assert_ne!(def, ack);
        // the unread flag alone still means what it always did
        let legacy = Filter { unread_only: true, reader: Some("alice/claude-a"), owner: Some("alice/claude-a"), limit: 5, ..Default::default() };
        let (sql, binds) = plan(&legacy);
        assert!(sql.contains("AND NOT EXISTS (SELECT 1 FROM noo_agent_message_reads") && !sql.contains("from_agent <> $"), "{sql}");
        assert_eq!(highest_placeholder(&sql), binds);
    }

    /// An anchor id is looked up inside the caller's scope: the statement has
    /// the owner clause AND the id, so another account's id matches nothing,
    /// exactly like an id that does not exist.
    #[test]
    fn an_anchor_lookup_carries_the_callers_scope() {
        let probe = Filter { owner: Some("alice"), id: Some("msg_x"), limit: 1, ..Default::default() };
        let (sql, binds) = plan(&probe);
        assert!(sql.contains(" AND id = $2"), "{sql}");
        assert!(sql.contains("starts_with(from_agent, $1::text || '/')"), "the owner scope applies to the id: {sql}");
        assert_eq!(highest_placeholder(&sql), binds);
        assert_eq!(where_clause(&probe).binds, vec!["alice".to_string(), "msg_x".to_string()]);
    }

    /// What "unread" keeps is one piece of SQL: the listing, the totals and
    /// the per-mailbox counts all hold it.
    #[test]
    fn unread_has_one_definition() {
        assert_eq!(unread_expr("$1", "X"), "from_agent <> $1 AND NOT X");
        let one = mailbox_unread("b.me");
        assert!(one.ends_with(&format!(" AND {}", unread_expr("b.me", &acked_by("b.me")))), "{one}");
        assert!(one.contains(&AGENT_CLAUSE.replace("$N", "b.me")) && one.contains(NOT_ORPHANED), "the mailbox's own view: {one}");
        assert!(!one.contains('$'), "the name is an expression of the statement around it: {one}");
        assert!(unread_by_mailbox_sql().contains(&one));
        let src = crate::test_src::own_code(include_str!("agent_messages.rs"));
        for f in ["fn inbox_condition(", "pub async fn breakdown(", "pub fn mailbox_unread("] {
            assert!(crate::test_src::fn_body(&src, f).contains("unread_expr("), "{f}");
        }
    }

    /// The counts behind a notice read no message text.
    #[test]
    fn the_unread_counts_select_no_message_text() {
        let sql = unread_by_mailbox_sql();
        for word in ["body", "subject", "enc", "refs", "sig"] {
            assert!(!sql.contains(word), "{word}: {sql}");
        }
        assert!(sql.contains("FILTER (WHERE kind = 'note') AS notes"), "{sql}");
        assert_eq!(sql.matches("FILTER (WHERE kind <> 'note'))[1]").count(), 3, "the newest is never a note: {sql}");
    }

    #[test]
    fn every_write_that_changes_unread_counts_says_so_after_it() {
        let src = crate::test_src::own_code(include_str!("agent_messages.rs"));
        for (f, write) in [
            ("pub async fn insert(", ".execute(db)"),
            ("pub async fn mark_read(", "tx.commit()"),
            ("pub async fn mark_read_many(", "tx.commit()"),
            ("pub async fn delete_ids(", ".execute(db)"),
        ] {
            let body = crate::test_src::fn_body(&src, f);
            let wrote = body.rfind(write).unwrap_or_else(|| panic!("{f}: no write"));
            let said = body.rfind("mail_changed();").unwrap_or_else(|| panic!("{f}: the change is not counted"));
            assert!(wrote < said, "{f}: count the change after the write");
        }
        let before = mail_changes();
        mail_changed();
        assert!(mail_changes() > before);
    }

    /// Against a database: marking many is this reader's own, and says how
    /// many were new to it.
    #[tokio::test]
    async fn marking_many_read_changes_only_the_readers_own_count() {
        let Some(db) = crate::repo::agent_names::fixtures::scratch().await else { return };
        let acct = format!("many{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let (me, other, peer) = (format!("{acct}/claude-a"), format!("{acct}/claude-b"), "bob/codex-notes");
        let thr = format!("thr_{}", uuid::Uuid::new_v4().simple());
        // Both are in the thread, and mail to the account is in both views.
        put(&db, &me, "thread", &thr, "in").await;
        put(&db, &other, "thread", &thr, "in").await;
        let post = put(&db, peer, "thread", &thr, "a post").await;
        let to_account = put(&db, peer, &acct, &thr, "account mail").await;
        let names = [me.clone(), other.clone()];
        let unread = |v: Vec<(String, Unread)>| v.into_iter().collect::<std::collections::BTreeMap<_, _>>();
        let before = unread(unread_by_mailbox(&db, &names).await.unwrap());
        assert_eq!((before[&me].unread, before[&other].unread), (3, 3), "two from the peer, one from the other");
        let ids = [post, to_account];
        assert_eq!(mark_read_many(&db, &ids, &me).await.unwrap(), 2);
        assert_eq!(mark_read_many(&db, &ids, &me).await.unwrap(), 0, "already read");
        let after = unread(unread_by_mailbox(&db, &names).await.unwrap());
        assert_eq!((after[&me].unread, after[&other].unread), (1, 3));
    }

    /// Storing a row wakes a wait: the insert fires the notify a wait sleeps
    /// on, after the row is written, and that is the one notify the wait uses.
    #[test]
    fn an_insert_fires_the_notify_a_wait_sleeps_on() {
        let src = crate::test_src::own_code(include_str!("agent_messages.rs"));
        let ins = crate::test_src::fn_body(&src, "pub async fn insert(");
        let wrote = ins.find(".execute(db)").expect("the write");
        let woke = ins.find("ARRIVED.notify_waiters()").expect("the wake");
        assert!(wrote < woke, "wake after the row exists");
        let lean = crate::test_src::own_code(include_str!("../agent_mail_lean.rs"));
        assert!(crate::test_src::fn_body(&lean, "pub async fn wait_inbox(").contains("repo::arrived()"));
    }

    #[tokio::test]
    async fn the_notify_wakes_a_wait_that_has_nothing_to_poll_for() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let reads = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let fetch = move || {
            let n = r.fetch_add(1, Ordering::SeqCst) + 1;
            std::future::ready(Ok::<_, String>(if n >= 2 { vec![json!({"id": "m"})] } else { vec![] }))
        };
        let waiter = tokio::spawn(async move {
            crate::agent_mail_lean::wait_for(fetch, std::time::Duration::from_secs(60), std::time::Duration::from_secs(3600), arrived()).await
        });
        // wake until the waiter has read once and is asleep; the poll is an hour, so only the notify can end it
        for _ in 0..200 {
            if waiter.is_finished() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            arrived().notify_waiters();
        }
        let (rows, _) = tokio::time::timeout(std::time::Duration::from_secs(5), waiter).await.expect("woken").unwrap().unwrap();
        assert_eq!(rows.len(), 1);
    }

    async fn put(db: &PgPool, from: &str, to: &str, thread: &str, text: &str) -> String {
        let env = Envelope::new(from, to, "message", json!({ "text": text }), Some(thread), vec![]);
        insert(db, &env, false).await.unwrap();
        env.id.clone()
    }

    /// Against a database: a mailbox with one acknowledged message from a
    /// peer, one unread, one the reader sent, and one unread in another thread.
    #[tokio::test]
    async fn the_default_view_omits_acknowledged_and_own_and_each_flag_brings_its_back() {
        let Some(db) = crate::repo::agent_names::fixtures::scratch().await else { return };
        let acct = format!("lean{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let (me, peer) = (format!("{acct}/claude-a"), format!("{acct}/claude-b"));
        let thr = format!("thr_{}", uuid::Uuid::new_v4().simple());
        let other = format!("thr_{}", uuid::Uuid::new_v4().simple());
        let old = put(&db, &peer, &me, &thr, "answered long ago").await;
        let new = put(&db, &peer, &me, &thr, "please look at this").await;
        let mine = put(&db, &me, &peer, &thr, "my own post").await;
        let elsewhere = put(&db, &peer, &me, &other, "another thread").await;
        mark_read(&db, &old, &me).await.unwrap();

        let ids = |rows: Vec<Value>| -> std::collections::BTreeSet<String> { rows.iter().map(|r| r["id"].as_str().unwrap().to_string()).collect() };
        let set = |v: &[&String]| -> std::collections::BTreeSet<String> { v.iter().map(|s| s.to_string()).collect() };
        let f = |inc_own: bool, inc_ack: bool| Filter {
            owner: Some(&me),
            reader: Some(&me),
            limit: 50,
            inbox: Some(InboxView { me: &me, include_own: inc_own, include_acknowledged: inc_ack }),
            ..Default::default()
        };
        assert_eq!(ids(list(&db, &f(false, false)).await.unwrap()), set(&[&new, &elsewhere]), "default: unread, from others");
        assert_eq!(ids(list(&db, &f(true, false)).await.unwrap()), set(&[&new, &elsewhere, &mine]), "include_own");
        assert_eq!(ids(list(&db, &f(false, true)).await.unwrap()), set(&[&old, &new, &elsewhere]), "include_acknowledged");
        assert_eq!(ids(list(&db, &f(true, true)).await.unwrap()), set(&[&old, &new, &mine, &elsewhere]), "both: the whole record");

        let one_thread = Filter { thread: Some(&thr), ..f(false, false) };
        assert_eq!(ids(list(&db, &one_thread).await.unwrap()), set(&[&new]), "a thread filter narrows the view");

        let b = breakdown(&db, &f(false, false), &me).await.unwrap();
        assert_eq!(b, Breakdown { unread: 2, acknowledged: 1, own: 1 });
        let b = breakdown(&db, &one_thread, &me).await.unwrap();
        assert_eq!(b, Breakdown { unread: 1, acknowledged: 1, own: 1 });
        assert_eq!(b.total(&view(false, false)), 1);
    }

    /// Storing a row wakes a wait that is sleeping on the notify.
    #[tokio::test]
    async fn storing_a_message_wakes_a_waiting_reader() {
        let Some(db) = crate::repo::agent_names::fixtures::scratch().await else { return };
        let acct = format!("lean{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let (me, peer) = (format!("{acct}/claude-a"), format!("{acct}/claude-b"));
        let thr = format!("thr_{}", uuid::Uuid::new_v4().simple());
        let filter = Filter {
            owner: Some(&me),
            reader: Some(&me),
            limit: 20,
            inbox: Some(InboxView { me: &me, include_own: false, include_acknowledged: false }),
            ..Default::default()
        };
        let sender = {
            let (db, peer, me, thr) = (db.clone(), peer.clone(), me.clone(), thr.clone());
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                put(&db, &peer, &me, &thr, "arrived during the wait").await
            })
        };
        let started = std::time::Instant::now();
        let out = crate::agent_mail_lean::wait_inbox(&db, &filter, true, 20).await.unwrap();
        let id = sender.await.unwrap();
        assert_eq!(out["arrived"], json!(true));
        assert_eq!(out["messages"][0]["id"], json!(id));
        assert!(started.elapsed() < std::time::Duration::from_secs(1), "woken by the insert, not by the 2 s poll");
    }

    /// Against a database: an anchor in the caller's own thread works, and
    /// another account's message id is refused exactly like an id that is not there.
    #[tokio::test]
    async fn an_anchor_is_in_scope_or_the_same_empty_answer() {
        let Some(db) = crate::repo::agent_names::fixtures::scratch().await else { return };
        let acct = format!("lean{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let stranger = format!("lean{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let (me, peer, other) = (format!("{acct}/claude-a"), format!("{acct}/claude-b"), format!("{stranger}/claude-x"));
        let thr = format!("thr_{}", uuid::Uuid::new_v4().simple());
        let theirs_thr = format!("thr_{}", uuid::Uuid::new_v4().simple());
        let mine = put(&db, &peer, &me, &thr, "in my thread").await;
        let theirs = put(&db, &other, &format!("{stranger}/claude-y"), &theirs_thr, "someone else's").await;
        async fn probe(db: &PgPool, me: &str, id: &str) -> Result<chrono::DateTime<chrono::Utc>, &'static str> {
            let f = Filter { owner: Some(me), id: Some(id), limit: 1, ..Default::default() };
            crate::agent_mail_lean::anchor_time(&list(db, &f).await.unwrap())
        }
        assert!(probe(&db, &me, &mine).await.is_ok(), "own-thread anchor works");
        let foreign = probe(&db, &me, &theirs).await;
        let random = probe(&db, &me, &format!("msg_{}", uuid::Uuid::new_v4().simple())).await;
        assert_eq!(foreign, Err(crate::agent_mail_lean::AFTER_REFUSAL));
        assert_eq!(foreign, random, "an id outside the scope answers like an id that does not exist");
    }
}
