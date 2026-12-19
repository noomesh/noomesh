// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The caller assertion: a short-lived, signed statement of who is calling,
//! sent to a bridged MCP server that opted in (`forward_identity = signed`).
//!
//! The gateway signs one token per forwarded `tools/call`; the node agent
//! carries it unchanged in the [`HEADER`] header of that one request; the
//! server verifies it against the gateway's public key at
//! `GET /.well-known/jwks.json`. The server therefore does not have to trust
//! its node for the caller's identity.
//!
//! * ES256 ONLY, under the key the gateway already holds for exchanged agent
//!   tokens (`jwks::signing_key()`, `NOO_JWT_SIGNING_KEY`). There is no
//!   symmetric path: a symmetric token would hand the verifier the secret
//!   that can mint any account. With no usable key [`mint`] refuses.
//! * Claims: `iss`, `aud` (`mcp:<server id>`, one server), `sub` (the
//!   caller's ACCOUNT name), `role` (the role the audience check used, after
//!   any narrowing), `teams` (names, always present, empty when none),
//!   `door`, `tool`, `jti`, `iat`, `exp` (= `iat` + [`TTL_SECS`]) and, when
//!   the call site knows the key's consumer, `act`. Nothing else: never the
//!   caller's credentials, prompts or arguments.
//! * Every value that names a person comes from the identity the gateway
//!   already derived for the call, never from request input.
//! * It is a bearer for [`TTL_SECS`] seconds: it is never persisted or
//!   logged, and [`Signed`] prints as redacted.

use serde_json::{json, Value};

use crate::auth::Role;

/// The request header the node agent sets on the server's `tools/call`.
pub const HEADER: &str = "X-Noo-Caller-Assertion";

/// The JWS `typ`, so a token minted for another purpose is not taken for an
/// assertion by a server that checks it.
pub const TYP: &str = "noo-caller+jwt";

/// `aud` is this prefix plus the registry id of the server.
pub const AUD_PREFIX: &str = "mcp:";

/// How long one lives, in seconds. A server verifies it when the call
/// arrives, so a long-running tool is unaffected; the lifetime bounds how
/// long a copied token is usable. A longer one fails the build.
pub const TTL_SECS: u64 = 60;
const _: () = assert!(TTL_SECS <= 120);

/// The most bytes a token may have; larger is refused rather than sent.
pub const MAX_BYTES: usize = 4096;

/// Which call site made the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Door {
    User,
    Operator,
    Chat,
    /// No person is behind the call (a cluster caller). Set by the minter,
    /// never by a call site.
    Internal,
}

impl Door {
    pub fn as_str(self) -> &'static str {
        match self {
            Door::User => "user",
            Door::Operator => "operator",
            Door::Chat => "chat",
            Door::Internal => "internal",
        }
    }
}

/// Why no token was produced. Each carries the code the caller's tool error
/// begins with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No ES256 key is loaded.
    NoEs256Key,
    /// A named person's role could not be established.
    NoRole,
    /// Signing or reading the clock failed.
    Mint,
    /// The token would be larger than [`MAX_BYTES`].
    TooLarge,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::TooLarge => "identity_too_large",
            _ => "identity_mint_failed",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let why = match self {
            Refusal::NoEs256Key => "this gateway has no ES256 signing key, so the caller cannot be asserted",
            Refusal::NoRole => "the caller's role could not be established",
            Refusal::Mint => "the assertion could not be signed",
            Refusal::TooLarge => "the assertion would exceed the size limit (too many or too long team names)",
        };
        write!(f, "{}: {why}", self.code())
    }
}

/// The person behind a call, as the gateway derived it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// The ACCOUNT name (`auth::account_of`: a connection `owner/laptop` is
    /// the account `owner`).
    pub account: String,
    /// The role the audience check used, after any narrowing.
    pub role: Role,
    /// Team names, without the `team:` prefix; sorted, no duplicates.
    pub teams: Vec<String>,
}

impl Subject {
    /// From the authenticated user name, the (already narrowed) role and the
    /// knowledge-base roles `mcp_bridge::identity` read. A named person with
    /// no role is refused: a token with a `sub` and no `role` would let a
    /// server guess.
    pub fn from_identity(user: &str, role: Option<Role>, kb_roles: &[String]) -> Result<Self, Refusal> {
        let role = role.ok_or(Refusal::NoRole)?;
        let mut teams: Vec<String> = kb_roles.iter().filter_map(|r| r.strip_prefix("team:")).map(str::to_string).collect();
        teams.sort();
        teams.dedup();
        Ok(Self { account: crate::auth::account_of(user).to_string(), role, teams })
    }
}

/// One forwarded call.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    /// The registry id of the server the call goes to.
    pub server: &'a str,
    /// The tool name as the server knows it.
    pub tool: &'a str,
    /// The call site; [`Door::Internal`] is used when `who` is `None`.
    pub door: Door,
    /// The person, or `None` for a call with nobody behind it.
    pub who: Option<&'a Subject>,
    /// The name of the key the call arrived with, when the call site knows it.
    pub consumer: Option<&'a str>,
    /// A fresh id for this call; it is also the audit row's `request_id`.
    pub jti: &'a str,
}

/// A signed token. Prints as redacted so a stray `{:?}` cannot log it.
#[derive(Clone, PartialEq, Eq)]
pub struct Signed {
    token: String,
    /// The `kid` it was signed under.
    pub kid: String,
}

impl Signed {
    /// The compact JWS, to put in the request body. The one place the text
    /// leaves this type.
    pub fn expose(&self) -> &str {
        &self.token
    }
}

impl std::fmt::Debug for Signed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signed").field("token", &"<redacted>").field("kid", &self.kid).finish()
    }
}

/// The claims, unsigned.
pub(crate) fn claims(call: &Call<'_>, now: u64) -> Value {
    let door = if call.who.is_some() { call.door } else { Door::Internal };
    let mut c = json!({
        "iss": crate::auth::JWT_ISSUER,
        "aud": format!("{AUD_PREFIX}{}", call.server),
        "tool": call.tool,
        "door": door.as_str(),
        "jti": call.jti,
        "iat": now,
        "exp": now + TTL_SECS,
    });
    if let Some(who) = call.who {
        c["sub"] = json!(who.account);
        c["role"] = json!(who.role.as_str());
        c["teams"] = json!(who.teams);
        if let Some(consumer) = call.consumer {
            c["act"] = json!({ "sub": format!("key:{consumer}") });
        }
    }
    c
}

/// [`mint`] with the key and the clock passed in (tests).
pub(crate) fn mint_with(key: Option<&crate::jwks::SigningKey>, now: u64, call: &Call<'_>) -> Result<Signed, Refusal> {
    let key = key.ok_or(Refusal::NoEs256Key)?;
    let mut header = jsonwebtoken::Header::new(crate::jwks::ALG);
    header.kid = Some(key.kid.clone());
    header.typ = Some(TYP.to_string());
    let token = jsonwebtoken::encode(&header, &claims(call, now), &key.encoding).map_err(|_| Refusal::Mint)?;
    if token.len() > MAX_BYTES {
        return Err(Refusal::TooLarge);
    }
    Ok(Signed { token, kid: key.kid.clone() })
}

/// Mint for one forwarded call under the gateway's ES256 key.
pub fn mint(call: &Call<'_>) -> Result<Signed, Refusal> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Refusal::Mint)?
        .as_secs();
    mint_with(crate::jwks::signing_key(), now, call)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> crate::jwks::SigningKey {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        crate::jwks::parse(&kp.serialize_pem()).expect("a generated P-256 key parses")
    }

    fn who(teams: &[&str]) -> Subject {
        Subject { account: "alice".into(), role: Role::Operator, teams: teams.iter().map(|t| t.to_string()).collect() }
    }

    fn call<'a>(server: &'a str, w: Option<&'a Subject>) -> Call<'a> {
        Call { server, tool: "render", door: Door::User, who: w, consumer: None, jti: "11111111-2222-4333-8444-555555555555" }
    }

    /// Verify with ONLY what the key set publishes, as a server would.
    fn verify(token: &str, jwk: &Value, server: &str) -> Result<Value, jsonwebtoken::errors::Error> {
        let dk = jsonwebtoken::DecodingKey::from_ec_components(jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap()).unwrap();
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        v.set_issuer(&[crate::auth::JWT_ISSUER]);
        v.set_audience(&[format!("{AUD_PREFIX}{server}")]);
        v.leeway = 0;
        v.set_required_spec_claims(&["exp", "iss", "aud"]);
        jsonwebtoken::decode::<Value>(token, &dk, &v).map(|d| d.claims)
    }

    fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    }

    /// The claims are exactly the specified set, with the specified values:
    /// no `scopes`, no connection, no arguments. Mutation: add a claim, or
    /// take `sub` from anywhere but the account.
    #[test]
    fn the_claims_are_exactly_the_specified_set() {
        let k = key();
        let s = who(&["lab", "ops"]);
        let t = mint_with(Some(&k), 1_000, &call("srv_a", Some(&s))).unwrap();
        let c = verify_at(t.expose(), &k.jwk, "srv_a", 1_000);
        let mut keys: Vec<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["aud", "door", "exp", "iat", "iss", "jti", "role", "sub", "teams", "tool"]);
        assert_eq!(c["iss"], "noo-gateway");
        assert_eq!(c["aud"], "mcp:srv_a");
        assert_eq!(c["sub"], "alice");
        assert_eq!(c["role"], "operator");
        assert_eq!(c["teams"], json!(["lab", "ops"]));
        assert_eq!(c["door"], "user");
        assert_eq!(c["tool"], "render");
        assert_eq!(c["jti"], "11111111-2222-4333-8444-555555555555");
    }

    /// Verifies at a fixed instant: build the validation with the claims'
    /// own clock, by decoding with expiry checks off and asserting on `exp`.
    fn verify_at(token: &str, jwk: &Value, server: &str, at: u64) -> Value {
        let dk = jsonwebtoken::DecodingKey::from_ec_components(jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap()).unwrap();
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
        v.set_issuer(&[crate::auth::JWT_ISSUER]);
        v.set_audience(&[format!("{AUD_PREFIX}{server}")]);
        v.validate_exp = false;
        let c = jsonwebtoken::decode::<Value>(token, &dk, &v).expect("verifies against the published key").claims;
        assert_eq!(c["iat"], at);
        c
    }

    /// `exp` = `iat` + 60. Mutation: raise the lifetime.
    #[test]
    fn the_lifetime_is_sixty_seconds() {
        assert_eq!(TTL_SECS, 60);
        let k = key();
        let s = who(&[]);
        let t = mint_with(Some(&k), 5_000, &call("srv_a", Some(&s))).unwrap();
        let c = verify_at(t.expose(), &k.jwk, "srv_a", 5_000);
        assert_eq!(c["exp"].as_u64().unwrap() - c["iat"].as_u64().unwrap(), 60);
    }

    /// A live token verifies now and stops verifying once it is a minute and
    /// a bit old. Mutation: raise the lifetime.
    #[test]
    fn a_token_verifies_now_and_expires() {
        let k = key();
        let s = who(&[]);
        let fresh = mint_with(Some(&k), now(), &call("srv_a", Some(&s))).unwrap();
        assert!(verify(fresh.expose(), &k.jwk, "srv_a").is_ok());
        let old = mint_with(Some(&k), now() - 61, &call("srv_a", Some(&s))).unwrap();
        assert!(verify(old.expose(), &k.jwk, "srv_a").is_err(), "a token older than its lifetime must not verify");
    }

    /// Teams are ALWAYS present: an empty list when the person has none.
    /// Mutation: leave `teams` out when empty.
    #[test]
    fn teams_are_always_present() {
        let k = key();
        let s = who(&[]);
        let t = mint_with(Some(&k), 1, &call("srv_a", Some(&s))).unwrap();
        let c = verify_at(t.expose(), &k.jwk, "srv_a", 1);
        assert_eq!(c["teams"], json!([]));
    }

    /// `sub` is the account name, whatever connection name came in, and the
    /// teams are only the `team:` roles, names only, sorted. Mutation: take
    /// the raw connection name; read all roles.
    #[test]
    fn subject_is_the_account_and_the_team_names() {
        let kb: Vec<String> = ["user:bob", "team:ops", "company", "team:lab", "team:ops"].iter().map(|s| s.to_string()).collect();
        let s = Subject::from_identity("alice/laptop", Some(Role::User), &kb).unwrap();
        assert_eq!(s.account, "alice");
        assert_eq!(s.teams, vec!["lab".to_string(), "ops".to_string()]);
        assert_eq!(s.role, Role::User);
        assert_eq!(Subject::from_identity("alice", Some(Role::User), &[]).unwrap().teams, Vec::<String>::new());
    }

    /// A named person with no role is refused. Mutation: default the role.
    #[test]
    fn a_named_person_without_a_role_is_refused() {
        let r = Subject::from_identity("alice", None, &[]);
        assert_eq!(r, Err(Refusal::NoRole));
        assert_eq!(Refusal::NoRole.code(), "identity_mint_failed");
    }

    /// Nobody behind the call: no `sub`, `role`, `teams` or `act`, and the
    /// door reads `internal` whatever the call site said. Mutation: send a
    /// default subject.
    #[test]
    fn a_call_with_no_person_names_nobody() {
        let k = key();
        let mut c = call("srv_a", None);
        c.consumer = Some("someone");
        let t = mint_with(Some(&k), 1, &c).unwrap();
        let v = verify_at(t.expose(), &k.jwk, "srv_a", 1);
        for absent in ["sub", "role", "teams", "act"] {
            assert!(v.get(absent).is_none(), "{absent} must be absent when no person is behind the call");
        }
        assert_eq!(v["door"], "internal");
    }

    /// `act` names the key, only when the call site knows it. Mutation:
    /// drop the `key:` prefix, or emit it with no person.
    #[test]
    fn act_names_the_consumer_when_known() {
        let k = key();
        let s = who(&[]);
        let mut c = call("srv_a", Some(&s));
        c.consumer = Some("laptop");
        let t = mint_with(Some(&k), 1, &c).unwrap();
        assert_eq!(verify_at(t.expose(), &k.jwk, "srv_a", 1)["act"], json!({"sub": "key:laptop"}));
    }

    /// A token for one server does not verify for another. Mutation: set
    /// `aud` to a constant.
    #[test]
    fn a_token_for_one_server_is_useless_at_another() {
        let k = key();
        let s = who(&[]);
        let t = mint_with(Some(&k), now(), &call("srv_a", Some(&s))).unwrap();
        assert!(verify(t.expose(), &k.jwk, "srv_a").is_ok());
        assert!(verify(t.expose(), &k.jwk, "srv_b").is_err(), "an assertion for srv_a must not verify for srv_b");
    }

    /// The header says what a verifier checks first. Mutation: another
    /// `typ`, `alg` or `kid`.
    #[test]
    fn the_header_is_es256_typed_and_carries_the_kid() {
        let k = key();
        let s = who(&[]);
        let t = mint_with(Some(&k), 1, &call("srv_a", Some(&s))).unwrap();
        let h = jsonwebtoken::decode_header(t.expose()).unwrap();
        assert_eq!(h.alg, jsonwebtoken::Algorithm::ES256);
        assert_eq!(h.typ.as_deref(), Some("noo-caller+jwt"));
        assert_eq!(h.kid.as_deref(), Some(k.kid.as_str()));
        assert_eq!(t.kid, k.kid);
    }

    /// It verifies with the published key and not with a different one.
    /// Mutation: sign with a different key than the one published.
    #[test]
    fn it_verifies_with_the_published_key_and_no_other() {
        let (a, b) = (key(), key());
        let s = who(&[]);
        let t = mint_with(Some(&a), now(), &call("srv_a", Some(&s))).unwrap();
        assert!(verify(t.expose(), &a.jwk, "srv_a").is_ok());
        assert!(verify(t.expose(), &b.jwk, "srv_a").is_err(), "a different key must not verify it");
        assert!(a.jwk.get("d").is_none(), "the published key set carries no private member");
    }

    /// The gateway's own verifier refuses an assertion (wrong audience), so
    /// it cannot be used as a gateway credential. Mutation: weaken the
    /// audience check or set `aud` to `noo-gateway`.
    #[test]
    fn the_gateway_does_not_accept_an_assertion() {
        let k = key();
        let s = who(&[]);
        let t = mint_with(Some(&k), now(), &call("srv_a", Some(&s))).unwrap();
        assert!(crate::auth::verify_token_with(t.expose(), "a-secret-that-is-long-enough-for-tests-0123456789", Some(&k)).is_err());
    }

    /// With no ES256 key there is no token, and never a symmetric one.
    /// Mutation: fall back to HS256.
    #[test]
    fn no_key_means_no_token() {
        let s = who(&[]);
        assert_eq!(mint_with(None, 1, &call("srv_a", Some(&s))).unwrap_err(), Refusal::NoEs256Key);
        assert_eq!(Refusal::NoEs256Key.code(), "identity_mint_failed");
        let own = crate::test_src::own_code(include_str!("caller_assertion.rs"));
        assert!(!own.contains("sign_hs256") && !own.contains("worker_delegation") && !own.contains("HS256,"), "the module has no symmetric signing path");
    }

    /// An oversized token is refused, not sent. Mutation: drop the cap.
    #[test]
    fn an_oversized_token_is_refused() {
        let k = key();
        let teams: Vec<String> = (0..400).map(|i| format!("team-number-{i:04}-with-a-long-name")).collect();
        let s = Subject { account: "alice".into(), role: Role::User, teams };
        let r = mint_with(Some(&k), 1, &call("srv_a", Some(&s)));
        assert_eq!(r.unwrap_err(), Refusal::TooLarge);
        assert_eq!(Refusal::TooLarge.code(), "identity_too_large");
    }

    /// The token never shows in the Debug output of the types holding it.
    /// Mutation: derive Debug on `Signed`.
    #[test]
    fn the_token_is_not_in_debug_output() {
        let k = key();
        let s = who(&["lab"]);
        let t = mint_with(Some(&k), 1, &call("srv_a", Some(&s))).unwrap();
        let shown = format!("{t:?} {:?}", Ok::<&Signed, Refusal>(&t));
        let first = t.expose().split('.').next().unwrap();
        assert!(!shown.contains(first) && shown.contains("<redacted>"), "{shown}");
        assert!(!format!("{:?}", Refusal::Mint).contains('.'));
    }

    /// The header name is the one the node agent forwards. Mutation: change
    /// either side.
    #[test]
    fn the_header_name_is_the_agreed_one() {
        assert_eq!(HEADER, "X-Noo-Caller-Assertion");
        assert_eq!(AUD_PREFIX, "mcp:");
    }
}
