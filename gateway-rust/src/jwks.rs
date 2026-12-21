// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! Asymmetric signing for exchanged tokens, and the public key set
//!
//!
//! ## Why only exchanged tokens
//!
//! Every other JWT the gateway mints is HS256 against `NOO_JWT_SECRET`:
//! one shared secret that both signs and verifies, which means verifying
//! and forging are the same capability. That is fine for a token whose
//! only audience is this gateway — a login token has no third-party
//! verifier and no reason to grow one — and it keeps login cheap.
//!
//! An exchanged token is different. It is handed to an integrator who may
//! reasonably want to verify it in their own backend, or hand it to a
//! partner service, without a round trip here and without holding a secret
//! that would let them mint a token for any user in the system. That needs
//! a key pair: the gateway signs with the private half, anyone verifies
//! with the public half at [`JWKS_PATH`].
//!
//! So the split is deliberate and narrow. Turning this on changes the
//! signature of agent tokens and nothing else — no dual-accept window on
//! the login path, no migration for existing sessions.
//!
//! ## Algorithm confusion
//!
//! The classic attack on a deployment that publishes a public key: take
//! the published key, sign an HS256 token using it as the HMAC secret, and
//! hand it to a verifier that picks its key by algorithm name. This module
//! closes that by construction — [`crate::auth::verify_token`] reads the
//! header's `alg` and picks the key for THAT algorithm only, with
//! `Validation::new(alg)` restricting the accepted set to one. An ES256
//! token is never checked against the HMAC secret and an HS256 token is
//! never checked against the public key. A token claiming ES256 when no
//! signing key is configured is refused rather than falling back.
//!
//! ## Operating it
//!
//! `NOO_JWT_SIGNING_KEY` holds a PEM-encoded P-256 private key. Absent, the
//! exchange mints HS256 exactly as before — this is opt-in, and an install
//! that never sets it is unaffected.
//!
//! ## Rolling rotation
//!
//! The same value may also carry `PUBLIC KEY` blocks: the public halves of
//! P-256 keys published for verification only, beside the key that signs.
//! The key set at [`JWKS_PATH`] lists the signing key first and each of
//! these after it, and the gateway's own verifier accepts an ES256 token
//! whose `kid` names any key in that set and no other. That is what lets a
//! rotation be seamless, in three steps the operator takes and nothing takes
//! for them (docs/security/secrets.md, "Rotating the signing key"):
//!
//!   1. old private key + the NEW public half: the new key is published
//!      before anything is signed with it, so a verifier that caches the set
//!      learns it ahead of time;
//!   2. new private key + the OLD public half: signing moves, and every token
//!      the old key signed still verifies;
//!   3. new private key alone, once every token the old key signed has
//!      expired.
//!
//! Only public halves are ever published. A value with more than one private
//! key is refused whole (which key would sign is not this module's guess),
//! and a verification-only block that is not a P-256 public key, or names a
//! key already in the set, refuses the verification-only keys with a named
//! code while the signing key stays in force. Nothing here generates, rotates
//! or drops a key on its own: the set is exactly what the value says.

use std::sync::OnceLock;

use base64::Engine as _;
use jsonwebtoken::{DecodingKey, EncodingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Where the public key set is served. Public: a JWKS is public by
/// definition, and a verifier fetches it before it has any credential.
pub const JWKS_PATH: &str = "/.well-known/jwks.json";

/// The env key holding the PEM private key.
pub const SIGNING_KEY_ENV: &str = "NOO_JWT_SIGNING_KEY";

/// The one algorithm this module signs with. P-256 rather than RSA: the
/// keys and signatures are a fraction of the size, which matters for a
/// token minted per turn.
pub const ALG: jsonwebtoken::Algorithm = jsonwebtoken::Algorithm::ES256;

pub struct SigningKey {
    pub encoding: EncodingKey,
    pub decoding: DecodingKey,
    /// `kid`, so a verifier can pick the right key across a rotation.
    pub kid: String,
    /// The public half as a JWK, ready to serve.
    pub jwk: Value,
}

/// A key the set publishes for verification only: the public half of a key
/// this gateway signed with before a rotation, or will sign with after one.
pub struct VerifyKey {
    pub kid: String,
    pub decoding: DecodingKey,
    /// The public half as a JWK, ready to serve.
    pub jwk: Value,
}

/// Everything `NOO_JWT_SIGNING_KEY` carries, parsed once.
pub struct KeySet {
    /// The key that signs, as before.
    pub signing: Option<SigningKey>,
    /// Published and accepted, never used to sign.
    pub verify_only: Vec<VerifyKey>,
    /// Why part of the value was refused, by code, naming no key material.
    pub refused: Option<String>,
}

impl KeySet {
    fn empty() -> KeySet {
        KeySet { signing: None, verify_only: Vec::new(), refused: None }
    }
}

static SET: OnceLock<KeySet> = OnceLock::new();

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Read the PEM through `secret_env` — the same precedence every tier-1
/// secret uses: `NOO_JWT_SIGNING_KEY_FILE` first, then `NOO_SECRET_*`,
/// then the plain variable.
///
/// The `_FILE` tier is the way out of the contortion below: a file holds
/// a real multi-line PEM, so once compose delivers `/run/secrets/…` the
/// operator writes the key as `openssl` printed it and none of the three
/// env encodings is needed. [`normalise_pem`] still runs on the file's
/// content, so a base64 or `\n`-escaped file is accepted too.
fn pem_from_env() -> Option<String> {
    crate::config::secret_env::secret_opt(SIGNING_KEY_ENV)
        .map(|s| normalise_pem(&s))
        .filter(|s| !s.is_empty())
}

/// Accept the three shapes a PEM can arrive in through an environment
/// variable, because **a dotenv file cannot hold a multi-line value.**
///
/// This was nearly shipped as "paste the PEM into `env.sops`", which
/// cannot work: `env.sops` is dotenv-shaped, docker's `env_file` stops at
/// the first newline, and every other PEM in this codebase arrives as a
/// FILE for exactly that reason. The operator would have stored a key,
/// restarted, and seen `{"keys": []}` with no clue why.
///
///   1. a real multi-line PEM — `export` from a shell, or a compose
///      block scalar;
///   2. a PEM with literal `\n` two-character sequences — what you get
///      when you put one on a single dotenv line;
///   3. base64 of the whole PEM — the shape that survives every
///      transport without escaping, and the one to prefer.
///
/// Normalising here rather than asking the operator to pick means the
/// thing they tried first works.
pub fn normalise_pem(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.contains("-----BEGIN") {
        // Shape 1 or 2. Unescaping is safe on a real PEM: base64 and the
        // armour never contain a backslash, so there is no `\n` to
        // corrupt.
        return t.replace("\\n", "\n");
    }
    // Shape 3, or something unusable. Decoding failure returns the input
    // so `parse` reports "not a usable PEM" against what was actually
    // configured, rather than an empty string that reads as "unset".
    match base64::engine::general_purpose::STANDARD.decode(t.as_bytes()) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| t.to_string()),
        Err(_) => t.to_string(),
    }
}

/// Parse a PEM P-256 private key into everything the gateway needs from
/// it. `None` — with a loud log — when it is set but unusable: a
/// misconfigured key must not read as "asymmetric signing is off", which
/// would silently downgrade every token to HS256.
pub fn parse(pem: &str) -> Option<SigningKey> {
    let kp = match rcgen::KeyPair::from_pem(pem) {
        Ok(kp) => kp,
        Err(e) => {
            tracing::error!(error = %e, "{SIGNING_KEY_ENV} is set but is not a usable PEM key pair");
            return None;
        }
    };
    // Uncompressed SEC1 point: 0x04 || X(32) || Y(32).
    let raw = kp.public_key_raw();
    if raw.len() != 65 || raw[0] != 0x04 {
        tracing::error!(
            len = raw.len(),
            "{SIGNING_KEY_ENV} is not a P-256 key (expected a 65-byte uncompressed point)"
        );
        return None;
    }
    let (x, y) = (&raw[1..33], &raw[33..65]);
    let encoding = match EncodingKey::from_ec_pem(pem.as_bytes()) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "{SIGNING_KEY_ENV} could not be loaded as an ES256 signing key");
            return None;
        }
    };
    let (x_b64, y_b64) = (b64(x), b64(y));
    // Derived from the key, not configured: a rotation changes the kid
    // without anyone having to remember to change it, and two gateways
    // holding the same key agree on it.
    let kid = kid_of(raw);
    Some(SigningKey {
        encoding,
        decoding: DecodingKey::from_ec_components(&x_b64, &y_b64).ok()?,
        jwk: json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x_b64,
            "y": y_b64,
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
        }),
        kid: kid.clone(),
    })
}

/// The configured key set, parsed once.
pub fn key_set() -> &'static KeySet {
    SET.get_or_init(|| pem_from_env().as_deref().map(load).unwrap_or_else(KeySet::empty))
}

/// The configured signing key. `None` = HS256 everywhere, as before.
pub fn signing_key() -> Option<&'static SigningKey> {
    key_set().signing.as_ref()
}

/// The JWKS document. An empty `keys` array when nothing is configured —
/// a valid JWKS that says "this issuer publishes no keys", which is the
/// truthful answer and lets a client tell it apart from a 404.
pub fn jwks_document() -> Value {
    document(key_set())
}

/// The published set for `set`: the signing key first, then each
/// verification-only key, public members only.
pub fn document(set: &KeySet) -> Value {
    let mut keys: Vec<Value> = Vec::new();
    if let Some(k) = &set.signing {
        keys.push(k.jwk.clone());
    }
    keys.extend(set.verify_only.iter().map(|k| k.jwk.clone()));
    json!({ "keys": keys })
}

/// The key that verifies a token naming `kid`: the signing key or one of the
/// verification-only keys, matched on `kid` exactly. `None` for any other
/// `kid`: a key removed from the value stops verifying at the next start.
pub fn decoding_for<'a>(signing: Option<&'a SigningKey>, verify_only: &'a [VerifyKey], kid: &str) -> Option<&'a DecodingKey> {
    if let Some(k) = signing.filter(|k| k.kid == kid) {
        return Some(&k.decoding);
    }
    verify_only.iter().find(|k| k.kid == kid).map(|k| &k.decoding)
}

/// What `noo cluster verify` reads: the `kid`s published and why part of the
/// value was refused. No key material.
pub fn status(set: &KeySet) -> Value {
    json!({
        "alg": "ES256",
        "jwks_path": JWKS_PATH,
        "current_kid": set.signing.as_ref().map(|k| k.kid.clone()),
        "verify_only_kids": set.verify_only.iter().map(|k| k.kid.clone()).collect::<Vec<_>>(),
        "published": set.signing.iter().count() + set.verify_only.len(),
        "refused": set.refused,
    })
}

/// The `kid` of a P-256 public point (0x04 || X || Y): derived from the key,
/// so a rotation changes it without anyone having to remember to.
fn kid_of(raw: &[u8]) -> String {
    b64(&Sha256::digest(raw)[..16])
}

/// One `-----BEGIN <label>-----` … `-----END <label>-----` block: its label
/// and its base64 body. `Err` names the block by position only.
fn pem_blocks(pem: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut open: Option<(String, String)> = None;
    for line in pem.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(label) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) {
            if open.is_some() {
                return Err(format!("verify_key_malformed: block {} is not closed", out.len() + 1));
            }
            open = Some((label.to_string(), String::new()));
        } else if let Some(label) = line.strip_prefix("-----END ").and_then(|l| l.strip_suffix("-----")) {
            match open.take() {
                Some((l, body)) if l == label => out.push((l, body)),
                _ => return Err(format!("verify_key_malformed: block {} ends without its own BEGIN line", out.len() + 1)),
            }
        } else if let Some((_, body)) = open.as_mut() {
            body.push_str(line);
        }
    }
    if open.is_some() {
        return Err(format!("verify_key_malformed: block {} is not closed", out.len() + 1));
    }
    Ok(out)
}

/// The DER prefix of a P-256 SubjectPublicKeyInfo (id-ecPublicKey,
/// prime256v1, a 66-byte bit string): what `openssl ec -pubout` writes.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// A verification-only key from one `PUBLIC KEY` block's base64 body. Only an
/// uncompressed P-256 public key is taken; anything else (another curve, a
/// private key under the wrong label, a truncated body) is refused with a
/// code naming the block's position, never its content.
fn parse_public(body: &str, n: usize) -> Result<VerifyKey, String> {
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| format!("verify_key_malformed: public key block {n} is not base64"))?;
    if der.len() != P256_SPKI_PREFIX.len() + 65 || der[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX || der[P256_SPKI_PREFIX.len()] != 0x04 {
        return Err(format!("verify_key_not_p256: public key block {n} is not an uncompressed P-256 public key"));
    }
    let raw = &der[P256_SPKI_PREFIX.len()..];
    let (x_b64, y_b64) = (b64(&raw[1..33]), b64(&raw[33..65]));
    let decoding = DecodingKey::from_ec_components(&x_b64, &y_b64)
        .map_err(|_| format!("verify_key_not_p256: public key block {n} is not a usable P-256 point"))?;
    let kid = kid_of(raw);
    Ok(VerifyKey {
        decoding,
        jwk: json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x_b64,
            "y": y_b64,
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
        }),
        kid,
    })
}

/// Parse the whole configured value: the signing key, and the `PUBLIC KEY`
/// blocks beside it.
///
/// More than one private key refuses the whole value: no key signs and
/// nothing is published (`signing_key_ambiguous`). Otherwise a value with no
/// `PUBLIC KEY` block is read exactly as before (`parse`). With some:
///
/// - a block that is neither the private key, its `EC PARAMETERS`, nor a
///   `PUBLIC KEY`, or a public block that is not a P-256 public key, or one
///   whose `kid` is already in the set, refuses the verification-only keys
///   (`verify_key_*`): the signing key alone is published;
///
/// and every refusal is logged at error, by code.
pub fn load(pem: &str) -> KeySet {
    let refuse_all = |why: String| {
        tracing::error!(reason = %why, "{SIGNING_KEY_ENV} was refused; no ES256 key is in force");
        KeySet { signing: None, verify_only: Vec::new(), refused: Some(why) }
    };
    let blocks = match pem_blocks(pem) {
        Ok(b) => b,
        Err(_) if !pem.contains("PUBLIC KEY-----") => return KeySet { signing: parse(pem), verify_only: Vec::new(), refused: None },
        Err(why) => return refuse_all(why),
    };
    let private: Vec<&(String, String)> = blocks.iter().filter(|(label, _)| label.ends_with("PRIVATE KEY")).collect();
    if private.len() > 1 {
        return refuse_all(format!(
            "signing_key_ambiguous: the value holds {} private keys; it must hold exactly one, plus public keys",
            private.len()
        ));
    }
    if !blocks.iter().any(|(label, _)| label == "PUBLIC KEY") {
        return KeySet { signing: parse(pem), verify_only: Vec::new(), refused: None };
    }
    let signing_pem: String = blocks
        .iter()
        .filter(|(label, _)| label != "PUBLIC KEY")
        .map(|(label, body)| {
            // PEM's own 64-column lines, as the parser beneath `parse` expects.
            let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
            format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
        })
        .collect();
    let signing = if private.is_empty() { None } else { parse(&signing_pem) };
    let mut verify_only = Vec::new();
    let mut refused = None;
    let mut seen: Vec<String> = signing.iter().map(|k| k.kid.clone()).collect();
    for (n, (label, body)) in blocks.iter().enumerate().map(|(i, b)| (i + 1, b)) {
        let step = match label.as_str() {
            "PUBLIC KEY" => parse_public(body, n).and_then(|k| {
                if seen.contains(&k.kid) {
                    Err(format!("verify_key_duplicate: public key block {n} names kid {} already in the set", k.kid))
                } else {
                    seen.push(k.kid.clone());
                    Ok(Some(k))
                }
            }),
            "PRIVATE KEY" | "EC PRIVATE KEY" | "EC PARAMETERS" => Ok(None),
            _ => Err(format!("verify_key_unexpected_block: block {n} is a `{label}`, not a PUBLIC KEY")),
        };
        match step {
            Ok(Some(k)) => verify_only.push(k),
            Ok(None) => {}
            Err(why) => {
                refused = Some(why);
                break;
            }
        }
    }
    if let Some(why) = &refused {
        tracing::error!(reason = %why, "{SIGNING_KEY_ENV}: its verification-only keys were refused; only the signing key is published");
        verify_only.clear();
    }
    KeySet { signing, verify_only, refused }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A generated key round-trips: sign with the private half, verify
    /// with the public components the JWKS publishes. If this passes, a
    /// third party holding only the JWKS can verify our tokens — which is
    /// the entire point of the feature.
    #[test]
    fn a_third_party_can_verify_with_only_the_published_key() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = parse(&kp.serialize_pem()).expect("a generated P-256 key must parse");

        let claims = json!({
            "sub": "persona", "iss": crate::auth::JWT_ISSUER,
            "aud": crate::auth::JWT_AUDIENCE,
            "exp": 4_102_444_800i64,
        });
        let mut header = jsonwebtoken::Header::new(ALG);
        header.kid = Some(key.kid.clone());
        let token = jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap();

        // Verify using ONLY what the JWKS exposes.
        let published = &key.jwk;
        let rebuilt = DecodingKey::from_ec_components(
            published["x"].as_str().unwrap(),
            published["y"].as_str().unwrap(),
        )
        .unwrap();
        let mut v = jsonwebtoken::Validation::new(ALG);
        v.set_issuer(&[crate::auth::JWT_ISSUER]);
        v.set_audience(&[crate::auth::JWT_AUDIENCE]);
        jsonwebtoken::decode::<serde_json::Value>(&token, &rebuilt, &v)
            .expect("the published key must verify what the private half signed");
    }

    /// The dual-accept rules, exercised through the PRODUCTION verifier.
    ///
    /// An earlier version of this test asserted against
    /// `jsonwebtoken::decode` directly and passed for the wrong reason —
    /// an EC `DecodingKey` cannot do HMAC at all, so it rejected the
    /// forgery whatever the validation allowed. Loosening the algorithm
    /// list did not fail it, which is how the vacuity showed up. It now
    /// goes through `verify_token_with`, which is the code that actually
    /// runs.
    ///
    /// **What each assertion is worth**, measured by planting the bug it
    /// describes and watching this fail:
    ///
    /// - the HS256-with-a-signing-key-present case is load-bearing. Make
    ///   the HS256 branch prefer the EC key and it fails — which is
    ///   exactly the regression that would break every login the day
    ///   asymmetric signing is switched on.
    /// - the wrong-`kid` case is load-bearing. The token is signed by the
    ///   real key and its signature is valid; only the label is wrong.
    ///   Relax the match to "any kid" and it verifies. This is the one
    ///   that matters at rotation, when the difference between a current
    ///   key and a retired one is exactly this label.
    /// - the ES256-refusal and forged-token cases do NOT fail when the
    ///   branch is broken, because `jsonwebtoken` binds key TYPE to
    ///   algorithm family and rejects an HMAC key for ES256 (and an EC
    ///   key for HS256) on its own. They are kept as a statement of
    ///   intent and a guard against a future library that is laxer, but
    ///   the honest reading is that the library, not this branch, is what
    ///   structurally prevents algorithm confusion here. The branch buys
    ///   an explained error instead of a signature failure.
    #[test]
    fn the_verifier_picks_its_key_from_the_tokens_own_algorithm() {
        use crate::auth::verify_token_with;
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key = parse(&kp.serialize_pem()).expect("a generated P-256 key must parse");
        let secret = "the-gateways-hmac-secret-not-a-real-key";
        let claims = json!({
            "sub": "persona", "role": "user", "scopes": ["read"],
            "iss": crate::auth::JWT_ISSUER, "aud": crate::auth::JWT_AUDIENCE,
            "exp": 4_102_444_800i64,
        });

        // An ES256 token verifies with the signing key, and ONLY then.
        let mut header = jsonwebtoken::Header::new(ALG);
        header.kid = Some(key.kid.clone());
        let es = jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap();
        assert!(verify_token_with(&es, secret, Some(&key)).is_ok());
        assert!(
            verify_token_with(&es, secret, None).is_err(),
            "ES256 with no signing key configured must be REFUSED, never fall back to the secret"
        );

        // An HS256 token keeps working whether or not a signing key
        // exists — login is unaffected by turning this on.
        let hs = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap();
        assert!(verify_token_with(&hs, secret, Some(&key)).is_ok());
        assert!(verify_token_with(&hs, secret, None).is_ok());

        // The alg-confusion attack: the attacker takes the published
        // public key and signs an HS256 token using it as the HMAC
        // secret. It fails because the HS256 branch uses the gateway's
        // secret and nothing else — the public key is never a key for
        // symmetric verification.
        // One spelling of the attack: the JWK's `x` coordinate. The
        // canonical version tries whatever encoding the server might
        // treat as the public key — the PEM, the DER, the full point.
        // Every variant fails for the same structural reason (the HS256
        // branch never touches public key material at all), so this is a
        // sample of the family rather than a weaker claim.
        let published = key.jwk["x"].as_str().unwrap().to_string();
        let forged = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &json!({"sub": "admin", "role": "admin", "scopes": ["admin"],
                    "iss": crate::auth::JWT_ISSUER, "aud": crate::auth::JWT_AUDIENCE,
                    "exp": 4_102_444_800i64}),
            &EncodingKey::from_secret(published.as_bytes()),
        )
        .unwrap();
        assert!(
            verify_token_with(&forged, secret, Some(&key)).is_err(),
            "a token signed with the PUBLISHED key must never verify"
        );

        // `kid` must MATCH, not merely be present. This assertion is
        // load-bearing in a way the two above are not: the token is
        // signed by the real key and its signature is perfectly valid —
        // only the `kid` is wrong. Drop the check and it verifies. That
        // is the rotation hazard in miniature: a verifier that ignores
        // `kid` cannot tell a retired key from a current one.
        let mut wrong_kid = jsonwebtoken::Header::new(ALG);
        wrong_kid.kid = Some("a-key-this-gateway-does-not-hold".into());
        let mislabelled = jsonwebtoken::encode(&wrong_kid, &claims, &key.encoding).unwrap();
        assert!(
            verify_token_with(&mislabelled, secret, Some(&key)).is_err(),
            "a validly-signed token naming an unknown kid must be refused"
        );

        // And an ES256 token with no kid at all.
        let no_kid = jsonwebtoken::encode(&jsonwebtoken::Header::new(ALG), &claims, &key.encoding).unwrap();
        assert!(verify_token_with(&no_kid, secret, Some(&key)).is_err());

        // And an algorithm we do not sign with is refused outright rather
        // than reaching a key-selection branch at all.
        let none_alg = format!(
            "{}.{}.",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        assert!(verify_token_with(&none_alg, secret, Some(&key)).is_err());
    }

    /// A dotenv file cannot hold a multi-line value, so a PEM reaches
    /// this process escaped or encoded. All three shapes must parse to
    /// the same key, or the operator stores a key, restarts, and sees an
    /// empty JWKS with nothing to explain it.
    #[test]
    fn a_pem_survives_every_shape_an_env_var_can_carry() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pem = kp.serialize_pem();

        // 1. A real multi-line PEM.
        let a = parse(&normalise_pem(&pem)).expect("multi-line PEM");
        // 2. Escaped onto one line, as a dotenv file forces.
        let escaped = pem.replace('\n', "\\n");
        assert!(!escaped.contains('\n'), "the escaped form must be single-line");
        let b = parse(&normalise_pem(&escaped)).expect("escaped PEM");
        // 3. base64 of the whole thing.
        let encoded = base64::engine::general_purpose::STANDARD.encode(pem.as_bytes());
        let c = parse(&normalise_pem(&encoded)).expect("base64 PEM");

        // Same key all three ways — compared on the published material,
        // which is what a verifier would actually use.
        assert_eq!(a.jwk["x"], b.jwk["x"]);
        assert_eq!(a.jwk["x"], c.jwk["x"]);
        assert_eq!(a.kid, b.kid);
        assert_eq!(a.kid, c.kid);
    }

    /// Garbage must report against what was configured, not vanish. An
    /// empty string reads as "unset", and "unset" is the one diagnosis
    /// that sends an operator looking in the wrong place.
    #[test]
    fn an_unusable_value_is_reported_not_erased() {
        assert_eq!(normalise_pem("   "), "");
        assert_eq!(normalise_pem("not-a-key"), "not-a-key");
        assert!(parse(&normalise_pem("not-a-key")).is_none());
    }

    #[test]
    fn a_key_that_is_set_but_broken_is_not_silently_off() {
        assert!(parse("-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----").is_none()); // leak-ok: the literal string "not a key" inside PEM armour, which is the point of the test
        assert!(parse("").is_none());
    }

    // ── rolling rotation: the key set ─────────────────────────────────

    fn keypair() -> rcgen::KeyPair {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
    }

    /// The public half as `openssl ec -pubout` writes it: a P-256
    /// SubjectPublicKeyInfo under `PUBLIC KEY` armour.
    fn public_pem(kp: &rcgen::KeyPair) -> String {
        let mut der = P256_SPKI_PREFIX.to_vec();
        der.extend_from_slice(kp.public_key_raw());
        armour("PUBLIC KEY", &der)
    }

    fn armour(label: &str, der: &[u8]) -> String {
        let b = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    fn claims() -> Value {
        json!({
            "sub": "persona", "role": "user", "scopes": ["read"],
            "iss": crate::auth::JWT_ISSUER, "aud": crate::auth::JWT_AUDIENCE,
            "exp": 4_102_444_800i64,
        })
    }

    fn sign_as(key: &SigningKey) -> String {
        let mut header = jsonwebtoken::Header::new(ALG);
        header.kid = Some(key.kid.clone());
        jsonwebtoken::encode(&header, &claims(), &key.encoding).unwrap()
    }

    /// A third party's check: pick the JWK whose `kid` the token names from
    /// the published document, rebuild the key from its public members only,
    /// verify.
    fn verify_against(doc: &Value, token: &str) -> Result<(), String> {
        let kid = jsonwebtoken::decode_header(token).map_err(|e| e.to_string())?.kid.ok_or("no kid")?;
        let jwk = doc["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == kid.as_str())
            .ok_or_else(|| format!("kid {kid} is not published"))?;
        let key = DecodingKey::from_ec_components(jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap()).unwrap();
        let mut v = jsonwebtoken::Validation::new(ALG);
        v.set_issuer(&[crate::auth::JWT_ISSUER]);
        v.set_audience(&[crate::auth::JWT_AUDIENCE]);
        jsonwebtoken::decode::<Value>(token, &key, &v).map(|_| ()).map_err(|e| e.to_string())
    }

    fn kids(doc: &Value) -> Vec<String> {
        doc["keys"].as_array().unwrap().iter().map(|k| k["kid"].as_str().unwrap().to_string()).collect()
    }

    /// A value with no `PUBLIC KEY` block is read exactly as before.
    /// Mutation: route a plain private key through the block parser and lose
    /// a shape `parse` accepts.
    #[test]
    fn a_value_with_only_the_signing_key_loads_as_before() {
        let kp = keypair();
        let pem = kp.serialize_pem();
        let set = load(&pem);
        assert_eq!(set.signing.as_ref().map(|k| k.kid.clone()), parse(&pem).map(|k| k.kid));
        assert!(set.verify_only.is_empty() && set.refused.is_none());
        assert_eq!(kids(&document(&set)).len(), 1);
    }

    /// The set serves the signing key first and every declared public key
    /// after it, public members only. Mutation: publish only the signing key.
    #[test]
    fn the_set_publishes_the_signing_key_and_each_verification_only_key() {
        let (a, b, c) = (keypair(), keypair(), keypair());
        let value = format!("{}\n{}\n{}", a.serialize_pem(), public_pem(&b), public_pem(&c));
        let set = load(&value);
        assert!(set.refused.is_none(), "{:?}", set.refused);
        let doc = document(&set);
        let current = set.signing.as_ref().expect("the private key still signs");
        assert_eq!(kids(&doc), vec![current.kid.clone(), set.verify_only[0].kid.clone(), set.verify_only[1].kid.clone()]);
        assert_eq!(current.kid, parse(&a.serialize_pem()).unwrap().kid, "the private key is the one that signs");
        for k in doc["keys"].as_array().unwrap() {
            assert!(k.get("d").is_none(), "no private member is published: {k}");
        }
        let st = status(&set);
        assert_eq!(st["published"], 3);
        assert_eq!(st["current_kid"], current.kid.as_str());
        assert_eq!(st["verify_only_kids"].as_array().unwrap().len(), 2);
        // Every shape an env var carries: the same set escaped and base64'd.
        let escaped = load(&normalise_pem(&value.replace('\n', "\\n")));
        let encoded = load(&normalise_pem(&base64::engine::general_purpose::STANDARD.encode(value.as_bytes())));
        assert_eq!(kids(&document(&escaped)), kids(&doc));
        assert_eq!(kids(&document(&encoded)), kids(&doc));
    }

    /// The three steps of a rolling rotation, each verified as a third party
    /// would and through the gateway's own verifier. Mutation: drop the
    /// verification-only keys from `decoding_for` (step 2 then refuses what
    /// the old key signed), or match any key regardless of `kid` (step 3 then
    /// accepts it).
    #[test]
    fn a_rolling_rotation_keeps_every_token_verifiable_until_its_key_is_removed() {
        use crate::auth::verify_token_with_keys;
        let secret = "the-gateways-hmac-secret-not-a-real-key";
        let (old, new) = (keypair(), keypair());
        let old_key = parse(&old.serialize_pem()).unwrap();
        let new_key = parse(&new.serialize_pem()).unwrap();
        let by_old = sign_as(&old_key);
        let by_new = sign_as(&new_key);

        // Step 1: the old key signs, the new one is published ahead of use.
        let step1 = load(&format!("{}\n{}", old.serialize_pem(), public_pem(&new)));
        assert!(verify_against(&document(&step1), &by_old).is_ok());
        assert!(verify_against(&document(&step1), &by_new).is_ok(), "the new key is known before it signs");
        assert!(verify_token_with_keys(&by_old, secret, step1.signing.as_ref(), &step1.verify_only).is_ok());

        // Step 2: the new key signs; what the old one signed still verifies.
        let step2 = load(&format!("{}\n{}", new.serialize_pem(), public_pem(&old)));
        assert_eq!(step2.signing.as_ref().unwrap().kid, new_key.kid);
        assert!(verify_against(&document(&step2), &by_old).is_ok());
        assert!(verify_against(&document(&step2), &by_new).is_ok());
        assert!(verify_token_with_keys(&by_old, secret, step2.signing.as_ref(), &step2.verify_only).is_ok());
        assert!(verify_token_with_keys(&by_new, secret, step2.signing.as_ref(), &step2.verify_only).is_ok());

        // Step 3: the old public half is gone, and so is everything it signed.
        let step3 = load(&new.serialize_pem());
        assert!(verify_against(&document(&step3), &by_old).is_err());
        let refused = verify_token_with_keys(&by_old, secret, step3.signing.as_ref(), &step3.verify_only).unwrap_err();
        assert!(refused.contains(&old_key.kid), "{refused}");
        assert!(verify_token_with_keys(&by_new, secret, step3.signing.as_ref(), &step3.verify_only).is_ok());
    }

    /// Two private keys: which one signs is not this module's guess, so the
    /// whole value is refused and nothing is published. Mutation: sign with
    /// the first private key found.
    #[test]
    fn a_second_private_key_refuses_the_whole_value_and_publishes_nothing() {
        let (a, b, c) = (keypair(), keypair(), keypair());
        let set = load(&format!("{}\n{}\n{}", a.serialize_pem(), b.serialize_pem(), public_pem(&c)));
        assert!(set.signing.is_none() && set.verify_only.is_empty());
        assert!(set.refused.as_deref().unwrap_or("").starts_with("signing_key_ambiguous"), "{:?}", set.refused);
        assert_eq!(document(&set), json!({"keys": []}));
    }

    /// A private key under `PUBLIC KEY` armour, a key on another shape, a body
    /// that is not base64 and a block of another kind each refuse the
    /// verification-only keys by code, publish none of them, name no key
    /// material, and leave the signing key in force. Mutation: skip the
    /// SubjectPublicKeyInfo check, or keep the keys parsed before the bad one.
    #[test]
    fn a_bad_verification_only_block_is_refused_by_code_and_never_published() {
        let (a, b, c) = (keypair(), keypair(), keypair());
        let signing_kid = parse(&a.serialize_pem()).unwrap().kid;
        let disguised = {
            // The PKCS#8 DER of a private key, armoured as if it were public.
            let body: String = c.serialize_pem().lines().map(str::trim).filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD.decode(body).unwrap();
            armour("PUBLIC KEY", &der)
        };
        let cases = [
            (disguised.clone(), "verify_key_not_p256"),
            ("-----BEGIN PUBLIC KEY-----\n%%%not base64%%%\n-----END PUBLIC KEY-----\n".to_string(), "verify_key_malformed"),
            (armour("PUBLIC KEY", &[0x30, 0x03, 0x02, 0x01, 0x00]), "verify_key_not_p256"),
            (armour("CERTIFICATE", &[0x30, 0x00]), "verify_key_unexpected_block"),
        ];
        for (bad, code) in cases {
            let set = load(&format!("{}\n{}\n{}", a.serialize_pem(), public_pem(&b), bad));
            let why = set.refused.clone().unwrap_or_default();
            assert!(why.starts_with(code), "{code}: {why}");
            assert!(set.verify_only.is_empty(), "{code}: no verification-only key is kept");
            assert_eq!(kids(&document(&set)), vec![signing_kid.clone()], "{code}: only the signing key is published");
            assert!(!why.contains(&disguised.lines().nth(1).unwrap()[..16]), "the refusal names no key material");
        }
        // The disguised private key's public point is never in the set.
        let set = load(&format!("{}\n{}", a.serialize_pem(), disguised));
        let c_kid = kid_of(c.public_key_raw());
        assert!(!kids(&document(&set)).contains(&c_kid));
    }

    /// One key listed twice, or the signing key's own public half listed
    /// beside it, is refused by code. Mutation: drop the duplicate check.
    #[test]
    fn a_duplicate_kid_is_refused() {
        let (a, b) = (keypair(), keypair());
        let twice = load(&format!("{}\n{}\n{}", a.serialize_pem(), public_pem(&b), public_pem(&b)));
        assert!(twice.refused.as_deref().unwrap_or("").starts_with("verify_key_duplicate"), "{:?}", twice.refused);
        assert!(twice.verify_only.is_empty());
        let own = load(&format!("{}\n{}", a.serialize_pem(), public_pem(&a)));
        assert!(own.refused.as_deref().unwrap_or("").starts_with("verify_key_duplicate"), "{:?}", own.refused);
        assert_eq!(kids(&document(&own)).len(), 1);
    }

    /// With several verification-only keys, the token's `kid` picks the one
    /// key that verifies it: C's token naming C verifies, the same signature
    /// under B's `kid` is checked against B and refused, and a `kid` that is
    /// in no key of the set is refused by name. Mutation: let `decoding_for`
    /// take a verification-only key whose `kid` is not the token's.
    #[test]
    fn the_token_kid_picks_the_one_verification_only_key_it_names() {
        use crate::auth::verify_token_with_keys;
        let secret = "the-gateways-hmac-secret-not-a-real-key";
        let (a, b, c) = (keypair(), keypair(), keypair());
        let set = load(&format!("{}\n{}\n{}", a.serialize_pem(), public_pem(&b), public_pem(&c)));
        assert!(set.refused.is_none(), "{:?}", set.refused);
        let c_key = parse(&c.serialize_pem()).unwrap();
        let b_kid = parse(&b.serialize_pem()).unwrap().kid;
        assert_eq!(set.verify_only.iter().map(|k| k.kid.clone()).collect::<Vec<_>>(), vec![b_kid.clone(), c_key.kid.clone()]);
        // C's signature, under whatever `kid` the header names.
        let signed_by_c_as = |kid: &str| {
            let mut header = jsonwebtoken::Header::new(ALG);
            header.kid = Some(kid.to_string());
            jsonwebtoken::encode(&header, &claims(), &c_key.encoding).unwrap()
        };
        let verify = |token: &str| verify_token_with_keys(token, secret, set.signing.as_ref(), &set.verify_only);

        assert!(verify(&sign_as(&c_key)).is_ok(), "C's token naming C verifies");
        assert!(verify(&signed_by_c_as(&b_kid)).is_err(), "C's signature under B's kid is refused");
        let unknown = "a-kid-no-key-in-the-set-has";
        match verify(&signed_by_c_as(unknown)) {
            Err(e) => assert!(e.contains(unknown) && e.contains("is not a key this gateway signs with or publishes"), "{e}"),
            Ok(_) => panic!("a kid in no key of the set must be refused"),
        }
    }

    #[test]
    fn no_key_configured_publishes_an_empty_set_not_an_error() {
        // Shape, not state: `jwks_document` must always be a valid JWKS.
        let doc = jwks_document();
        assert!(doc.get("keys").and_then(|k| k.as_array()).is_some());
    }
}
