// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The answer to a client that goes looking for a sign-in.
//!
//! The two MCP doors (`/mcp/user`, `/mcp/operator`) take a service key in
//! the `Authorization: Bearer` header and nothing else: there is no OAuth
//! sign-in. An MCP client with no key, or one that was refused, tries OAuth
//! discovery anyway (`/.well-known/oauth-protected-resource`,
//! `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`)
//! and then dynamic client registration (`POST /register`). Those used to
//! fall through to the router's bare 404 or, for `/register`, to the auth
//! layer's generic 401, and the client reported "sign-in failed" with no
//! hint that a header was all it needed.
//!
//! Now they answer a 404 with a fixed JSON body that says so. It stays a
//! 404 on purpose: a 200 would tell the client OAuth exists. The body is a
//! constant, so it carries no host name, no version and nothing echoed from
//! the request, and the handler reads no header, so the answer is the same
//! whether or not the caller holds a valid key.
//!
//! The 401 the doors themselves return uses [`NO_SIGN_IN`] too. No
//! `WWW-Authenticate` header is ever added: one naming a resource-metadata
//! URL is exactly what sends a client into OAuth discovery.

use axum::{
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

/// The first two sentences: what the door takes. Prepended to a door's own
/// refusal text where that text already names how to mint the right key.
pub(crate) const NO_SIGN_IN: &str =
    "This server has no sign-in. Its MCP doors take a service key in the Authorization header (Bearer).";

/// The whole sentence, with the command a person runs to get a key.
pub(crate) const NO_SIGN_IN_FULL: &str =
    "This server has no sign-in. Its MCP doors take a service key in the Authorization header (Bearer). Create one with: noo security service-key self --name <client>";

/// Discovery documents an OAuth client reads. Each is also matched with a
/// path appended (`…/oauth-protected-resource/mcp/user`, RFC 9728 style).
const DISCOVERY_ROOTS: &[&str] = &[
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
];

/// Dynamic client registration (RFC 7591), the default path a client tries
/// when discovery found nothing.
pub(crate) const REGISTER_PATH: &str = "/register";

/// Is `path` one an OAuth-minded client probes for?
pub(crate) fn is_sign_in_probe(path: &str) -> bool {
    path == REGISTER_PATH
        || DISCOVERY_ROOTS.iter().any(|root| {
            path == *root || path.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
        })
}

/// The constant 404 body.
pub(crate) fn body() -> serde_json::Value {
    json!({ "error": "no_sign_in", "message": NO_SIGN_IN_FULL })
}

/// The router's fallback: the sign-in answer for the probe paths, the
/// router's own empty 404 for everything else. Takes only the URI, never a
/// header, so what a caller presents cannot change the answer.
pub(crate) async fn fallback(uri: Uri) -> Response {
    if is_sign_in_probe(uri.path()) {
        (StatusCode::NOT_FOUND, Json(body())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;

    /// Serve the real fallback on a loopback port; the base URL.
    async fn serve() -> String {
        let app: Router = Router::new().fallback(fallback);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, app).await });
        base
    }

    async fn answer(req: reqwest::RequestBuilder) -> (u16, bool, String) {
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        let www = r.headers().contains_key("www-authenticate");
        (status, www, r.text().await.unwrap())
    }

    #[tokio::test]
    async fn every_oauth_discovery_path_answers_404_with_the_no_sign_in_body() {
        let base = serve().await;
        let http = reqwest::Client::new();
        let get_paths = [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp/user",
            "/.well-known/oauth-protected-resource/mcp/operator",
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-authorization-server/mcp/user",
            "/.well-known/oauth-authorization-server/mcp/operator",
            "/.well-known/openid-configuration",
            "/.well-known/openid-configuration/mcp/user",
        ];
        for p in get_paths {
            let (status, www, text) = answer(http.get(format!("{base}{p}"))).await;
            assert_eq!(status, 404, "{p}");
            assert!(!www, "{p} must not advertise OAuth with WWW-Authenticate");
            let v: serde_json::Value = serde_json::from_str(&text).expect(p);
            assert_eq!(v, body(), "{p}");
            assert_eq!(v["error"], "no_sign_in");
            assert!(v["message"].as_str().unwrap().contains("Authorization header"), "{p}");
        }
        let (status, _, text) = answer(http.post(format!("{base}/register")).body("{}")).await;
        assert_eq!(status, 404);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), body());
    }

    #[tokio::test]
    async fn the_no_sign_in_answer_is_the_same_with_and_without_a_key() {
        let base = serve().await;
        let http = reqwest::Client::new();
        for p in ["/.well-known/oauth-protected-resource", "/.well-known/openid-configuration", "/register"] {
            let bare = answer(http.get(format!("{base}{p}"))).await;
            let keyed = answer(
                http.get(format!("{base}{p}")).header("authorization", "Bearer sk-anything-at-all"),
            )
            .await;
            let other = answer(
                http.get(format!("{base}{p}")).header("authorization", "Basic dXNlcjpwdw=="),
            )
            .await;
            assert_eq!(bare, keyed, "{p}: a bearer changed the answer");
            assert_eq!(bare, other, "{p}: another credential changed the answer");
        }
        // And the handler cannot read one: it takes the URI only.
        let own = crate::test_src::own_code(include_str!("door_signin.rs"));
        let sig = &own[own.find("async fn fallback(").expect("fallback")..];
        let sig = &sig[..sig.find('{').unwrap()];
        assert!(!sig.contains("Header") && !sig.contains("State"), "{sig}");
    }

    #[tokio::test]
    async fn an_ordinary_unknown_path_keeps_the_routers_empty_404() {
        let base = serve().await;
        let http = reqwest::Client::new();
        for p in ["/nope", "/.well-known/other", "/registered", "/.well-known/oauth-protected-resourcex"] {
            let (status, _, text) = answer(http.get(format!("{base}{p}"))).await;
            assert_eq!(status, 404, "{p}");
            assert_eq!(text, "", "{p} must not get the sign-in body");
        }
    }

    #[test]
    fn the_body_is_a_constant_that_names_the_real_command_and_no_machine() {
        let msg = body()["message"].as_str().unwrap().to_string();
        assert!(msg.starts_with(NO_SIGN_IN));
        assert!(NO_SIGN_IN_FULL.starts_with(NO_SIGN_IN));
        assert!(msg.contains("noo security service-key self --name <client>"));
        for banned in ["http", "://", ".ts.net", "100."] {
            assert!(!msg.contains(banned), "{banned}");
        }
    }

    #[test]
    fn the_register_path_is_reachable_without_a_credential() {
        assert!(crate::auth::passes_without_bearer_check(REGISTER_PATH, false, false));
        assert!(crate::auth::passes_without_bearer_check("/.well-known/oauth-protected-resource/mcp/user", true, false));
    }

    #[test]
    fn the_router_mounts_the_fallback_and_never_a_www_authenticate_header() {
        let router_src = crate::test_src::own_code(include_str!("routes/mod.rs"));
        let build = crate::test_src::fn_body(&router_src, "pub fn build_router(");
        assert!(build.contains(".fallback(crate::door_signin::fallback)"));
        let own = crate::test_src::own_code(include_str!("door_signin.rs"));
        assert!(!own.to_ascii_lowercase().contains("www_authenticate"));
        let ext = crate::test_src::own_code(include_str!("mcp_external.rs"));
        let loc = crate::test_src::own_code(include_str!("mcp_local.rs"));
        for src in [&ext, &loc] {
            assert!(!src.to_ascii_lowercase().contains("www_authenticate"));
            assert!(!src.to_ascii_lowercase().contains("www-authenticate"));
        }
    }
}
