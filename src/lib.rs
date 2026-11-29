//! Talaan's own HTTP API, built on the event log:
//! - `GET /api/v1/search`  — LDAP-style search, optionally `asOf` a past point (time travel)
//! - `GET /api/v1/history` — every change to one entry: who, when, and the state after
//! - `GET /api/v1/events`  — the durable change feed (secrets redacted)
//! - `GET /api/v1/backup`  — the raw log for `talaan backup` (admin only)
//!
//! Errors are RFC 9457 `application/problem+json`. Authentication: `Bearer <api token>`
//! or `Basic` with a directory login.

// Handlers return axum's Response as the error: it is what they send anyway.
#![allow(clippy::result_large_err)]

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use talaan_core::{AsOf, DirError, Directory, Entry, Filter, Principal, Scope, domain::filter};

type Dir = Arc<Directory>;
type Q = Query<HashMap<String, String>>;

pub fn router(dir: Dir) -> Router {
    Router::new()
        .route("/api/v1/search", get(search))
        .route("/api/v1/history", get(history))
        .route("/api/v1/events", get(events))
        .route("/api/v1/backup", get(backup))
        .with_state(dir)
}

fn problem(status: StatusCode, detail: &str) -> Response {
    let body = json!({ "type": "about:blank", "title": status.canonical_reason(), "status": status.as_u16(), "detail": detail });
    let mut r = (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        body.to_string(),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer, Basic realm=\"talaan\""),
        );
    }
    r
}

fn dir_err(e: DirError) -> Response {
    let status = match &e {
        DirError::NoSuchObject => StatusCode::NOT_FOUND,
        DirError::AlreadyExists | DirError::NotAllowedOnNonLeaf => StatusCode::CONFLICT,
        DirError::InsufficientAccess => StatusCode::FORBIDDEN,
        DirError::InvalidCredentials => StatusCode::UNAUTHORIZED,
        DirError::Internal(m) => {
            tracing::error!(error = %m, "internal error");
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
        _ => StatusCode::BAD_REQUEST,
    };
    problem(status, &e.to_string())
}

/// Authenticate, then run `f` off the async threads (Argon2 and storage are blocking).
async fn authed(
    d: &Dir,
    h: &HeaderMap,
    f: impl FnOnce(&Directory, Principal) -> Result<Value, DirError> + Send + 'static,
) -> Response {
    let auth = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let d = d.clone();
    let r = tokio::task::spawn_blocking(move || {
        let who = d.authenticate_http(&auth)?;
        f(&d, who)
    })
    .await
    .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => dir_err(e),
    }
}

pub fn entry_json(e: &Entry) -> Value {
    let attrs: serde_json::Map<String, Value> = e
        .attrs
        .values()
        .map(|a| (a.name.clone(), json!(a.values)))
        .collect();
    json!({ "dn": e.dn, "attributes": attrs })
}

/// `?base=&scope=sub&filter=(uid=*)&attrs=cn,mail&asOf=<seq|RFC3339>`
async fn search(State(d): State<Dir>, h: HeaderMap, Query(q): Q) -> Response {
    let base = q
        .get("base")
        .cloned()
        .unwrap_or_else(|| d.suffix().to_string());
    let scope = match q.get("scope").map(String::as_str).unwrap_or("sub") {
        "base" => Scope::Base,
        "one" => Scope::One,
        "sub" => Scope::Sub,
        "children" => Scope::Children,
        _ => {
            return problem(
                StatusCode::BAD_REQUEST,
                "scope must be base, one, sub or children",
            );
        }
    };
    let f = match q.get("filter") {
        Some(s) => match filter::parse(s) {
            Ok(f) => f,
            Err(m) => return problem(StatusCode::BAD_REQUEST, &format!("filter: {m}")),
        },
        None => Filter::Present("objectClass".into()),
    };
    let as_of = match q.get("asOf") {
        Some(v) => match AsOf::parse(v) {
            Some(a) => Some(a),
            None => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "asOf must be a sequence number or RFC 3339 time",
                );
            }
        },
        None => None,
    };
    let attrs: Vec<String> = q
        .get("attrs")
        .map(|a| a.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    authed(&d, &h, move |d, who| {
        Ok(Value::Array(
            d.search(&who, &base, scope, &f, &attrs, as_of)?
                .iter()
                .map(entry_json)
                .collect(),
        ))
    })
    .await
}

/// `?dn=uid=juan,ou=people,dc=example,dc=org`
async fn history(State(d): State<Dir>, h: HeaderMap, Query(q): Q) -> Response {
    let Some(target) = q.get("dn").cloned() else {
        return problem(StatusCode::BAD_REQUEST, "dn is required");
    };
    authed(&d, &h, move |d, who| Ok(json!(d.history(&who, &target)?))).await
}

/// `?after=<seq>&limit=100`
async fn events(State(d): State<Dir>, h: HeaderMap, Query(q): Q) -> Response {
    let after = q.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(100);
    authed(&d, &h, move |d, who| {
        Ok(json!(d.events_after(&who, after, limit)?))
    })
    .await
}

/// `?after=<seq>&limit=1000` — like `events`, but with password hashes, for `talaan backup`.
async fn backup(State(d): State<Dir>, h: HeaderMap, Query(q): Q) -> Response {
    let after = q.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(1000);
    authed(&d, &h, move |d, who| {
        Ok(json!(d.export_after(&who, after, limit)?))
    })
    .await
}
