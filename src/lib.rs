//! Talaan's own HTTP API, built on the event log:
//! - `GET /api/v1/search`  — LDAP-style search, optionally `asOf` a past point (time travel)
//! - `GET /api/v1/history` — every change to one entry: who, when, and the state after
//! - `GET /api/v1/events`  — the durable change feed (secrets redacted)
//! - `GET /api/v1/backup`  — the raw log for `talaan backup` and replicas (admin only);
//!   `wait=<seconds>` long-polls for the next event;
//!   the `X-Talaan-Head` header carries the newest sequence number
//! - `POST /api/v1/bind-failures` — replicas report failed logins (cluster-wide lockout)
//!
//! Errors are RFC 9457 `application/problem+json`. Authentication: `Bearer <api token>`
//! or `Basic` with a directory login.

// Handlers return axum's Response as the error: it is what they send anyway.
#![allow(clippy::result_large_err)]

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use talaan_core::{
    AsOf, Client, DirError, Directory, Entry, Filter, Principal, Scope, SearchEnd, domain::filter,
};

type Dir = Arc<Directory>;
type Q = Query<HashMap<String, String>>;

pub fn router(dir: Dir) -> Router {
    Router::new()
        .route("/api/v1/search", get(search))
        .route("/api/v1/history", get(history))
        .route("/api/v1/events", get(events))
        .route("/api/v1/backup", get(backup))
        .route("/api/v1/bind-failures", axum::routing::post(bind_failure))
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
        DirError::Throttled { retry_ms, .. } => {
            let mut r = problem(StatusCode::TOO_MANY_REQUESTS, &e.to_string());
            if let Ok(v) = HeaderValue::from_str(&retry_ms.div_ceil(1000).to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return r;
        }
        DirError::Referral(_) | DirError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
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
    caller: Caller,
    f: impl FnOnce(&Directory, Principal) -> Result<Value, DirError> + Send + 'static,
) -> Response {
    let d = d.clone();
    let r = tokio::task::spawn_blocking(move || {
        d.throttle(&caller.client)?;
        let who = d.authenticate_http(&caller.client, &caller.auth)?;
        f(&d, who)
    })
    .await
    .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => dir_err(e),
    }
}

/// Who is calling: the `Authorization` header and the client address. The server's
/// middleware puts `Client` in the request extensions; it is never read from a header.
#[derive(Clone)]
pub struct Caller {
    pub client: Client,
    pub auth: String,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Caller {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Caller {
            client: parts
                .extensions
                .get::<Client>()
                .copied()
                .unwrap_or_default(),
            auth: parts
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string(),
        })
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
async fn search(State(d): State<Dir>, caller: Caller, Query(q): Q) -> Response {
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
    let d = d.clone();
    let r = tokio::task::spawn_blocking(move || {
        d.throttle(&caller.client)?;
        let who = d.authenticate_http(&caller.client, &caller.auth)?;
        let (found, _, end) =
            d.search_bounded(&who, &base, scope, &f, &attrs, as_of, false, false)?;
        Ok::<_, DirError>((Value::Array(found.iter().map(entry_json).collect()), end))
    })
    .await
    .unwrap_or_else(|e| Err(DirError::Internal(e.to_string())));
    match r {
        Ok((v, end)) => with_search_limit(Json(v).into_response(), end),
        Err(e) => dir_err(e),
    }
}

/// A result cut by the server's search limits (not for the admin or `[limits] exempt`): the
/// entries found, and `X-Talaan-Search-Limit: size` or `time` so a client knows it's partial.
pub fn with_search_limit(mut r: Response, end: SearchEnd) -> Response {
    let v = match end {
        SearchEnd::Complete => return r,
        SearchEnd::SizeLimit => "size",
        SearchEnd::TimeLimit => "time",
    };
    r.headers_mut().insert(
        axum::http::HeaderName::from_static("x-talaan-search-limit"),
        axum::http::HeaderValue::from_static(v),
    );
    r
}

/// `?dn=uid=juan,ou=people,dc=example,dc=org`
async fn history(State(d): State<Dir>, caller: Caller, Query(q): Q) -> Response {
    let Some(target) = q.get("dn").cloned() else {
        return problem(StatusCode::BAD_REQUEST, "dn is required");
    };
    authed(&d, caller, move |d, who| {
        Ok(json!(d.history(&who, &target)?))
    })
    .await
}

/// `?after=<seq>&limit=100`
async fn events(State(d): State<Dir>, caller: Caller, Query(q): Q) -> Response {
    let after = q.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(100);
    let r = authed(&d, caller, move |d, who| {
        Ok(json!(d.events_after(&who, after, limit)?))
    })
    .await;
    let s = d.store();
    with_log_headers(r, s.head().unwrap_or(0), s.compacted_before())
}

/// `?after=<seq>&limit=1000` — like `events`, but with password hashes, for `talaan backup`.
async fn backup(State(d): State<Dir>, caller: Caller, Query(q): Q) -> Response {
    let after = q.get("after").and_then(|v| v.parse().ok()).unwrap_or(0);
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(1000);
    // Long-poll: with `wait=<seconds>`, hold the request until an event after `after` exists.
    let wait = q
        .get("wait")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        .min(30);
    let r = authed(&d, caller, move |d, who| {
        let events = d.export_after(&who, after, limit)?;
        if events.is_empty() && wait > 0 {
            d.wait_for_events(after, std::time::Duration::from_secs(wait))?;
            return Ok(json!(d.export_after(&who, after, limit)?));
        }
        Ok(json!(events))
    })
    .await;
    let s = d.store();
    with_log_headers(r, s.head().unwrap_or(0), s.compacted_before())
}

/// On a successful page of the log: `x-talaan-head`, so a replica can report how far behind it
/// is, and `x-talaan-compacted-before`, where compaction cut the history (0: never), so it
/// refuses time travel below that point as this server does. If that can't be read, 503 rather
/// than a page without it: a replica would take a missing boundary for "never compacted" and
/// answer time travel this server refuses; it retries the same page instead.
fn with_log_headers(
    mut r: Response,
    head: u64,
    compacted_before: Result<u64, talaan_core::application::ports::StoreError>,
) -> Response {
    if r.status().is_success() {
        let Ok(compacted_before) = compacted_before else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        for (name, v) in [
            ("x-talaan-head", head),
            ("x-talaan-compacted-before", compacted_before),
        ] {
            if let Ok(v) = HeaderValue::from_str(&v.to_string()) {
                r.headers_mut().insert(name, v);
            }
        }
    }
    r
}

/// `POST /api/v1/bind-failures` `{"dn": "...", "ip": "..."}` — a read replica reports a failed
/// login, so lockouts apply across the cluster. Admin only.
async fn bind_failure(State(d): State<Dir>, caller: Caller, body: axum::body::Bytes) -> Response {
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return problem(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}")),
    };
    let Some(dn) = v.get("dn").and_then(Value::as_str).map(str::to_string) else {
        return problem(StatusCode::BAD_REQUEST, "dn is required");
    };
    let ip = v
        .get("ip")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok());
    authed(&d, caller, move |d, who| {
        d.record_remote_bind_failure(&who, &dn, ip)?;
        Ok(json!({ "recorded": true }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_result_says_so_in_a_header() {
        let h = |end| {
            with_search_limit(Json(Value::Array(vec![])).into_response(), end)
                .headers()
                .get("x-talaan-search-limit")
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(h(SearchEnd::Complete), None);
        assert_eq!(h(SearchEnd::SizeLimit).as_deref(), Some("size"));
        assert_eq!(h(SearchEnd::TimeLimit).as_deref(), Some("time"));
    }

    #[test]
    fn a_log_page_carries_the_head_and_the_compaction_boundary() {
        use talaan_core::application::ports::StoreError;
        let hs = |r: Response| {
            ["x-talaan-head", "x-talaan-compacted-before"]
                .map(|n| r.headers().get(n).map(|v| v.to_str().unwrap().to_string()))
        };
        let page = || Json(Value::Array(vec![])).into_response();
        let ok = with_log_headers(page(), 42, Ok(7));
        assert_eq!(hs(ok), [Some("42".into()), Some("7".into())]);
        let never = with_log_headers(page(), 3, Ok(0));
        assert_eq!(hs(never)[1].as_deref(), Some("0"), "0: never compacted");
        let refused = with_log_headers(StatusCode::FORBIDDEN.into_response(), 42, Ok(7));
        assert_eq!(
            hs(refused),
            [None, None],
            "only on a page the caller may read"
        );
        // The boundary can't be read: no page at all (503, retried), never one that says 0.
        let unknown = with_log_headers(page(), 42, Err(StoreError("disk".into())));
        assert_eq!(unknown.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hs(unknown)[1], None);
    }
}
