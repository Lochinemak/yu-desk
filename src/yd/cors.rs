//! Letting web pages on other sites use the API: RustDesk's public web client at
//! `https://rustdesk.com/web`, and any origin the administrator adds.
//!
//! The browser asks first (a preflight `OPTIONS`) and then only shows the page the answer
//! when it names the page's origin. Signing in still takes a password or a token; this only
//! decides which sites' pages may make the requests.

use super::{
    audit::{self, Op},
    http::{ApiError, ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use axum::{
    body::Body,
    extract::Extension,
    http::{header, HeaderValue, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{log, ResultType};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};

const KEY: &str = "web_client";
const PUBLIC_ORIGINS: [&str; 2] = ["https://rustdesk.com", "https://www.rustdesk.com"];
const MAX_ORIGINS: usize = 20;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct CorsSettings {
    /// RustDesk's public web client.
    pub(crate) public: bool,
    /// More origins, such as `https://desk.example.org`.
    pub(crate) origins: Vec<String>,
}

impl CorsSettings {
    fn allows(&self, origin: &str) -> bool {
        (self.public && PUBLIC_ORIGINS.contains(&origin)) || self.origins.iter().any(|x| x == origin)
    }
}

pub(crate) async fn load(db: &super::db::Db) -> ResultType<CorsSettings> {
    Ok(match db.meta(KEY).await? {
        Some(x) if !x.is_empty() => serde_json::from_str(&x)?,
        _ => CorsSettings::default(),
    })
}

/// `scheme://host[:port]` and nothing else, as browsers send it.
fn valid_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")) else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 253
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || "-.:[]".contains(c))
}

fn allow(headers: &mut axum::http::HeaderMap, origin: &HeaderValue) {
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    headers.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true"));
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
}

/// Answers preflights and marks the answers to allowed origins. Applies to `/api/` only.
pub(crate) async fn layer(req: Request<Body>, next: Next<Body>) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let allowed = match (&origin, req.extensions().get::<Yd>()) {
        (Some(origin), Some(yd)) if req.uri().path().starts_with("/api/") => origin
            .to_str()
            .is_ok_and(|o| yd.cors.read().unwrap().allows(o)),
        _ => false,
    };
    let Some(origin) = origin.filter(|_| allowed) else {
        return next.run(req).await;
    };
    let preflight = req.method() == Method::OPTIONS
        && req.headers().contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if !preflight {
        let mut res = next.run(req).await;
        allow(res.headers_mut(), &origin);
        return res;
    }
    let mut res = StatusCode::NO_CONTENT.into_response();
    let h = res.headers_mut();
    allow(h, &origin);
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Origin, Content-Type, Accept, Authorization"),
    );
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    // A server on a home network, reached from the public page: Chrome asks for this.
    if req.headers().get("access-control-request-private-network").is_some_and(|v| v == "true") {
        h.insert("access-control-allow-private-network", HeaderValue::from_static("true"));
    }
    res
}

// ------------------------------------------------------------------ API

pub(crate) async fn get_settings(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let s = yd.cors.read().unwrap().clone();
    Ok(Json(json!(s)))
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let mut s: CorsSettings = body.json()?;
    s.origins = s
        .origins
        .iter()
        .map(|x| x.trim().trim_end_matches('/').to_owned())
        .filter(|x| !x.is_empty())
        .collect();
    s.origins.dedup();
    if s.origins.len() > MAX_ORIGINS {
        return Err(ApiError::msg(format!("At most {MAX_ORIGINS} origins")));
    }
    if let Some(bad) = s.origins.iter().find(|x| !valid_origin(x)) {
        return Err(ApiError::msg(format!("Not an origin (https://host[:port]): {bad}")));
    }
    yd.db.set_meta(KEY, &serde_json::to_string(&s).map_err(|_| ApiError::internal())?).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "web_client", json!(s)).await;
    log::info!("{} set the web client origins: public {}, {:?}", authed.user.name, s.public, s.origins);
    *yd.cors.write().unwrap() = s.clone();
    Ok(Json(json!(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        let s = CorsSettings { public: true, origins: vec!["https://desk.example.org:8443".into()] };
        assert!(s.allows("https://rustdesk.com"));
        assert!(s.allows("https://desk.example.org:8443"));
        assert!(!s.allows("http://rustdesk.com"));
        assert!(!s.allows("https://rustdesk.com.evil.example"));
        assert!(!CorsSettings::default().allows("https://rustdesk.com"));
        assert!(valid_origin("https://desk.example.org:8443"));
        assert!(valid_origin("http://[::1]:3000"));
        for bad in ["desk.example.org", "https://", "https://a/b", "https://a b", "ftp://a"] {
            assert!(!valid_origin(bad), "{bad}");
        }
    }
}
