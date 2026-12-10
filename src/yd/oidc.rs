//! Signing in through an OpenID Connect provider such as Logto.
//!
//! The desktop client cannot receive a browser redirect, so the flow has three parts:
//! the client asks for a sign-in address (`/api/oidc/auth`) and opens it in a browser, the
//! provider sends the browser back to us (`/api/oidc/callback`), and meanwhile the client
//! polls `/api/oidc/auth-query` until the login it asked for has been completed.
//!
//! Whoever starts a sign-in can hand its address to somebody else, and a person already
//! signed in at the provider would complete it with one click on a link. So the browser that
//! comes back is asked to confirm which device is being signed in, unless it is provably the
//! browser that started the sign-in (the web console, recognised by a cookie).

use super::{
    audit::{self, Op},
    auth,
    config::OidcConfig,
    db::{Db, NewUser, User, UserPatch, STATUS_NORMAL},
    http::{auth_body, ApiError, ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use axum::{
    extract::{Extension, Form, Query},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use hbb_common::{bail, log, tokio::sync::RwLock, ResultType};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// How long somebody has to finish signing in at the provider.
const PENDING_TTL: Duration = Duration::from_secs(600);
const MAX_PENDING: usize = 2000;
/// The exact wording matters: the desktop client keeps polling only while it sees this text.
const NOT_YET: &str = "No authed oidc is found";

struct Meta {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    /// Whether the client secret goes in the Authorization header instead of the form.
    basic_auth: bool,
}

struct Pending {
    state: String,
    nonce: String,
    verifier: String,
    redirect_uri: String,
    device_id: String,
    device_uuid: String,
    device_info: Value,
    /// Started from the web console, which continues in the same browser tab.
    browser: bool,
    /// Value of the cookie given to the browser that started the sign-in.
    binder: String,
    /// Address the sign-in was started from, shown to whoever is asked to confirm it.
    ip: String,
    /// Set once the provider has vouched for somebody who still has to confirm: the one-time
    /// token of the confirmation form and what the provider said about them.
    confirm: Option<(String, Value)>,
    created: Instant,
    /// The login reply once the browser part is done, or why it failed.
    outcome: Option<Result<Value, String>>,
}

pub(crate) struct Provider {
    pub(crate) cfg: OidcConfig,
    http: reqwest::Client,
    meta: RwLock<Option<Arc<Meta>>>,
    jwks: RwLock<Option<Arc<Value>>>,
    pending: Mutex<HashMap<String, Pending>>,
}

fn str_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

fn b64url(input: &str) -> ResultType<Vec<u8>> {
    Ok(base64::decode_config(
        input.trim_end_matches('='),
        base64::URL_SAFE_NO_PAD,
    )?)
}

/// Builds the key for one entry of the provider's key set.
fn decoding_key(jwk: &Value) -> ResultType<DecodingKey> {
    match str_of(jwk, "kty") {
        "RSA" => Ok(DecodingKey::from_rsa_components(
            str_of(jwk, "n"),
            str_of(jwk, "e"),
        )?),
        "EC" => {
            // Uncompressed curve point, the form the verifier takes.
            let mut point = vec![4u8];
            point.extend(b64url(str_of(jwk, "x"))?);
            point.extend(b64url(str_of(jwk, "y"))?);
            Ok(DecodingKey::from_ec_der(&point))
        }
        "OKP" => Ok(DecodingKey::from_ed_der(&b64url(str_of(jwk, "x"))?)),
        other => bail!("Unsupported key type {other:?}"),
    }
}

/// Checks the signature, issuer, audience and expiry of an ID token and returns its claims.
pub(crate) fn verify_id_token(
    token: &str,
    jwks: &Value,
    issuer: &str,
    client_id: &str,
) -> ResultType<Value> {
    let header = jsonwebtoken::decode_header(token)?;
    if matches!(
        header.alg,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    ) {
        // A shared-secret signature would let anyone who knows the client secret forge logins.
        bail!("ID token uses a shared-secret signature");
    }
    let empty = Vec::new();
    let keys = jwks.get("keys").and_then(|x| x.as_array()).unwrap_or(&empty);
    let jwk = match &header.kid {
        Some(kid) => keys.iter().find(|k| str_of(k, "kid") == kid),
        None if keys.len() == 1 => keys.first(),
        None => None,
    };
    let Some(jwk) = jwk else {
        bail!("No key for this ID token");
    };
    let key = decoding_key(jwk)?;
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id]);
    Ok(jsonwebtoken::decode::<Value>(token, &key, &validation)?.claims)
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(ok: bool, title: &str, detail: &str) -> Response {
    page_with(ok, title, detail, "")
}

/// `extra_html` is inserted as is and must already be safe.
fn page_with(ok: bool, title: &str, detail: &str, extra_html: &str) -> Response {
    let color = if ok { "#1a7f4b" } else { "#b3261e" };
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>body{{font-family:system-ui,sans-serif;display:flex;\
         min-height:100vh;margin:0;align-items:center;justify-content:center;background:#f6f7f9;\
         color:#1f2328}}main{{background:#fff;border:1px solid #d9dce1;border-radius:12px;\
         padding:32px 40px;max-width:420px;text-align:center}}h1{{font-size:20px;margin:0 0 12px;\
         color:{color}}}p{{margin:0 0 10px;line-height:1.6;color:#57606a}}dl{{text-align:left;\
         margin:16px 0;padding:12px 16px;background:#f6f7f9;border-radius:8px}}dt{{color:#57606a;\
         font-size:13px}}dd{{margin:0 0 8px;font-weight:600;word-break:break-all}}form{{display:flex;\
         gap:12px;justify-content:center;margin-top:18px}}button{{font:inherit;padding:8px 22px;\
         border-radius:8px;border:1px solid #d9dce1;background:#fff;cursor:pointer}}\
         button.allow{{background:#2563eb;border-color:#2563eb;color:#fff}}</style></head>\
         <body><main><h1>{title}</h1><p>{detail}</p>{extra_html}</main></body></html>",
        title = escape_html(title),
        detail = escape_html(detail),
    );
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (
        status,
        [
            // The confirmation page must not be embedded and clicked through by another site.
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(body),
    )
        .into_response()
}

const BINDER_COOKIE: &str = "yd_oidc";

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|x| x.to_str().ok())
        .flat_map(|x| x.split(';'))
        .filter_map(|x| x.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// Turns what the provider knows about somebody into a name we can use for an account.
fn name_candidate(claims: &Value) -> String {
    let email_local = str_of(claims, "email").split('@').next().unwrap_or_default();
    for raw in [
        str_of(claims, "username"),
        str_of(claims, "preferred_username"),
        email_local,
        str_of(claims, "name"),
    ] {
        let name: String = raw
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .take(32)
            .collect();
        if !name.is_empty() {
            return name;
        }
    }
    "user".to_owned()
}

impl Provider {
    pub(crate) fn new(cfg: OidcConfig) -> ResultType<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            // Nothing we call should redirect; following one could send the secret elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        if cfg.issuer.starts_with("http://") {
            log::warn!("The sign-on provider address is not HTTPS: {}", cfg.issuer);
        }
        Ok(Self {
            cfg,
            http,
            meta: Default::default(),
            jwks: Default::default(),
            pending: Default::default(),
        })
    }

    async fn meta(&self) -> ResultType<Arc<Meta>> {
        if let Some(meta) = self.meta.read().await.clone() {
            return Ok(meta);
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
        let doc: Value = self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let issuer = str_of(&doc, "issuer").trim_end_matches('/');
        if issuer != self.cfg.issuer {
            bail!(
                "The provider calls itself {issuer:?} but {:?} is configured",
                self.cfg.issuer
            );
        }
        let methods: Vec<&str> = doc
            .get("token_endpoint_auth_methods_supported")
            .and_then(|x| x.as_array())
            .map(|x| x.iter().filter_map(|m| m.as_str()).collect())
            .unwrap_or_default();
        let meta = Arc::new(Meta {
            authorization_endpoint: str_of(&doc, "authorization_endpoint").to_owned(),
            token_endpoint: str_of(&doc, "token_endpoint").to_owned(),
            userinfo_endpoint: str_of(&doc, "userinfo_endpoint").to_owned(),
            jwks_uri: str_of(&doc, "jwks_uri").to_owned(),
            basic_auth: methods.is_empty() || methods.contains(&"client_secret_basic"),
        });
        if meta.authorization_endpoint.is_empty()
            || meta.token_endpoint.is_empty()
            || meta.jwks_uri.is_empty()
        {
            bail!("The provider's configuration document is incomplete");
        }
        *self.meta.write().await = Some(meta.clone());
        Ok(meta)
    }

    async fn jwks(&self, meta: &Meta, refresh: bool) -> ResultType<Arc<Value>> {
        if !refresh {
            if let Some(jwks) = self.jwks.read().await.clone() {
                return Ok(jwks);
            }
        }
        let jwks: Value = self
            .http
            .get(&meta.jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let jwks = Arc::new(jwks);
        *self.jwks.write().await = Some(jwks.clone());
        Ok(jwks)
    }

    async fn verified_claims(&self, meta: &Meta, id_token: &str) -> ResultType<Value> {
        let jwks = self.jwks(meta, false).await?;
        match verify_id_token(id_token, &jwks, &self.cfg.issuer, &self.cfg.client_id) {
            Ok(claims) => Ok(claims),
            Err(_) => {
                // The provider may have rotated its keys since they were cached.
                let jwks = self.jwks(meta, true).await?;
                verify_id_token(id_token, &jwks, &self.cfg.issuer, &self.cfg.client_id)
            }
        }
    }

    pub(crate) fn purge(&self) {
        self.pending
            .lock()
            .unwrap()
            .retain(|_, p| p.created.elapsed() < PENDING_TTL);
    }

    /// Exchanges the authorization code and returns everything the provider says about the
    /// person: the verified ID token claims, completed from the userinfo endpoint.
    async fn fetch_claims(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
        nonce: &str,
    ) -> ResultType<Value> {
        let meta = self.meta().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ];
        let mut req = self.http.post(&meta.token_endpoint);
        if meta.basic_auth {
            req = req.basic_auth(&self.cfg.client_id, Some(&self.cfg.client_secret));
        } else {
            form.push(("client_id", &self.cfg.client_id));
            form.push(("client_secret", &self.cfg.client_secret));
        }
        let resp = req.form(&form).send().await?;
        let status = resp.status();
        let tokens: Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "The provider refused the code ({status}): {} {}",
                str_of(&tokens, "error"),
                str_of(&tokens, "error_description")
            );
        }
        let id_token = str_of(&tokens, "id_token");
        if id_token.is_empty() {
            bail!("The provider returned no ID token");
        }
        let mut claims = self.verified_claims(&meta, id_token).await?;
        if str_of(&claims, "nonce") != nonce {
            bail!("The ID token belongs to a different sign-in attempt");
        }
        let sub = str_of(&claims, "sub").to_owned();
        if sub.is_empty() {
            bail!("The ID token names nobody");
        }
        let access_token = str_of(&tokens, "access_token");
        if !meta.userinfo_endpoint.is_empty() && !access_token.is_empty() {
            let info = self
                .http
                .get(&meta.userinfo_endpoint)
                .bearer_auth(access_token)
                .send()
                .await;
            let info: Option<Value> = match info {
                Ok(resp) if resp.status().is_success() => resp.json().await.ok(),
                _ => None,
            };
            // Only what the signed token does not already say is taken from here, and only
            // when it is about the same person.
            if let Some(Value::Object(info)) = info {
                if info.get("sub").and_then(|x| x.as_str()) == Some(sub.as_str()) {
                    if let Value::Object(claims) = &mut claims {
                        for (k, v) in info {
                            claims.entry(k).or_insert(v);
                        }
                    }
                }
            }
        }
        Ok(claims)
    }
}

impl Yd {
    /// Finds the account for somebody the provider has authenticated, creating it on first
    /// sign-in if that is allowed.
    async fn oidc_user(&self, cfg: &OidcConfig, claims: &Value) -> Result<User, String> {
        let internal = |err: hbb_common::anyhow::Error| {
            log::error!("Sign-on failed: {err:?}");
            "Server error".to_owned()
        };
        let sub = str_of(claims, "sub");
        let email = str_of(claims, "email");
        let email_verified = claims.get("email_verified").and_then(|x| x.as_bool()) == Some(true);
        let display_name = str_of(claims, "name");
        let avatar = str_of(claims, "picture");

        let mut user = self
            .db
            .user_by_identity(&cfg.issuer, sub)
            .await
            .map_err(internal)?;
        if user.is_none() && email_verified {
            // An address the provider has verified identifies an account made beforehand.
            if let Some(found) = self.db.user_by_email(email).await.map_err(internal)? {
                self.db
                    .link_identity(&cfg.issuer, sub, found.id)
                    .await
                    .map_err(internal)?;
                log::info!("Linked sign-on identity to existing user {}", found.name);
                user = Some(found);
            }
        }
        let user = match user {
            Some(user) => user,
            None => {
                if !cfg.auto_register {
                    return Err(
                        "No account for you here yet. Ask the administrator to create one."
                            .to_owned(),
                    );
                }
                let base = name_candidate(claims);
                let mut name = base.clone();
                let mut n = 1;
                while self.db.user_by_name(&name).await.map_err(internal)?.is_some() {
                    n += 1;
                    name = format!("{base}-{n}");
                }
                let created = self
                    .db
                    .create_user(NewUser {
                        name: &name,
                        display_name,
                        email: if email_verified { email } else { "" },
                        avatar,
                        ..Default::default()
                    })
                    .await
                    .map_err(internal)?;
                self.db
                    .link_identity(&cfg.issuer, sub, created.id)
                    .await
                    .map_err(internal)?;
                log::info!("Created user {} from sign-on", created.name);
                created
            }
        };
        if user.status != STATUS_NORMAL {
            return Err("This account is disabled".to_owned());
        }

        // Keep the profile in step with the provider.
        let mut patch = UserPatch::default();
        let mut changed = false;
        if !display_name.is_empty() && display_name != user.display_name {
            patch.display_name = Some(display_name.to_owned());
            changed = true;
        }
        if !avatar.is_empty() && avatar != user.avatar {
            patch.avatar = Some(avatar.to_owned());
            changed = true;
        }
        if email_verified && !email.is_empty() && !email.eq_ignore_ascii_case(&user.email) {
            patch.email = Some(email.to_owned());
            changed = true;
        }
        if !cfg.admin_role.is_empty() {
            let is_admin = claims
                .get("roles")
                .and_then(|x| x.as_array())
                .map(|roles| roles.iter().any(|r| r.as_str() == Some(&cfg.admin_role)))
                .unwrap_or(false);
            if is_admin != user.is_admin {
                patch.is_admin = Some(is_admin);
                changed = true;
            }
        }
        if !changed {
            return Ok(user);
        }
        self.db.update_user(user.id, patch).await.map_err(internal)?;
        match self.db.user_by_id(user.id).await.map_err(internal)? {
            Some(user) => Ok(user),
            None => Err("Server error".to_owned()),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AuthReq {
    op: Option<String>,
    id: Option<String>,
    uuid: Option<String>,
    #[serde(rename = "deviceInfo")]
    device_info: Value,
    #[serde(rename = "apiDomain")]
    api_domain: Option<String>,
}

/// Step 1: the client asks where to send the browser.
pub(crate) async fn http_auth(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let Some(provider) = yd.oidc() else {
        return Err(ApiError::msg("Single sign-on is not configured"));
    };
    let req: AuthReq = body.json()?;
    let op = req.op.unwrap_or_default();
    if !op.is_empty() && !op.eq_ignore_ascii_case(&provider.cfg.name) {
        return Err(ApiError::msg("Unknown sign-on provider"));
    }
    if !yd
        .limiter
        .hit(&format!("oidc:{ip}"), 30, Duration::from_secs(600))
    {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    // The provider only redirects to addresses registered with it, so taking the origin from
    // the request when none is configured cannot send anyone somewhere unexpected.
    let base = if yd.cfg.public_url.is_empty() {
        req.api_domain
            .unwrap_or_default()
            .trim()
            .trim_end_matches('/')
            .to_owned()
    } else {
        yd.cfg.public_url.clone()
    };
    let origin_ok = reqwest::Url::parse(&base)
        .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .unwrap_or(false);
    if !origin_ok {
        return Err(ApiError::msg(
            "The server's public address is not configured (PUBLIC_URL)",
        ));
    }
    let redirect_uri = format!("{base}/api/oidc/callback");
    let meta = provider.meta().await.map_err(|err| {
        log::error!("Cannot reach the sign-on provider: {err:?}");
        ApiError::msg("Cannot reach the sign-on provider")
    })?;

    let code = auth::random_token(24);
    let state = auth::random_token(24);
    let nonce = auth::random_token(24);
    let verifier = auth::random_token(48);
    let mut url = reqwest::Url::parse(&meta.authorization_endpoint).map_err(|err| {
        log::error!("Bad authorization endpoint: {err}");
        ApiError::internal()
    })?;
    url.query_pairs_mut()
        .append_pair("client_id", &provider.cfg.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", &provider.cfg.scopes)
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &auth::sha256_b64url(&verifier))
        .append_pair("code_challenge_method", "S256");

    let browser = str_of(&req.device_info, "type") == "browser";
    let binder = auth::random_token(24);
    let cookie = format!(
        "{BINDER_COOKIE}={binder}; Path=/api/oidc; Max-Age={}; HttpOnly; SameSite=Lax{}",
        PENDING_TTL.as_secs(),
        if base.starts_with("https://") { "; Secure" } else { "" }
    );
    {
        let mut pending = provider.pending.lock().unwrap();
        pending.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        if pending.len() >= MAX_PENDING {
            return Err(ApiError::msg("Too many attempts, please try again later"));
        }
        pending.insert(
            code.clone(),
            Pending {
                state,
                nonce,
                verifier,
                redirect_uri,
                device_id: req.id.unwrap_or_default(),
                device_uuid: req.uuid.unwrap_or_default(),
                device_info: req.device_info,
                browser,
                binder,
                ip,
                confirm: None,
                created: Instant::now(),
                outcome: None,
            },
        );
    }
    let body = Json(json!({ "code": code, "url": url.to_string() }));
    if browser {
        Ok(([(header::SET_COOKIE, cookie)], body).into_response())
    } else {
        Ok(body.into_response())
    }
}

const FAILED: &str = "登录失败 / Sign-in failed";

impl Yd {
    /// Last step of a sign-in: find the account, create the login and leave the result for
    /// the device that is polling for it.
    async fn finish_sign_in(&self, provider: &Provider, code: &str, claims: &Value, ip: &str) -> Response {
        let device = {
            let pending = provider.pending.lock().unwrap();
            pending.get(code).map(|p| {
                (
                    p.device_id.clone(),
                    p.device_uuid.clone(),
                    p.device_info.clone(),
                    p.browser,
                )
            })
        };
        let Some((device_id, device_uuid, device_info, browser)) = device else {
            return page(false, FAILED, "The sign-in request has expired.");
        };
        let result: Result<Value, String> = async {
            let user = self.oidc_user(&provider.cfg, claims).await?;
            let token = self
                .issue_session(&user, &device_id, &device_uuid, &device_info, "oidc", ip)
                .await
                .map_err(|_| "Server error".to_owned())?;
            Ok(auth_body(&token, &user))
        }
        .await;
        let failure = result.as_ref().err().cloned();
        provider.set_outcome(code, result);
        match failure {
            Some(err) => page(false, FAILED, &err),
            // The console picks the result up itself once it is back on its own page.
            None if browser => (StatusCode::FOUND, [(header::LOCATION, "/")]).into_response(),
            None => page(
                true,
                "登录成功 / Signed in",
                "可以关闭此页面并回到客户端。 You can close this page and return to the app.",
            ),
        }
    }
}

impl Provider {
    fn set_outcome(&self, code: &str, outcome: Result<Value, String>) {
        if let Some(p) = self.pending.lock().unwrap().get_mut(code) {
            p.confirm = None;
            p.outcome = Some(outcome);
        }
    }
}

/// Step 2: the provider sends the browser back here.
pub(crate) async fn http_callback(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let get = |key: &str| params.get(key).map(|x| x.as_str()).unwrap_or_default();
    let Some(provider) = yd.oidc() else {
        return page(false, FAILED, "Single sign-on is not configured.");
    };
    let state = get("state");
    // The state is spent here: a second visit with the same address finds nothing.
    let found = {
        let mut pending = provider.pending.lock().unwrap();
        let hit = pending.iter_mut().find(|(_, p)| {
            !state.is_empty()
                && p.state == state
                && p.outcome.is_none()
                && p.created.elapsed() < PENDING_TTL
        });
        hit.map(|(code, p)| {
            p.state.clear();
            (
                code.clone(),
                p.nonce.clone(),
                p.verifier.clone(),
                p.redirect_uri.clone(),
                p.device_info.clone(),
                p.ip.clone(),
                // Only the browser that started the sign-in holds this cookie.
                p.browser && cookie_value(&headers, BINDER_COOKIE) == Some(p.binder.as_str()),
            )
        })
    };
    let Some((code, nonce, verifier, redirect_uri, device_info, started_from, same_browser)) = found
    else {
        return page(
            false,
            FAILED,
            "这个登录请求已过期或已被使用，请回到客户端重新发起。 This sign-in request has expired or was already used. Start again from the app.",
        );
    };
    if !get("error").is_empty() {
        log::warn!(
            "Sign-on provider returned {}: {}",
            get("error"),
            get("error_description")
        );
        let err = "The sign-in was cancelled or refused by the provider".to_owned();
        provider.set_outcome(&code, Err(err.clone()));
        return page(false, FAILED, &err);
    }
    let claims = match provider
        .fetch_claims(get("code"), &redirect_uri, &verifier, &nonce)
        .await
    {
        Ok(claims) => claims,
        Err(err) => {
            log::error!("Sign-on failed: {err:?}");
            let err = "Could not confirm your identity with the provider".to_owned();
            provider.set_outcome(&code, Err(err.clone()));
            return page(false, FAILED, &err);
        }
    };
    if same_browser {
        return yd.finish_sign_in(&provider, &code, &claims, &ip).await;
    }

    // Somebody else may have started this sign-in and sent the link: ask before letting
    // their device in.
    let token = auth::random_token(24);
    let who = [str_of(&claims, "name"), str_of(&claims, "username"), str_of(&claims, "email")]
        .into_iter()
        .find(|x| !x.is_empty())
        .unwrap_or("you")
        .to_owned();
    if let Some(p) = provider.pending.lock().unwrap().get_mut(&code) {
        p.confirm = Some((token.clone(), claims));
    }
    let extra = format!(
        "<dl><dt>设备 / Device</dt><dd>{name}</dd><dt>系统 / System</dt><dd>{os}</dd>\
         <dt>发起地址 / Started from</dt><dd>{ip}</dd></dl>\
         <p>如果这不是你刚刚在自己的设备上发起的登录，请拒绝。<br>\
         Deny this if you did not just start it on your own device.</p>\
         <form method=\"post\" action=\"/api/oidc/confirm\">\
         <input type=\"hidden\" name=\"token\" value=\"{token}\">\
         <button name=\"action\" value=\"deny\">拒绝 / Deny</button>\
         <button class=\"allow\" name=\"action\" value=\"allow\">允许 / Allow</button></form>",
        name = escape_html(str_of(&device_info, "name")),
        os = escape_html(str_of(&device_info, "os")),
        ip = escape_html(&started_from),
        token = escape_html(&token),
    );
    page_with(
        true,
        "确认登录 / Confirm sign-in",
        &format!("要让下面这台设备以 {who} 的身份登录吗？ Sign this device in as {who}?"),
        &extra,
    )
}

/// Step 2b: the person at the browser allows or denies the device.
pub(crate) async fn http_confirm(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(provider) = yd.oidc() else {
        return page(false, FAILED, "Single sign-on is not configured.");
    };
    let token = form.get("token").map(|x| x.as_str()).unwrap_or_default();
    // The token works once, whatever the answer.
    let found = {
        let mut pending = provider.pending.lock().unwrap();
        let hit = pending.iter_mut().find(|(_, p)| {
            !token.is_empty()
                && p.created.elapsed() < PENDING_TTL
                && matches!(&p.confirm, Some((t, _)) if t == token)
        });
        hit.and_then(|(code, p)| p.confirm.take().map(|(_, claims)| (code.clone(), claims)))
    };
    let Some((code, claims)) = found else {
        return page(false, FAILED, "这个登录请求已过期或已被使用。 This sign-in request has expired or was already used.");
    };
    if form.get("action").map(|x| x.as_str()) != Some("allow") {
        provider.set_outcome(&code, Err("The sign-in was denied".to_owned()));
        return page(false, "已拒绝 / Denied", "该设备没有登录。 The device was not signed in.");
    }
    yd.finish_sign_in(&provider, &code, &claims, &ip).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct QueryReq {
    code: String,
    id: String,
    uuid: String,
}

/// Step 3: the client asks whether the login it started has been completed.
pub(crate) async fn http_auth_query(
    Extension(yd): Extension<Yd>,
    Query(req): Query<QueryReq>,
) -> ApiResult<Json<Value>> {
    let Some(provider) = yd.oidc() else {
        return Err(ApiError::msg("Single sign-on is not configured"));
    };
    let mut pending = provider.pending.lock().unwrap();
    let expired = || ApiError::msg("The sign-in request has expired, please try again");
    let Some(p) = pending.get(&req.code) else {
        return Err(expired());
    };
    // Only the device that started the login may collect it.
    if p.device_id != req.id || p.device_uuid != req.uuid {
        return Err(expired());
    }
    if p.outcome.is_none() {
        return if p.created.elapsed() < PENDING_TTL {
            Err(ApiError::msg(NOT_YET))
        } else {
            pending.remove(&req.code);
            Err(expired())
        };
    }
    match pending.remove(&req.code).and_then(|p| p.outcome) {
        Some(Ok(body)) => Ok(Json(body)),
        Some(Err(err)) => Err(ApiError::msg(err)),
        None => Err(expired()),
    }
}

// ------------------------------------------------------------------ settings

/// Where the console keeps the sign-on settings. Once saved they take the place of the
/// OIDC_* and LOGTO_* environment variables; clearing them goes back to those.
const KEY: &str = "oidc";
const DEFAULT_NAME: &str = "Logto";

/// The sign-on settings as the console edits and stores them.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct OidcSettings {
    pub(crate) enabled: bool,
    pub(crate) name: String,
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) scopes: String,
    pub(crate) auto_register: bool,
    pub(crate) admin_role: String,
}

impl OidcSettings {
    fn from_config(cfg: Option<&OidcConfig>) -> Self {
        match cfg {
            Some(c) => Self {
                enabled: true,
                name: c.name.clone(),
                issuer: c.issuer.clone(),
                client_id: c.client_id.clone(),
                client_secret: c.client_secret.clone(),
                scopes: c.scopes.clone(),
                auto_register: c.auto_register,
                admin_role: c.admin_role.clone(),
            },
            None => Self {
                auto_register: true,
                ..Default::default()
            },
        }
    }

    /// What the provider is run with, or nothing when sign-on is off or incomplete.
    pub(crate) fn config(&self) -> Option<OidcConfig> {
        if !self.enabled
            || self.issuer.is_empty()
            || self.client_id.is_empty()
            || self.client_secret.is_empty()
        {
            return None;
        }
        let admin_role = self.admin_role.trim().to_owned();
        let mut scopes = self.scopes.split_whitespace().collect::<Vec<_>>().join(" ");
        if scopes.is_empty() {
            scopes = "openid profile email".to_owned();
            if !admin_role.is_empty() {
                scopes.push_str(" roles");
            }
        }
        let name = self.name.trim();
        Some(OidcConfig {
            name: if name.is_empty() { DEFAULT_NAME } else { name }.to_owned(),
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            scopes,
            auto_register: self.auto_register,
            admin_role,
        })
    }
}

async fn saved(db: &Db) -> ResultType<Option<OidcSettings>> {
    Ok(match db.meta(KEY).await? {
        Some(x) if !x.is_empty() => Some(serde_json::from_str(&x)?),
        _ => None,
    })
}

/// The settings in force at startup: those saved in the console, else the environment's.
pub(crate) async fn load(db: &Db, env: Option<&OidcConfig>) -> ResultType<Option<OidcConfig>> {
    Ok(match saved(db).await? {
        Some(s) => s.config(),
        None => env.cloned(),
    })
}

/// The settings shown to an administrator: everything but the secret itself.
fn settings_payload(yd: &Yd, s: &OidcSettings, source: &str) -> Value {
    let base = if yd.cfg.public_url.is_empty() {
        String::new()
    } else {
        format!("{}/api/oidc/callback", yd.cfg.public_url)
    };
    json!({
        "source": source,
        "enabled": s.enabled,
        "name": s.name,
        "issuer": s.issuer,
        "client_id": s.client_id,
        "has_secret": !s.client_secret.is_empty(),
        "scopes": s.scopes,
        "auto_register": s.auto_register,
        "admin_role": s.admin_role,
        "callback_url": base,
        "active": yd.oidc().is_some(),
    })
}

/// The settings now in force and where they come from: `saved`, `env` or `none`.
async fn current(yd: &Yd) -> ResultType<(OidcSettings, &'static str)> {
    if let Some(s) = saved(&yd.db).await? {
        return Ok((s, "saved"));
    }
    let source = if yd.cfg.oidc.is_some() { "env" } else { "none" };
    Ok((OidcSettings::from_config(yd.cfg.oidc.as_ref()), source))
}

pub(crate) async fn get_settings(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let (s, source) = current(&yd).await?;
    Ok(Json(settings_payload(&yd, &s, source)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SettingsReq {
    enabled: bool,
    name: String,
    issuer: String,
    client_id: String,
    /// Left out or empty, the stored secret stays.
    client_secret: Option<String>,
    scopes: String,
    auto_register: bool,
    admin_role: String,
}

fn clip(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

/// Starts a provider for these settings and checks that it answers. A Logto endpoint given
/// without its `/oidc` path is tried with it as well.
async fn try_provider(cfg: OidcConfig) -> Result<Provider, String> {
    let first = Provider::new(cfg.clone()).map_err(|err| err.to_string())?;
    let err = match first.meta().await {
        Ok(_) => return Ok(first),
        Err(err) => err.to_string(),
    };
    if !cfg.issuer.ends_with("/oidc") {
        let mut with_path = cfg;
        with_path.issuer = format!("{}/oidc", with_path.issuer);
        if let Ok(second) = Provider::new(with_path) {
            if second.meta().await.is_ok() {
                return Ok(second);
            }
        }
    }
    Err(err)
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: SettingsReq = body.json()?;
    let (before, _) = current(&yd).await?;
    let mut s = OidcSettings {
        enabled: req.enabled,
        name: clip(&req.name, 64),
        issuer: clip(&req.issuer, 512).trim_end_matches('/').to_owned(),
        client_id: clip(&req.client_id, 255),
        client_secret: match req.client_secret {
            Some(x) if !x.trim().is_empty() => clip(&x, 512),
            _ => before.client_secret,
        },
        scopes: clip(&req.scopes, 512),
        auto_register: req.auto_register,
        admin_role: clip(&req.admin_role, 128),
    };
    let provider = if s.enabled {
        let issuer_ok = reqwest::Url::parse(&s.issuer)
            .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
            .unwrap_or(false);
        if !issuer_ok {
            return Err(ApiError::msg("The issuer must be an http(s) address"));
        }
        if s.client_id.is_empty() {
            return Err(ApiError::msg("The app ID is required"));
        }
        if s.client_secret.is_empty() {
            return Err(ApiError::msg("The app secret is required"));
        }
        let Some(cfg) = s.config() else {
            return Err(ApiError::internal());
        };
        let provider = try_provider(cfg).await.map_err(|err| {
            ApiError::msg(format!("Cannot reach the sign-on provider: {err}"))
        })?;
        // Keep the address that answered, so a Logto endpoint gains its `/oidc`.
        s.issuer = provider.cfg.issuer.clone();
        Some(Arc::new(provider))
    } else {
        None
    };
    yd.db
        .set_meta(KEY, &serde_json::to_string(&s).map_err(|_| ApiError::internal())?)
        .await?;
    audit::console(
        &yd,
        &authed.user,
        &ip,
        Op::ChangeSettings,
        "oidc",
        json!({ "enabled": s.enabled, "issuer": s.issuer, "client_id": s.client_id }),
    )
    .await;
    log::info!(
        "{} changed single sign-on: {}",
        authed.user.name,
        if s.enabled { s.issuer.as_str() } else { "off" }
    );
    *yd.oidc_slot.write().unwrap() = provider;
    Ok(Json(settings_payload(&yd, &s, "saved")))
}

/// Forgets the settings saved in the console and goes back to the environment's.
pub(crate) async fn reset_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let provider = yd.cfg.oidc.clone().map(Provider::new).transpose()?.map(Arc::new);
    yd.db.set_meta(KEY, "").await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "oidc", json!({ "reset": true })).await;
    log::info!("{} reset single sign-on to the environment's settings", authed.user.name);
    *yd.oidc_slot.write().unwrap() = provider;
    let (s, source) = current(&yd).await?;
    Ok(Json(settings_payload(&yd, &s, source)))
}
