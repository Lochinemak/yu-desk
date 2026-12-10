use super::{
    ab, account, admin, audit, auth, client_setup, config::SESSION_TTL_SECS, cors, db::User, generator,
    deploy, device, geoip, groups, mail, oidc, relay,
    perm::{self, Grants},
    strategy, tfa, tokens, web, Yd,
};
use axum::{
    async_trait,
    body::{Body, HttpBody},
    extract::{ConnectInfo, Extension, FromRequest, RequestParts},
    handler::Handler,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use hbb_common::log;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// Largest request body accepted. The biggest legitimate one is a whole address book saved
/// at once by a client that predates the per-entry routes.
const MAX_BODY: usize = 1 << 20;

pub(crate) fn router(yd: Yd) -> Router {
    Router::new()
        .route("/api/login-options", get(account::login_options))
        .route("/api/login", post(account::login))
        .route("/api/logout", post(account::logout))
        .route("/api/currentUser", post(account::current_user))
        .route("/api/user/password", put(account::change_password))
        .route("/api/user/tfa", get(tfa::status))
        .route("/api/user/tfa/totp/setup", post(tfa::setup))
        .route("/api/user/tfa/totp/enable", post(tfa::enable))
        .route("/api/user/tfa/totp/disable", post(tfa::disable))
        .route("/api/user/tfa/backup-codes", post(tfa::new_codes))
        .route("/api/user/tfa/email", put(tfa::set_email))
        .route("/api/tokens", get(tokens::list).post(tokens::create))
        .route("/api/tokens/:guid", delete(tokens::delete))
        .route("/api/invite", get(mail::get_invite).post(mail::accept_invite))
        .route("/api/switch-grant", post(deploy::switch_grant))
        .route("/api/oidc/auth", post(oidc::http_auth))
        .route("/api/oidc/auth-query", get(oidc::http_auth_query))
        .route("/api/oidc/callback", get(oidc::http_callback))
        .route("/api/oidc/confirm", post(oidc::http_confirm))
        .route("/api/heartbeat", post(device::heartbeat))
        .route("/api/sysinfo", post(device::sysinfo))
        .route("/api/sysinfo_ver", post(device::sysinfo_ver))
        .route("/api/users", get(admin::list_users).post(admin::create_user))
        .route("/api/users/invite", post(mail::invite))
        .route("/api/users/tfa/totp/enforce", put(tfa::enforce))
        .route(
            "/api/users/disable_login_verification",
            put(tfa::disable_login_verification),
        )
        .route("/api/users/force-logout", post(tfa::force_logout))
        .route(
            "/api/users/:guid",
            put(admin::update_user).delete(admin::delete_user),
        )
        .route("/api/users/:guid/disable", post(admin::disable_user))
        .route("/api/users/:guid/enable", post(admin::enable_user))
        .route("/api/devices", get(admin::list_devices))
        .route("/api/devices/cli", post(deploy::assign))
        .route("/api/devices/deploy", post(deploy::deploy))
        .route("/api/devices/:guid", delete(admin::delete_device))
        .route("/api/devices/:guid/assign", post(admin::assign_device))
        .route("/api/devices/:guid/disable", post(admin::disable_device))
        .route("/api/devices/:guid/enable", post(admin::enable_device))
        .route("/api/devices/:guid/disconnect", post(admin::disconnect_device))
        .route("/api/audit", put(audit::put_note))
        .route("/api/audit/conn", post(audit::post_conn))
        .route("/api/audit/conn/active", get(audit::conn_active))
        .route("/api/audit/file", post(audit::post_file))
        .route("/api/audit/alarm", post(audit::post_alarm))
        .route("/api/audits/:kind", get(audit::list))
        .route("/api/audits/:kind/:guid/disconnect", post(audit::disconnect))
        .route(
            "/api/settings/audit",
            get(audit::get_settings).put(audit::put_settings),
        )
        .route("/api/strategies", get(strategy::list).post(strategy::create))
        .route("/api/strategies/assign", post(strategy::assign))
        .route("/api/strategies/options", get(strategy::options_catalog))
        .route(
            "/api/strategies/:guid",
            get(strategy::get)
                .put(strategy::update)
                .patch(strategy::update)
                .delete(strategy::delete),
        )
        .route("/api/strategies/:guid/status", put(strategy::set_status))
        .route("/api/peers", get(admin::list_peers))
        .route(
            "/api/device-group/accessible",
            get(groups::accessible_device_groups),
        )
        .route(
            "/api/user-groups",
            get(groups::list_user_groups).post(groups::create_user_group),
        )
        .route(
            "/api/user-groups/:guid",
            post(groups::add_users_to_group)
                .patch(groups::update_user_group)
                .delete(groups::delete_user_group),
        )
        .route(
            "/api/device-groups",
            get(groups::list_device_groups).post(groups::create_device_group),
        )
        .route(
            "/api/device-groups/:guid",
            post(groups::add_devices_to_group)
                .patch(groups::update_device_group)
                .delete(groups::delete_device_group),
        )
        .route(
            "/api/device-groups/:guid/devices",
            delete(groups::remove_devices_from_group),
        )
        .route(
            "/api/control-roles",
            get(groups::list_control_roles)
                .post(groups::create_control_role)
                .delete(groups::delete_control_roles),
        )
        .route("/api/control-roles/enable", put(groups::enable_control_roles))
        .route("/api/control-roles/users", delete(groups::remove_control_role_users))
        .route(
            "/api/control-roles/:guid",
            get(groups::get_control_role)
                .put(groups::update_control_role)
                .delete(groups::delete_control_role),
        )
        .route("/api/control-roles/:guid/users", post(groups::add_control_role_users))
        .route(
            "/api/admin-roles",
            get(perm::list_roles)
                .post(perm::create_role)
                .delete(perm::delete_roles),
        )
        .route(
            "/api/admin-roles/:guid",
            get(perm::get_role).put(perm::update_role),
        )
        .route(
            "/api/admin-roles/:guid/users",
            post(perm::add_members).delete(perm::remove_members),
        )
        .route("/api/permissions", get(perm::catalog))
        .route(
            "/api/settings/access",
            get(groups::get_access_settings).put(groups::put_access_settings),
        )
        .route(
            "/api/settings/smtp",
            get(mail::get_settings).put(mail::put_settings),
        )
        .route("/api/settings/smtp/test", post(mail::test_settings))
        .route("/api/relays", get(relay::list).put(relay::save))
        .route("/api/relays/check", post(relay::check))
        .route("/api/relays/test", post(relay::test))
        .route("/api/settings/geoip", get(geoip::get_settings).put(geoip::put_settings))
        .route("/api/settings/geoip/update", post(geoip::update))
        .route(
            "/api/settings/oidc",
            get(oidc::get_settings).put(oidc::put_settings).delete(oidc::reset_settings),
        )
        .route("/api/settings/web-client", get(cors::get_settings).put(cors::put_settings))
        .route("/api/generator", get(generator::get))
        .route("/api/generator/settings", put(generator::put_settings))
        .route("/api/generator/builds", post(generator::create))
        .route("/api/generator/builds/:id", delete(generator::delete))
        .route("/api/generator/files/:id/:name", get(generator::download))
        .route("/api/client-config", get(client_setup::get))
        .route("/api/client-config/public", get(client_setup::get_public))
        .route(
            "/api/settings/client-config",
            get(client_setup::get_settings).put(client_setup::put_settings),
        )
        .route("/api/ab", get(ab::legacy_get).post(ab::legacy_post))
        .route("/api/ab/settings", get(ab::settings).post(ab::settings))
        .route("/api/ab/personal", get(ab::personal).post(ab::personal))
        .route(
            "/api/ab/shared/profiles",
            get(ab::shared_profiles).post(ab::shared_profiles),
        )
        .route("/api/ab/peers", get(ab::peers).post(ab::peers))
        .route("/api/ab/tags/:guid", get(ab::tags).post(ab::tags))
        .route("/api/ab/peer/add/:guid", post(ab::peer_add))
        .route("/api/ab/peer/update/:guid", put(ab::peer_update))
        .route("/api/ab/peer/:guid", delete(ab::peer_delete))
        .route("/api/ab/tag/add/:guid", post(ab::tag_add))
        .route("/api/ab/tag/rename/:guid", put(ab::tag_rename))
        .route("/api/ab/tag/update/:guid", put(ab::tag_update))
        .route("/api/ab/tag/:guid", delete(ab::tag_delete))
        .route("/api/ab/shared/add", post(ab::shared_add))
        .route("/api/ab/shared/update/profile", put(ab::shared_update))
        .route("/api/ab/shared", delete(ab::shared_delete))
        .route("/api/ab/rules", get(ab::rules).delete(ab::rules_delete))
        .route("/api/ab/rule", post(ab::rule_add).patch(ab::rule_update))
        .fallback(web::serve.into_service())
        .layer(axum::middleware::from_fn(cors::layer))
        .layer(Extension(yd))
}

/// Failure reported to the caller as `{"error": "..."}`.
///
/// RustDesk clients read the `error` field of a 200 response and show it to the user, so
/// ordinary refusals use 200; only a missing or expired login uses 401, which makes the
/// client sign out.
#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    msg: String,
}

impl ApiError {
    pub(crate) fn msg(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::OK,
            msg: msg.into(),
        }
    }

    pub(crate) fn status(status: StatusCode, msg: impl Into<String>) -> Self {
        Self {
            status,
            msg: msg.into(),
        }
    }

    pub(crate) fn unauthorized() -> Self {
        Self::status(StatusCode::UNAUTHORIZED, "Please log in again")
    }

    pub(crate) fn admin_required() -> Self {
        Self::msg("Admin required!")
    }

    pub(crate) fn internal() -> Self {
        Self::status(StatusCode::INTERNAL_SERVER_ERROR, "Server error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.msg }))).into_response()
    }
}

impl From<hbb_common::anyhow::Error> for ApiError {
    fn from(err: hbb_common::anyhow::Error) -> Self {
        // The cause may name tables or files; it belongs in the log, not in the reply.
        log::error!("API request failed: {err:?}");
        Self::internal()
    }
}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

/// 200 with an empty body, which is how clients recognise a successful action.
pub(crate) fn ok_empty() -> Response {
    StatusCode::OK.into_response()
}

fn yd_of<B>(req: &RequestParts<B>) -> ApiResult<Yd> {
    req.extensions().get::<Yd>().cloned().ok_or_else(|| {
        log::error!("API state is missing from the request");
        ApiError::internal()
    })
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token.to_owned())
    } else {
        None
    }
}

/// The signed-in user making the request.
pub(crate) struct Authed {
    pub(crate) user: User,
    pub(crate) token_hash: Vec<u8>,
    /// What the caller may administer.
    pub(crate) grants: Grants,
    /// The request came with an API token rather than a login.
    pub(crate) api_token: bool,
    /// A login that may only set up two-factor sign-in, which the administrator requires.
    pub(crate) restricted: bool,
}

/// Routes a restricted login may use.
const RESTRICTED_PATHS: [&str; 5] = [
    "/api/currentUser",
    "/api/logout",
    "/api/user/tfa",
    "/api/user/tfa/totp/setup",
    "/api/user/tfa/totp/enable",
];

#[async_trait]
impl<B: Send> FromRequest<B> for Authed {
    type Rejection = ApiError;

    async fn from_request(req: &mut RequestParts<B>) -> Result<Self, Self::Rejection> {
        let yd = yd_of(req)?;
        let token = bearer_token(req.headers()).ok_or_else(ApiError::unauthorized)?;
        let token_hash = auth::token_hash(&token);
        let path = req.uri().path().to_owned();
        if let Some((user, restricted)) = yd.db.session(&token_hash, SESSION_TTL_SECS).await? {
            if restricted && !RESTRICTED_PATHS.contains(&path.as_str()) {
                return Err(ApiError::msg(tfa::MSG_SETUP_REQUIRED));
            }
            let grants = if restricted {
                Grants::default()
            } else {
                yd.db.grants(&user, None).await?
            };
            return Ok(Self {
                user,
                token_hash,
                grants,
                api_token: false,
                restricted,
            });
        }
        if let Some((user, perms)) = yd.db.api_token_user(&token_hash).await? {
            if !tokens::token_may(req.method(), &path, &perms) {
                return Err(ApiError::msg("This API token cannot be used here"));
            }
            let grants = yd.db.grants(&user, Some(perms)).await?;
            return Ok(Self {
                user,
                token_hash,
                grants,
                api_token: true,
                restricted: false,
            });
        }
        Err(ApiError::unauthorized())
    }
}

/// Address of the caller. The forwarding headers are believed only when the connection itself
/// comes from the same host or a private network, that is from a reverse proxy in front of us;
/// anybody connecting directly from the internet cannot pick the address they appear as.
pub(crate) struct ClientIp(pub(crate) String);

#[async_trait]
impl<B: Send> FromRequest<B> for ClientIp {
    type Rejection = ApiError;

    async fn from_request(req: &mut RequestParts<B>) -> Result<Self, Self::Rejection> {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|x| x.0.ip());
        let Some(peer) = peer else {
            return Ok(Self(String::new()));
        };
        let headers = req.headers();
        let header = |name: &str| headers.get(name).and_then(|x| x.to_str().ok());
        let ip = crate::common::forwarded_ip(peer, header("x-real-ip"), header("x-forwarded-for"));
        Ok(Self(ip.to_string()))
    }
}

/// The request body, read up to a fixed size whatever the content type says: the desktop
/// client posts JSON to `/api/login` without declaring it.
pub(crate) struct RawBody(pub(crate) Vec<u8>);

#[async_trait]
impl FromRequest<Body> for RawBody {
    type Rejection = ApiError;

    async fn from_request(req: &mut RequestParts<Body>) -> Result<Self, Self::Rejection> {
        let Some(mut body) = req.take_body() else {
            return Ok(Self(Vec::new()));
        };
        let mut buf = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk =
                chunk.map_err(|_| ApiError::status(StatusCode::BAD_REQUEST, "Bad request"))?;
            if buf.len() + chunk.len() > MAX_BODY {
                return Err(ApiError::status(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Request too large",
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Self(buf))
    }
}

impl RawBody {
    pub(crate) fn json<T: DeserializeOwned>(&self) -> ApiResult<T> {
        serde_json::from_slice(&self.0)
            .map_err(|_| ApiError::status(StatusCode::BAD_REQUEST, "Invalid request"))
    }
}

/// Page of a listing, in the `current` / `pageSize` form the clients and admin scripts send.
#[derive(serde_derive::Deserialize, Default)]
#[serde(default)]
pub(crate) struct Paging {
    current: Option<i64>,
    #[serde(rename = "pageSize")]
    page_size: Option<i64>,
}

impl Paging {
    pub(crate) fn limit_offset(&self) -> (i64, i64) {
        let limit = self.page_size.unwrap_or(30).clamp(1, 500);
        let page = self.current.unwrap_or(1).max(1);
        (limit, (page - 1).saturating_mul(limit))
    }
}

pub(crate) fn user_payload(user: &User) -> Value {
    json!({
        "guid": user.guid,
        "name": user.name,
        "display_name": user.display_name,
        "avatar": user.avatar,
        "email": user.email,
        "note": user.note,
        "status": user.status,
        "is_admin": user.is_admin,
        "group_name": user.group_name.clone().unwrap_or_default(),
        "control_role": user.control_role.clone().unwrap_or_default(),
        "strategy_name": user.strategy_name.clone().unwrap_or_default(),
        "admin_roles": user.admin_role_names(),
        "tfa_enabled": user.totp_enabled,
        "tfa_enforced": user.totp_enforced,
        "has_password": !user.password_hash.is_empty(),
        "created_at": user.created_at,
        // The desktop client refuses a user without this object.
        "info": {
            "email_verification": user.email_verification,
            "email_alarm_notification": false,
            "login_device_whitelist": [],
            "other": {},
        },
    })
}

pub(crate) fn auth_body(access_token: &str, user: &User) -> Value {
    json!({
        "access_token": access_token,
        "type": "access_token",
        "tfa_type": "",
        "secret": "",
        "user": user_payload(user),
    })
}
