use super::{
    auth,
    config::SESSION_TTL_SECS,
    db::{NewSession, User, UserPatch, STATUS_NORMAL},
    http::{auth_body, ok_empty, user_payload, ApiError, ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use axum::{extract::Extension, response::Response, Json};
use hbb_common::log;
use serde_derive::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

const LOGIN_WINDOW: Duration = Duration::from_secs(600);
/// Wrong passwords allowed for one account from one address inside the window.
const MAX_FAILS_PER_USER: u32 = 5;
/// Wrong passwords allowed from one address inside the window, whatever the account.
const MAX_FAILS_PER_IP: u32 = 30;

impl Yd {
    /// Whether `uuid` (base64, as clients send it) is the one the peer `id` registered with.
    /// It is what ties an API request to a device hbbs actually knows.
    pub(crate) async fn device_verified(&self, id: &str, uuid: &str) -> bool {
        if id.is_empty() || uuid.is_empty() {
            return false;
        }
        let Ok(uuid) = base64::decode(uuid) else {
            return false;
        };
        match self.pm.get(id).await {
            Some(peer) => {
                let peer = peer.read().await;
                !peer.uuid.is_empty() && peer.uuid[..] == uuid[..]
            }
            None => false,
        }
    }

    /// Creates a login for `user` and returns the access token. Signing in on a device makes
    /// the user its owner.
    pub(crate) async fn issue_session(
        &self,
        user: &User,
        device_id: &str,
        device_uuid: &str,
        device_info: &Value,
        auth_type: &str,
        ip: &str,
    ) -> ApiResult<String> {
        let token = auth::random_token(32);
        let verified = self.device_verified(device_id, device_uuid).await;
        let info = if device_info.is_object() {
            device_info.to_string()
        } else {
            "{}".to_owned()
        };
        self.db
            .create_session(
                &auth::token_hash(&token),
                NewSession {
                    user_id: user.id,
                    device_id: if verified { device_id } else { "" },
                    device_uuid: if verified { device_uuid } else { "" },
                    device_info: &info,
                    auth_type,
                    ip,
                    ttl_secs: SESSION_TTL_SECS,
                },
            )
            .await?;
        if verified {
            self.db.assign_device(device_id, Some(user.id)).await?;
        }
        super::audit::console(
            self,
            user,
            ip,
            super::audit::Op::Login,
            if verified { device_id } else { "" },
            json!({ "type": auth_type }),
        )
        .await;
        log::info!(
            "User {} signed in ({auth_type}) from {ip}, device {}",
            user.name,
            if verified { device_id } else { "-" }
        );
        Ok(token)
    }
}

pub(crate) async fn login_options(Extension(yd): Extension<Yd>) -> Json<Vec<String>> {
    let mut options = Vec::new();
    if let Some(oidc) = &yd.cfg.oidc {
        // Current clients read the `common-oidc/` entry, older ones the `oidc/` one.
        options.push(format!(
            "common-oidc/{}",
            json!([{ "name": oidc.name }])
        ));
        options.push(format!("oidc/{}", oidc.name));
    }
    Json(options)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LoginReq {
    username: Option<String>,
    password: Option<String>,
    id: Option<String>,
    uuid: Option<String>,
    r#type: Option<String>,
    #[serde(rename = "deviceInfo")]
    device_info: Value,
}

pub(crate) async fn login(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    let req: LoginReq = body.json()?;
    let username = req.username.unwrap_or_default().trim().to_owned();
    let password = req.password.unwrap_or_default();
    match req.r#type.as_deref() {
        None | Some("") | Some("account") => {}
        Some(_) => return Err(ApiError::msg("This login method is not supported")),
    }
    if username.is_empty() || password.is_empty() {
        return Err(ApiError::msg("Wrong credentials"));
    }
    let ip_key = format!("login-ip:{ip}");
    let user_key = format!("login:{ip}:{}", username.to_lowercase());
    if yd.limiter.blocked(&ip_key, MAX_FAILS_PER_IP, LOGIN_WINDOW)
        || yd.limiter.blocked(&user_key, MAX_FAILS_PER_USER, LOGIN_WINDOW)
    {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    let user = yd.db.user_by_name(&username).await?;
    let hash = user
        .as_ref()
        .map(|u| u.password_hash.as_str())
        .unwrap_or_default();
    let ok = auth::verify_password(&password, hash).await;
    let user = match user {
        Some(user) if ok => user,
        _ => {
            yd.limiter.hit(&ip_key, MAX_FAILS_PER_IP, LOGIN_WINDOW);
            yd.limiter.hit(&user_key, MAX_FAILS_PER_USER, LOGIN_WINDOW);
            log::warn!("Failed login for {username:?} from {ip}");
            return Err(ApiError::msg("Wrong credentials"));
        }
    };
    if user.status != STATUS_NORMAL {
        return Err(ApiError::msg("This account is disabled"));
    }
    yd.limiter.reset(&user_key);
    let token = yd
        .issue_session(
            &user,
            req.id.as_deref().unwrap_or_default(),
            req.uuid.as_deref().unwrap_or_default(),
            &req.device_info,
            "account",
            &ip,
        )
        .await?;
    Ok(Json(auth_body(&token, &user)))
}

pub(crate) async fn current_user(authed: Authed) -> Json<Value> {
    Json(user_payload(&authed.user))
}

pub(crate) async fn logout(
    Extension(yd): Extension<Yd>,
    authed: Result<Authed, ApiError>,
) -> ApiResult<Response> {
    // Signing out with a login that is already gone is still a success.
    if let Ok(authed) = authed {
        yd.db.delete_session(&authed.token_hash).await?;
        log::info!("User {} signed out", authed.user.name);
    }
    Ok(ok_empty())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ChangePasswordReq {
    old_password: String,
    new_password: String,
}

pub(crate) async fn change_password(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    body: RawBody,
) -> ApiResult<Response> {
    let req: ChangePasswordReq = body.json()?;
    // Somebody who only ever signed in through single sign-on has no password to confirm.
    if !authed.user.password_hash.is_empty() {
        let key = format!("chpw:{}", authed.user.id);
        if yd.limiter.blocked(&key, MAX_FAILS_PER_USER, LOGIN_WINDOW) {
            return Err(ApiError::msg("Too many attempts, please try again later"));
        }
        if !auth::verify_password(&req.old_password, &authed.user.password_hash).await {
            yd.limiter.hit(&key, MAX_FAILS_PER_USER, LOGIN_WINDOW);
            return Err(ApiError::msg("The current password is wrong"));
        }
        yd.limiter.reset(&key);
    }
    auth::check_password_rules(&req.new_password).map_err(ApiError::msg)?;
    let hash = auth::hash_password(&req.new_password).await?;
    yd.db
        .update_user(
            authed.user.id,
            UserPatch {
                password_hash: Some(hash),
                ..Default::default()
            },
        )
        .await?;
    // Every other login was made with the old password.
    yd.db
        .delete_user_sessions(authed.user.id, Some(&authed.token_hash))
        .await?;
    log::info!("User {} changed their password", authed.user.name);
    Ok(ok_empty())
}
