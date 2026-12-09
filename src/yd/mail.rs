//! Sending email, and inviting people by email.
//!
//! The SMTP server is set in the web console and kept with the other settings. Mail is used
//! for sign-in codes, invitations and telling people they have to set up two-factor
//! sign-in.

use super::{
    admin::{clip, group_named, valid_user_name},
    audit::{self, Op},
    auth,
    db::{Db, NewUser, UserPatch, STATUS_NORMAL, STATUS_UNVERIFIED},
    http::{ok_empty, user_payload, ApiError, ApiResult, Authed, ClientIp, RawBody},
    perm, Yd,
};
use crate::common::now;
use axum::{
    extract::{Extension, Query},
    response::Response,
    Json,
};
use hbb_common::{log, ResultType};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::{collections::HashMap, time::Duration};

const KEY_SMTP: &str = "smtp";
const INVITE_TTL_SECS: i64 = 7 * 24 * 3600;
const SEND_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct SmtpSettings {
    pub(crate) host: String,
    /// 0 picks the usual port of the security mode.
    pub(crate) port: u16,
    /// `tls` (implicit TLS), `starttls`, or `none`.
    pub(crate) security: String,
    pub(crate) username: String,
    pub(crate) password: String,
    /// Sender, as `Name <address>` or a bare address.
    pub(crate) from: String,
}

impl SmtpSettings {
    fn usable(&self) -> bool {
        !self.host.trim().is_empty() && !self.from.trim().is_empty()
    }

    fn port(&self) -> u16 {
        match (self.port, self.security.as_str()) {
            (0, "starttls") => 587,
            (0, "none") => 25,
            (0, _) => 465,
            (p, _) => p,
        }
    }
}

impl Db {
    pub(crate) async fn smtp_settings(&self) -> ResultType<SmtpSettings> {
        Ok(match self.meta(KEY_SMTP).await? {
            Some(text) => serde_json::from_str(&text).unwrap_or_default(),
            None => SmtpSettings::default(),
        })
    }

    async fn set_smtp_settings(&self, s: &SmtpSettings) -> ResultType<()> {
        self.set_meta(KEY_SMTP, &serde_json::to_string(s)?).await
    }
}

pub(crate) async fn configured(yd: &Yd) -> ResultType<bool> {
    Ok(yd.db.smtp_settings().await?.usable())
}

/// Mail captured instead of sent, for tests.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Outbox {
    pub(crate) sent: std::sync::Mutex<Vec<(String, String, String)>>,
}

/// Sends a plain-text message.
pub(crate) async fn send(yd: &Yd, to: &str, subject: &str, body: &str) -> ResultType<()> {
    let s = yd.db.smtp_settings().await?;
    if !s.usable() {
        hbb_common::bail!("No mail server is set");
    }
    #[cfg(test)]
    return {
        yd.outbox
            .sent
            .lock()
            .unwrap()
            .push((to.to_owned(), subject.to_owned(), body.to_owned()));
        Ok(())
    };
    #[cfg(not(test))]
    return deliver(&s, to, subject, body).await;
}

#[cfg(not(test))]
async fn deliver(s: &SmtpSettings, to: &str, subject: &str, body: &str) -> ResultType<()> {
    use lettre::{
        message::{header::ContentType, Mailbox},
        transport::smtp::authentication::Credentials,
        AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    };
    let from: Mailbox = s.from.trim().parse()?;
    let to: Mailbox = to.trim().parse()?;
    let message = Message::builder()
        .from(from)
        .to(to)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_owned())?;
    let host = s.host.trim();
    let builder = match s.security.as_str() {
        "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::relay(host)?,
    };
    let mut builder = builder.port(s.port()).timeout(Some(SEND_TIMEOUT));
    if !s.username.is_empty() {
        builder = builder.credentials(Credentials::new(s.username.clone(), s.password.clone()));
    }
    builder.build().send(message).await?;
    Ok(())
}

// --------------------------------------------------------------- settings

fn settings_payload(s: &SmtpSettings) -> Value {
    json!({
        "host": s.host,
        "port": s.port,
        "security": if s.security.is_empty() { "tls" } else { s.security.as_str() },
        "username": s.username,
        // The password does not leave the server again.
        "has_password": !s.password.is_empty(),
        "from": s.from,
    })
}

pub(crate) async fn get_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    Ok(Json(settings_payload(&yd.db.smtp_settings().await?)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SettingsReq {
    host: Option<String>,
    port: Option<u16>,
    security: Option<String>,
    username: Option<String>,
    /// Absent keeps the stored password; an empty one removes it.
    password: Option<String>,
    from: Option<String>,
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: SettingsReq = body.json()?;
    let mut s = yd.db.smtp_settings().await?;
    if let Some(x) = req.host {
        s.host = clip(&x, 255);
    }
    if let Some(x) = req.port {
        s.port = x;
    }
    if let Some(x) = req.security {
        if !["tls", "starttls", "none"].contains(&x.as_str()) {
            return Err(ApiError::msg("Security is tls, starttls or none"));
        }
        s.security = x;
    }
    if let Some(x) = req.username {
        s.username = clip(&x, 255);
    }
    if let Some(x) = req.password {
        s.password = x;
    }
    if let Some(x) = req.from {
        let x = clip(&x, 255);
        if !x.is_empty() && x.parse::<lettre::message::Mailbox>().is_err() {
            return Err(ApiError::msg("The sender address is not valid"));
        }
        s.from = x;
    }
    yd.db.set_smtp_settings(&s).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "smtp", json!({ "host": s.host })).await;
    log::info!("{} changed the mail server to {:?}", authed.user.name, s.host);
    Ok(Json(settings_payload(&s)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TestReq {
    to: String,
}

pub(crate) async fn test_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need_super()?;
    let req: TestReq = body.json()?;
    let to = if req.to.trim().is_empty() {
        authed.user.email.clone()
    } else {
        req.to.trim().to_owned()
    };
    if to.is_empty() {
        return Err(ApiError::msg("Give an address to send the test to"));
    }
    if let Err(err) = send(
        &yd,
        &to,
        "Test message",
        "This message confirms that the server can send email.\n",
    )
    .await
    {
        log::warn!("Test mail to {to} failed: {err:?}");
        // The administrator needs the reason to fix the settings.
        return Err(ApiError::msg(format!("Sending failed: {err}")));
    }
    Ok(ok_empty())
}

// ------------------------------------------------------------- invitations

impl Db {
    async fn create_invite(&self, user_id: i64, token_hash: &[u8]) -> ResultType<()> {
        let ts = now() as i64;
        sqlx::query("delete from yd_invite where user_id = ? or expires_at <= ?")
            .bind(user_id)
            .bind(ts)
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "insert into yd_invite (token_hash, user_id, created_at, expires_at) values (?, ?, ?, ?)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(ts)
        .bind(ts + INVITE_TTL_SECS)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn invite_user(&self, token_hash: &[u8]) -> ResultType<Option<i64>> {
        Ok(sqlx::query("select user_id from yd_invite where token_hash = ? and expires_at > ?")
            .bind(token_hash)
            .bind(now() as i64)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| r.get::<i64, _>(0)))
    }

    async fn delete_invites(&self, user_id: i64) -> ResultType<()> {
        sqlx::query("delete from yd_invite where user_id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct InviteReq {
    email: String,
    name: String,
    group_name: Option<String>,
    note: Option<String>,
}

/// Creates the account without a password and mails a link where its owner chooses one.
pub(crate) async fn invite(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::USERS_INVITE)?;
    let req: InviteReq = body.json()?;
    let name = req.name.trim();
    if !valid_user_name(name) {
        return Err(ApiError::msg(
            "The user name may contain letters, digits and _ - . @ (at most 64 characters)",
        ));
    }
    let email = clip(&req.email, 254);
    if email.parse::<lettre::Address>().is_err() {
        return Err(ApiError::msg("The email address is not valid"));
    }
    if yd.cfg.public_url.is_empty() {
        return Err(ApiError::msg(
            "Set PUBLIC_URL first: the invitation links to the web console",
        ));
    }
    if !configured(&yd).await? {
        return Err(ApiError::msg("This server cannot send email"));
    }
    if yd.db.user_by_name(name).await?.is_some() {
        return Err(ApiError::msg("This user name is taken"));
    }
    let group_id = group_named(&yd, req.group_name.as_deref().unwrap_or_default()).await?;
    if !authed.grants.covers_user(perm::USERS_INVITE, None, group_id) {
        return Err(ApiError::admin_required());
    }
    let user = yd
        .db
        .create_user(NewUser {
            name,
            email: &email,
            note: &clip(req.note.as_deref().unwrap_or_default(), 300),
            group_id: Some(group_id),
            status: Some(STATUS_UNVERIFIED),
            ..Default::default()
        })
        .await?;
    let token = auth::random_token(32);
    yd.db.create_invite(user.id, &auth::token_hash(&token)).await?;
    let link = format!("{}/?invite={token}", yd.cfg.public_url);
    let text = format!(
        "Hello {name},\n\n{} invited you to the remote desktop server at {}.\n\
         Choose a password for your account here (the link works for 7 days):\n\n{link}\n\n\
         Your user name is: {name}\n",
        if authed.user.display_name.is_empty() { &authed.user.name } else { &authed.user.display_name },
        yd.cfg.public_url,
    );
    if let Err(err) = send(&yd, &email, "Your invitation", &text).await {
        log::error!("Failed to mail the invitation for {name}: {err:?}");
        yd.db.delete_user(user.id, authed.user.id).await?;
        return Err(ApiError::msg("The invitation email could not be sent"));
    }
    audit::console(&yd, &authed.user, &ip, Op::AddUser, name, json!({ "invite": email })).await;
    log::info!("{} invited {name}", authed.user.name);
    Ok(Json(user_payload(&user)))
}

async fn invited(yd: &Yd, token: &str) -> ApiResult<super::db::User> {
    let user = match yd.db.invite_user(&auth::token_hash(token.trim())).await? {
        Some(id) => yd.db.user_by_id(id).await?,
        None => None,
    };
    match user {
        Some(user) if user.status == STATUS_UNVERIFIED => Ok(user),
        _ => Err(ApiError::msg("This invitation is invalid or has expired")),
    }
}

/// What the page that accepts an invitation shows.
pub(crate) async fn get_invite(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    if !yd.limiter.hit(&format!("invite:{ip}"), 30, Duration::from_secs(600)) {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    let user = invited(&yd, params.get("token").map(|x| x.as_str()).unwrap_or_default()).await?;
    Ok(Json(json!({ "name": user.name, "email": user.email })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AcceptReq {
    token: String,
    password: String,
}

pub(crate) async fn accept_invite(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    if !yd.limiter.hit(&format!("invite:{ip}"), 30, Duration::from_secs(600)) {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    let req: AcceptReq = body.json()?;
    let user = invited(&yd, &req.token).await?;
    auth::check_password_rules(&req.password).map_err(ApiError::msg)?;
    let hash = auth::hash_password(&req.password).await?;
    yd.db
        .update_user(
            user.id,
            UserPatch {
                password_hash: Some(hash),
                status: Some(STATUS_NORMAL),
                ..Default::default()
            },
        )
        .await?;
    yd.db.delete_invites(user.id).await?;
    log::info!("{} accepted the invitation", user.name);
    Ok(ok_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        let mut s = SmtpSettings::default();
        assert_eq!(s.port(), 465);
        s.security = "starttls".into();
        assert_eq!(s.port(), 587);
        s.security = "none".into();
        assert_eq!(s.port(), 25);
        s.port = 2525;
        assert_eq!(s.port(), 2525);
        assert!(!s.usable());
        s.host = "smtp.example.com".into();
        s.from = "a@example.com".into();
        assert!(s.usable());
    }
}
