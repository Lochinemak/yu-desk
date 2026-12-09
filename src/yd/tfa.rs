//! Two-factor sign-in.
//!
//! After the password, the desktop client asks for a second code when the server answers
//! `/api/login` with `type: "email_check"`: a code from an authenticator app when
//! `tfa_type` is `"tfa_check"`, one sent by email otherwise. It then posts the code with the
//! `secret` it was given. Both codes are six digits; the client's field takes nothing else,
//! so backup codes only work in the web console.
//!
//! Signing in through the identity provider skips all of this: the provider decides how
//! people prove who they are.

use super::{
    auth,
    db::{Db, User, UserPatch},
    audit::{self, Op},
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, RawBody},
    mail, perm, Yd,
};
use crate::common::now;
use axum::{extract::Extension, response::Response, Json};
use hbb_common::{
    log,
    sha2::{Digest, Sha256},
    ResultType,
};
use hmac::{Hmac, Mac};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const STEP_SECS: u64 = 30;
const ISSUER: &str = "yu-desk";
/// Codes of the previous and the next period count too, for clocks that are a little off.
const SKEW_STEPS: u64 = 1;
const BACKUP_CODES: usize = 10;
/// How long somebody has for the second step once the password was right.
const PENDING_TTL: Duration = Duration::from_secs(5 * 60);
/// Wrong codes allowed for one sign-in before it has to start over with the password.
const MAX_ATTEMPTS: u32 = 5;
/// How long a secret shown for setting up an app waits for its first code.
const SETUP_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_PENDING: usize = 10_000;
/// An emailed code is good for as long as the sign-in it belongs to.
const EMAIL_CODE_TTL_MINUTES: u64 = PENDING_TTL.as_secs() / 60;

pub(crate) const MSG_SETUP_REQUIRED: &str =
    "Your administrator requires two-factor sign-in. Set it up in the web console first.";
pub(crate) const MSG_WRONG_CODE: &str = "Wrong verification code";
pub(crate) const MSG_EXPIRED: &str = "The verification has expired, please sign in again";

type HmacSha1 = Hmac<sha1::Sha1>;

/// A fresh secret for an authenticator app, in the base32 form the apps take.
pub(crate) fn new_secret() -> String {
    data_encoding::BASE32_NOPAD.encode(&auth::random_bytes(20))
}

fn decode_secret(secret: &str) -> Option<Vec<u8>> {
    let clean: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    data_encoding::BASE32_NOPAD.decode(clean.as_bytes()).ok()
}

/// RFC 4226: the six-digit code for one counter value.
fn hotp(key: &[u8], counter: u64) -> Option<u32> {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).ok()?;
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (*h.last()? & 0x0f) as usize;
    let b = h.get(offset..offset + 4)?;
    let bin = (u32::from(b[0] & 0x7f) << 24)
        | (u32::from(b[1]) << 16)
        | (u32::from(b[2]) << 8)
        | u32::from(b[3]);
    Some(bin % 1_000_000)
}

/// The time step a code from the app belongs to, if it is right for `now` and newer than
/// `last_step`, the one used last: a code works only once.
pub(crate) fn check_totp(secret: &str, code: &str, now_secs: u64, last_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let key = decode_secret(secret)?;
    let current = now_secs / STEP_SECS;
    (current.saturating_sub(SKEW_STEPS)..=current + SKEW_STEPS)
        .filter(|step| (*step as i64) > last_step)
        .find(|step| hotp(&key, *step) == Some(want))
        .map(|step| step as i64)
}

/// The code an app shows at `secs`, for tests.
#[cfg(test)]
pub(crate) fn code_at(secret: &str, secs: u64) -> String {
    let key = decode_secret(secret).unwrap_or_default();
    format!("{:06}", hotp(&key, secs / STEP_SECS).unwrap_or_default())
}

pub(crate) fn otpauth_url(account: &str, secret: &str) -> String {
    let enc = |x: &str| -> String {
        x.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm=SHA1&digits=6&period=30",
        enc(ISSUER),
        enc(account),
        enc(ISSUER)
    )
}

pub(crate) fn qr_svg(text: &str) -> Option<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build(),
    )
}

/// Ten single-use codes for when the app is not at hand, like `k7m2q-x9p4w`.
fn new_backup_codes() -> Vec<String> {
    const CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    (0..BACKUP_CODES)
        .map(|_| {
            let raw: String = auth::random_bytes(10)
                .into_iter()
                .map(|b| CHARS[b as usize % CHARS.len()] as char)
                .collect();
            format!("{}-{}", &raw[..5], &raw[5..])
        })
        .collect()
}

fn backup_hash(code: &str) -> Vec<u8> {
    let clean: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    Sha256::digest(clean.as_bytes()).to_vec()
}

fn looks_like_backup_code(code: &str) -> bool {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).count() == 10
}

pub(crate) fn email_code() -> String {
    let n = auth::random_bytes(4)
        .iter()
        .fold(0u32, |acc, b| (acc << 8) | u32::from(*b));
    format!("{:06}", n % 1_000_000)
}

pub(crate) fn code_hash(code: &str) -> Vec<u8> {
    Sha256::digest(code.trim().as_bytes()).to_vec()
}

impl Db {
    /// The secret of the user's app and the last time step a code was accepted for.
    pub(crate) async fn totp_state(&self, user_id: i64) -> ResultType<(String, i64)> {
        let row = sqlx::query("select totp_secret, totp_step from yd_user where id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row {
            Some(row) => (row.try_get(0)?, row.try_get(1)?),
            None => (String::new(), 0),
        })
    }

    /// Records that a code was used, unless a code of the same period or a later one was used
    /// already, by another request racing this one for instance.
    pub(crate) async fn use_totp_step(&self, user_id: i64, step: i64) -> ResultType<bool> {
        let res = sqlx::query("update yd_user set totp_step = ? where id = ? and totp_step < ?")
            .bind(step)
            .bind(user_id)
            .bind(step)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Turns two-factor sign-in on with this secret and these backup codes.
    pub(crate) async fn set_totp(
        &self,
        user_id: i64,
        secret: &str,
        step: i64,
        codes: &[String],
    ) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("update yd_user set totp_secret = ?, totp_step = ?, updated_at = ? where id = ?")
            .bind(secret)
            .bind(step)
            .bind(now() as i64)
            .bind(user_id)
            .execute(&mut tx)
            .await?;
        sqlx::query("delete from yd_backup_code where user_id = ?")
            .bind(user_id)
            .execute(&mut tx)
            .await?;
        for code in codes {
            sqlx::query("insert or ignore into yd_backup_code (user_id, code_hash) values (?, ?)")
                .bind(user_id)
                .bind(backup_hash(code))
                .execute(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn clear_totp(&self, user_id: i64) -> ResultType<()> {
        self.set_totp(user_id, "", 0, &[]).await
    }

    /// Uses up a backup code; false if the user has no such code.
    pub(crate) async fn use_backup_code(&self, user_id: i64, code: &str) -> ResultType<bool> {
        let res = sqlx::query("delete from yd_backup_code where user_id = ? and code_hash = ?")
            .bind(user_id)
            .bind(backup_hash(code))
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub(crate) async fn backup_code_count(&self, user_id: i64) -> ResultType<i64> {
        Ok(sqlx::query("select count(*) from yd_backup_code where user_id = ?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?
            .try_get(0)?)
    }
}

/// Checks a code from the user's app, or a backup code when `backup` allows them, and uses
/// it up.
pub(crate) async fn verify_user_code(db: &Db, user: &User, code: &str, backup: bool) -> ResultType<bool> {
    let (secret, last) = db.totp_state(user.id).await?;
    if secret.is_empty() {
        return Ok(false);
    }
    if let Some(step) = check_totp(&secret, code, now(), last) {
        return db.use_totp_step(user.id, step).await;
    }
    if backup && looks_like_backup_code(code) {
        return db.use_backup_code(user.id, code).await;
    }
    Ok(false)
}

// ---------------------------------------------------------------- sign-ins

#[derive(Clone, Debug)]
pub(crate) enum Method {
    App,
    /// Hash of the code that was mailed.
    Email(Vec<u8>),
}

/// A sign-in whose password was right and which waits for its second code.
#[derive(Clone, Debug)]
pub(crate) struct PendingLogin {
    pub(crate) user_id: i64,
    pub(crate) method: Method,
    pub(crate) device_id: String,
    pub(crate) device_uuid: String,
    pub(crate) device_info: Value,
    /// Started in the web console, which also takes backup codes.
    pub(crate) console: bool,
    attempts: u32,
    at: Instant,
}

impl PendingLogin {
    pub(crate) fn new(
        user_id: i64,
        method: Method,
        device_id: &str,
        device_uuid: &str,
        device_info: &Value,
        console: bool,
    ) -> Self {
        Self {
            user_id,
            method,
            device_id: device_id.to_owned(),
            device_uuid: device_uuid.to_owned(),
            device_info: device_info.clone(),
            console,
            attempts: 0,
            at: Instant::now(),
        }
    }
}

/// In memory only: a restart sends everybody back to the password.
#[derive(Default)]
pub(crate) struct Pending {
    logins: Mutex<HashMap<Vec<u8>, PendingLogin>>,
    setups: Mutex<HashMap<i64, (String, Instant)>>,
}

impl Pending {
    /// Returns the `secret` the client sends back with the code.
    pub(crate) fn start(&self, login: PendingLogin) -> String {
        let token = auth::random_token(24);
        let mut logins = self.logins.lock().unwrap();
        if logins.len() >= MAX_PENDING {
            logins.retain(|_, x| x.at.elapsed() < PENDING_TTL);
        }
        if logins.len() < MAX_PENDING {
            logins.insert(auth::token_hash(&token), login);
        }
        token
    }

    /// Takes the sign-in out while its code is checked, so that two requests cannot both
    /// use it.
    pub(crate) fn take(&self, token: &str) -> Option<PendingLogin> {
        let login = self.logins.lock().unwrap().remove(&auth::token_hash(token))?;
        (login.at.elapsed() < PENDING_TTL).then_some(login)
    }

    /// Puts it back after a wrong code; returns false once it has had too many.
    pub(crate) fn wrong_code(&self, token: &str, mut login: PendingLogin) -> bool {
        login.attempts += 1;
        if login.attempts >= MAX_ATTEMPTS {
            return false;
        }
        self.logins
            .lock()
            .unwrap()
            .insert(auth::token_hash(token), login);
        true
    }

    fn new_setup(&self, user_id: i64) -> String {
        let secret = new_secret();
        let mut setups = self.setups.lock().unwrap();
        setups.retain(|_, (_, at)| at.elapsed() < SETUP_TTL);
        if setups.len() < MAX_PENDING {
            setups.insert(user_id, (secret.clone(), Instant::now()));
        }
        secret
    }

    fn setup(&self, user_id: i64) -> Option<String> {
        match self.setups.lock().unwrap().get(&user_id) {
            Some((secret, at)) if at.elapsed() < SETUP_TTL => Some(secret.clone()),
            _ => None,
        }
    }

    fn end_setup(&self, user_id: i64) {
        self.setups.lock().unwrap().remove(&user_id);
    }

    pub(crate) fn purge(&self) {
        self.logins
            .lock()
            .unwrap()
            .retain(|_, x| x.at.elapsed() < PENDING_TTL);
        self.setups
            .lock()
            .unwrap()
            .retain(|_, (_, at)| at.elapsed() < SETUP_TTL);
    }
}

/// Mails a sign-in code. Returns the hash to check the answer against.
pub(crate) async fn send_email_code(yd: &Yd, user: &User) -> ApiResult<Vec<u8>> {
    let key = format!("mailcode:{}", user.id);
    if !yd.limiter.hit(&key, 5, Duration::from_secs(600)) {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    let code = email_code();
    let body = format!(
        "Hello {},\n\nyour sign-in code is {code}. It is valid for {EMAIL_CODE_TTL_MINUTES} minutes.\n\n\
         If you did not try to sign in, somebody knows your password: change it.\n",
        if user.display_name.is_empty() { &user.name } else { &user.display_name }
    );
    if let Err(err) = mail::send(yd, &user.email, "Your sign-in code", &body).await {
        log::error!("Failed to mail a sign-in code to {}: {err:?}", user.name);
        return Err(ApiError::msg("The verification email could not be sent"));
    }
    Ok(code_hash(&code))
}

// ------------------------------------------------------------ self-service

fn own_account(authed: &Authed) -> ApiResult<()> {
    if authed.api_token {
        return Err(ApiError::msg("This API token cannot be used here"));
    }
    Ok(())
}

pub(crate) async fn status(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    own_account(&authed)?;
    let user = &authed.user;
    Ok(Json(json!({
        "totp": user.totp_enabled,
        "enforced": user.totp_enforced,
        "backup_codes": yd.db.backup_code_count(user.id).await?,
        "email_verification": user.email_verification,
        "email": user.email,
        "smtp": mail::configured(&yd).await?,
    })))
}

pub(crate) async fn setup(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    own_account(&authed)?;
    if authed.user.totp_enabled {
        return Err(ApiError::msg("Two-factor sign-in is already on"));
    }
    let secret = yd.tfa.new_setup(authed.user.id);
    let url = otpauth_url(&authed.user.name, &secret);
    Ok(Json(json!({
        "secret": secret,
        "url": url,
        "qr": qr_svg(&url).unwrap_or_default(),
    })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CodeReq {
    code: String,
}

pub(crate) async fn enable(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    own_account(&authed)?;
    let req: CodeReq = body.json()?;
    let user = &authed.user;
    if user.totp_enabled {
        return Err(ApiError::msg("Two-factor sign-in is already on"));
    }
    let key = format!("tfa:{}", user.id);
    if !yd.limiter.hit(&key, 10, Duration::from_secs(600)) {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    let Some(secret) = yd.tfa.setup(user.id) else {
        return Err(ApiError::msg("Start the setup again"));
    };
    let Some(step) = check_totp(&secret, &req.code, now(), 0) else {
        return Err(ApiError::msg(MSG_WRONG_CODE));
    };
    let codes = new_backup_codes();
    yd.db.set_totp(user.id, &secret, step, &codes).await?;
    yd.tfa.end_setup(user.id);
    yd.limiter.reset(&key);
    if authed.restricted {
        yd.db.unrestrict_session(&authed.token_hash).await?;
    }
    audit::console(&yd, user, &ip, Op::UpdateUser, &user.name, json!({ "tfa": true })).await;
    log::info!("User {} turned on two-factor sign-in", user.name);
    Ok(Json(json!({ "backup_codes": codes })))
}

/// Checks a code the signed-in user gives to confirm a change.
async fn confirm(yd: &Yd, user: &User, code: &str) -> ApiResult<()> {
    let key = format!("tfa:{}", user.id);
    if !yd.limiter.hit(&key, 10, Duration::from_secs(600)) {
        return Err(ApiError::msg("Too many attempts, please try again later"));
    }
    if !verify_user_code(&yd.db, user, code, true).await? {
        return Err(ApiError::msg(MSG_WRONG_CODE));
    }
    yd.limiter.reset(&key);
    Ok(())
}

pub(crate) async fn disable(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    own_account(&authed)?;
    let req: CodeReq = body.json()?;
    let user = &authed.user;
    if !user.totp_enabled {
        return Ok(ok_empty());
    }
    if user.totp_enforced {
        return Err(ApiError::msg(
            "Your administrator requires two-factor sign-in for this account",
        ));
    }
    confirm(&yd, user, &req.code).await?;
    yd.db.clear_totp(user.id).await?;
    audit::console(&yd, user, &ip, Op::UpdateUser, &user.name, json!({ "tfa": false })).await;
    log::info!("User {} turned off two-factor sign-in", user.name);
    Ok(ok_empty())
}

pub(crate) async fn new_codes(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    own_account(&authed)?;
    let req: CodeReq = body.json()?;
    let user = &authed.user;
    if !user.totp_enabled {
        return Err(ApiError::msg("Two-factor sign-in is off"));
    }
    confirm(&yd, user, &req.code).await?;
    let (secret, step) = yd.db.totp_state(user.id).await?;
    let codes = new_backup_codes();
    yd.db.set_totp(user.id, &secret, step, &codes).await?;
    Ok(Json(json!({ "backup_codes": codes })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct EmailReq {
    enabled: bool,
}

pub(crate) async fn set_email(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    own_account(&authed)?;
    let req: EmailReq = body.json()?;
    let user = &authed.user;
    if req.enabled {
        if user.email.is_empty() {
            return Err(ApiError::msg("Your account has no email address"));
        }
        if !mail::configured(&yd).await? {
            return Err(ApiError::msg("This server cannot send email"));
        }
    }
    yd.db
        .update_user(
            user.id,
            UserPatch {
                email_verification: Some(req.enabled),
                ..Default::default()
            },
        )
        .await?;
    audit::console(
        &yd,
        user,
        &ip,
        Op::UpdateUser,
        &user.name,
        json!({ "email_verification": req.enabled }),
    )
    .await;
    Ok(ok_empty())
}

// ------------------------------------------------------- for administrators

#[derive(Deserialize, Default)]
#[serde(default)]
struct UsersReq {
    user_guids: Vec<String>,
    enforce: bool,
    /// Where users set it up; the console's own address when empty.
    url: String,
    r#type: String,
}

/// The users named, each of which the permission must cover. Nothing happens unless all are.
async fn users_for(yd: &Yd, authed: &Authed, guids: &[String], p: u16) -> ApiResult<Vec<User>> {
    authed.grants.need(p)?;
    let mut users = Vec::with_capacity(guids.len());
    for guid in guids {
        let user = yd
            .db
            .user_by_guid(guid.trim())
            .await?
            .ok_or_else(|| ApiError::msg("User not found"))?;
        authed.grants.need_user(p, &user)?;
        users.push(user);
    }
    Ok(users)
}

pub(crate) async fn enforce(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: UsersReq = body.json()?;
    let users = users_for(&yd, &authed, &req.user_guids, perm::USERS_MANAGE_2FA).await?;
    let url = if req.url.trim().is_empty() {
        yd.cfg.public_url.clone()
    } else {
        req.url.trim().to_owned()
    };
    for user in &users {
        yd.db
            .update_user(
                user.id,
                UserPatch {
                    totp_enforced: Some(req.enforce),
                    ..Default::default()
                },
            )
            .await?;
        audit::console(
            &yd,
            &authed.user,
            &ip,
            Op::UpdateUser,
            &user.name,
            json!({ "tfa_enforced": req.enforce }),
        )
        .await;
        if req.enforce && !user.totp_enabled && !user.email.is_empty() && mail::configured(&yd).await? {
            let mut body = format!(
                "Hello {},\n\nyour administrator now requires two-factor sign-in for your account. \
                 You will be asked to set it up with an authenticator app the next time you sign \
                 in to the web console",
                user.name
            );
            if url.is_empty() {
                body.push_str(".\n");
            } else {
                body.push_str(&format!(":\n\n{url}\n"));
            }
            if let Err(err) = mail::send(&yd, &user.email, "Two-factor sign-in required", &body).await {
                log::warn!("Failed to tell {} about two-factor sign-in: {err:?}", user.name);
            }
        }
    }
    log::info!(
        "{} {} two-factor sign-in for {} user(s)",
        authed.user.name,
        if req.enforce { "required" } else { "stopped requiring" },
        users.len()
    );
    Ok(ok_empty())
}

/// Turns off email codes (`type: "email"`) or the authenticator app (`type: "2fa"`) of the
/// users, for somebody who lost their phone for instance.
pub(crate) async fn disable_login_verification(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: UsersReq = body.json()?;
    let email = match req.r#type.as_str() {
        "email" => true,
        "2fa" | "tfa" | "totp" => false,
        _ => return Err(ApiError::msg("The type is email or 2fa")),
    };
    let users = users_for(&yd, &authed, &req.user_guids, perm::USERS_MANAGE_2FA).await?;
    for user in &users {
        if email {
            yd.db
                .update_user(
                    user.id,
                    UserPatch {
                        email_verification: Some(false),
                        ..Default::default()
                    },
                )
                .await?;
        } else {
            yd.db.clear_totp(user.id).await?;
        }
        audit::console(
            &yd,
            &authed.user,
            &ip,
            Op::UpdateUser,
            &user.name,
            json!({ if email { "email_verification" } else { "tfa" }: false }),
        )
        .await;
    }
    log::info!(
        "{} turned off {} for {} user(s)",
        authed.user.name,
        if email { "email codes" } else { "two-factor sign-in" },
        users.len()
    );
    Ok(ok_empty())
}

pub(crate) async fn force_logout(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: UsersReq = body.json()?;
    let users = users_for(&yd, &authed, &req.user_guids, perm::USERS_FORCE_LOGOUT).await?;
    for user in &users {
        // Signing oneself out everywhere spares the session asking for it.
        let keep = (user.id == authed.user.id && !authed.api_token)
            .then_some(authed.token_hash.as_slice());
        yd.db.delete_user_sessions(user.id, keep).await?;
        audit::console(&yd, &authed.user, &ip, Op::UpdateUser, &user.name, json!({ "logout": true })).await;
    }
    log::info!("{} signed out {} user(s)", authed.user.name, users.len());
    Ok(ok_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, SHA-1, the last six of the eight digits.
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        let key = decode_secret(&secret).unwrap();
        assert_eq!(hotp(&key, 59 / 30), Some(287_082));
        assert_eq!(hotp(&key, 1_111_111_109 / 30), Some(81_804));
        assert_eq!(hotp(&key, 1_234_567_890 / 30), Some(5_924));
        assert_eq!(hotp(&key, 2_000_000_000 / 30), Some(279_037));
        // RFC 4226 appendix D.
        assert_eq!(hotp(b"12345678901234567890", 0), Some(755_224));
        assert_eq!(hotp(b"12345678901234567890", 9), Some(520_489));
    }

    #[test]
    fn checking_codes() {
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        let t = 1_111_111_109;
        assert_eq!(check_totp(&secret, "081804", t, 0), Some((t / 30) as i64));
        // The neighbouring periods count; older ones and reused ones do not.
        assert!(check_totp(&secret, "081804", t + 30, 0).is_some());
        assert!(check_totp(&secret, "081804", t + 90, 0).is_none());
        assert!(check_totp(&secret, "081804", t, (t / 30) as i64).is_none());
        assert!(check_totp(&secret, "81804", t, 0).is_none());
        assert!(check_totp(&secret, "abcdef", t, 0).is_none());
        // Lower case and spaces in the secret are fine, as apps show it.
        let spaced = secret.to_lowercase().chars().collect::<Vec<_>>().chunks(4)
            .map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ");
        assert!(check_totp(&spaced, "081804", t, 0).is_some());
    }

    #[test]
    fn backup_codes_and_urls() {
        let codes = new_backup_codes();
        assert_eq!(codes.len(), 10);
        assert!(codes.iter().all(|c| c.len() == 11 && looks_like_backup_code(c)));
        assert_eq!(backup_hash("ABCDE-fghij"), backup_hash("abcdefghij"));
        assert_eq!(new_secret().len(), 32);
        assert_eq!(email_code().len(), 6);
        assert_eq!(
            otpauth_url("a b@x", "SECRET"),
            "otpauth://totp/yu-desk:a%20b%40x?secret=SECRET&issuer=yu-desk&algorithm=SHA1&digits=6&period=30"
        );
        assert!(qr_svg("otpauth://totp/x").unwrap().starts_with("<?xml"));
    }
}
