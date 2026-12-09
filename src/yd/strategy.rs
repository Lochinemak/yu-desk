//! Strategies: client settings the server pushes to devices with the heartbeat reply.
//!
//! A device gets the strategy assigned to it, else its owner's, else its device group's,
//! else the default one; a disabled strategy is skipped. The client stores the
//! `modified_at` it was last sent and reports it in every heartbeat, so the server sends the
//! options again only when what the device should have changed. Setting an option to an
//! empty value removes it on the device, which is how the server takes back options it set
//! earlier and no longer wants set.

use super::{
    admin::clip,
    audit::{self, Op},
    db::Db,
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, RawBody},
    perm, Yd,
};
use crate::common::now;
use axum::{
    extract::{Extension, Path},
    response::Response,
    Json,
};
use hbb_common::{log, sodiumoxide::crypto::hash::sha256, ResultType};
use serde_derive::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};

const KEY_DEFAULT: &str = "strategy.default";
const MAX_OPTIONS: usize = 300;

/// Options clients refuse to take from a strategy (`BLOCKED_CONFIG_OPTIONS` in the client):
/// the servers and key they trust, how they authenticate, and deployment presets.
const BLOCKED: &[&str] = &[
    "custom-rendezvous-server",
    "rendezvous-servers",
    "api-server",
    "relay-server",
    "key",
    "ice-servers",
    "allow-insecure-tls-fallback",
    "allow-websocket",
    "websocket-port",
    "2fa",
    "bot",
    "preset-address-book-password",
    "enable-trusted-devices",
    "trusted-device-expiration-days",
    "preset-address-book-name",
    "preset-address-book-tag",
    "preset-address-book-alias",
    "preset-address-book-note",
    "preset-device-name",
    "preset-device-username",
    "preset-note",
    "windows-service-video-save-directory",
    "stop-service",
    "reg_recovery",
];

pub(crate) type Options = BTreeMap<String, String>;

#[derive(Clone, Debug)]
pub(crate) struct Strategy {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) name: String,
    pub(crate) note: String,
    pub(crate) enabled: bool,
    pub(crate) options: Options,
    pub(crate) updated_at: i64,
}

fn parse_options(text: &str) -> Options {
    serde_json::from_str(text).unwrap_or_default()
}

fn strategy_of(row: &sqlx::sqlite::SqliteRow) -> ResultType<Strategy> {
    Ok(Strategy {
        id: row.try_get("id")?,
        guid: row.try_get("guid")?,
        name: row.try_get("name")?,
        note: row.try_get("note")?,
        enabled: row.try_get::<i64, _>("enabled")? != 0,
        options: parse_options(&row.try_get::<String, _>("options")?),
        updated_at: row.try_get("updated_at")?,
    })
}

const STRATEGY_COLUMNS: &str = "id, guid, name, note, enabled, options, updated_at";

/// What the device should have, as the number the client keeps: zero when no strategy
/// applies, which is also what a client that never got one reports.
fn version(strategy: Option<&Strategy>) -> i64 {
    let Some(s) = strategy else {
        return 0;
    };
    // Saving a strategy unchanged sends it again, which puts back options users changed.
    let text = format!(
        "{}\n{}\n{}",
        s.id,
        s.updated_at,
        serde_json::to_string(&s.options).unwrap_or_default()
    );
    let digest = sha256::hash(text.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest.0[..8]);
    // Positive and never zero, as the client parses it into an i64.
    ((u64::from_be_bytes(first) >> 1) as i64).max(1)
}

impl Db {
    pub(crate) async fn list_strategies(&self) -> ResultType<Vec<Strategy>> {
        let rows = sqlx::query(&format!(
            "select {STRATEGY_COLUMNS} from yd_strategy order by name collate nocase"
        ))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(strategy_of).collect()
    }

    async fn strategy_where(&self, cond: &str, value: &str) -> ResultType<Option<Strategy>> {
        let row = sqlx::query(&format!(
            "select {STRATEGY_COLUMNS} from yd_strategy where {cond} limit 1"
        ))
        .bind(value)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(strategy_of).transpose()
    }

    pub(crate) async fn strategy_by_guid(&self, guid: &str) -> ResultType<Option<Strategy>> {
        self.strategy_where("guid = ?", guid).await
    }

    pub(crate) async fn strategy_by_name(&self, name: &str) -> ResultType<Option<Strategy>> {
        self.strategy_where("name = ? collate nocase", name).await
    }

    pub(crate) async fn default_strategy_id(&self) -> ResultType<Option<i64>> {
        Ok(self.meta(KEY_DEFAULT).await?.and_then(|x| x.parse().ok()))
    }

    async fn set_default_strategy(&self, id: Option<i64>) -> ResultType<()> {
        match id {
            Some(id) => self.set_meta(KEY_DEFAULT, &id.to_string()).await,
            None => {
                sqlx::query("delete from yd_meta where key = ?")
                    .bind(KEY_DEFAULT)
                    .execute(&self.pool)
                    .await?;
                Ok(())
            }
        }
    }

    pub(crate) async fn create_strategy(
        &self,
        name: &str,
        note: &str,
        options: &Options,
    ) -> ResultType<String> {
        let guid = uuid::Uuid::new_v4().to_string();
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_strategy (guid, name, note, options, created_at, updated_at) \
             values (?, ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(name)
        .bind(note)
        .bind(serde_json::to_string(options)?)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        Ok(guid)
    }

    pub(crate) async fn update_strategy(&self, s: &Strategy) -> ResultType<()> {
        sqlx::query(
            "update yd_strategy set name = ?, note = ?, enabled = ?, options = ?, updated_at = ? \
             where id = ?",
        )
        .bind(&s.name)
        .bind(&s.note)
        .bind(s.enabled)
        .bind(serde_json::to_string(&s.options)?)
        // Strictly later than before, so that a save within the same second still counts.
        .bind((now() as i64).max(s.updated_at + 1))
        .bind(s.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn delete_strategy(&self, id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "update yd_device set strategy_id = null where strategy_id = ?",
            "update yd_user set strategy_id = null where strategy_id = ?",
            "update yd_device_group set strategy_id = null where strategy_id = ?",
            "delete from yd_strategy where id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut tx).await?;
        }
        sqlx::query("delete from yd_meta where key = ? and value = ?")
            .bind(KEY_DEFAULT)
            .bind(id.to_string())
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Who the strategy is assigned to: device ids, user names, device group names.
    pub(crate) async fn strategy_targets(
        &self,
        id: i64,
    ) -> ResultType<(Vec<String>, Vec<String>, Vec<String>)> {
        let list = |sql: &'static str| async move {
            let rows = sqlx::query(sql).bind(id).fetch_all(&self.pool).await?;
            ResultType::<Vec<String>>::Ok(rows.iter().map(|r| r.get::<String, _>(0)).collect())
        };
        Ok((
            list("select id from yd_device where strategy_id = ? order by id").await?,
            list("select name from yd_user where strategy_id = ? order by name collate nocase")
                .await?,
            list(
                "select name from yd_device_group where strategy_id = ? \
                 order by name collate nocase",
            )
            .await?,
        ))
    }

    /// Assigns the strategy (or none) to a device, creating its row if the client has not
    /// reported anything yet.
    pub(crate) async fn set_device_strategy(&self, id: &str, strategy: Option<i64>) -> ResultType<()> {
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_device (id, strategy_id, created_at, updated_at) values (?, ?, ?, ?) \
             on conflict (id) do update set strategy_id = excluded.strategy_id, \
             updated_at = excluded.updated_at",
        )
        .bind(id)
        .bind(strategy)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn set_user_strategy(&self, id: i64, strategy: Option<i64>) -> ResultType<()> {
        sqlx::query("update yd_user set strategy_id = ? where id = ?")
            .bind(strategy)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn set_device_group_strategy(
        &self,
        id: i64,
        strategy: Option<i64>,
    ) -> ResultType<()> {
        sqlx::query("update yd_device_group set strategy_id = ? where id = ?")
            .bind(strategy)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The strategy that applies to the device, by the order the module comment gives.
    pub(crate) async fn effective_strategy(&self, device_id: &str) -> ResultType<Option<Strategy>> {
        let sql = format!(
            "select {} from yd_strategy s join (\
             select 1 as p, d.strategy_id as sid from yd_device d where d.id = ? \
             union all select 2, u.strategy_id from yd_device d \
             join yd_user u on u.id = d.user_id where d.id = ? \
             union all select 3, g.strategy_id from yd_device d \
             join yd_device_group g on g.id = d.device_group_id where d.id = ? \
             union all select 4, cast(value as integer) from yd_meta where key = ?\
             ) c on c.sid = s.id where s.enabled = 1 order by c.p limit 1",
            STRATEGY_COLUMNS
                .split(", ")
                .map(|c| format!("s.{c} as {c}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let row = sqlx::query(&sql)
            .bind(device_id)
            .bind(device_id)
            .bind(device_id)
            .bind(KEY_DEFAULT)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(strategy_of).transpose()
    }

    async fn pushed_keys(&self, device_id: &str) -> ResultType<Option<BTreeSet<String>>> {
        Ok(sqlx::query("select strategy_keys from yd_device where id = ?")
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| serde_json::from_str(&r.get::<String, _>(0)).unwrap_or_default()))
    }

    async fn set_pushed_keys(&self, device_id: &str, keys: &BTreeSet<String>) -> ResultType<()> {
        sqlx::query("update yd_device set strategy_keys = ? where id = ?")
            .bind(serde_json::to_string(keys)?)
            .bind(device_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// What to put in the heartbeat reply for a device that has `reported` as its strategy
    /// version: the options to apply and the new version, or nothing when it is up to date.
    pub(crate) async fn strategy_update(
        &self,
        device_id: &str,
        reported: i64,
    ) -> ResultType<Option<(Options, i64)>> {
        let strategy = self.effective_strategy(device_id).await?;
        let version = version(strategy.as_ref());
        let wanted = strategy.map(|s| s.options).unwrap_or_default();
        let wanted_keys: BTreeSet<String> = wanted.keys().cloned().collect();
        // Without a row to keep it in, nothing was ever pushed that would need clearing.
        let pushed = self.pushed_keys(device_id).await?;
        if reported == version {
            // The device applied what it was last sent, clearing included.
            if pushed.as_ref().is_some_and(|p| *p != wanted_keys) {
                self.set_pushed_keys(device_id, &wanted_keys).await?;
            }
            return Ok(None);
        }
        let mut options = wanted;
        if let Some(pushed) = &pushed {
            for key in pushed {
                options.entry(key.clone()).or_default();
            }
            // Until the device confirms the new version, the old keys may still be set.
            let all: BTreeSet<String> = pushed.union(&wanted_keys).cloned().collect();
            if all != *pushed {
                self.set_pushed_keys(device_id, &all).await?;
            }
        }
        Ok(Some((options, version)))
    }
}

/// Checks options as an administrator entered them.
fn checked_options(value: &Value) -> ApiResult<Options> {
    let Value::Object(map) = value else {
        return Err(ApiError::msg("Options are an object of names and values"));
    };
    if map.len() > MAX_OPTIONS {
        return Err(ApiError::msg(format!("At most {MAX_OPTIONS} options")));
    }
    let mut out = Options::new();
    let mut blocked = Vec::new();
    for (key, value) in map {
        let key = key.trim();
        if key.is_empty()
            || key.len() > 64
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(ApiError::msg(format!("Invalid option name {key:?}")));
        }
        if BLOCKED.contains(&key) {
            blocked.push(key.to_owned());
            continue;
        }
        let value = match value {
            Value::String(s) => s.clone(),
            Value::Bool(b) => (if *b { "Y" } else { "N" }).to_owned(),
            Value::Number(n) => n.to_string(),
            _ => return Err(ApiError::msg(format!("The value of {key} must be text"))),
        };
        if value.chars().count() > 4000 {
            return Err(ApiError::msg(format!("The value of {key} is too long")));
        }
        out.insert(key.to_owned(), value);
    }
    if !blocked.is_empty() {
        return Err(ApiError::msg(format!(
            "Clients do not accept these options from a strategy: {}",
            blocked.join(", ")
        )));
    }
    Ok(out)
}

fn checked_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    let n = name.chars().count();
    if !(1..=64).contains(&n) || name.chars().any(|c| c.is_control()) {
        return Err(ApiError::msg("A name of at most 64 characters is needed"));
    }
    Ok(name.to_owned())
}

async fn payload(yd: &Yd, s: &Strategy, default: Option<i64>) -> ApiResult<Value> {
    let (devices, users, groups) = yd.db.strategy_targets(s.id).await?;
    Ok(json!({
        "guid": s.guid,
        "name": s.name,
        "note": s.note,
        "enabled": s.enabled,
        "status": if s.enabled { 1 } else { 0 },
        "is_default": default == Some(s.id),
        "options": s.options,
        "modified_at": s.updated_at,
        "devices": devices,
        "users": users,
        "device_groups": groups,
    }))
}

async fn target(yd: &Yd, guid: &str) -> ApiResult<Strategy> {
    yd.db
        .strategy_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("Strategy not found"))
}

/// All strategies, as a plain list: that is what the admin script reads.
pub(crate) async fn list(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::STRATEGIES_VIEW)?;
    let default = yd.db.default_strategy_id().await?;
    let mut out = Vec::new();
    for s in yd.db.list_strategies().await? {
        out.push(payload(&yd, &s, default).await?);
    }
    Ok(Json(Value::Array(out)))
}

pub(crate) async fn get(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::STRATEGIES_VIEW)?;
    let s = target(&yd, &guid).await?;
    let default = yd.db.default_strategy_id().await?;
    Ok(Json(payload(&yd, &s, default).await?))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct StrategyReq {
    name: Option<String>,
    note: Option<String>,
    options: Option<Value>,
    enabled: Option<bool>,
    is_default: Option<bool>,
}

pub(crate) async fn create(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::STRATEGIES_EDIT)?;
    let req: StrategyReq = body.json()?;
    let name = checked_name(req.name.as_deref().unwrap_or_default())?;
    let options = match &req.options {
        Some(v) => checked_options(v)?,
        None => Options::new(),
    };
    if yd.db.strategy_by_name(&name).await?.is_some() {
        return Err(ApiError::msg("This strategy name is taken"));
    }
    let note = clip(req.note.as_deref().unwrap_or_default(), 300);
    let guid = yd.db.create_strategy(&name, &note, &options).await?;
    let mut s = target(&yd, &guid).await?;
    if req.enabled == Some(false) {
        s.enabled = false;
        yd.db.update_strategy(&s).await?;
    }
    if req.is_default == Some(true) {
        yd.db.set_default_strategy(Some(s.id)).await?;
    }
    audit::console(&yd, &authed.user, &ip, Op::AddStrategy, &name, json!({})).await;
    log::info!("{} created strategy {name:?}", authed.user.name);
    let default = yd.db.default_strategy_id().await?;
    let s = target(&yd, &guid).await?;
    Ok(Json(payload(&yd, &s, default).await?))
}

pub(crate) async fn update(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::STRATEGIES_EDIT)?;
    let req: StrategyReq = body.json()?;
    let mut s = target(&yd, &guid).await?;
    if let Some(name) = req.name.as_deref() {
        let name = checked_name(name)?;
        match yd.db.strategy_by_name(&name).await? {
            Some(other) if other.id != s.id => {
                return Err(ApiError::msg("This strategy name is taken"));
            }
            _ => s.name = name,
        }
    }
    if let Some(options) = &req.options {
        s.options = checked_options(options)?;
    }
    if let Some(note) = req.note.as_deref() {
        s.note = clip(note, 300);
    }
    if let Some(enabled) = req.enabled {
        s.enabled = enabled;
    }
    yd.db.update_strategy(&s).await?;
    match req.is_default {
        Some(true) => yd.db.set_default_strategy(Some(s.id)).await?,
        Some(false) if yd.db.default_strategy_id().await? == Some(s.id) => {
            yd.db.set_default_strategy(None).await?
        }
        _ => {}
    }
    audit::console(&yd, &authed.user, &ip, Op::UpdateStrategy, &s.name, json!({})).await;
    log::info!("{} updated strategy {:?}", authed.user.name, s.name);
    Ok(ok_empty())
}

/// Turns a strategy on or off; the body is `true` or `false`.
pub(crate) async fn set_status(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::STRATEGIES_EDIT)?;
    let enabled = match body.json::<Value>()? {
        Value::Bool(b) => b,
        Value::Number(n) => n.as_i64() != Some(0),
        _ => return Err(ApiError::msg("Send true or false")),
    };
    let mut s = target(&yd, &guid).await?;
    s.enabled = enabled;
    yd.db.update_strategy(&s).await?;
    audit::console(
        &yd,
        &authed.user,
        &ip,
        Op::UpdateStrategy,
        &s.name,
        json!({ "enabled": enabled }),
    )
    .await;
    Ok(ok_empty())
}

pub(crate) async fn delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    authed.grants.need(perm::STRATEGIES_EDIT)?;
    let s = target(&yd, &guid).await?;
    yd.db.delete_strategy(s.id).await?;
    audit::console(&yd, &authed.user, &ip, Op::DeleteStrategy, &s.name, json!({})).await;
    log::info!("{} deleted strategy {:?}", authed.user.name, s.name);
    Ok(ok_empty())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AssignReq {
    /// Guid of the strategy; absent takes the strategy away from the targets.
    strategy: Option<String>,
    /// Devices, by guid or id.
    peers: Vec<String>,
    /// Users, by guid or name.
    users: Vec<String>,
    /// Device groups, by guid or name.
    groups: Vec<String>,
}

pub(crate) async fn assign(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::STRATEGIES_EDIT)?;
    let req: AssignReq = body.json()?;
    let strategy = match req.strategy.as_deref().map(str::trim) {
        Some(guid) if !guid.is_empty() => Some(target(&yd, guid).await?),
        _ => None,
    };
    // Resolve everything first, so that one unknown name changes nothing.
    let mut devices = Vec::new();
    for x in &req.peers {
        let id = yd
            .db
            .peer_id_of(x.trim())
            .await?
            .ok_or_else(|| ApiError::msg(format!("Device {x} not found")))?;
        authed
            .grants
            .need_device(&yd.db, perm::DEVICES_CHANGE_STRATEGY, &id)
            .await?;
        devices.push(id);
    }
    let mut users = Vec::new();
    for x in &req.users {
        let user = match yd.db.user_by_guid(x.trim()).await? {
            Some(u) => Some(u),
            None => yd.db.user_by_name(x.trim()).await?,
        };
        let user = user.ok_or_else(|| ApiError::msg(format!("User {x} not found")))?;
        authed.grants.need_user(perm::USERS_CHANGE_STRATEGY, &user)?;
        users.push(user.id);
    }
    let mut groups = Vec::new();
    if !req.groups.is_empty() {
        authed.grants.need(perm::DEVICE_GROUPS_CHANGE_STRATEGY)?;
    }
    for x in &req.groups {
        let group = match yd.db.device_group_by_guid(x.trim()).await? {
            Some(g) => Some(g),
            None => yd.db.device_group_by_name(x.trim()).await?,
        };
        groups.push(
            group
                .ok_or_else(|| ApiError::msg(format!("Device group {x} not found")))?
                .id,
        );
    }
    let sid = strategy.as_ref().map(|s| s.id);
    for id in &devices {
        yd.db.set_device_strategy(id, sid).await?;
    }
    for id in &users {
        yd.db.set_user_strategy(*id, sid).await?;
    }
    for id in &groups {
        yd.db.set_device_group_strategy(*id, sid).await?;
    }
    let name = strategy.as_ref().map(|s| s.name.as_str()).unwrap_or("");
    audit::console(
        &yd,
        &authed.user,
        &ip,
        Op::AssignStrategy,
        name,
        json!({ "devices": devices, "users": req.users, "device_groups": req.groups }),
    )
    .await;
    Ok(ok_empty())
}

/// Options the console offers when editing a strategy, with the values clients accept.
/// Anything else can still be typed in by name.
pub(crate) fn known_options() -> Value {
    let yn = json!(["Y", "N"]);
    let mut m = Map::new();
    for key in [
        "enable-keyboard",
        "enable-clipboard",
        "enable-file-transfer",
        "enable-audio",
        "enable-camera",
        "enable-terminal",
        "enable-tunnel",
        "enable-remote-restart",
        "enable-record-session",
        "enable-block-input",
        "enable-remote-printer",
        "enable-privacy-mode",
        "allow-remote-config-modification",
        "enable-lan-discovery",
        "direct-server",
        "allow-auto-disconnect",
        "allow-remove-wallpaper",
        "allow-hide-cm",
        "allow-numeric-one-time-password",
        "allow-only-conn-window-open",
        "enable-check-update",
        "allow-auto-record-incoming",
    ] {
        m.insert(key.to_owned(), yn.clone());
    }
    m.insert("access-mode".to_owned(), json!(["custom", "full", "view"]));
    m.insert(
        "approve-mode".to_owned(),
        json!(["password-click", "password", "click"]),
    );
    m.insert(
        "verification-method".to_owned(),
        json!(["use-both-passwords", "use-temporary-password", "use-permanent-password"]),
    );
    m.insert("temporary-password-length".to_owned(), json!(["6", "8", "10"]));
    for key in ["auto-disconnect-timeout", "direct-access-port", "whitelist", "id-whitelist"] {
        m.insert(key.to_owned(), json!([]));
    }
    Value::Object(m)
}

pub(crate) async fn options_catalog(authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::STRATEGIES_VIEW)?;
    Ok(Json(json!({ "known": known_options(), "blocked": BLOCKED })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(version(None), 0);
        let mut s = Strategy {
            id: 1,
            guid: String::new(),
            name: "x".into(),
            note: String::new(),
            enabled: true,
            options: Options::new(),
            updated_at: 10,
        };
        let a = version(Some(&s));
        assert!(a > 0);
        s.options.insert("enable-clipboard".into(), "N".into());
        let b = version(Some(&s));
        assert!(b > 0 && b != a);
        s.updated_at = 11;
        assert_ne!(version(Some(&s)), b);
    }

    #[test]
    fn option_checks() {
        let ok = checked_options(&json!({ "enable-clipboard": "N", "enable-audio": true })).unwrap();
        assert_eq!(ok["enable-audio"], "Y");
        let err = checked_options(&json!({ "api-server": "http://x", "key": "k" })).unwrap_err();
        assert!(format!("{err:?}").contains("api-server, key"));
        assert!(checked_options(&json!({ "bad name": "1" })).is_err());
        assert!(checked_options(&json!(["x"])).is_err());
    }
}
