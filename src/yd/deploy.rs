//! Setting devices up from the command line, and switching sides.
//!
//! - `rustdesk --deploy --token <api token> [--id <id>]` registers the device ahead of time.
//!   When the administrator requires it, hbbs answers the registration of any device that
//!   was not deployed with `NOT_DEPLOYED`. Devices registered before the switch was turned
//!   on count as deployed.
//! - `rustdesk --assign --token <api token> ...` sets the owner, group, strategy and other
//!   details of the device, and can add it to an address book.
//! - When two sides swap roles, the side that will be controlled registers a grant here,
//!   signed with its own key; the other side then quotes the code it was given, which puts
//!   it through even where access control would not.

use super::{
    ab,
    admin::clip,
    audit::{self, Op},
    db::Db,
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, RawBody},
    perm, Yd,
};
use crate::common::now;
use axum::{extract::Extension, response::Response, Json};
use hbb_common::{
    log,
    sha2::{Digest, Sha256},
    ResultType,
};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const KEY_REQUIRE_DEPLOY: &str = "access.require_deploy";

/// What hbbs does with a device that registers its key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Registration {
    Allowed,
    NotDeployed,
    Failed,
}

impl Db {
    pub(crate) async fn deploy_required(&self) -> ResultType<bool> {
        Ok(self.meta(KEY_REQUIRE_DEPLOY).await?.as_deref() == Some("1"))
    }

    /// Turning the requirement on deploys every device registered so far.
    pub(crate) async fn set_deploy_required(&self, on: bool) -> ResultType<()> {
        if on && !self.deploy_required().await? {
            sqlx::query(
                "insert or ignore into yd_deployed (id, uuid, pk, user_id, created_at) \
                 select id, uuid, pk, null, ? from peer",
            )
            .bind(now() as i64)
            .execute(&self.pool)
            .await?;
        }
        self.set_meta(KEY_REQUIRE_DEPLOY, if on { "1" } else { "0" }).await
    }

    async fn deployed_uuid(&self, id: &str) -> ResultType<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar::<_, Vec<u8>>("select uuid from yd_deployed where id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    async fn peer_uuid(&self, id: &str) -> ResultType<Option<Vec<u8>>> {
        Ok(sqlx::query_scalar::<_, Vec<u8>>("select uuid from peer where id = ? collate nocase")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    async fn deploy(&self, id: &str, uuid: &[u8], pk: &[u8], user_id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        // A machine is deployed under one id: deploying it again under another moves it.
        sqlx::query("delete from yd_deployed where uuid = ? and id != ?")
            .bind(uuid)
            .bind(id)
            .execute(&mut tx)
            .await?;
        sqlx::query(
            "insert or replace into yd_deployed (id, uuid, pk, user_id, created_at) \
             values (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(uuid)
        .bind(pk)
        .bind(user_id)
        .bind(now() as i64)
        .execute(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Asked by hbbs whenever a device registers its key.
pub(crate) async fn may_register(yd: &Yd, id: &str, uuid: &[u8]) -> Registration {
    let check = async {
        if !yd.db.deploy_required().await? {
            return Ok(Registration::Allowed);
        }
        Ok::<_, hbb_common::anyhow::Error>(match yd.db.deployed_uuid(id).await? {
            Some(known) if known == uuid => Registration::Allowed,
            _ => Registration::NotDeployed,
        })
    };
    match check.await {
        Ok(r) => r,
        Err(err) => {
            log::error!("Deployment check for {id} failed: {err:?}");
            Registration::Failed
        }
    }
}

fn valid_id(id: &str) -> bool {
    (6..=16).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DeployReq {
    id: String,
    uuid: String,
    pk: String,
}

/// `rustdesk --deploy`. Answers `{"result": ...}` with the codes the client knows.
pub(crate) async fn deploy(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::DEVICES_DEPLOY)?;
    let result = |r: &str| Ok(Json(json!({ "result": r })));
    if !yd.db.deploy_required().await? {
        return result("NOT_ENABLED");
    }
    let req: DeployReq = body.json()?;
    let id = req.id.trim();
    let uuid = base64::decode(req.uuid.trim()).unwrap_or_default();
    let pk = base64::decode(req.pk.trim()).unwrap_or_default();
    if !valid_id(id) || uuid.is_empty() || uuid.len() > 256 || pk.len() != sign::PUBLICKEYBYTES {
        return result("INVALID_INPUT");
    }
    let taken = |other: Option<Vec<u8>>| other.is_some_and(|x| x != uuid);
    if taken(yd.db.peer_uuid(id).await?) || taken(yd.db.deployed_uuid(id).await?) {
        return result("ID_TAKEN");
    }
    yd.db.deploy(id, &uuid, &pk, authed.user.id).await?;
    audit::console(&yd, &authed.user, &ip, Op::UpdateDevice, id, json!({ "deploy": true })).await;
    log::info!("{} deployed device {id}", authed.user.name);
    result("OK")
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AssignReq {
    id: String,
    uuid: String,
    user_name: Option<String>,
    strategy_name: Option<String>,
    address_book_name: Option<String>,
    address_book_tag: Option<String>,
    address_book_alias: Option<String>,
    address_book_password: Option<String>,
    address_book_note: Option<String>,
    device_group_name: Option<String>,
    note: Option<String>,
    device_username: Option<String>,
    device_name: Option<String>,
}

fn named(x: &Option<String>) -> Option<Option<&str>> {
    x.as_deref().map(|x| {
        let x = x.trim();
        (!x.is_empty() && x != "-").then_some(x)
    })
}

/// `rustdesk --assign`. The client prints a non-empty answer as it is, and "Done!" for an
/// empty one.
pub(crate) async fn assign(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: AssignReq = body.json()?;
    let id = req.id.trim();
    if !yd.device_verified(id, req.uuid.trim()).await {
        return Err(ApiError::msg("This device is not registered with this server"));
    }
    let g = &authed.grants;
    // Every permission is checked and every name looked up before anything changes.
    let owner = match named(&req.user_name) {
        Some(name) => {
            g.need_device(&yd.db, perm::DEVICES_ASSIGN_TO_USER, id).await?;
            Some(match name {
                Some(name) => Some(
                    yd.db
                        .user_by_name(name)
                        .await?
                        .ok_or_else(|| ApiError::msg("User not found"))?
                        .id,
                ),
                None => None,
            })
        }
        None => None,
    };
    let strategy = match named(&req.strategy_name) {
        Some(name) => {
            g.need_device(&yd.db, perm::DEVICES_CHANGE_STRATEGY, id).await?;
            Some(match name {
                Some(name) => Some(
                    yd.db
                        .strategy_by_name(name)
                        .await?
                        .ok_or_else(|| ApiError::msg("Strategy not found"))?
                        .id,
                ),
                None => None,
            })
        }
        None => None,
    };
    let group = match named(&req.device_group_name) {
        Some(name) => {
            g.need_device(&yd.db, perm::DEVICES_CHANGE_GROUP, id).await?;
            Some(match name {
                Some(name) => Some(
                    yd.db
                        .device_group_by_name(name)
                        .await?
                        .ok_or_else(|| ApiError::msg("Device group not found"))?
                        .id,
                ),
                None => None,
            })
        }
        None => None,
    };
    let texts: Vec<(&'static str, String)> = [
        ("note", &req.note, 300),
        ("username", &req.device_username, 255),
        ("hostname", &req.device_name, 255),
    ]
    .into_iter()
    .filter_map(|(column, value, max)| value.as_deref().map(|v| (column, clip(v, max))))
    .collect();
    if !texts.is_empty() {
        g.need_device(&yd.db, perm::DEVICES_EDIT_INFO, id).await?;
    }
    let book = match req.address_book_name.as_deref().map(|x| x.trim()) {
        Some(name) if !name.is_empty() => {
            if !g.address_books(true) {
                return Err(ApiError::msg("This API token cannot change address books"));
            }
            Some(ab::writable_by_name(&yd, &authed.user, name).await?)
        }
        _ => None,
    };

    let mut changed = serde_json::Map::new();
    if let Some(owner) = owner {
        yd.db.assign_device(id, owner).await?;
        changed.insert("user_name".into(), json!(req.user_name));
    }
    if let Some(strategy) = strategy {
        yd.db.set_device_strategy(id, strategy).await?;
        changed.insert("strategy_name".into(), json!(req.strategy_name));
    }
    if let Some(group) = group {
        yd.db.set_device_group(id, group).await?;
        changed.insert("device_group_name".into(), json!(req.device_group_name));
    }
    for (column, value) in &texts {
        yd.db.set_device_text(id, *column, value).await?;
        changed.insert((*column).into(), json!(value));
    }
    if let Some(book) = &book {
        ab::put_entry(
            &yd,
            book,
            id,
            req.address_book_alias.as_deref(),
            req.address_book_tag.as_deref(),
            req.address_book_password.as_deref(),
            req.address_book_note.as_deref(),
        )
        .await?;
        changed.insert("address_book_name".into(), json!(book.name));
    }
    if changed.is_empty() {
        return Err(ApiError::msg("Nothing to assign"));
    }
    audit::console(&yd, &authed.user, &ip, Op::UpdateDevice, id, Value::Object(changed)).await;
    log::info!("{} assigned device {id} from the command line", authed.user.name);
    Ok(ok_empty())
}

// --------------------------------------------------------------- switching

/// How long the other side has to use a grant: it does so within seconds.
const SWITCH_TTL: Duration = Duration::from_secs(120);
/// How far the device's clock may be off.
const SWITCH_CLOCK_SKEW: i64 = 300;
const MAX_SWITCH_GRANTS: usize = 10_000;

#[derive(Default)]
pub(crate) struct SwitchGrants {
    grants: Mutex<HashMap<String, Vec<(String, Instant)>>>,
}

/// What the device registers for the code the other side will quote.
pub(crate) fn switch_verifier(switch_code: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"switch-grant-verifier\0");
    h.update(switch_code.as_bytes());
    base64::encode(h.finalize())
}

fn switch_signed_msg(id: &str, verifier: &str, timestamp: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(13 + id.len() + 1 + verifier.len() + 1 + timestamp.len());
    msg.extend_from_slice(b"switch-grant\0");
    msg.extend_from_slice(id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(verifier.as_bytes());
    msg.push(0);
    msg.extend_from_slice(timestamp.as_bytes());
    msg
}

impl SwitchGrants {
    fn grant(&self, id: &str, verifier: &str) {
        let mut all = self.grants.lock().unwrap();
        if all.len() >= MAX_SWITCH_GRANTS {
            all.retain(|_, list| {
                list.retain(|(_, at)| at.elapsed() < SWITCH_TTL);
                !list.is_empty()
            });
            if all.len() >= MAX_SWITCH_GRANTS {
                return;
            }
        }
        let list = all.entry(id.to_owned()).or_default();
        list.retain(|(v, at)| v != verifier && at.elapsed() < SWITCH_TTL);
        if list.len() < 16 {
            list.push((verifier.to_owned(), Instant::now()));
        }
    }

    /// Whether the device `id` granted a switch for this code. A grant stays usable until it
    /// expires: the other side may try a direct connection and then the relay.
    pub(crate) fn granted(&self, id: &str, switch_code: &str) -> bool {
        if switch_code.is_empty() {
            return false;
        }
        let verifier = switch_verifier(switch_code);
        self.grants
            .lock()
            .unwrap()
            .get(id)
            .is_some_and(|list| {
                list.iter()
                    .any(|(v, at)| *v == verifier && at.elapsed() < SWITCH_TTL)
            })
    }

    pub(crate) fn purge(&self) {
        self.grants.lock().unwrap().retain(|_, list| {
            list.retain(|(_, at)| at.elapsed() < SWITCH_TTL);
            !list.is_empty()
        });
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SwitchReq {
    id: String,
    switch_code_verifier: String,
    timestamp: String,
    signature: String,
}

pub(crate) async fn switch_grant(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    if !yd.limiter.hit(&format!("switch:{ip}"), 60, Duration::from_secs(60)) {
        return Err(ApiError::msg("Too many requests, please try again later"));
    }
    let req: SwitchReq = body.json()?;
    let refused = || Ok(Json(json!({ "accepted": false })));
    let now = now() as i64;
    let Ok(ts) = req.timestamp.trim().parse::<i64>() else {
        return refused();
    };
    if (now - ts).abs() > SWITCH_CLOCK_SKEW {
        // The client signs again with this time and retries once.
        return Ok(Json(json!({ "accepted": false, "server_time": now })));
    }
    if req.switch_code_verifier.is_empty() || req.switch_code_verifier.len() > 128 {
        return refused();
    }
    let Some(peer) = yd.pm.get(&req.id).await else {
        return refused();
    };
    let pk = peer.read().await.pk.clone();
    let (Some(pk), Ok(sig)) = (
        sign::PublicKey::from_slice(&pk),
        base64::decode(req.signature.trim()),
    ) else {
        return refused();
    };
    let Ok(sig) = sign::Signature::try_from(sig.as_slice()) else {
        return refused();
    };
    let msg = switch_signed_msg(&req.id, &req.switch_code_verifier, &req.timestamp);
    if !sign::verify_detached(&sig, &msg, &pk) {
        log::warn!("Refused a switch grant for {} from {ip}: bad signature", req.id);
        return refused();
    }
    yd.switch.grant(&req.id, &req.switch_code_verifier);
    Ok(Json(json!({ "accepted": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_messages() {
        // The layout the client signs, from its own test.
        let mut expected = Vec::new();
        expected.extend_from_slice(b"switch-grant\0id1\0c1\x001700000000");
        assert_eq!(switch_signed_msg("id1", "c1", "1700000000"), expected);
        assert_ne!(switch_verifier("code-abc"), "code-abc");
        let g = SwitchGrants::default();
        g.grant("dev1", &switch_verifier("abc"));
        assert!(g.granted("dev1", "abc"));
        assert!(!g.granted("dev1", "abd"));
        assert!(!g.granted("dev2", "abc"));
        assert!(!g.granted("dev1", ""));
        assert!(valid_id("123456789") && valid_id("my-pc_1") && !valid_id("a b c d e"));
        assert!(!valid_id("12345"));
    }
}
