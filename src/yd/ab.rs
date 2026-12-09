//! Address books, as the desktop client (`flutter/lib/models/ab_model.dart`) and the admin
//! script (`res/ab.py`) of the client repository use them.
//!
//! Every user has a personal address book; shared ones belong to whoever created them and
//! are opened to others by rules. The client reads with empty POST requests where the
//! script uses GET, so the reading routes accept both. Actions answer 200 with an empty
//! body, which is what the client takes for success.

use super::{
    ab_store::{
        default_tag_color, parse_tags, Ab, AbPeer, AbPeerPatch, AbRule, Added, RULE_FULL,
        RULE_NONE, RULE_READ, RULE_WRITE,
    },
    admin::clip,
    db::User,
    audit::{self, Op},
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, Paging, RawBody},
    Yd,
};
use axum::{
    extract::{Extension, Path, Query},
    response::Response,
    Json,
};
use hbb_common::log;
use serde_derive::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Entries one address book may hold; clients learn it from `/api/ab/settings` and stop
/// adding when they reach it.
const MAX_PEERS: i64 = 5000;
const MAX_TAGS: i64 = 500;
const MAX_TAGS_PER_PEER: usize = 50;
/// Shared address books one user who is not an administrator may own.
const MAX_SHARED_PER_USER: i64 = 20;
const MAX_INFO_BYTES: usize = 4096;

/// The client lists address books by name and uses these two itself.
const RESERVED_NAMES: [&str; 2] = ["My address book", "Legacy address book"];

fn not_found() -> ApiError {
    ApiError::msg("Address book not found")
}

fn read_only() -> ApiError {
    ApiError::msg("You may only read this address book")
}

async fn level_of(yd: &Yd, user: &User, ab: &Ab) -> ApiResult<i64> {
    if ab.owner_id == user.id {
        return Ok(RULE_FULL);
    }
    if ab.personal {
        // Nobody else, administrators included: it holds the owner's saved passwords.
        return Ok(RULE_NONE);
    }
    if user.is_admin {
        return Ok(RULE_FULL);
    }
    Ok(yd.db.ab_shared_rule(ab.id, user).await?)
}

/// The address book, if the user may use it at least as much as `need`. One they may not
/// even read is reported as missing, so that guids cannot be probed.
async fn open_ab(yd: &Yd, user: &User, guid: &str, need: i64) -> ApiResult<Ab> {
    let ab = yd.db.ab_by_guid(guid).await?.ok_or_else(not_found)?;
    let level = level_of(yd, user, &ab).await?;
    if level < RULE_READ {
        return Err(not_found());
    }
    if level < need {
        return Err(if need >= RULE_FULL {
            ApiError::msg("You need full control of this address book")
        } else {
            read_only()
        });
    }
    Ok(ab)
}

fn info_value(info: &str) -> Value {
    match serde_json::from_str::<Value>(info) {
        Ok(v) if v.is_object() => v,
        _ => json!({}),
    }
}

fn profile_payload(ab: &Ab, rule: i64) -> Value {
    json!({
        "guid": ab.guid,
        "name": ab.name,
        "owner": ab.owner_name.clone().unwrap_or_default(),
        "note": ab.note,
        "rule": rule,
        "info": info_value(&ab.info),
    })
}

/// Platform name as clients spell it, from the `os` a device reports ("windows / ...").
fn platform_of(os: &str) -> &'static str {
    let lower = os.to_lowercase();
    match lower.split(" / ").next().unwrap_or_default() {
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "Mac OS",
        "android" => "Android",
        _ if lower.contains("linux") => "Linux",
        _ => "",
    }
}

fn peer_payload(p: &AbPeer, ab: &Ab) -> Value {
    let mut out = json!({
        "id": p.id,
        // A personal address book keeps the hash a client stored after a successful
        // connection; a shared one keeps a password its members agreed to share.
        "hash": if ab.personal { p.hash.as_str() } else { "" },
        "password": if ab.personal { "" } else { p.password.as_str() },
        "username": p.username,
        "hostname": p.hostname,
        "platform": p.platform,
        "alias": p.alias,
        "tags": parse_tags(&p.tags),
        "note": p.note,
    });
    // For a device registered here that the user may see, what the device itself reported
    // is better than what some client remembered about it.
    let hostname = p.dev_hostname.as_deref().unwrap_or_default();
    if !hostname.is_empty() && p.dev_visible {
        out["hostname"] = json!(hostname);
        out["username"] = json!(p.dev_username.as_deref().unwrap_or_default());
        let platform = platform_of(p.dev_os.as_deref().unwrap_or_default());
        if !platform.is_empty() {
            out["platform"] = json!(platform);
        }
        out["same_server"] = json!(true);
    }
    out
}

fn clean_tags(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags {
        let tag = clip(&tag, 64);
        if !tag.is_empty() && !out.contains(&tag) && out.len() < MAX_TAGS_PER_PEER {
            out.push(tag);
        }
    }
    out
}

/// The address book `rustdesk --assign --address_book_name` names: the caller's own for
/// the name the client gives it, otherwise a shared one they may write to.
pub(crate) async fn writable_by_name(yd: &Yd, user: &User, name: &str) -> ApiResult<Ab> {
    let ab = if name == RESERVED_NAMES[0] {
        yd.db.personal_ab(user.id).await?
    } else {
        yd.db.shared_ab_by_name(name).await?.ok_or_else(not_found)?
    };
    let level = level_of(yd, user, &ab).await?;
    if level < RULE_READ {
        return Err(not_found());
    }
    if level < RULE_WRITE {
        return Err(read_only());
    }
    Ok(ab)
}

/// Adds the device to the address book, or updates its entry there.
pub(crate) async fn put_entry(
    yd: &Yd,
    ab: &Ab,
    id: &str,
    alias: Option<&str>,
    tag: Option<&str>,
    password: Option<&str>,
    note: Option<&str>,
) -> ApiResult<()> {
    let patch = AbPeerPatch {
        alias: alias.map(|x| clip(x, 100)),
        // A personal address book keeps password hashes, which only the client can make.
        password: if ab.personal {
            None
        } else {
            password.filter(|x| x.chars().count() <= 255).map(|x| x.to_owned())
        },
        note: note.map(|x| clip(x, 300)),
        tags: tag.map(|x| clean_tags(vec![x.to_owned()])),
        ..Default::default()
    };
    if yd.db.update_ab_peer(ab.id, id, &patch).await? {
        return Ok(());
    }
    match yd.db.add_ab_peer(ab.id, id, &patch, MAX_PEERS).await? {
        Added::Full => Err(ApiError::msg("exceed_max_devices")),
        _ => Ok(()),
    }
}

fn valid_peer_id(id: &str) -> bool {
    // Not only ids of this server: an entry may be `id@other-server` or an address.
    let n = id.chars().count();
    (1..=255).contains(&n) && !id.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PeerReq {
    id: String,
    alias: Option<String>,
    hash: Option<String>,
    password: Option<String>,
    username: Option<String>,
    hostname: Option<String>,
    platform: Option<String>,
    note: Option<String>,
    tags: Option<Vec<String>>,
}

impl PeerReq {
    fn into_patch(self, personal: bool) -> AbPeerPatch {
        let secret = |x: Option<String>, max: usize| x.filter(|x| x.chars().count() <= max);
        AbPeerPatch {
            alias: self.alias.map(|x| clip(&x, 100)),
            hash: if personal { secret(self.hash, 512) } else { None },
            password: if personal {
                None
            } else {
                secret(self.password, 255)
            },
            username: self.username.map(|x| clip(&x, 255)),
            hostname: self.hostname.map(|x| clip(&x, 255)),
            platform: self.platform.map(|x| clip(&x, 64)),
            note: self.note.map(|x| clip(&x, 300)),
            tags: self.tags.map(clean_tags),
        }
    }
}

// ------------------------------------------------------------------ reading

pub(crate) async fn settings(_authed: Authed) -> Json<Value> {
    Json(json!({ "max_peer_one_ab": MAX_PEERS }))
}

pub(crate) async fn personal(
    Extension(yd): Extension<Yd>,
    authed: Authed,
) -> ApiResult<Json<Value>> {
    let ab = yd.db.personal_ab(authed.user.id).await?;
    Ok(Json(json!({ "guid": ab.guid })))
}

pub(crate) async fn shared_profiles(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let (limit, offset) = paging.limit_offset();
    let (total, books) = yd
        .db
        .list_shared_abs(
            &authed.user,
            params.get("name").map(|x| x.as_str()),
            limit,
            offset,
        )
        .await?;
    let data: Vec<Value> = books
        .iter()
        .map(|(ab, rule)| profile_payload(ab, *rule))
        .collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

pub(crate) async fn peers(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let guid = params.get("ab").map(|x| x.as_str()).unwrap_or_default();
    let ab = open_ab(&yd, &authed.user, guid, RULE_READ).await?;
    let (limit, offset) = paging.limit_offset();
    let (total, peers) = yd
        .db
        .list_ab_peers(
            ab.id,
            &authed.user,
            params.get("id").map(|x| x.as_str()),
            params.get("alias").map(|x| x.as_str()),
            limit,
            offset,
        )
        .await?;
    let data: Vec<Value> = peers.iter().map(|p| peer_payload(p, &ab)).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

pub(crate) async fn tags(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
) -> ApiResult<Json<Value>> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_READ).await?;
    let tags = yd.db.list_ab_tags(ab.id).await?;
    let data: Vec<Value> = tags
        .iter()
        .map(|t| json!({ "name": t.name, "color": t.color }))
        .collect();
    Ok(Json(Value::Array(data)))
}

// ------------------------------------------------------------------ entries

pub(crate) async fn peer_add(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let req: PeerReq = body.json()?;
    let id = req.id.trim().to_owned();
    if !valid_peer_id(&id) {
        return Err(ApiError::msg("Invalid ID"));
    }
    let patch = req.into_patch(ab.personal);
    match yd.db.add_ab_peer(ab.id, &id, &patch, MAX_PEERS).await? {
        Added::Done => Ok(ok_empty()),
        Added::Exists => Err(ApiError::msg(format!(
            "{id} is already in the address book"
        ))),
        // The key of the client's own translation of this refusal.
        Added::Full => Err(ApiError::msg("exceed_max_devices")),
    }
}

pub(crate) async fn peer_update(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let req: PeerReq = body.json()?;
    let id = req.id.trim().to_owned();
    let patch = req.into_patch(ab.personal);
    if yd.db.update_ab_peer(ab.id, &id, &patch).await? {
        Ok(ok_empty())
    } else {
        Err(ApiError::msg(format!("{id} is not in the address book")))
    }
}

pub(crate) async fn peer_delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let ids: Vec<String> = body.json()?;
    yd.db.delete_ab_peers(ab.id, &ids).await?;
    Ok(ok_empty())
}

// --------------------------------------------------------------------- tags

#[derive(Deserialize, Default)]
#[serde(default)]
struct TagReq {
    name: String,
    color: Option<i64>,
}

pub(crate) async fn tag_add(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let req: TagReq = body.json()?;
    let name = clip(&req.name, 64);
    if name.is_empty() {
        return Err(ApiError::msg("The tag needs a name"));
    }
    let color = req.color.unwrap_or_else(|| default_tag_color(&name));
    match yd.db.add_ab_tag(ab.id, &name, color, MAX_TAGS).await? {
        // Two clients adding the same tag agree on the outcome, so the second one succeeds.
        Added::Done | Added::Exists => Ok(ok_empty()),
        Added::Full => Err(ApiError::msg("This address book has too many tags")),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TagRenameReq {
    old: String,
    new: String,
}

pub(crate) async fn tag_rename(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let req: TagRenameReq = body.json()?;
    let new = clip(&req.new, 64);
    if new.is_empty() {
        return Err(ApiError::msg("The tag needs a name"));
    }
    if new == req.old {
        return Ok(ok_empty());
    }
    if yd.db.rename_ab_tag(ab.id, &req.old, &new).await? {
        Ok(ok_empty())
    } else {
        Err(ApiError::msg(
            "The tag does not exist, or the new name is in use",
        ))
    }
}

pub(crate) async fn tag_update(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let req: TagReq = body.json()?;
    let Some(color) = req.color else {
        return Err(ApiError::msg("The tag needs a color"));
    };
    if yd.db.set_ab_tag_color(ab.id, &req.name, color).await? {
        Ok(ok_empty())
    } else {
        Err(ApiError::msg("Tag not found"))
    }
}

pub(crate) async fn tag_delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let ab = open_ab(&yd, &authed.user, &guid, RULE_WRITE).await?;
    let names: Vec<String> = body.json()?;
    yd.db.delete_ab_tags(ab.id, &names).await?;
    Ok(ok_empty())
}

// ------------------------------------------------------ shared address books

fn checked_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    let n = name.chars().count();
    if !(1..=64).contains(&n) || name.chars().any(|c| c.is_control()) {
        return Err(ApiError::msg(
            "The address book needs a name of at most 64 characters",
        ));
    }
    if RESERVED_NAMES.iter().any(|x| x.eq_ignore_ascii_case(name)) {
        return Err(ApiError::msg("This name is reserved"));
    }
    Ok(name.to_owned())
}

fn checked_info(info: Option<Value>) -> ApiResult<Option<String>> {
    match info {
        None | Some(Value::Null) => Ok(None),
        Some(v) if v.is_object() => {
            let text = v.to_string();
            if text.len() > MAX_INFO_BYTES {
                return Err(ApiError::msg("Too much data"));
            }
            Ok(Some(text))
        }
        Some(_) => Err(ApiError::msg("Invalid request")),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SharedReq {
    guid: String,
    name: Option<String>,
    note: Option<String>,
    owner: Option<String>,
    info: Option<Value>,
}

pub(crate) async fn shared_add(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    let req: SharedReq = body.json()?;
    let name = checked_name(req.name.as_deref().unwrap_or_default())?;
    let info = checked_info(req.info)?.unwrap_or_else(|| "{}".to_owned());
    if !authed.user.is_admin
        && yd.db.shared_ab_count(authed.user.id).await? >= MAX_SHARED_PER_USER
    {
        return Err(ApiError::msg("You own too many shared address books"));
    }
    if yd.db.shared_ab_name_taken(&name, 0).await? {
        return Err(ApiError::msg("This address book name is taken"));
    }
    let note = clip(req.note.as_deref().unwrap_or_default(), 300);
    let ab = yd
        .db
        .create_shared_ab(authed.user.id, &name, &note, &info)
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::AddAb, &name, json!({})).await;
    log::info!("{} created shared address book {name:?}", authed.user.name);
    Ok(Json(profile_payload(&ab, RULE_FULL)))
}

pub(crate) async fn shared_update(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: SharedReq = body.json()?;
    let ab = open_ab(&yd, &authed.user, &req.guid, RULE_FULL).await?;
    if ab.personal {
        return Err(not_found());
    }
    let name = match req.name.as_deref() {
        Some(name) => {
            let name = checked_name(name)?;
            if yd.db.shared_ab_name_taken(&name, ab.id).await? {
                return Err(ApiError::msg("This address book name is taken"));
            }
            Some(name)
        }
        None => None,
    };
    let owner_id = match req.owner.as_deref().map(|x| x.trim()) {
        Some(owner) if !owner.is_empty() => {
            // Giving the address book away is for whoever it belongs to.
            if ab.owner_id != authed.user.id && !authed.user.is_admin {
                return Err(ApiError::msg("Only the owner can pass an address book on"));
            }
            let user = yd
                .db
                .user_by_name(owner)
                .await?
                .ok_or_else(|| ApiError::msg("User not found"))?;
            Some(user.id)
        }
        _ => None,
    };
    let note = req.note.as_deref().map(|x| clip(x, 300));
    let info = checked_info(req.info)?;
    yd.db
        .update_ab_profile(
            ab.id,
            name.as_deref(),
            note.as_deref(),
            info.as_deref(),
            owner_id,
        )
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::RenameAb, &ab.name, json!({})).await;
    log::info!(
        "{} updated shared address book {:?}",
        authed.user.name,
        ab.name
    );
    Ok(ok_empty())
}

pub(crate) async fn shared_delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let guids: Vec<String> = body.json()?;
    // Check all of them first, so that a refusal leaves nothing half done.
    let mut books = Vec::with_capacity(guids.len());
    for guid in &guids {
        let ab = open_ab(&yd, &authed.user, guid, RULE_READ).await?;
        if ab.personal {
            return Err(not_found());
        }
        if ab.owner_id != authed.user.id && !authed.user.is_admin {
            return Err(ApiError::msg("Only the owner can delete an address book"));
        }
        books.push(ab);
    }
    for ab in &books {
        yd.db.delete_ab(ab.id).await?;
        audit::console(&yd, &authed.user, &ip, Op::DeleteAb, &ab.name, json!({})).await;
        log::info!(
            "{} deleted shared address book {:?}",
            authed.user.name,
            ab.name
        );
    }
    Ok(ok_empty())
}

// -------------------------------------------------------------------- rules

fn rule_payload(rule: &AbRule) -> Value {
    json!({
        "guid": rule.guid,
        // Neither a user nor a group: the rule is for everybody.
        "user": rule.user_name,
        "group": rule.group_name,
        "rule": rule.rule,
    })
}

fn checked_rule(rule: Option<i64>) -> ApiResult<i64> {
    match rule {
        Some(rule) if (RULE_READ..=RULE_FULL).contains(&rule) => Ok(rule),
        _ => Err(ApiError::msg(
            "The permission must be 1 (read), 2 (read and write) or 3 (full control)",
        )),
    }
}

/// The shared address book whose rules the user may manage.
async fn shared_for_rules(yd: &Yd, user: &User, guid: &str) -> ApiResult<Ab> {
    let ab = open_ab(yd, user, guid, RULE_FULL).await?;
    if ab.personal {
        return Err(ApiError::msg("A personal address book cannot be shared"));
    }
    Ok(ab)
}

pub(crate) async fn rules(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let guid = params.get("ab").map(|x| x.as_str()).unwrap_or_default();
    let ab = shared_for_rules(&yd, &authed.user, guid).await?;
    let (limit, offset) = paging.limit_offset();
    let (total, rules) = yd.db.list_ab_rules(ab.id, limit, offset).await?;
    let data: Vec<Value> = rules.iter().map(rule_payload).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RuleReq {
    guid: String,
    user: Option<String>,
    group: Option<String>,
    rule: Option<i64>,
}

pub(crate) async fn rule_add(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    let req: RuleReq = body.json()?;
    let ab = shared_for_rules(&yd, &authed.user, &req.guid).await?;
    let rule = checked_rule(req.rule)?;
    let group_id = match req.group.as_deref().map(|x| x.trim()) {
        Some(name) if !name.is_empty() => {
            let group = yd
                .db
                .user_group_by_name(name)
                .await?
                .ok_or_else(|| ApiError::msg("User group not found"))?;
            Some(group.id)
        }
        _ => None,
    };
    let user_id = match req.user.as_deref().map(|x| x.trim()) {
        Some(name) if !name.is_empty() => {
            let user = yd
                .db
                .user_by_name(name)
                .await?
                .ok_or_else(|| ApiError::msg("User not found"))?;
            if user.id == ab.owner_id {
                return Err(ApiError::msg("The owner already has full control"));
            }
            Some(user.id)
        }
        _ => None,
    };
    if user_id.is_some() && group_id.is_some() {
        return Err(ApiError::msg("A rule is for a user or for a group, not both"));
    }
    let Some(added) = yd.db.add_ab_rule(ab.id, user_id, group_id, rule).await? else {
        return Err(ApiError::msg("There is already a rule for this user"));
    };
    audit::console(&yd, &authed.user, &ip, Op::AddAbRule, &ab.name, json!({})).await;
    log::info!(
        "{} shared address book {:?} with {} at level {rule}",
        authed.user.name,
        ab.name,
        added
            .user_name
            .as_deref()
            .or(added.group_name.as_deref())
            .unwrap_or("everyone"),
    );
    Ok(Json(rule_payload(&added)))
}

/// The rule, if the user may manage the address book it belongs to.
async fn rule_for_change(yd: &Yd, user: &User, guid: &str) -> ApiResult<AbRule> {
    let missing = || ApiError::msg("Rule not found");
    let rule = yd.db.ab_rule_by_guid(guid).await?.ok_or_else(missing)?;
    let allowed = match yd.db.ab_by_id(rule.ab_id).await? {
        Some(ab) => level_of(yd, user, &ab).await? >= RULE_FULL,
        None => false,
    };
    if allowed {
        Ok(rule)
    } else {
        Err(missing())
    }
}

pub(crate) async fn rule_update(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: RuleReq = body.json()?;
    let level = checked_rule(req.rule)?;
    let rule = rule_for_change(&yd, &authed.user, &req.guid).await?;
    yd.db.set_ab_rule(&rule.guid, level).await?;
    let info = json!({ "rule": rule.guid, "level": level });
    audit::console(&yd, &authed.user, &ip, Op::UpdateAbRule, "", info).await;
    Ok(ok_empty())
}

pub(crate) async fn rules_delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let guids: Vec<String> = body.json()?;
    let mut rules = Vec::with_capacity(guids.len());
    for guid in &guids {
        rules.push(rule_for_change(&yd, &authed.user, guid).await?);
    }
    for rule in &rules {
        yd.db.delete_ab_rule(&rule.guid).await?;
    }
    audit::console(&yd, &authed.user, &ip, Op::DeleteAbRule, "", json!({ "rules": guids })).await;
    Ok(ok_empty())
}

// ------------------------------------------------------------------- legacy

/// The whole personal address book as one document, for clients that predate the routes
/// above. Its `data` is JSON inside a string, and so is `tag_colors` inside that.
pub(crate) async fn legacy_get(
    Extension(yd): Extension<Yd>,
    authed: Authed,
) -> ApiResult<Json<Value>> {
    let ab = yd.db.personal_ab(authed.user.id).await?;
    let (_, peers) = yd
        .db
        .list_ab_peers(ab.id, &authed.user, None, None, MAX_PEERS, 0)
        .await?;
    let tags = yd.db.list_ab_tags(ab.id).await?;
    let mut colors = Map::new();
    for tag in &tags {
        colors.insert(tag.name.clone(), json!(tag.color));
    }
    let peers: Vec<Value> = peers
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "hash": p.hash,
                "username": p.username,
                "hostname": p.hostname,
                "platform": p.platform,
                "alias": p.alias,
                "tags": parse_tags(&p.tags),
            })
        })
        .collect();
    let data = json!({
        "tags": tags.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        "peers": peers,
        "tag_colors": Value::Object(colors).to_string(),
    });
    Ok(Json(json!({ "data": data.to_string() })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LegacyReq {
    data: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LegacyData {
    tags: Vec<String>,
    peers: Vec<PeerReq>,
    tag_colors: Option<String>,
}

pub(crate) async fn legacy_post(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    body: RawBody,
) -> ApiResult<Response> {
    let req: LegacyReq = body.json()?;
    let data: LegacyData = serde_json::from_str(&req.data)
        .map_err(|_| ApiError::msg("The address book could not be read"))?;
    if data.peers.len() as i64 > MAX_PEERS || data.tags.len() as i64 > MAX_TAGS {
        return Err(ApiError::msg("exceed_max_devices"));
    }
    let colors: HashMap<String, i64> = data
        .tag_colors
        .as_deref()
        .and_then(|x| serde_json::from_str(x).ok())
        .unwrap_or_default();
    let mut tags: Vec<(String, i64)> = Vec::new();
    for tag in clean_all_tags(data.tags) {
        let color = colors
            .get(&tag)
            .copied()
            .unwrap_or_else(|| default_tag_color(&tag));
        tags.push((tag, color));
    }
    let mut peers: Vec<(String, AbPeerPatch)> = Vec::new();
    for peer in data.peers {
        let id = peer.id.trim().to_owned();
        if valid_peer_id(&id) && !peers.iter().any(|(x, _)| *x == id) {
            peers.push((id, peer.into_patch(true)));
        }
    }
    let ab = yd.db.personal_ab(authed.user.id).await?;
    yd.db.replace_ab(ab.id, &tags, &peers).await?;
    Ok(ok_empty())
}

fn clean_all_tags(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags {
        let tag = clip(&tag, 64);
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms() {
        assert_eq!(platform_of("windows / Windows 11 Pro"), "Windows");
        assert_eq!(platform_of("macos / Mac OS 15.1"), "Mac OS");
        assert_eq!(platform_of("Linux / Ubuntu 24.04"), "Linux");
        assert_eq!(platform_of("android / 14"), "Android");
        assert_eq!(platform_of("Arch Linux"), "Linux");
        assert_eq!(platform_of(""), "");
    }

    #[test]
    fn peer_ids() {
        assert!(valid_peer_id("123456789"));
        assert!(valid_peer_id("my-desk@example.com:21116"));
        assert!(valid_peer_id("192.168.1.20"));
        assert!(!valid_peer_id(""));
        assert!(!valid_peer_id("has space"));
        assert!(!valid_peer_id(&"9".repeat(256)));
    }

    #[test]
    fn tags_are_trimmed_and_unique() {
        let tags = clean_tags(vec![" a ".into(), "a".into(), "".into(), "b".into()]);
        assert_eq!(tags, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn names() {
        assert!(checked_name("Team").is_ok());
        assert!(checked_name("  ").is_err());
        assert!(checked_name("my address book").is_err());
        assert!(checked_name(&"x".repeat(65)).is_err());
    }
}
