//! Managing user groups, device groups, the rules between them, control roles and the
//! server-wide access switches. The group routes follow what the admin scripts of the
//! client repository (`res/user-groups.py`, `res/device-groups.py`) send and read.

use super::{
    access::Settings,
    admin::clip,
    db::{UserPatch, DEFAULT_GROUP_ID},
    group_store::{
        ControlRole, Group, RuleEnd, KIND_DEVICE_GROUP, KIND_USER, KIND_USER_GROUP,
    },
    audit::{self, Op},
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, Paging, RawBody},
    perm, Yd,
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

/// Permissions a control role can switch on or off, with their place in the bit field the
/// controlled device receives (`ControlPermissions.Permission` in the protocol).
const PERMISSIONS: [(&str, u32); 13] = [
    ("keyboard", 0),
    ("remote_printer", 1),
    ("clipboard", 2),
    ("file", 3),
    ("audio", 4),
    ("camera", 5),
    ("terminal", 6),
    ("tunnel", 7),
    ("restart", 8),
    ("recording", 9),
    ("block_input", 10),
    ("remote_modify", 11),
    ("privacy_mode", 12),
];

/// Two bits per permission: 1 switches it off, 2 switches it on, 0 leaves it to the device.
fn encode_permissions(map: &Map<String, Value>) -> ApiResult<i64> {
    let mut bits = 0i64;
    for (name, value) in map {
        let Some((_, index)) = PERMISSIONS.iter().find(|(x, _)| x == name) else {
            return Err(ApiError::msg(format!("Unknown permission {name}")));
        };
        match value {
            Value::Bool(true) => bits |= 2 << (index * 2),
            Value::Bool(false) => bits |= 1 << (index * 2),
            Value::Null => {}
            _ => return Err(ApiError::msg("A permission is true, false or null")),
        }
    }
    Ok(bits)
}

fn decode_permissions(bits: i64) -> Value {
    let mut map = Map::new();
    for (name, index) in PERMISSIONS {
        match (bits >> (index * 2)) & 3 {
            1 => map.insert(name.to_owned(), json!(false)),
            2 => map.insert(name.to_owned(), json!(true)),
            _ => None,
        };
    }
    Value::Object(map)
}

fn checked_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    let n = name.chars().count();
    if !(1..=64).contains(&n) || name.chars().any(|c| c.is_control()) || name == "-" {
        return Err(ApiError::msg("A name of at most 64 characters is needed"));
    }
    Ok(name.to_owned())
}

fn ends_json(ends: &[RuleEnd]) -> Value {
    Value::Array(
        ends.iter()
            .map(|x| json!({ "type": x.kind, "name": x.name }))
            .collect(),
    )
}

#[derive(Deserialize)]
struct EndReq {
    r#type: i64,
    name: String,
}

/// Turns rule ends given by name into (kind, id), accepting only the `allowed` kinds.
async fn resolve_ends(yd: &Yd, ends: &[EndReq], allowed: &[i64]) -> ApiResult<Vec<(i64, i64)>> {
    let mut out = Vec::with_capacity(ends.len());
    for end in ends {
        if !allowed.contains(&end.r#type) {
            return Err(ApiError::msg(format!(
                "A rule of type {} is not possible here",
                end.r#type
            )));
        }
        let name = end.name.trim();
        let id = match end.r#type {
            KIND_USER_GROUP => yd.db.user_group_by_name(name).await?.map(|x| x.id),
            KIND_DEVICE_GROUP => yd.db.device_group_by_name(name).await?.map(|x| x.id),
            _ => yd.db.user_by_name(name).await?.map(|x| x.id),
        };
        let Some(id) = id else {
            let what = match end.r#type {
                KIND_USER_GROUP => "User group",
                KIND_DEVICE_GROUP => "Device group",
                _ => "User",
            };
            return Err(ApiError::msg(format!("{what} {name} not found")));
        };
        out.push((end.r#type, id));
    }
    Ok(out)
}

/// The control role named in a request: `Some(None)` for an empty name, which removes it.
async fn role_by_name(yd: &Yd, name: Option<&str>) -> ApiResult<Option<Option<i64>>> {
    let Some(name) = name.map(|x| x.trim()) else {
        return Ok(None);
    };
    if name.is_empty() || name == "-" {
        return Ok(Some(None));
    }
    let role = yd
        .db
        .control_role_by_name(name)
        .await?
        .ok_or_else(|| ApiError::msg("Control role not found"))?;
    Ok(Some(Some(role.id)))
}

// -------------------------------------------------------------- user groups

async fn user_group_payload(yd: &Yd, g: &Group) -> ApiResult<Value> {
    Ok(json!({
        "guid": g.guid,
        "name": g.name,
        "note": g.note,
        "user_count": g.members,
        "is_default": g.id == DEFAULT_GROUP_ID,
        "control_role": g.control_role.clone().unwrap_or_default(),
        "allowed_incomings": ends_json(&yd.db.rules_into(KIND_USER_GROUP, g.id).await?),
        "allowed_outgoings": ends_json(&yd.db.rules_out_of(g.id).await?),
    }))
}

pub(crate) async fn list_user_groups(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::USER_GROUPS_VIEW)?;
    let (limit, offset) = paging.limit_offset();
    let (total, groups) = yd
        .db
        .list_user_groups(params.get("name").map(|x| x.as_str()), limit, offset)
        .await?;
    let mut data = Vec::with_capacity(groups.len());
    for g in &groups {
        data.push(user_group_payload(&yd, g).await?);
    }
    Ok(Json(json!({ "total": total, "data": data })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GroupReq {
    name: Option<String>,
    note: Option<String>,
    control_role: Option<String>,
    allowed_incomings: Option<Vec<EndReq>>,
    allowed_outgoings: Option<Vec<EndReq>>,
}

async fn target_user_group(yd: &Yd, guid: &str) -> ApiResult<Group> {
    yd.db
        .user_group_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("User group not found"))
}

async fn apply_user_group(yd: &Yd, group: &Group, req: GroupReq) -> ApiResult<()> {
    // Resolve everything before changing anything, so that a refusal changes nothing.
    let name = match req.name.as_deref() {
        Some(name) => {
            let name = checked_name(name)?;
            match yd.db.user_group_by_name(&name).await? {
                Some(other) if other.id != group.id => {
                    return Err(ApiError::msg("This group name is taken"));
                }
                _ => Some(name),
            }
        }
        None => None,
    };
    let role = role_by_name(yd, req.control_role.as_deref()).await?;
    let incomings = match &req.allowed_incomings {
        Some(ends) => Some(resolve_ends(yd, ends, &[KIND_USER_GROUP, KIND_USER]).await?),
        None => None,
    };
    let outgoings = match &req.allowed_outgoings {
        Some(ends) => Some(resolve_ends(yd, ends, &[KIND_USER_GROUP, KIND_DEVICE_GROUP]).await?),
        None => None,
    };
    let note = req.note.as_deref().map(|x| clip(x, 300));
    yd.db
        .update_user_group(group.id, name.as_deref(), note.as_deref(), role)
        .await?;
    if let Some(sources) = incomings {
        yd.db
            .set_rules_into(KIND_USER_GROUP, group.id, &sources)
            .await?;
    }
    if let Some(targets) = outgoings {
        yd.db.set_rules_out_of(group.id, &targets).await?;
    }
    Ok(())
}

pub(crate) async fn create_user_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::USER_GROUPS_EDIT)?;
    let mut req: GroupReq = body.json()?;
    let name = checked_name(req.name.take().as_deref().unwrap_or_default())?;
    if yd.db.user_group_by_name(&name).await?.is_some() {
        return Err(ApiError::msg("This group name is taken"));
    }
    let guid = yd.db.create_user_group(&name, "").await?;
    let group = target_user_group(&yd, &guid).await?;
    if let Err(err) = apply_user_group(&yd, &group, req).await {
        // Half a group is worse than none.
        yd.db.delete_user_group(group.id).await?;
        return Err(err);
    }
    audit::console(&yd, &authed.user, &ip, Op::AddGroup, &name, json!({})).await;
    log::info!("{} created user group {name:?}", authed.user.name);
    let group = target_user_group(&yd, &guid).await?;
    Ok(Json(user_group_payload(&yd, &group).await?))
}

pub(crate) async fn update_user_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::USER_GROUPS_EDIT)?;
    let req: GroupReq = body.json()?;
    let group = target_user_group(&yd, &guid).await?;
    apply_user_group(&yd, &group, req).await?;
    audit::console(&yd, &authed.user, &ip, Op::UpdateGroup, &group.name, json!({})).await;
    log::info!("{} updated user group {:?}", authed.user.name, group.name);
    Ok(ok_empty())
}

pub(crate) async fn delete_user_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    authed.grants.need(perm::USER_GROUPS_EDIT)?;
    let group = target_user_group(&yd, &guid).await?;
    if group.id == DEFAULT_GROUP_ID {
        return Err(ApiError::msg("The default group cannot be deleted"));
    }
    yd.db.delete_user_group(group.id).await?;
    audit::console(&yd, &authed.user, &ip, Op::DeleteGroup, &group.name, json!({})).await;
    log::info!("{} deleted user group {:?}", authed.user.name, group.name);
    Ok(ok_empty())
}

/// Moves the users, given by guid, into the group.
pub(crate) async fn add_users_to_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::USER_GROUPS_EDIT)?;
    let guids: Vec<String> = body.json()?;
    let group = target_user_group(&yd, &guid).await?;
    let mut users = Vec::with_capacity(guids.len());
    for guid in &guids {
        let user = yd
            .db
            .user_by_guid(guid)
            .await?
            .ok_or_else(|| ApiError::msg("User not found"))?;
        authed.grants.need_user(perm::USERS_CHANGE_GROUP, &user)?;
        users.push(user);
    }
    for user in &users {
        yd.db
            .update_user(
                user.id,
                UserPatch {
                    group_id: Some(group.id),
                    ..Default::default()
                },
            )
            .await?;
    }
    audit::console(&yd, &authed.user, &ip, Op::UpdateGroup, &group.name, json!({})).await;
    log::info!(
        "{} moved {} user(s) to group {:?}",
        authed.user.name,
        users.len(),
        group.name
    );
    Ok(ok_empty())
}

// ------------------------------------------------------------ device groups

async fn device_group_payload(yd: &Yd, g: &Group) -> ApiResult<Value> {
    Ok(json!({
        "guid": g.guid,
        "name": g.name,
        "note": g.note,
        "device_count": g.members,
        "allowed_incomings": ends_json(&yd.db.rules_into(KIND_DEVICE_GROUP, g.id).await?),
    }))
}

pub(crate) async fn list_device_groups(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::DEVICE_GROUPS_VIEW)?;
    let (limit, offset) = paging.limit_offset();
    let (total, groups) = yd
        .db
        .list_device_groups(params.get("name").map(|x| x.as_str()), limit, offset)
        .await?;
    let mut data = Vec::with_capacity(groups.len());
    for g in &groups {
        data.push(device_group_payload(&yd, g).await?);
    }
    Ok(Json(json!({ "total": total, "data": data })))
}

/// Device groups for the group tab of the desktop client: the ones a rule opens to the
/// user, all of them for an administrator.
pub(crate) async fn accessible_device_groups(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
) -> ApiResult<Json<Value>> {
    let (limit, offset) = paging.limit_offset();
    let (total, groups) = yd
        .db
        .reachable_device_groups(&authed.user, limit, offset)
        .await?;
    let data: Vec<Value> = groups.iter().map(|g| json!({ "name": g.name })).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

async fn target_device_group(yd: &Yd, guid: &str) -> ApiResult<Group> {
    yd.db
        .device_group_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("Device group not found"))
}

async fn apply_device_group(yd: &Yd, group: &Group, req: GroupReq) -> ApiResult<()> {
    let name = match req.name.as_deref() {
        Some(name) => {
            let name = checked_name(name)?;
            match yd.db.device_group_by_name(&name).await? {
                Some(other) if other.id != group.id => {
                    return Err(ApiError::msg("This group name is taken"));
                }
                _ => Some(name),
            }
        }
        None => None,
    };
    let incomings = match &req.allowed_incomings {
        Some(ends) => Some(resolve_ends(yd, ends, &[KIND_USER_GROUP, KIND_USER]).await?),
        None => None,
    };
    let note = req.note.as_deref().map(|x| clip(x, 300));
    yd.db
        .update_device_group(group.id, name.as_deref(), note.as_deref())
        .await?;
    if let Some(sources) = incomings {
        yd.db
            .set_rules_into(KIND_DEVICE_GROUP, group.id, &sources)
            .await?;
    }
    Ok(())
}

pub(crate) async fn create_device_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::DEVICE_GROUPS_EDIT)?;
    let mut req: GroupReq = body.json()?;
    let name = checked_name(req.name.take().as_deref().unwrap_or_default())?;
    if yd.db.device_group_by_name(&name).await?.is_some() {
        return Err(ApiError::msg("This group name is taken"));
    }
    let guid = yd.db.create_device_group(&name, "").await?;
    let group = target_device_group(&yd, &guid).await?;
    if let Err(err) = apply_device_group(&yd, &group, req).await {
        yd.db.delete_device_group(group.id).await?;
        return Err(err);
    }
    audit::console(&yd, &authed.user, &ip, Op::AddGroup, &name, json!({})).await;
    log::info!("{} created device group {name:?}", authed.user.name);
    let group = target_device_group(&yd, &guid).await?;
    Ok(Json(device_group_payload(&yd, &group).await?))
}

pub(crate) async fn update_device_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::DEVICE_GROUPS_EDIT)?;
    let req: GroupReq = body.json()?;
    let group = target_device_group(&yd, &guid).await?;
    apply_device_group(&yd, &group, req).await?;
    audit::console(&yd, &authed.user, &ip, Op::UpdateGroup, &group.name, json!({})).await;
    log::info!("{} updated device group {:?}", authed.user.name, group.name);
    Ok(ok_empty())
}

pub(crate) async fn delete_device_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    authed.grants.need(perm::DEVICE_GROUPS_EDIT)?;
    let group = target_device_group(&yd, &guid).await?;
    yd.db.delete_device_group(group.id).await?;
    audit::console(&yd, &authed.user, &ip, Op::DeleteGroup, &group.name, json!({})).await;
    log::info!("{} deleted device group {:?}", authed.user.name, group.name);
    Ok(ok_empty())
}

/// Devices named by id or guid, all of which must be registered.
async fn devices_named(yd: &Yd, names: &[String]) -> ApiResult<Vec<String>> {
    let mut ids = Vec::with_capacity(names.len());
    for name in names {
        let id = yd
            .db
            .peer_id_of(name.trim())
            .await?
            .ok_or_else(|| ApiError::msg(format!("Device {name} not found")))?;
        ids.push(id);
    }
    Ok(ids)
}

pub(crate) async fn add_devices_to_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::DEVICE_GROUPS_EDIT)?;
    let names: Vec<String> = body.json()?;
    let group = target_device_group(&yd, &guid).await?;
    let ids = devices_named(&yd, &names).await?;
    for id in &ids {
        authed
            .grants
            .need_device(&yd.db, perm::DEVICES_CHANGE_GROUP, id)
            .await?;
    }
    for id in &ids {
        yd.db.set_device_group(id, Some(group.id)).await?;
    }
    audit::console(&yd, &authed.user, &ip, Op::UpdateGroup, &group.name, json!({})).await;
    log::info!(
        "{} added {} device(s) to group {:?}",
        authed.user.name,
        names.len(),
        group.name
    );
    Ok(ok_empty())
}

pub(crate) async fn remove_devices_from_group(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::DEVICE_GROUPS_EDIT)?;
    let names: Vec<String> = body.json()?;
    let group = target_device_group(&yd, &guid).await?;
    let ids = devices_named(&yd, &names).await?;
    for id in &ids {
        authed
            .grants
            .need_device(&yd.db, perm::DEVICES_CHANGE_GROUP, id)
            .await?;
    }
    for id in &ids {
        yd.db.set_device_group(id, None).await?;
    }
    audit::console(&yd, &authed.user, &ip, Op::UpdateGroup, &group.name, json!({})).await;
    log::info!(
        "{} removed {} device(s) from group {:?}",
        authed.user.name,
        names.len(),
        group.name
    );
    Ok(ok_empty())
}

// ------------------------------------------------------------ control roles
//
// Paths and fields follow `res/control-roles.py`; the permissions themselves are set in
// the web console, as that script says.

fn role_payload(role: &ControlRole) -> Value {
    json!({
        "guid": role.guid,
        "name": role.name,
        "note": role.note,
        "status": if role.enabled { 1 } else { 0 },
        "user_count": role.users,
        "permissions": decode_permissions(role.permissions),
    })
}

pub(crate) async fn list_control_roles(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::CONTROL_ROLES_VIEW)?;
    let (limit, offset) = paging.limit_offset();
    let status = params.get("status").and_then(|x| x.parse::<i64>().ok());
    let (total, roles) = yd
        .db
        .list_control_roles(
            params.get("name").map(|x| x.as_str()),
            status.map(|x| x != 0),
            limit,
            offset,
        )
        .await?;
    let data: Vec<Value> = roles.iter().map(role_payload).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

pub(crate) async fn get_control_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::CONTROL_ROLES_VIEW)?;
    Ok(Json(role_payload(&target_role(&yd, &guid).await?)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RoleReq {
    name: Option<String>,
    note: Option<String>,
    permissions: Option<Map<String, Value>>,
}

pub(crate) async fn create_control_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::CONTROL_ROLES_EDIT)?;
    let req: RoleReq = body.json()?;
    let name = checked_name(req.name.as_deref().unwrap_or_default())?;
    let permissions = encode_permissions(&req.permissions.unwrap_or_default())?;
    if yd.db.control_role_by_name(&name).await?.is_some() {
        return Err(ApiError::msg("This role name is taken"));
    }
    let note = clip(req.note.as_deref().unwrap_or_default(), 300);
    let guid = yd.db.create_control_role(&name, &note, permissions).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &name, json!({})).await;
    log::info!("{} created control role {name:?}", authed.user.name);
    match yd.db.control_role_by_guid(&guid).await? {
        Some(role) => Ok(Json(role_payload(&role))),
        None => Err(ApiError::internal()),
    }
}

async fn target_role(yd: &Yd, guid: &str) -> ApiResult<ControlRole> {
    yd.db
        .control_role_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("Control role not found"))
}

/// Changes what the request names and keeps the rest.
pub(crate) async fn update_control_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::CONTROL_ROLES_EDIT)?;
    let req: RoleReq = body.json()?;
    let role = target_role(&yd, &guid).await?;
    let name = match req.name.as_deref() {
        Some(name) => checked_name(name)?,
        None => role.name.clone(),
    };
    let permissions = match &req.permissions {
        Some(map) => encode_permissions(map)?,
        None => role.permissions,
    };
    let note = match req.note.as_deref() {
        Some(note) => clip(note, 300),
        None => role.note.clone(),
    };
    match yd.db.control_role_by_name(&name).await? {
        Some(other) if other.id != role.id => {
            return Err(ApiError::msg("This role name is taken"));
        }
        _ => {}
    }
    yd.db
        .update_control_role(role.id, &name, &note, permissions)
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &role.name, json!({})).await;
    log::info!("{} updated control role {:?}", authed.user.name, role.name);
    Ok(ok_empty())
}

pub(crate) async fn delete_control_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    authed.grants.need(perm::CONTROL_ROLES_EDIT)?;
    let role = target_role(&yd, &guid).await?;
    yd.db.delete_control_role(role.id).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &role.name, json!({})).await;
    log::info!("{} deleted control role {:?}", authed.user.name, role.name);
    Ok(ok_empty())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RolesReq {
    guids: Vec<String>,
    disable: bool,
    user_guids: Vec<String>,
}

async fn roles_named(yd: &Yd, guids: &[String]) -> ApiResult<Vec<ControlRole>> {
    let mut roles = Vec::with_capacity(guids.len());
    for guid in guids {
        roles.push(target_role(yd, guid.trim()).await?);
    }
    Ok(roles)
}

pub(crate) async fn delete_control_roles(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::CONTROL_ROLES_EDIT)?;
    let req: RolesReq = body.json()?;
    for role in roles_named(&yd, &req.guids).await? {
        yd.db.delete_control_role(role.id).await?;
        audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &role.name, json!({ "delete": true })).await;
    }
    Ok(ok_empty())
}

pub(crate) async fn enable_control_roles(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(perm::CONTROL_ROLES_EDIT)?;
    let req: RolesReq = body.json()?;
    for role in roles_named(&yd, &req.guids).await? {
        yd.db.set_control_role_enabled(role.id, !req.disable).await?;
        audit::console(
            &yd,
            &authed.user,
            &ip,
            Op::ChangeSettings,
            &role.name,
            json!({ "enabled": !req.disable }),
        )
        .await;
    }
    Ok(ok_empty())
}

async fn set_users_role(
    yd: &Yd,
    authed: &Authed,
    ip: &str,
    guids: &[String],
    role: Option<&ControlRole>,
) -> ApiResult<()> {
    authed.grants.need(perm::CONTROL_ROLES_EDIT)?;
    let mut users = Vec::with_capacity(guids.len());
    for guid in guids {
        let user = yd
            .db
            .user_by_guid(guid.trim())
            .await?
            .ok_or_else(|| ApiError::msg("User not found"))?;
        authed.grants.need_user(perm::USERS_CHANGE_CONTROL_ROLE, &user)?;
        users.push(user);
    }
    for user in &users {
        yd.db
            .update_user(
                user.id,
                UserPatch {
                    control_role_id: Some(role.map(|r| r.id)),
                    ..Default::default()
                },
            )
            .await?;
        audit::console(
            yd,
            &authed.user,
            ip,
            Op::UpdateUser,
            &user.name,
            json!({ "control_role": role.map(|r| r.name.as_str()).unwrap_or("") }),
        )
        .await;
    }
    Ok(())
}

pub(crate) async fn add_control_role_users(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let req: RolesReq = body.json()?;
    let role = target_role(&yd, &guid).await?;
    set_users_role(&yd, &authed, &ip, &req.user_guids, Some(&role)).await?;
    Ok(ok_empty())
}

/// Takes the users' own control role away; their group's applies again.
pub(crate) async fn remove_control_role_users(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    let req: RolesReq = body.json()?;
    set_users_role(&yd, &authed, &ip, &req.user_guids, None).await?;
    Ok(ok_empty())
}

// ----------------------------------------------------------------- settings

fn settings_payload(settings: Settings) -> Value {
    json!({
        "require_login": settings.require_login,
        "admin_only_unassigned": settings.admin_only_unassigned,
        "require_deploy": settings.require_deploy,
    })
}

pub(crate) async fn get_access_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    Ok(Json(settings_payload(yd.db.access_settings().await?)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SettingsReq {
    require_login: Option<bool>,
    admin_only_unassigned: Option<bool>,
    require_deploy: Option<bool>,
}

pub(crate) async fn put_access_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: SettingsReq = body.json()?;
    let mut settings = yd.db.access_settings().await?;
    if let Some(x) = req.require_login {
        settings.require_login = x;
    }
    if let Some(x) = req.admin_only_unassigned {
        settings.admin_only_unassigned = x;
    }
    if let Some(x) = req.require_deploy {
        settings.require_deploy = x;
    }
    yd.db.set_access_settings(settings).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "access", json!({})).await;
    log::info!("{} changed the access settings to {settings:?}", authed.user.name);
    Ok(Json(settings_payload(settings)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_round_trip() {
        let Value::Object(map) = json!({ "keyboard": false, "file": true, "audio": null }) else {
            panic!();
        };
        let bits = encode_permissions(&map).unwrap();
        // keyboard is permission 0 (off = 1), file is permission 3 (on = 2 << 6).
        assert_eq!(bits, 1 | (2 << 6));
        assert_eq!(decode_permissions(bits), json!({ "keyboard": false, "file": true }));
        let Value::Object(bad) = json!({ "fly": true }) else {
            panic!();
        };
        assert!(encode_permissions(&bad).is_err());
    }
}
