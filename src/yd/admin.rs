//! Managing users and devices. Paths and field names follow what the RustDesk admin scripts
//! (`res/users.py`, `res/devices.py` in the client repository) send and read.

use super::{
    auth,
    db::{
        Device, DeviceFilter, NewUser, User, UserFilter, UserPatch, DEFAULT_GROUP_ID,
        STATUS_DISABLED, STATUS_NORMAL,
    },
    audit::{self, Op},
    http::{ok_empty, user_payload, ApiError, ApiResult, Authed, ClientIp, Paging, RawBody},
    perm, Yd,
};
use axum::{
    extract::{Extension, Path, Query},
    response::Response,
    Json,
};
use hbb_common::{chrono, log};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

/// A peer counts as online while it keeps registering with hbbs, which it does every few
/// seconds; hbbs itself treats 30 seconds of silence as offline.
const ONLINE_WINDOW_MS: u128 = 30_000;

pub(crate) fn valid_user_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=64).contains(&n)
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
}

pub(crate) fn clip(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

async fn target_user(yd: &Yd, guid: &str) -> ApiResult<User> {
    yd.db
        .user_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("User not found"))
}

/// Refuses a change that would leave nobody able to administer the server.
async fn keep_an_admin(yd: &Yd, user: &User) -> ApiResult<()> {
    if user.is_admin && user.status == STATUS_NORMAL && yd.db.admin_count().await? <= 1 {
        return Err(ApiError::msg("This is the only administrator"));
    }
    Ok(())
}

pub(crate) async fn list_users(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    // The desktop client asks with `accessible` for the users whose devices one may
    // connect to; administrators see everybody there. Otherwise this is the management
    // listing, limited to the users the caller administers.
    let accessible = params.contains_key("accessible");
    let (viewer, scope) = if accessible && !authed.grants.is_super() {
        (Some(&authed.user), None)
    } else {
        let scope = authed
            .grants
            .user_sql(perm::USERS_VIEW, "yd_user")
            .ok_or_else(ApiError::admin_required)?;
        (None, Some(scope))
    };
    let param = |k: &str| params.get(k).map(|x| x.as_str());
    let filter = UserFilter {
        name: param("name"),
        email: param("email"),
        group_name: param("group_name"),
        status: param("status").and_then(|x| x.parse().ok()),
        admin_role_guid: param("admin_role_guid"),
        control_role_guid: param("control_role_guid"),
        viewer,
        scope,
    };
    let (limit, offset) = paging.limit_offset();
    let (total, users) = yd.db.list_users(&filter, limit, offset).await?;
    let data: Vec<Value> = users.iter().map(user_payload).collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CreateUserReq {
    name: String,
    password: String,
    email: Option<String>,
    note: Option<String>,
    display_name: Option<String>,
    is_admin: Option<bool>,
    group_name: Option<String>,
}

/// The user group named in a request; an empty name means the default one.
pub(crate) async fn group_named(yd: &Yd, name: &str) -> ApiResult<i64> {
    let name = name.trim();
    if name.is_empty() {
        return Ok(DEFAULT_GROUP_ID);
    }
    yd.db
        .user_group_by_name(name)
        .await?
        .map(|x| x.id)
        .ok_or_else(|| ApiError::msg("User group not found"))
}

pub(crate) async fn create_user(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(perm::USERS_CREATE)?;
    let req: CreateUserReq = body.json()?;
    if req.is_admin == Some(true) {
        authed.grants.need_super()?;
    }
    let name = req.name.trim();
    if !valid_user_name(name) {
        return Err(ApiError::msg(
            "The user name may contain letters, digits and _ - . @ (at most 64 characters)",
        ));
    }
    auth::check_password_rules(&req.password).map_err(ApiError::msg)?;
    if yd.db.user_by_name(name).await?.is_some() {
        return Err(ApiError::msg("This user name is taken"));
    }
    let group_id = group_named(&yd, req.group_name.as_deref().unwrap_or_default()).await?;
    if !authed.grants.covers_user(perm::USERS_CREATE, None, group_id) {
        return Err(ApiError::admin_required());
    }
    let hash = auth::hash_password(&req.password).await?;
    let user = yd
        .db
        .create_user(NewUser {
            name,
            display_name: &clip(req.display_name.as_deref().unwrap_or_default(), 64),
            email: &clip(req.email.as_deref().unwrap_or_default(), 254),
            note: &clip(req.note.as_deref().unwrap_or_default(), 300),
            password_hash: &hash,
            is_admin: req.is_admin.unwrap_or(false),
            group_id: Some(group_id),
            ..Default::default()
        })
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::AddUser, &user.name, json!({})).await;
    log::info!("{} created user {}", authed.user.name, user.name);
    Ok(Json(user_payload(&user)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UpdateUserReq {
    display_name: Option<String>,
    email: Option<String>,
    note: Option<String>,
    is_admin: Option<bool>,
    password: Option<String>,
    group_name: Option<String>,
    /// Name of a control role; empty takes the user's own role away.
    control_role: Option<String>,
}

pub(crate) async fn update_user(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    let req: UpdateUserReq = body.json()?;
    let user = target_user(&yd, &guid).await?;
    let g = &authed.grants;
    g.need_user(perm::USERS_VIEW, &user)?;
    // The console sends every field; only those that change need the permission.
    let differs = |new: &Option<String>, old: &str| new.as_deref().is_some_and(|x| x.trim() != old);
    let old_role = user.control_role.clone().unwrap_or_default();
    let old_group = user.group_name.clone().unwrap_or_default();
    for (asked, p) in [
        (differs(&req.display_name, &user.display_name), perm::USERS_EDIT_DISPLAY_NAME),
        (differs(&req.email, &user.email), perm::USERS_EDIT_EMAIL),
        (differs(&req.note, &user.note), perm::USERS_EDIT_NOTE),
        (req.password.as_deref().is_some_and(|x| !x.is_empty()), perm::USERS_EDIT_PASSWORD),
        (differs(&req.group_name, &old_group), perm::USERS_CHANGE_GROUP),
        (
            differs(&req.control_role, &old_role)
                && !(old_role.is_empty() && req.control_role.as_deref() == Some("-")),
            perm::USERS_CHANGE_CONTROL_ROLE,
        ),
    ] {
        if asked {
            g.need_user(p, &user)?;
        }
    }
    if req.is_admin.is_some_and(|x| x != user.is_admin) {
        g.need_super()?;
    }
    if req.is_admin == Some(false) {
        keep_an_admin(&yd, &user).await?;
    }
    let mut patch = UserPatch {
        display_name: req.display_name.map(|x| clip(&x, 64)),
        email: req.email.map(|x| clip(&x, 254)),
        note: req.note.map(|x| clip(&x, 300)),
        is_admin: req.is_admin,
        ..Default::default()
    };
    if let Some(name) = req.group_name.as_deref() {
        let group_id = group_named(&yd, name).await?;
        // Moving somebody out of reach is as far as a group administrator can go.
        if group_id != user.group_id
            && !g.covers_user(perm::USERS_CHANGE_GROUP, Some(user.id), group_id)
        {
            return Err(ApiError::admin_required());
        }
        patch.group_id = Some(group_id);
    }
    if let Some(name) = req.control_role.as_deref().map(|x| x.trim()) {
        patch.control_role_id = Some(if name.is_empty() || name == "-" {
            None
        } else {
            let role = yd
                .db
                .control_role_by_name(name)
                .await?
                .ok_or_else(|| ApiError::msg("Control role not found"))?;
            Some(role.id)
        });
    }
    let new_password = req.password.filter(|x| !x.is_empty());
    if let Some(password) = &new_password {
        auth::check_password_rules(password).map_err(ApiError::msg)?;
        patch.password_hash = Some(auth::hash_password(password).await?);
    }
    yd.db.update_user(user.id, patch).await?;
    if new_password.is_some() {
        // Whoever was signed in with the old password has to sign in again.
        let keep = (user.id == authed.user.id).then_some(authed.token_hash.as_slice());
        yd.db.delete_user_sessions(user.id, keep).await?;
    }
    audit::console(&yd, &authed.user, &ip, Op::UpdateUser, &user.name, json!({})).await;
    log::info!("{} updated user {}", authed.user.name, user.name);
    let user = target_user(&yd, &guid).await?;
    Ok(Json(user_payload(&user)))
}

pub(crate) async fn disable_user(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    let user = target_user(&yd, &guid).await?;
    authed.grants.need_user(perm::USERS_ENABLE_DISABLE, &user)?;
    if user.id == authed.user.id {
        return Err(ApiError::msg("You cannot disable your own account"));
    }
    keep_an_admin(&yd, &user).await?;
    yd.db
        .update_user(
            user.id,
            UserPatch {
                status: Some(STATUS_DISABLED),
                ..Default::default()
            },
        )
        .await?;
    yd.db.delete_user_sessions(user.id, None).await?;
    audit::console(&yd, &authed.user, &ip, Op::DisableUser, &user.name, json!({})).await;
    log::info!("{} disabled user {}", authed.user.name, user.name);
    Ok(ok_empty())
}

pub(crate) async fn enable_user(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    let user = target_user(&yd, &guid).await?;
    authed.grants.need_user(perm::USERS_ENABLE_DISABLE, &user)?;
    yd.db
        .update_user(
            user.id,
            UserPatch {
                status: Some(STATUS_NORMAL),
                ..Default::default()
            },
        )
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::EnableUser, &user.name, json!({})).await;
    log::info!("{} enabled user {}", authed.user.name, user.name);
    Ok(ok_empty())
}

pub(crate) async fn delete_user(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    let user = target_user(&yd, &guid).await?;
    authed.grants.need_user(perm::USERS_DELETE, &user)?;
    if user.id == authed.user.id {
        return Err(ApiError::msg("You cannot delete your own account"));
    }
    keep_an_admin(&yd, &user).await?;
    yd.db.delete_user(user.id, authed.user.id).await?;
    audit::console(&yd, &authed.user, &ip, Op::DeleteUser, &user.name, json!({})).await;
    log::info!("{} deleted user {}", authed.user.name, user.name);
    Ok(ok_empty())
}

fn iso_time(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%S").to_string())
        .unwrap_or_default()
}

async fn device_payload(yd: &Yd, d: &Device) -> Value {
    let is_online = match yd.pm.get_in_memory(&d.id).await {
        Some(peer) => peer.read().await.last_reg_time.elapsed().as_millis() < ONLINE_WINDOW_MS,
        None => false,
    };
    let last_online = if is_online {
        iso_time(crate::common::now() as i64)
    } else {
        match d.last_online_at {
            Some(ts) if ts > 0 => iso_time(ts),
            // Never reported in: the best we know is when it first registered.
            _ => d.peer_created_at.replace(' ', "T"),
        }
    };
    let ip = match d.ip.as_deref() {
        Some(ip) if !ip.is_empty() => ip.to_owned(),
        _ => serde_json::from_str::<Value>(&d.peer_info)
            .ok()
            .and_then(|x| x.get("ip").and_then(|ip| ip.as_str()).map(|ip| ip.to_owned()))
            .unwrap_or_default(),
    };
    let text = |x: &Option<String>| x.clone().unwrap_or_default();
    json!({
        "guid": d.guid,
        "id": d.id,
        "device_name": text(&d.hostname),
        "device_username": text(&d.username),
        "user_name": text(&d.user_name),
        "device_group_name": text(&d.device_group_name),
        "strategy_name": text(&d.strategy_name),
        "os": text(&d.os),
        "cpu": text(&d.cpu),
        "memory": text(&d.memory),
        "version": text(&d.version),
        "note": text(&d.note),
        "ip": ip,
        "status": if d.status == Some(STATUS_DISABLED) { 0 } else { 1 },
        "is_online": is_online,
        "last_online": last_online,
        "created_at": d.peer_created_at.replace(' ', "T"),
    })
}

pub(crate) async fn list_devices(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let filter = DeviceFilter {
        id: params.get("id").cloned(),
        device_name: params.get("device_name").cloned(),
        user_name: params.get("user_name").cloned(),
        device_username: params.get("device_username").cloned(),
        group_name: params.get("group_name").cloned(),
        device_group_name: params.get("device_group_name").cloned(),
        ..Default::default()
    };
    let mut filter = filter;
    // Who may not administer devices sees the ones they own.
    match authed.grants.device_sql(perm::DEVICES_VIEW, "d", "u") {
        Some(scope) if scope == "1" => {}
        Some(scope) => filter.scope = Some(scope),
        // A token works only through its permissions.
        None if authed.api_token => return Err(ApiError::admin_required()),
        None => filter.owner = Some(authed.user.id),
    }
    let (limit, offset) = paging.limit_offset();
    let (total, devices) = yd.db.list_devices(&filter, limit, offset).await?;
    let mut data = Vec::with_capacity(devices.len());
    for d in &devices {
        data.push(device_payload(&yd, d).await);
    }
    Ok(Json(json!({ "total": total, "data": data })))
}

/// Devices for the group tab of the desktop client: the ones the user may connect to that
/// belong to somebody. The client reads only a few fields of each.
pub(crate) async fn list_peers(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
) -> ApiResult<Json<Value>> {
    let filter = DeviceFilter {
        reachable_by: (!authed.user.is_admin).then(|| authed.user.clone()),
        ..Default::default()
    };
    let (limit, offset) = paging.limit_offset();
    let (total, devices) = yd.db.list_devices(&filter, limit, offset).await?;
    let text = |x: &Option<String>| x.clone().unwrap_or_default();
    let data: Vec<Value> = devices
        .iter()
        .map(|d| {
            json!({
                "id": d.id,
                "info": {
                    "username": text(&d.username),
                    "os": text(&d.os),
                    "device_name": text(&d.hostname),
                },
                "status": if d.status == Some(STATUS_DISABLED) { 0 } else { 1 },
                "user": text(&d.user_guid),
                "user_name": text(&d.user_name),
                "device_group_name": text(&d.device_group_name),
                "note": text(&d.note),
            })
        })
        .collect();
    Ok(Json(json!({ "total": total, "data": data })))
}

async fn target_device(yd: &Yd, guid: &str) -> ApiResult<Device> {
    yd.db
        .device_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("Device not found"))
}

async fn set_device_enabled(
    yd: &Yd,
    authed: &Authed,
    ip: &str,
    guid: &str,
    on: bool,
) -> ApiResult<Response> {
    let device = target_device(yd, guid).await?;
    authed
        .grants
        .need_device(&yd.db, perm::DEVICES_ENABLE_DISABLE, &device.id)
        .await?;
    let status = if on { STATUS_NORMAL } else { STATUS_DISABLED };
    yd.db.set_peer_status(&device.id, status).await?;
    let op = if on { Op::EnableDevice } else { Op::DisableDevice };
    audit::console(yd, &authed.user, ip, op, &device.id, json!({})).await;
    log::info!(
        "{} {} device {}",
        authed.user.name,
        if on { "enabled" } else { "disabled" },
        device.id
    );
    Ok(ok_empty())
}

/// A disabled device stays registered, but nobody is put through to it.
pub(crate) async fn disable_device(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    set_device_enabled(&yd, &authed, &ip, &guid, false).await
}

pub(crate) async fn enable_device(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    set_device_enabled(&yd, &authed, &ip, &guid, true).await
}

pub(crate) async fn delete_device(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    let device = target_device(&yd, &guid).await?;
    authed
        .grants
        .need_device(&yd.db, perm::DEVICES_DELETE, &device.id)
        .await?;
    yd.db.delete_device(&device.id).await?;
    // A device that is still running registers again by itself, as a new entry.
    yd.pm.remove(&device.id).await;
    audit::console(&yd, &authed.user, &ip, Op::DeleteDevice, &device.id, json!({})).await;
    log::info!("{} deleted device {}", authed.user.name, device.id);
    Ok(ok_empty())
}

/// Ends every open connection to the device, at its next heartbeat.
pub(crate) async fn disconnect_device(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Json<Value>> {
    let device = target_device(&yd, &guid).await?;
    authed
        .grants
        .need_device(&yd.db, perm::DEVICES_ENABLE_DISABLE, &device.id)
        .await?;
    let count = audit::disconnect_device(&yd, &authed.user, &ip, &device.id).await?;
    log::info!(
        "{} asked device {} to end {count} connection(s)",
        authed.user.name,
        device.id
    );
    Ok(Json(json!({ "count": count })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AssignReq {
    r#type: String,
    value: String,
}

pub(crate) async fn assign_device(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    let req: AssignReq = body.json()?;
    let device = target_device(&yd, &guid).await?;
    let needed = match req.r#type.as_str() {
        "user_name" => perm::DEVICES_ASSIGN_TO_USER,
        "device_group_name" => perm::DEVICES_CHANGE_GROUP,
        "strategy_name" => perm::DEVICES_CHANGE_STRATEGY,
        _ => perm::DEVICES_EDIT_INFO,
    };
    authed.grants.need_device(&yd.db, needed, &device.id).await?;
    let value = req.value.trim();
    match req.r#type.as_str() {
        "user_name" => {
            let user_id = if value.is_empty() || value == "-" {
                None
            } else {
                let user = yd
                    .db
                    .user_by_name(value)
                    .await?
                    .ok_or_else(|| ApiError::msg("User not found"))?;
                Some(user.id)
            };
            yd.db.assign_device(&device.id, user_id).await?;
        }
        "device_group_name" => {
            let group = if value.is_empty() || value == "-" {
                None
            } else {
                let group = yd
                    .db
                    .device_group_by_name(value)
                    .await?
                    .ok_or_else(|| ApiError::msg("Device group not found"))?;
                Some(group.id)
            };
            yd.db.set_device_group(&device.id, group).await?;
        }
        "note" => {
            yd.db
                .set_device_text(&device.id, "note", &clip(value, 300))
                .await?
        }
        "device_name" => {
            yd.db
                .set_device_text(&device.id, "hostname", &clip(value, 255))
                .await?
        }
        "device_username" => {
            yd.db
                .set_device_text(&device.id, "username", &clip(value, 255))
                .await?
        }
        "strategy_name" => {
            let strategy = if value.is_empty() || value == "-" {
                None
            } else {
                let strategy = yd
                    .db
                    .strategy_by_name(value)
                    .await?
                    .ok_or_else(|| ApiError::msg("Strategy not found"))?;
                Some(strategy.id)
            };
            yd.db.set_device_strategy(&device.id, strategy).await?;
        }
        _ => return Err(ApiError::msg("This kind of assignment is not supported yet")),
    }
    audit::console(
        &yd,
        &authed.user,
        &ip,
        Op::UpdateDevice,
        &device.id,
        json!({ req.r#type.clone(): value }),
    )
    .await;
    log::info!(
        "{} set {} of device {} to {value:?}",
        authed.user.name,
        req.r#type,
        device.id
    );
    Ok(ok_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_names() {
        assert!(valid_user_name("alice"));
        assert!(valid_user_name("a.b-c_d@example.com"));
        assert!(valid_user_name("小明"));
        assert!(!valid_user_name(""));
        assert!(!valid_user_name("has space"));
        assert!(!valid_user_name("semi;colon"));
        assert!(!valid_user_name(&"x".repeat(65)));
    }

    #[test]
    fn times() {
        assert_eq!(iso_time(0), "1970-01-01T00:00:00");
        assert_eq!(iso_time(1_700_000_000), "2023-11-14T22:13:20");
    }
}
