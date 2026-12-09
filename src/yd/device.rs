//! What every client reports about itself, signed in or not: who it is and that it is alive.

use super::{
    db::SysInfo,
    http::{ApiResult, ClientIp, RawBody},
    Yd,
};
use axum::{extract::Extension, Json};
use serde_json::{json, Value};

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    let s = value.get(key).and_then(|x| x.as_str()).unwrap_or_default();
    // Reported by the device itself, so keep it to a sane size.
    match s.char_indices().nth(255) {
        Some((end, _)) => &s[..end],
        None => s,
    }
}

/// Uploaded when a client starts and whenever its details change. The reply is plain text.
pub(crate) async fn sysinfo(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<&'static str> {
    let Ok(info) = serde_json::from_slice::<Value>(&body.0) else {
        return Ok("INVALID");
    };
    let id = text(&info, "id");
    let uuid = text(&info, "uuid");
    // The client retries shortly after this answer, by which time it has registered with hbbs.
    if !yd.device_verified(id, uuid).await {
        return Ok("ID_NOT_FOUND");
    }
    yd.db
        .upsert_sysinfo(SysInfo {
            id,
            uuid,
            hostname: text(&info, "hostname"),
            username: text(&info, "username"),
            os: text(&info, "os"),
            cpu: text(&info, "cpu"),
            memory: text(&info, "memory"),
            version: text(&info, "version"),
            info: &info.to_string(),
            ip: &ip,
        })
        .await?;
    Ok("SYSINFO_UPDATED")
}

/// Clients compare this with the value they stored to decide whether to upload again.
pub(crate) async fn sysinfo_ver() -> &'static str {
    "1"
}

/// Sent every few seconds while a session is open and every 15 seconds or so when idle.
pub(crate) async fn heartbeat(
    Extension(yd): Extension<Yd>,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    let Ok(beat) = serde_json::from_slice::<Value>(&body.0) else {
        return Ok(Json(json!({})));
    };
    let id = text(&beat, "id");
    let uuid = text(&beat, "uuid");
    if !yd.device_verified(id, uuid).await {
        return Ok(Json(json!({})));
    }
    let conns = match beat.get("conns") {
        Some(Value::Array(conns)) if conns.len() <= 256 => Value::Array(conns.clone()).to_string(),
        _ => "[]".to_owned(),
    };
    if yd.db.touch_heartbeat(id, uuid, &ip, &conns).await? {
        Ok(Json(json!({})))
    } else {
        // We know the peer but hold no details for it: ask the client to upload them.
        Ok(Json(json!({ "sysinfo": true })))
    }
}

/// Whether the user may see a device owned by `owner` in listings: administrators see every
/// device, everybody else their own.
pub(crate) fn visible_to(user: &super::db::User, owner: Option<i64>) -> bool {
    user.is_admin || owner == Some(user.id)
}
