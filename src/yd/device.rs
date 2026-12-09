//! What every client reports about itself, signed in or not: who it is and that it is alive.

use super::{
    audit,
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
    let alive: Vec<i64> = match beat.get("conns") {
        Some(Value::Array(conns)) if conns.len() <= 256 => {
            conns.iter().filter_map(|x| x.as_i64()).collect()
        }
        _ => Vec::new(),
    };
    let conns = serde_json::to_string(&alive).unwrap_or_else(|_| "[]".to_owned());
    let mut reply = serde_json::Map::new();
    if !yd.db.touch_heartbeat(id, uuid, &ip, &conns).await? {
        // We know the peer but hold no details for it: ask the client to upload them.
        reply.insert("sysinfo".to_owned(), json!(true));
    }
    let disconnect = audit::on_heartbeat(&yd, id, &alive).await?;
    if !disconnect.is_empty() {
        reply.insert("disconnect".to_owned(), json!(disconnect));
    }
    let reported = beat.get("modified_at").and_then(|x| x.as_i64()).unwrap_or(0);
    if let Some((options, version)) = yd.db.strategy_update(id, reported).await? {
        reply.insert("strategy".to_owned(), json!({ "config_options": options }));
        reply.insert("modified_at".to_owned(), json!(version));
    }
    Ok(Json(Value::Object(reply)))
}
