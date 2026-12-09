//! Audit logs.
//!
//! The device that is connected to reports each connection, file transfer and alarm
//! (`/api/audit/conn|file|alarm`), unauthenticated but quoting its id and uuid, and retries
//! with the same nonce until it gets an empty 200. The controlling side, signed in, may
//! attach a note to its connection afterwards. hbbs gives the device a reference to the
//! account that asked for the connection (`ControlledContext.conn_audit_ref`), so the record
//! can name it. Administrators read everything under `/api/audits/*`, in the shape the admin
//! script `res/audits.py` expects, and their own actions are recorded as console audits.

use super::{
    audit_store::{
        AlarmRecord, AlarmRow, AuditFilter, ConnEvent, ConnRow, ConsoleRecord, ConsoleRow,
        FileRecord, FileRow,
    },
    db::{Db, User},
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, Paging, RawBody},
    perm, Yd,
};
use axum::{
    extract::{Extension, Path, Query},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{log, ResultType};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

const KEY_RETENTION: &str = "audit.retention_days";
const MAX_EXPORT: i64 = 100_000;
const MAX_NOTE: usize = 1000;
/// A connection the device stopped listing this long ago is over, reported or not.
const VANISH_GRACE_SECS: i64 = 60;

/// Console actions, with the type and operation codes the admin script names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Login,
    AddGroup,
    AddUser,
    DeleteGroup,
    Disconnect,
    EnableUser,
    DisableUser,
    EnableDevice,
    DisableDevice,
    UpdateGroup,
    UpdateUser,
    UpdateDevice,
    DeleteUser,
    DeleteDevice,
    AddAb,
    DeleteAb,
    RenameAb,
    AddAbRule,
    DeleteAbRule,
    UpdateAbRule,
    AddStrategy,
    UpdateStrategy,
    DeleteStrategy,
    AssignStrategy,
    ChangeSettings,
}

impl Op {
    /// (type, operation). Types 0–3 and operations 0–22 are those of `res/audits.py`;
    /// strategies (4) and settings (5) are this server's own.
    fn codes(self) -> (i64, i64) {
        use Op::*;
        match self {
            Login => (1, 0),
            AddGroup => (0, 1),
            AddUser => (1, 2),
            DeleteGroup => (0, 4),
            Disconnect => (2, 5),
            EnableUser => (1, 6),
            DisableUser => (1, 7),
            EnableDevice => (2, 8),
            DisableDevice => (2, 9),
            UpdateGroup => (0, 10),
            UpdateUser => (1, 11),
            UpdateDevice => (2, 12),
            DeleteUser => (1, 13),
            DeleteDevice => (2, 14),
            AddAb => (3, 15),
            DeleteAb => (3, 16),
            RenameAb => (3, 17),
            AddAbRule => (3, 20),
            DeleteAbRule => (3, 21),
            UpdateAbRule => (3, 22),
            AddStrategy => (4, 23),
            UpdateStrategy => (4, 24),
            DeleteStrategy => (4, 25),
            AssignStrategy => (4, 26),
            ChangeSettings => (5, 27),
        }
    }
}

/// Records what `user` did. A failure to record is logged and does not undo the action.
pub(crate) async fn console(yd: &Yd, user: &User, ip: &str, op: Op, target: &str, info: Value) {
    let (typ, iop) = op.codes();
    let res = yd
        .db
        .audit_console(ConsoleRecord {
            operator_id: user.id,
            operator: &user.name,
            typ,
            iop,
            target,
            info: info.to_string(),
            ip,
        })
        .await;
    if let Err(err) = res {
        log::error!("Failed to record {op:?} by {} in the audit log: {err:?}", user.name);
    }
}

fn text(v: &Value, key: &str, max: usize) -> String {
    let s = match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    s.chars().take(max).collect()
}

fn num(v: &Value, key: &str) -> Option<i64> {
    match v.get(key)? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(*b as i64),
        _ => None,
    }
}

/// Session ids are random 64-bit numbers; kept as text, and empty while not known yet.
fn session_id(v: &Value) -> String {
    let s = match v.get("session_id") {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.trim().to_owned(),
        _ => String::new(),
    };
    if s == "0" || s.len() > 24 || !s.chars().all(|c| c.is_ascii_digit()) {
        String::new()
    } else {
        s
    }
}

/// Parses the body of a device's audit post and checks that it comes from that device.
async fn device_post(yd: &Yd, body: &RawBody) -> ApiResult<Value> {
    let v: Value = serde_json::from_slice(&body.0)
        .map_err(|_| ApiError::status(StatusCode::BAD_REQUEST, "Invalid request"))?;
    let id = text(&v, "id", 64);
    let uuid = text(&v, "uuid", 128);
    if !yd.device_verified(&id, &uuid).await {
        // Answered with an error so that the device tries again: it may just not have
        // registered with hbbs yet.
        return Err(ApiError::msg("Unknown device"));
    }
    Ok(v)
}

/// A device reporting a connection to it, or the controlling side of an older client
/// leaving a note on one.
pub(crate) async fn post_conn(
    Extension(yd): Extension<Yd>,
    body: RawBody,
) -> ApiResult<Response> {
    if let Ok(v) = serde_json::from_slice::<Value>(&body.0) {
        if v.get("note").is_some() && v.get("uuid").is_none() {
            // Not authenticated: the session id, a random number only both sides know, is
            // what ties the note to the connection.
            let id = text(&v, "id", 64);
            let sid = session_id(&v);
            if !sid.is_empty() {
                if let Some(row) = yd.db.audit_conn_by_session(&id, &sid, None).await? {
                    yd.db
                        .set_audit_conn_note(row.id, &text(&v, "note", MAX_NOTE))
                        .await?;
                }
            }
            return Ok(ok_empty());
        }
    }
    let v = device_post(&yd, &body).await?;
    let peer = match v.get("peer") {
        Some(Value::Array(p)) if p.len() == 2 => Some((
            p[0].as_str().unwrap_or_default().chars().take(64).collect(),
            p[1].as_str().unwrap_or_default().chars().take(128).collect(),
        )),
        _ => None,
    };
    let controller = yd.live.controller(&text(&v, "conn_audit_ref", 64));
    let conn_type = if peer.is_some() { num(&v, "type") } else { None };
    let ev = ConnEvent {
        device_id: text(&v, "id", 64),
        conn_id: num(&v, "conn_id").unwrap_or_default(),
        session_id: session_id(&v),
        action: text(&v, "action", 16),
        ip: text(&v, "ip", 64),
        peer,
        conn_type,
        primary_auth: num(&v, "primary_auth").filter(|_| conn_type.is_some()),
        two_factor: num(&v, "two_factor").filter(|_| conn_type.is_some()),
        user: controller.map(|c| (c.user_id, c.user_name)),
    };
    yd.db
        .audit_conn_event(&text(&v, "nonce", 64), &ev)
        .await?;
    Ok(ok_empty())
}

pub(crate) async fn post_file(
    Extension(yd): Extension<Yd>,
    body: RawBody,
) -> ApiResult<Response> {
    let v = device_post(&yd, &body).await?;
    // The details come as JSON inside a string.
    let info: Value = v
        .get("info")
        .and_then(|x| x.as_str())
        .and_then(|x| serde_json::from_str(x).ok())
        .unwrap_or_default();
    let files = match info.get("files") {
        Some(Value::Array(files)) => Value::Array(files.iter().take(10).cloned().collect()),
        _ => json!([]),
    };
    let rec = FileRecord {
        device_id: text(&v, "id", 64),
        peer_id: text(&v, "peer_id", 64),
        peer_name: text(&info, "name", 128),
        ip: text(&info, "ip", 64),
        conn_id: num(&v, "conn_id").unwrap_or_default(),
        typ: num(&v, "type").unwrap_or_default(),
        path: text(&v, "path", 1024),
        is_file: num(&v, "is_file").unwrap_or_default() != 0,
        num: num(&info, "num").unwrap_or_default(),
        files: files.to_string(),
    };
    yd.db.audit_file(&text(&v, "nonce", 64), &rec).await?;
    Ok(ok_empty())
}

pub(crate) async fn post_alarm(
    Extension(yd): Extension<Yd>,
    body: RawBody,
) -> ApiResult<Response> {
    let v = device_post(&yd, &body).await?;
    let info_text = v.get("info").and_then(|x| x.as_str()).unwrap_or("{}");
    let info: Value = serde_json::from_str(info_text).unwrap_or_else(|_| json!({}));
    let controller = yd.live.controller(&text(&v, "conn_audit_ref", 64));
    let rec = AlarmRecord {
        device_id: text(&v, "id", 64),
        typ: num(&v, "typ").unwrap_or_default(),
        info: info.to_string().chars().take(4000).collect(),
        ip: text(&info, "ip", 64),
        conn_id: num(&v, "conn_id").unwrap_or_default(),
        user_name: controller.map(|c| c.user_name).unwrap_or_default(),
    };
    yd.db.audit_alarm(&text(&v, "nonce", 64), &rec).await?;
    Ok(ok_empty())
}

/// Whether `user` may see and annotate the record of this connection: it was theirs, or
/// nobody signed in asked for it, or they are an administrator.
fn may_note(user: &User, row: &ConnRow) -> bool {
    user.is_admin || row.user_id.is_none() || row.user_id == Some(user.id)
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct ActiveQuery {
    id: String,
    session_id: String,
    conn_type: Option<i64>,
}

/// The controlling side asks for the record of its open session, to put a note on it when
/// the session ends. The answer is the record's guid as a JSON string, or `null` while the
/// device has not reported it.
pub(crate) async fn conn_active(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(q): Query<ActiveQuery>,
) -> ApiResult<Json<Value>> {
    let sid = session_id(&json!({ "session_id": q.session_id }));
    if q.id.is_empty() || sid.is_empty() {
        return Ok(Json(Value::Null));
    }
    // Port forwarding and RDP both say 2; the device knows only port forwarding.
    let row = yd.db.audit_conn_by_session(&q.id, &sid, q.conn_type).await?;
    Ok(Json(match row {
        Some(row) if may_note(&authed.user, &row) => Value::String(row.guid),
        _ => Value::Null,
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NoteReq {
    guid: String,
    note: String,
}

pub(crate) async fn put_note(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    body: RawBody,
) -> ApiResult<Response> {
    let req: NoteReq = body.json()?;
    let row = yd
        .db
        .audit_conn_by_guid(req.guid.trim())
        .await?
        .filter(|row| may_note(&authed.user, row))
        .ok_or_else(|| ApiError::msg("Connection record not found"))?;
    let note: String = req.note.chars().take(MAX_NOTE).collect();
    yd.db.set_audit_conn_note(row.id, &note).await?;
    Ok(ok_empty())
}

// --------------------------------------------------------------- heartbeat

/// What a heartbeat tells about connections: ends the records of the ones the device no
/// longer lists, and returns the ones an administrator wants ended.
pub(crate) async fn on_heartbeat(yd: &Yd, device_id: &str, alive: &[i64]) -> ResultType<Vec<i64>> {
    yd.db
        .end_vanished_conns(device_id, alive, VANISH_GRACE_SECS)
        .await?;
    Ok(yd.live.disconnects_for(device_id, alive))
}

// ------------------------------------------------------------ administrators

fn iso(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// `created_at` as the admin script sends it: UTC, `YYYY-MM-DD HH:MM:SS.fff`.
fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z').replace('T', " ");
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    for f in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"] {
        if let Ok(t) = chrono::NaiveDateTime::parse_from_str(&s, f) {
            return Some(t.and_utc().timestamp());
        }
    }
    chrono::NaiveDate::parse_from_str(&s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|t| t.and_utc().timestamp())
}

fn filter_of(p: &HashMap<String, String>) -> AuditFilter {
    let get = |keys: &[&str]| {
        keys.iter()
            .filter_map(|k| p.get(*k))
            .map(|x| x.trim())
            .find(|x| !x.is_empty() && *x != "%%")
            .map(|x| x.to_owned())
    };
    AuditFilter {
        since: get(&["created_at", "since"]).and_then(|x| parse_time(&x)),
        until: get(&["until"]).and_then(|x| parse_time(&x)),
        device: get(&["device", "id", "target"]),
        remote: get(&["remote", "peer_id"]),
        user: get(&["operator", "user", "user_name"]),
        typ: get(&["conn_type", "type", "typ"]).and_then(|x| x.parse().ok()),
        active: get(&["active"]).is_some_and(|x| x == "1" || x == "true"),
    }
}

fn conn_json(r: &ConnRow) -> Value {
    let mut v = json!({
        "guid": r.guid,
        "id": r.device_id,
        "device_name": r.device_name.clone().unwrap_or_default(),
        "conn_id": r.conn_id,
        "session_id": r.session_id,
        "ip": r.ip,
        "remote": r.peer_id,
        "remote_name": r.peer_name,
        "user_name": r.user_name,
        "note": r.note,
        "created_at": r.created_at,
        "end_time": r.end_time,
        "is_active": r.end_time.is_none(),
    });
    // Absent until the controlling side logged in; the admin script reads its absence.
    if let Some(t) = r.conn_type {
        v["conn_type"] = json!(t);
        v["primary_auth"] = json!(r.primary_auth);
        v["two_factor"] = json!(r.two_factor);
    }
    v
}

fn file_json(r: &FileRow) -> Value {
    json!({
        "guid": r.guid,
        "id": r.device_id,
        "device_name": r.device_name.clone().unwrap_or_default(),
        "remote": r.peer_id,
        "remote_name": r.peer_name,
        "ip": r.ip,
        "conn_id": r.conn_id,
        "type": r.typ,
        "path": r.path,
        "is_file": r.is_file,
        "num": r.num,
        "files": serde_json::from_str::<Value>(&r.files).unwrap_or_default(),
        "created_at": r.created_at,
    })
}

fn alarm_json(r: &AlarmRow) -> Value {
    json!({
        "guid": r.guid,
        "id": r.device_id,
        "device_name": r.device_name.clone().unwrap_or_default(),
        "typ": r.typ,
        "info": serde_json::from_str::<Value>(&r.info).unwrap_or_default(),
        "ip": r.ip,
        "conn_id": r.conn_id,
        "user_name": r.user_name,
        "created_at": r.created_at,
    })
}

fn console_json(r: &ConsoleRow) -> Value {
    json!({
        "guid": r.guid,
        "operator": r.operator,
        "typ": r.typ,
        "iop": r.iop,
        "target": r.target,
        "info": serde_json::from_str::<Value>(&r.info).unwrap_or_default(),
        "ip": r.ip,
        "created_at": r.created_at,
    })
}

/// Column titles and cells of one record in a CSV export.
type Csv = (&'static [&'static str], Vec<Vec<String>>);

async fn fetch(
    db: &Db,
    kind: &str,
    f: &AuditFilter,
    limit: i64,
    offset: i64,
    csv: bool,
) -> ApiResult<(i64, Vec<Value>, Option<Csv>)> {
    let opt = |x: Option<i64>| x.map(|x| x.to_string()).unwrap_or_default();
    Ok(match kind {
        "conn" => {
            let (total, rows) = db.list_conn_audits(f, limit, offset).await?;
            let table = csv.then(|| {
                let head: &'static [&'static str] = &[
                    "created_at", "end_time", "device_id", "device_name", "remote_id",
                    "remote_name", "ip", "user", "conn_type", "primary_auth", "two_factor",
                    "note",
                ];
                let cells = rows
                    .iter()
                    .map(|r| {
                        vec![
                            iso(r.created_at),
                            r.end_time.map(iso).unwrap_or_default(),
                            r.device_id.clone(),
                            r.device_name.clone().unwrap_or_default(),
                            r.peer_id.clone(),
                            r.peer_name.clone(),
                            r.ip.clone(),
                            r.user_name.clone(),
                            opt(r.conn_type),
                            opt(r.primary_auth),
                            opt(r.two_factor),
                            r.note.clone(),
                        ]
                    })
                    .collect();
                (head, cells)
            });
            (total, rows.iter().map(conn_json).collect(), table)
        }
        "file" => {
            let (total, rows) = db.list_file_audits(f, limit, offset).await?;
            let table = csv.then(|| {
                let head: &'static [&'static str] = &[
                    "created_at", "device_id", "device_name", "remote_id", "remote_name", "ip",
                    "type", "path", "is_file", "num", "files",
                ];
                let cells = rows
                    .iter()
                    .map(|r| {
                        vec![
                            iso(r.created_at),
                            r.device_id.clone(),
                            r.device_name.clone().unwrap_or_default(),
                            r.peer_id.clone(),
                            r.peer_name.clone(),
                            r.ip.clone(),
                            r.typ.to_string(),
                            r.path.clone(),
                            r.is_file.to_string(),
                            r.num.to_string(),
                            r.files.clone(),
                        ]
                    })
                    .collect();
                (head, cells)
            });
            (total, rows.iter().map(file_json).collect(), table)
        }
        "alarm" => {
            let (total, rows) = db.list_alarm_audits(f, limit, offset).await?;
            let table = csv.then(|| {
                let head: &'static [&'static str] =
                    &["created_at", "device_id", "device_name", "type", "ip", "user", "info"];
                let cells = rows
                    .iter()
                    .map(|r| {
                        vec![
                            iso(r.created_at),
                            r.device_id.clone(),
                            r.device_name.clone().unwrap_or_default(),
                            r.typ.to_string(),
                            r.ip.clone(),
                            r.user_name.clone(),
                            r.info.clone(),
                        ]
                    })
                    .collect();
                (head, cells)
            });
            (total, rows.iter().map(alarm_json).collect(), table)
        }
        "console" => {
            let (total, rows) = db.list_console_audits(f, limit, offset).await?;
            let table = csv.then(|| {
                let head: &'static [&'static str] =
                    &["created_at", "operator", "type", "operation", "target", "ip", "info"];
                let cells = rows
                    .iter()
                    .map(|r| {
                        vec![
                            iso(r.created_at),
                            r.operator.clone(),
                            r.typ.to_string(),
                            r.iop.to_string(),
                            r.target.clone(),
                            r.ip.clone(),
                            r.info.clone(),
                        ]
                    })
                    .collect();
                (head, cells)
            });
            (total, rows.iter().map(console_json).collect(), table)
        }
        _ => return Err(ApiError::status(StatusCode::NOT_FOUND, "Not found")),
    })
}

fn csv_cell(s: &str) -> String {
    // A leading formula character would be run by spreadsheet programs.
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Records of one kind, newest first; `format=csv` downloads all that match instead.
pub(crate) async fn list(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(kind): Path<String>,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    authed.grants.need(perm::AUDITS_VIEW)?;
    let f = filter_of(&params);
    if params.get("format").map(|x| x.as_str()) == Some("csv") {
        let (_, _, table) = fetch(&yd.db, &kind, &f, MAX_EXPORT, 0, true).await?;
        let (head, rows) = table.unwrap_or_default();
        // A byte order mark makes spreadsheet programs read the file as UTF-8.
        let mut out = String::from("\u{feff}");
        out.push_str(&head.join(","));
        out.push_str("\r\n");
        for row in rows {
            let cells: Vec<String> = row.iter().map(|c| csv_cell(c)).collect();
            out.push_str(&cells.join(","));
            out.push_str("\r\n");
        }
        let name = format!(
            "attachment; filename=\"{kind}-audit-{}.csv\"",
            chrono::Utc::now().format("%Y%m%d-%H%M%S")
        );
        return Ok((
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
                (header::CONTENT_DISPOSITION, name),
            ],
            out,
        )
            .into_response());
    }
    let (limit, offset) = paging.limit_offset();
    let (total, data, _) = fetch(&yd.db, &kind, &f, limit, offset, false).await?;
    Ok(Json(json!({ "total": total, "data": data })).into_response())
}

/// Ends a connection: the device is told at its next heartbeat, within a few seconds.
pub(crate) async fn disconnect(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path((kind, guid)): Path<(String, String)>,
) -> ApiResult<Response> {
    authed.grants.need(perm::AUDITS_EDIT)?;
    if kind != "conn" {
        return Err(ApiError::status(StatusCode::NOT_FOUND, "Not found"));
    }
    let row = yd
        .db
        .audit_conn_by_guid(&guid)
        .await?
        .ok_or_else(|| ApiError::msg("Connection record not found"))?;
    if row.end_time.is_some() {
        return Err(ApiError::msg("This connection has ended"));
    }
    yd.live.request_disconnect(&row.device_id, row.conn_id);
    console(
        &yd,
        &authed.user,
        &ip,
        Op::Disconnect,
        &row.device_id,
        json!({ "conn_id": row.conn_id, "remote": row.peer_id }),
    )
    .await;
    Ok(ok_empty())
}

/// Ends every connection to the device.
pub(crate) async fn disconnect_device(yd: &Yd, user: &User, ip: &str, id: &str) -> ResultType<usize> {
    let conns = yd.db.open_conn_ids(id).await?;
    for conn in &conns {
        yd.live.request_disconnect(id, *conn);
    }
    console(yd, user, ip, Op::Disconnect, id, json!({ "conn_ids": conns })).await;
    Ok(conns.len())
}

// ----------------------------------------------------------------- retention

impl Db {
    /// Days audit records are kept; `None` keeps them for good.
    pub(crate) async fn audit_retention_days(&self) -> ResultType<Option<i64>> {
        Ok(self
            .meta(KEY_RETENTION)
            .await?
            .and_then(|x| x.parse::<i64>().ok())
            .filter(|x| *x > 0))
    }
}

/// Run every hour: applies the retention period and forgets nonces nobody retries any more.
pub(crate) async fn purge(yd: &Yd) -> ResultType<()> {
    let now = crate::common::now() as i64;
    let before = yd
        .db
        .audit_retention_days()
        .await?
        .map(|days| now - days * 86400);
    yd.db.purge_audits(before, now - 3600).await
}

pub(crate) async fn get_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let days = yd.db.audit_retention_days().await?.unwrap_or(0);
    Ok(Json(json!({ "retention_days": days })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SettingsReq {
    retention_days: Option<i64>,
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: SettingsReq = body.json()?;
    if let Some(days) = req.retention_days {
        if !(0..=36500).contains(&days) {
            return Err(ApiError::msg("Keep records for 0 (for good) to 36500 days"));
        }
        yd.db.set_meta(KEY_RETENTION, &days.to_string()).await?;
        console(
            &yd,
            &authed.user,
            &ip,
            Op::ChangeSettings,
            "audit",
            json!({ "retention_days": days }),
        )
        .await;
    }
    let days = yd.db.audit_retention_days().await?.unwrap_or(0);
    Ok(Json(json!({ "retention_days": days })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_cells() {
        assert_eq!(parse_time("2026-12-09 11:21:28.000"), Some(1796815288));
        assert_eq!(parse_time("2026-12-09T11:21:28Z"), Some(1796815288));
        assert_eq!(parse_time("2026-12-09"), Some(1796774400));
        assert_eq!(parse_time("1796815288"), Some(1796815288));
        assert_eq!(parse_time("yesterday"), None);
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=1+1"), "'=1+1");
        assert_eq!(iso(1796815288), "2026-12-09T11:21:28Z");
    }
}
