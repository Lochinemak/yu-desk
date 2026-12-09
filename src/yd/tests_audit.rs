//! Audit records and strategies, the way clients and the admin scripts use them.

use super::{
    access,
    tests::{b64, harness, Harness, ADMIN_PASSWORD},
};
use hbb_common::tokio;
use reqwest::Method;
use serde_json::{json, Value};

const DEV: &str = "300000001";
const UUID: &[u8] = b"audit-test-device";

impl Harness {
    /// Posts as the device itself does, and returns what the server answered.
    async fn device_post(&self, path: &str, mut body: Value) -> (u16, String) {
        body["id"] = json!(DEV);
        body["uuid"] = json!(b64(UUID));
        self.send(Method::POST, path, "", Some(body)).await
    }

    async fn stored(&self, path: &str, body: Value) {
        let (status, text) = self.device_post(path, body).await;
        assert_eq!((status, text.as_str()), (200, ""), "{path}");
    }

    async fn beat(&self, conns: &[i64], modified_at: i64) -> Value {
        let body = json!({
            "id": DEV, "uuid": b64(UUID), "ver": 1004006,
            "conns": conns, "modified_at": modified_at,
        });
        let (status, res) = self.json(Method::POST, "/api/heartbeat", "", Some(body)).await;
        assert_eq!(status, 200);
        res
    }

    async fn audits(&self, token: &str, query: &str) -> Value {
        let (status, res) = self.json(Method::GET, &format!("/api/audits/{query}"), token, None).await;
        assert_eq!(status, 200, "{res}");
        res
    }

    async fn ok_json(&self, method: Method, path: &str, token: &str, body: Value) -> Value {
        let (status, res) = self.json(method, path, token, Some(body)).await;
        assert_eq!(status, 200, "{path}: {res}");
        assert!(res.get("error").is_none(), "{path}: {res}");
        res
    }
}

async fn device(h: &Harness) {
    h.register_peer(DEV, UUID).await;
    let (_, text) = h
        .send(
            Method::POST,
            "/api/sysinfo",
            "",
            Some(json!({ "id": DEV, "uuid": b64(UUID), "hostname": "office-pc", "os": "linux" })),
        )
        .await;
    assert_eq!(text, "SYSINFO_UPDATED");
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_records() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let carol = h.user(&admin, "carol").await;
    device(&h).await;

    // hbbs hands the device a reference to bob when it puts him through.
    let grant = access::check(&h.yd, &bob, DEV).await.unwrap();
    let audit_ref = grant.audit_ref.clone().unwrap();
    // Nobody signed in, nobody to name.
    assert_eq!(access::check(&h.yd, "", DEV).await.unwrap().audit_ref, None);

    // What the device posts over the life of a connection.
    let new = json!({
        "action": "new", "ip": "198.51.100.7", "conn_id": 5, "session_id": 0,
        "conn_audit_ref": audit_ref, "nonce": "n-1",
    });
    h.stored("/api/audit/conn", new.clone()).await;
    // A retry of the same record is accepted and stored once.
    h.stored("/api/audit/conn", new).await;
    h.stored(
        "/api/audit/conn",
        json!({
            "peer": ["123456789", "bob-laptop"], "type": 0, "primary_auth": 2,
            "conn_id": 5, "session_id": 17_000_000_000_000_000_000u64, "nonce": "n-2",
        }),
    )
    .await;
    let list = h.audits(&admin, "conn?current=1&pageSize=10").await;
    assert_eq!(list["total"], 1, "{list}");
    let row = &list["data"][0];
    assert_eq!(row["id"], DEV);
    assert_eq!(row["device_name"], "office-pc");
    assert_eq!(row["remote"], "123456789");
    assert_eq!(row["remote_name"], "bob-laptop");
    assert_eq!(row["ip"], "198.51.100.7");
    assert_eq!(row["user_name"], "bob");
    assert_eq!(row["conn_type"], 0);
    assert_eq!(row["primary_auth"], 2);
    assert_eq!(row["session_id"], "17000000000000000000");
    assert_eq!(row["is_active"], true);
    assert!(row["end_time"].is_null());
    let guid = row["guid"].as_str().unwrap().to_owned();

    // The controlling side finds its record to leave a note; other users do not.
    let active = "/api/audit/conn/active?id=300000001&session_id=17000000000000000000&conn_type=0";
    let (_, found) = h.json(Method::GET, active, &bob, None).await;
    assert_eq!(found, json!(guid));
    let (_, found) = h.json(Method::GET, active, &carol, None).await;
    assert_eq!(found, Value::Null);
    let (_, found) = h
        .json(Method::GET, &active.replace("conn_type=0", "conn_type=1"), &bob, None)
        .await;
    assert_eq!(found, Value::Null);
    let (status, _) = h.send(Method::GET, active, "", None).await;
    assert_eq!(status, 401);
    h.act(Method::PUT, "/api/audit", &bob, json!({ "guid": guid, "note": "fixed the printer" }))
        .await;
    let err = h
        .refused(Method::PUT, "/api/audit", &carol, json!({ "guid": guid, "note": "x" }))
        .await;
    assert!(err.contains("not found"), "{err}");

    // Ending the connection; older clients send the note this way, without logging in.
    h.stored("/api/audit/conn", json!({ "action": "close", "conn_id": 5, "nonce": "n-3" }))
        .await;
    let (status, text) = h
        .send(
            Method::POST,
            "/api/audit/conn",
            "",
            Some(json!({ "id": DEV, "session_id": 17_000_000_000_000_000_000u64, "note": "done" })),
        )
        .await;
    assert_eq!((status, text.as_str()), (200, ""));
    let row = &h.audits(&admin, "conn").await["data"][0];
    assert_eq!(row["note"], "done");
    assert_eq!(row["is_active"], false);
    assert!(row["end_time"].as_i64().unwrap() >= row["created_at"].as_i64().unwrap());

    // A connection that never logged in shows no type, which the admin script reads as
    // "Not Logged In".
    h.stored(
        "/api/audit/conn",
        json!({ "action": "new", "ip": "203.0.113.50", "conn_id": 6, "nonce": "n-4" }),
    )
    .await;
    let list = h.audits(&admin, "conn").await;
    assert_eq!(list["total"], 2);
    assert!(list["data"][0].get("conn_type").is_none());
    assert_eq!(list["data"][0]["user_name"], "");

    // Filters as the admin script sends them.
    assert_eq!(h.audits(&admin, "conn?remote=%25234567%25").await["total"], 1);
    assert_eq!(h.audits(&admin, "conn?conn_type=0").await["total"], 1);
    assert_eq!(h.audits(&admin, "conn?conn_type=1").await["total"], 0);
    assert_eq!(h.audits(&admin, "conn?created_at=2000-01-01%2000:00:00.000").await["total"], 2);
    assert_eq!(h.audits(&admin, "conn?created_at=2999-01-01%2000:00:00.000").await["total"], 0);
    assert_eq!(h.audits(&admin, "conn?active=1").await["total"], 1);

    // Records from somebody who is not that device are refused, so that it retries.
    let (_, res) = h
        .json(
            Method::POST,
            "/api/audit/conn",
            "",
            Some(json!({ "id": DEV, "uuid": b64(b"other"), "action": "new", "conn_id": 1 })),
        )
        .await;
    assert_eq!(res["error"], "Unknown device");

    // Downloads and access.
    let (status, csv) = h.send(Method::GET, "/api/audits/conn?format=csv", &admin, None).await;
    assert_eq!(status, 200);
    let lines: Vec<&str> = csv.trim_start_matches('\u{feff}').lines().collect();
    assert!(lines[0].starts_with("created_at,end_time,device_id"), "{csv}");
    assert_eq!(lines.len(), 3);
    assert!(lines[2].contains("fixed the printer") || lines[2].contains("done"), "{csv}");
    let (_, res) = h.json(Method::GET, "/api/audits/conn", &bob, None).await;
    assert_eq!(res["error"], "Admin required!");
    let (status, _) = h.send(Method::GET, "/api/audits/nothing", &admin, None).await;
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn files_alarms_and_console() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    device(&h).await;

    let info = json!({
        "ip": "198.51.100.7", "name": "bob-laptop", "num": 2,
        "files": [["report.pdf", 1200], ["notes.txt", 30]],
    });
    let file = json!({
        "peer_id": "123456789", "conn_id": 5, "type": 1, "path": "/home/bob",
        "is_file": false, "info": info.to_string(), "nonce": "f-1",
    });
    h.stored("/api/audit/file", file.clone()).await;
    h.stored("/api/audit/file", file).await;
    let list = h.audits(&admin, "file?remote=%25123%25").await;
    assert_eq!(list["total"], 1);
    let row = &list["data"][0];
    assert_eq!(row["type"], 1);
    assert_eq!(row["path"], "/home/bob");
    assert_eq!(row["num"], 2);
    assert_eq!(row["remote_name"], "bob-laptop");
    assert_eq!(row["files"][0], json!(["report.pdf", 1200]));

    h.stored(
        "/api/audit/alarm",
        json!({
            "typ": 0, "conn_id": 9, "nonce": "a-1",
            "info": json!({ "ip": "203.0.113.66" }).to_string(),
        }),
    )
    .await;
    let list = h.audits(&admin, &format!("alarm?device={DEV}")).await;
    assert_eq!(list["total"], 1);
    assert_eq!(list["data"][0]["typ"], 0);
    assert_eq!(list["data"][0]["ip"], "203.0.113.66");
    assert_eq!(list["data"][0]["info"]["ip"], "203.0.113.66");

    // What administrators do is recorded with the codes the admin script names.
    h.user(&admin, "dave").await;
    let list = h.audits(&admin, "console?operator=admin").await;
    let ops: Vec<(i64, i64, &str)> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["typ"].as_i64().unwrap(),
                x["iop"].as_i64().unwrap(),
                x["target"].as_str().unwrap(),
            )
        })
        .collect();
    // Newest first: dave created, then admin's own login.
    assert_eq!(ops, [(1, 2, "dave"), (1, 0, "")]);
    let list = h.audits(&admin, "console?operator=dave").await;
    assert_eq!(list["data"][0]["iop"], 0);

    // Old records go after the retention period.
    let res = h
        .ok_json(Method::PUT, "/api/settings/audit", &admin, json!({ "retention_days": 30 }))
        .await;
    assert_eq!(res["retention_days"], 30);
    sqlx::query("update yd_audit_file set created_at = created_at - 31 * 86400")
        .execute(&h.yd.db.pool)
        .await
        .unwrap();
    super::audit::purge(&h.yd).await.unwrap();
    assert_eq!(h.audits(&admin, "file").await["total"], 0);
    assert_eq!(h.audits(&admin, "alarm").await["total"], 1);
    let err = h
        .refused(Method::PUT, "/api/settings/audit", &admin, json!({ "retention_days": -1 }))
        .await;
    assert!(err.contains("days"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ending_connections() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    device(&h).await;
    for (conn, nonce) in [(5, "d-1"), (6, "d-2")] {
        h.stored("/api/audit/conn", json!({ "action": "new", "conn_id": conn, "nonce": nonce }))
            .await;
    }
    let list = h.audits(&admin, "conn?active=1").await;
    let guid_of = |conn: i64| {
        list["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["conn_id"] == conn)
            .unwrap()["guid"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    h.act(
        Method::POST,
        &format!("/api/audits/conn/{}/disconnect", guid_of(5)),
        &admin,
        json!({}),
    )
    .await;
    // The device hears of it with its next heartbeat, for as long as the connection lasts.
    assert_eq!(h.beat(&[5, 6], 0).await, json!({ "disconnect": [5] }));
    assert_eq!(h.beat(&[5, 6], 0).await, json!({ "disconnect": [5] }));
    assert_eq!(h.beat(&[6], 0).await, json!({}));
    assert_eq!(h.beat(&[5, 6], 0).await, json!({}));

    // Everything on the device at once.
    let devices = h.ok_json(Method::GET, &format!("/api/devices?id={DEV}"), &admin, json!(null)).await;
    let device_guid = devices["data"][0]["guid"].as_str().unwrap().to_owned();
    let res = h
        .ok_json(
            Method::POST,
            &format!("/api/devices/{device_guid}/disconnect"),
            &admin,
            json!({}),
        )
        .await;
    assert_eq!(res["count"], 2);
    let mut asked = h.beat(&[5, 6], 0).await["disconnect"].as_array().unwrap().clone();
    asked.sort_by_key(|x| x.as_i64());
    assert_eq!(asked, [json!(5), json!(6)]);

    // A connection the device stopped listing without reporting its end is closed, once it
    // is old enough not to be one the device has not listed yet.
    assert_eq!(h.audits(&admin, "conn?active=1").await["total"], 2);
    sqlx::query("update yd_audit_conn set updated_at = updated_at - 120 where conn_id = 6")
        .execute(&h.yd.db.pool)
        .await
        .unwrap();
    h.beat(&[5], 0).await;
    let open = h.audits(&admin, "conn?active=1").await;
    assert_eq!(open["total"], 1);
    assert_eq!(open["data"][0]["conn_id"], 5);
    let err = h
        .refused(
            Method::POST,
            &format!("/api/audits/conn/{}/disconnect", guid_of(6)),
            &admin,
            json!({}),
        )
        .await;
    assert!(err.contains("ended"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn strategies() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    device(&h).await;
    // Signing in on the device makes bob its owner.
    let bob = h.user(&admin, "bob").await;
    let (_, body) = h
        .json(
            Method::POST,
            "/api/login",
            "",
            Some(json!({
                "username": "bob", "password": "bob-password", "id": DEV, "uuid": b64(UUID),
            })),
        )
        .await;
    assert!(body["access_token"].is_string(), "{body}");

    // Nothing to say while no strategy applies.
    assert_eq!(h.beat(&[], 0).await, json!({}));

    let office = h
        .ok_json(
            Method::POST,
            "/api/strategies",
            &admin,
            json!({ "name": "Office", "options": {
                "enable-clipboard": "N", "enable-file-transfer": false, "access-mode": "view",
            } }),
        )
        .await;
    let office_guid = office["guid"].as_str().unwrap().to_owned();
    let err = h
        .refused(
            Method::POST,
            "/api/strategies",
            &admin,
            json!({ "name": "Evil", "options": { "api-server": "http://evil", "key": "x" } }),
        )
        .await;
    assert!(err.contains("api-server, key"), "{err}");
    let err = h
        .refused(Method::POST, "/api/strategies", &admin, json!({ "name": "office" }))
        .await;
    assert!(err.contains("taken"), "{err}");

    // Assigned to the device, as the admin script does it.
    let devices = h.ok_json(Method::GET, &format!("/api/devices?id={DEV}"), &admin, json!(null)).await;
    let device_guid = devices["data"][0]["guid"].as_str().unwrap().to_owned();
    h.act(
        Method::POST,
        "/api/strategies/assign",
        &admin,
        json!({ "strategy": office_guid, "peers": [device_guid], "users": [], "groups": [] }),
    )
    .await;
    let reply = h.beat(&[], 0).await;
    assert_eq!(
        reply["strategy"],
        json!({ "config_options": {
            "access-mode": "view", "enable-clipboard": "N", "enable-file-transfer": "N",
        } })
    );
    let v1 = reply["modified_at"].as_i64().unwrap();
    assert!(v1 > 0);
    // The device stores the version and reports it; then nothing more is sent.
    assert_eq!(h.beat(&[], v1).await, json!({}));

    // An option taken out of the strategy is cleared on the device.
    h.act(
        Method::PATCH,
        &format!("/api/strategies/{office_guid}"),
        &admin,
        json!({ "options": { "enable-clipboard": "N" } }),
    )
    .await;
    let reply = h.beat(&[], v1).await;
    assert_eq!(
        reply["strategy"]["config_options"],
        json!({ "access-mode": "", "enable-clipboard": "N", "enable-file-transfer": "" })
    );
    let v2 = reply["modified_at"].as_i64().unwrap();
    assert_ne!(v1, v2);
    // Not confirmed yet: sent again, clearing included.
    assert_eq!(h.beat(&[], v1).await["strategy"], reply["strategy"]);
    assert_eq!(h.beat(&[], v2).await, json!({}));

    // A strategy of the owner counts only where the device has none of its own; a
    // disabled strategy does not count.
    let strict = h
        .ok_json(
            Method::POST,
            "/api/strategies",
            &admin,
            json!({ "name": "Strict", "options": { "enable-keyboard": "N" } }),
        )
        .await;
    let strict_guid = strict["guid"].as_str().unwrap().to_owned();
    h.act(
        Method::POST,
        "/api/strategies/assign",
        &admin,
        json!({ "strategy": strict_guid, "users": ["bob"] }),
    )
    .await;
    assert_eq!(h.beat(&[], v2).await, json!({}));
    h.act(Method::PUT, &format!("/api/strategies/{office_guid}/status"), &admin, json!(false))
        .await;
    let reply = h.beat(&[], v2).await;
    assert_eq!(
        reply["strategy"]["config_options"],
        json!({ "enable-clipboard": "", "enable-keyboard": "N" })
    );
    let v3 = reply["modified_at"].as_i64().unwrap();
    assert_eq!(h.beat(&[], v3).await, json!({}));

    // The default strategy is the last resort.
    h.act(Method::POST, "/api/strategies/assign", &admin, json!({ "users": ["bob"] }))
        .await;
    let fallback = h
        .ok_json(
            Method::POST,
            "/api/strategies",
            &admin,
            json!({ "name": "Everyone", "is_default": true, "options": { "enable-audio": "N" } }),
        )
        .await;
    assert_eq!(fallback["is_default"], true);
    let reply = h.beat(&[], v3).await;
    assert_eq!(
        reply["strategy"]["config_options"],
        json!({ "enable-audio": "N", "enable-keyboard": "" })
    );
    let v4 = reply["modified_at"].as_i64().unwrap();
    assert_eq!(h.beat(&[], v4).await, json!({}));

    // Listings, as the admin script reads them.
    let (_, list) = h.json(Method::GET, "/api/strategies", &admin, None).await;
    let names: Vec<&str> = list.as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["Everyone", "Office", "Strict"]);
    let office = h
        .ok_json(Method::GET, &format!("/api/strategies/{office_guid}"), &admin, json!(null))
        .await;
    assert_eq!(office["enabled"], false);
    assert_eq!(office["devices"], json!([DEV]));
    let devices = h.ok_json(Method::GET, &format!("/api/devices?id={DEV}"), &admin, json!(null)).await;
    assert_eq!(devices["data"][0]["strategy_name"], "Office");
    let (_, res) = h.json(Method::GET, "/api/strategies", &bob, None).await;
    assert_eq!(res["error"], "Admin required!");

    // Deleting the default strategy leaves no strategy at all: everything is cleared.
    h.act(
        Method::DELETE,
        &format!("/api/strategies/{}", fallback["guid"].as_str().unwrap()),
        &admin,
        json!(null),
    )
    .await;
    let reply = h.beat(&[], v4).await;
    assert_eq!(reply["strategy"]["config_options"], json!({ "enable-audio": "" }));
    assert_eq!(reply["modified_at"], 0);
    assert_eq!(h.beat(&[], 0).await, json!({}));
    let err = h
        .refused(
            Method::POST,
            "/api/strategies/assign",
            &admin,
            json!({ "strategy": strict_guid, "peers": ["no-such-device"] }),
        )
        .await;
    assert!(err.contains("not found"), "{err}");
}
