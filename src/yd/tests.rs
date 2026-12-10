//! End-to-end tests of the API against a temporary database, with requests shaped the way the
//! desktop client sends them.

use super::{
    auth, change_id,
    config::{Config, OidcConfig},
    db::{NewUser, UserPatch},
    generator::GeneratorConfig,
    http, oidc, Yd,
};
use crate::peer::PeerMap;
use axum::{
    extract::{Extension, Form, TypedHeader},
    headers::{authorization::Basic, Authorization},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use hbb_common::{
    bytes::Bytes, rendezvous_proto::register_pk_response::Result as RkResult, tokio,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

pub(super) struct Harness {
    pub(super) yd: Yd,
    pub(super) base: String,
    pub(super) http: reqwest::Client,
    _dir: tempfile::TempDir,
}

pub(super) const ADMIN_PASSWORD: &str = "admin-password-1";

fn spawn_app(app: Router) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::Server::from_tcp(listener)
            .unwrap()
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    format!("http://{addr}")
}

pub(super) async fn harness(oidc: Option<OidcConfig>) -> Harness {
    harness_at(oidc, "").await
}

/// A server that knows its public address, as `PUBLIC_URL` sets it.
pub(super) async fn harness_at(oidc: Option<OidcConfig>, public_url: &str) -> Harness {
    harness_with(oidc, public_url, None).await
}

/// A server that also builds custom clients.
pub(super) async fn harness_with(
    oidc: Option<OidcConfig>,
    public_url: &str,
    generator: Option<GeneratorConfig>,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db.sqlite3").to_str().unwrap().to_owned();
    let pm = PeerMap::with_db(&db).await.unwrap();
    let cfg = Config {
        api_port: 0,
        public_url: public_url.to_owned(),
        web_dir: dir.path().join("web"),
        oidc,
        geoip_db: String::new(),
        key_file: dir.path().join("id_ed25519.pub"),
        generator,
    };
    let yd = Yd::new(cfg, &db, pm).await.unwrap();
    // The first start creates `admin` with a random password; give it a known one.
    let admin = yd.db.user_by_name("admin").await.unwrap().unwrap();
    assert!(admin.is_admin);
    yd.db
        .update_user(
            admin.id,
            UserPatch {
                password_hash: Some(auth::hash_password(ADMIN_PASSWORD).await.unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let base = spawn_app(http::router(yd.clone()));
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    Harness {
        yd,
        base,
        http,
        _dir: dir,
    }
}

impl Harness {
    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Posts JSON without a content type, as the desktop client does for `/api/login`.
    async fn login_from(&self, ip: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .http
            .post(self.url("/api/login"))
            .header("x-real-ip", ip)
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        (status, resp.json().await.unwrap())
    }

    pub(super) async fn login(&self, name: &str, password: &str) -> String {
        let (status, body) = self
            .login_from(
                "198.51.100.1",
                json!({ "username": name, "password": password, "type": "account" }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    pub(super) async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, String) {
        let mut req = self.http.request(method, self.url(path));
        if !token.is_empty() {
            req = req.bearer_auth(token);
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }

    pub(super) async fn json(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let (status, text) = self.send(method, path, token, body).await;
        let value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text:?}"));
        (status, value)
    }

    pub(super) async fn register_peer(&self, id: &str, uuid: &[u8]) {
        let mut pm = self.yd.pm.clone();
        let peer = pm.get_or(id).await;
        let res = pm
            .update_pk(
                id.to_owned(),
                peer,
                "203.0.113.9:21116".parse().unwrap(),
                Bytes::copy_from_slice(uuid),
                Bytes::from_static(b"public-key"),
                "203.0.113.9".to_owned(),
            )
            .await;
        assert_eq!(res, RkResult::OK);
    }
}

pub(super) fn b64(bytes: &[u8]) -> String {
    base64::encode(bytes)
}

use reqwest::Method;

#[tokio::test(flavor = "multi_thread")]
async fn login_current_user_logout() {
    let h = harness(None).await;

    let (status, options) = h.json(Method::GET, "/api/login-options", "", None).await;
    assert_eq!(status, 200);
    assert_eq!(options, json!([]));

    let (status, body) = h
        .login_from(
            "198.51.100.1",
            json!({
                "username": "Admin",
                "password": ADMIN_PASSWORD,
                "id": "123456789",
                "uuid": "bm90LXJlZ2lzdGVyZWQ=",
                "autoLogin": true,
                "type": "account",
                "deviceInfo": { "os": "macos", "type": "client", "name": "mac" },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["type"], "access_token");
    let token = body["access_token"].as_str().unwrap().to_owned();
    assert!(token.len() >= 43);
    // What the desktop client insists on: a numeric status and an `info` object.
    assert_eq!(body["user"]["name"], "admin");
    assert_eq!(body["user"]["status"], 1);
    assert_eq!(body["user"]["is_admin"], true);
    assert!(body["user"]["info"].is_object());
    assert!(body["user"].get("password_hash").is_none());

    let (status, me) = h
        .json(
            Method::POST,
            "/api/currentUser",
            &token,
            Some(json!({ "id": "123456789", "uuid": "x" })),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(me["name"], "admin");
    assert!(me["info"].is_object());

    let (status, _) = h
        .json(Method::POST, "/api/currentUser", "not-a-token", Some(json!({})))
        .await;
    assert_eq!(status, 401);
    let (status, _) = h
        .json(Method::POST, "/api/currentUser", "", Some(json!({})))
        .await;
    assert_eq!(status, 401);

    let (status, text) = h.send(Method::POST, "/api/logout", &token, Some(json!({}))).await;
    assert_eq!((status, text.as_str()), (200, ""));
    let (status, _) = h
        .json(Method::POST, "/api/currentUser", &token, Some(json!({})))
        .await;
    assert_eq!(status, 401);
    // Signing out twice is not an error.
    let (status, _) = h.send(Method::POST, "/api/logout", &token, Some(json!({}))).await;
    assert_eq!(status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passwords_are_refused_then_slowed_down() {
    let h = harness(None).await;
    for _ in 0..5 {
        let (status, body) = h
            .login_from(
                "198.51.100.7",
                json!({ "username": "admin", "password": "nope-nope" }),
            )
            .await;
        // Refusals are a 200 with an error, which is what the client shows to the user.
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["error"], "Wrong credentials");
        assert!(body.get("access_token").is_none());
    }
    // Now even the right password is refused from that address...
    let (_, body) = h
        .login_from(
            "198.51.100.7",
            json!({ "username": "admin", "password": ADMIN_PASSWORD }),
        )
        .await;
    assert!(body["error"].as_str().unwrap().contains("Too many"));
    // ...but the owner signing in from elsewhere is not locked out.
    let (_, body) = h
        .login_from(
            "198.51.100.8",
            json!({ "username": "admin", "password": ADMIN_PASSWORD }),
        )
        .await;
    assert!(body["access_token"].is_string(), "{body}");

    // Unknown users get the same answer as a wrong password.
    let (_, body) = h
        .login_from(
            "198.51.100.9",
            json!({ "username": "nobody", "password": "whatever-1" }),
        )
        .await;
    assert_eq!(body["error"], "Wrong credentials");
    let (_, body) = h
        .login_from("198.51.100.9", json!({ "username": "admin", "type": "email_code" }))
        .await;
    assert!(body["error"].is_string());
    let resp = h
        .http
        .post(h.url("/api/login"))
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_reports_and_ownership() {
    let h = harness(None).await;
    let uuid = b"machine-uid-1";
    h.register_peer("111222333", uuid).await;
    h.register_peer("444555666", b"machine-uid-2").await;

    let sysinfo = |id: &str, uuid: &[u8]| {
        json!({
            "id": id, "uuid": b64(uuid), "hostname": "gene-mac", "username": "gene",
            "os": "macos / 15.6", "cpu": "Apple M3", "memory": "32GB", "version": "1.4.6",
        })
    };
    // A device may only report under the uuid it registered with hbbs.
    let (status, text) = h
        .send(Method::POST, "/api/sysinfo", "", Some(sysinfo("111222333", b"someone-else")))
        .await;
    assert_eq!((status, text.as_str()), (200, "ID_NOT_FOUND"));
    let (_, text) = h
        .send(Method::POST, "/api/sysinfo", "", Some(sysinfo("999999999", uuid)))
        .await;
    assert_eq!(text, "ID_NOT_FOUND");
    let (_, text) = h
        .send(Method::POST, "/api/sysinfo", "", Some(sysinfo("111222333", uuid)))
        .await;
    assert_eq!(text, "SYSINFO_UPDATED");
    let (_, text) = h.send(Method::POST, "/api/sysinfo_ver", "", None).await;
    assert!(!text.is_empty());

    let beat = |id: &str, uuid: &[u8]| {
        json!({ "id": id, "uuid": b64(uuid), "ver": 1004006, "conns": [3], "modified_at": 0 })
    };
    let (status, body) = h
        .json(Method::POST, "/api/heartbeat", "", Some(beat("111222333", uuid)))
        .await;
    assert_eq!((status, body), (200, json!({})));
    // Known to hbbs but never reported in: the client is asked to upload its details.
    let (_, body) = h
        .json(
            Method::POST,
            "/api/heartbeat",
            "",
            Some(beat("444555666", b"machine-uid-2")),
        )
        .await;
    assert_eq!(body, json!({ "sysinfo": true }));
    let (_, body) = h
        .json(Method::POST, "/api/heartbeat", "", Some(beat("111222333", b"wrong")))
        .await;
    assert_eq!(body, json!({}));

    // Signing in on a device makes that user its owner.
    let (_, body) = h
        .login_from(
            "198.51.100.1",
            json!({
                "username": "admin", "password": ADMIN_PASSWORD,
                "id": "111222333", "uuid": b64(uuid),
            }),
        )
        .await;
    let token = body["access_token"].as_str().unwrap().to_owned();

    let (status, list) = h.json(Method::GET, "/api/devices?pageSize=30&current=1", &token, None).await;
    assert_eq!(status, 200);
    assert_eq!(list["total"], 2);
    let devices = list["data"].as_array().unwrap();
    let mine = devices.iter().find(|d| d["id"] == "111222333").unwrap();
    assert_eq!(mine["user_name"], "admin");
    assert_eq!(mine["device_name"], "gene-mac");
    assert_eq!(mine["os"], "macos / 15.6");
    assert_eq!(mine["is_online"], true);
    assert_eq!(mine["guid"].as_str().unwrap().len(), 32);
    // The format the admin scripts parse.
    let last_online = mine["last_online"].as_str().unwrap();
    assert_eq!(last_online.len(), 19, "{last_online}");
    assert_eq!(&last_online[10..11], "T");
    let other = devices.iter().find(|d| d["id"] == "444555666").unwrap();
    assert_eq!(other["user_name"], "");

    // Filters as the admin scripts send them.
    let (_, list) = h.json(Method::GET, "/api/devices?id=%25222%25", &token, None).await;
    assert_eq!(list["total"], 1);
    let (_, list) = h.json(Method::GET, "/api/devices?user_name=-", &token, None).await;
    assert_eq!(list["data"][0]["id"], "444555666");

    let guid = other["guid"].as_str().unwrap();
    let (status, text) = h
        .send(
            Method::POST,
            &format!("/api/devices/{guid}/assign"),
            &token,
            Some(json!({ "type": "note", "value": "living room" })),
        )
        .await;
    assert_eq!((status, text.as_str()), (200, ""));
    let (_, body) = h
        .json(
            Method::POST,
            &format!("/api/devices/{guid}/assign"),
            &token,
            Some(json!({ "type": "user_name", "value": "ghost" })),
        )
        .await;
    assert_eq!(body["error"], "User not found");
    h.send(
        Method::POST,
        &format!("/api/devices/{guid}/assign"),
        &token,
        Some(json!({ "type": "user_name", "value": "admin" })),
    )
    .await;
    let (_, list) = h.json(Method::GET, "/api/devices?id=444555666", &token, None).await;
    assert_eq!(list["data"][0]["note"], "living room");
    assert_eq!(list["data"][0]["user_name"], "admin");

    let (status, _) = h
        .send(Method::DELETE, &format!("/api/devices/{guid}"), &token, None)
        .await;
    assert_eq!(status, 200);
    let (_, list) = h.json(Method::GET, "/api/devices", &token, None).await;
    assert_eq!(list["total"], 1);
    assert!(h.yd.pm.get("444555666").await.is_none());

    let (status, _) = h.json(Method::GET, "/api/devices", "", None).await;
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn user_management() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;

    let (status, bob) = h
        .json(
            Method::POST,
            "/api/users",
            &admin,
            Some(json!({ "name": "bob", "password": "bob-password", "email": "bob@example.com" })),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(bob["name"], "bob");
    assert_eq!(bob["is_admin"], false);
    let bob_guid = bob["guid"].as_str().unwrap().to_owned();

    for (body, needle) in [
        (json!({ "name": "BOB", "password": "another-pass" }), "taken"),
        (json!({ "name": "has space", "password": "another-pass" }), "user name"),
        (json!({ "name": "carol", "password": "short" }), "at least 8"),
    ] {
        let (_, res) = h.json(Method::POST, "/api/users", &admin, Some(body)).await;
        assert!(res["error"].as_str().unwrap().contains(needle), "{res}");
    }

    let bob_token = h.login("bob", "bob-password").await;
    // Not an administrator: no user management; what the client's group tab asks for is
    // the users of their own group.
    let (_, res) = h.json(Method::GET, "/api/users", &bob_token, None).await;
    assert_eq!(res["error"], "Admin required!");
    let (_, res) = h
        .json(Method::GET, "/api/users?accessible=&status=1", &bob_token, None)
        .await;
    assert_eq!(res["total"], 2);
    assert_eq!(res["data"][1]["name"], "bob");
    let (_, res) = h
        .json(
            Method::POST,
            "/api/users",
            &bob_token,
            Some(json!({ "name": "eve", "password": "eve-password" })),
        )
        .await;
    assert_eq!(res["error"], "Admin required!");
    let (_, res) = h
        .json(Method::DELETE, &format!("/api/users/{bob_guid}"), &bob_token, None)
        .await;
    assert_eq!(res["error"], "Admin required!");

    let (_, list) = h.json(Method::GET, "/api/users?name=%25o%25", &admin, None).await;
    assert_eq!(list["total"], 1);
    let (_, list) = h.json(Method::GET, "/api/users", &admin, None).await;
    assert_eq!(list["total"], 2);
    let admin_guid = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "admin")
        .unwrap()["guid"]
        .as_str()
        .unwrap()
        .to_owned();

    // The server must never be left without an administrator.
    for (method, path) in [
        (Method::POST, format!("/api/users/{admin_guid}/disable")),
        (Method::DELETE, format!("/api/users/{admin_guid}")),
    ] {
        let (_, res) = h.json(method, &path, &admin, None).await;
        assert!(res["error"].is_string(), "{res}");
    }
    let (_, res) = h
        .json(
            Method::PUT,
            &format!("/api/users/{admin_guid}"),
            &admin,
            Some(json!({ "is_admin": false })),
        )
        .await;
    assert_eq!(res["error"], "This is the only administrator");

    // Changing your own password needs the current one and signs other logins out.
    let bob_second = h.login("bob", "bob-password").await;
    let (_, res) = h
        .json(
            Method::PUT,
            "/api/user/password",
            &bob_token,
            Some(json!({ "old_password": "wrong-one", "new_password": "bob-password-2" })),
        )
        .await;
    assert_eq!(res["error"], "The current password is wrong");
    let (status, text) = h
        .send(
            Method::PUT,
            "/api/user/password",
            &bob_token,
            Some(json!({ "old_password": "bob-password", "new_password": "bob-password-2" })),
        )
        .await;
    assert_eq!((status, text.as_str()), (200, ""));
    let (status, _) = h.json(Method::POST, "/api/currentUser", &bob_token, None).await;
    assert_eq!(status, 200);
    let (status, _) = h.json(Method::POST, "/api/currentUser", &bob_second, None).await;
    assert_eq!(status, 401);

    // Disabling signs the user out and keeps them out.
    let (status, _) = h
        .send(Method::POST, &format!("/api/users/{bob_guid}/disable"), &admin, None)
        .await;
    assert_eq!(status, 200);
    let (status, _) = h.json(Method::POST, "/api/currentUser", &bob_token, None).await;
    assert_eq!(status, 401);
    let (_, body) = h
        .login_from(
            "198.51.100.1",
            json!({ "username": "bob", "password": "bob-password-2" }),
        )
        .await;
    assert_eq!(body["error"], "This account is disabled");
    h.send(Method::POST, &format!("/api/users/{bob_guid}/enable"), &admin, None)
        .await;
    h.login("bob", "bob-password-2").await;

    // An administrator resetting a password.
    let (_, res) = h
        .json(
            Method::PUT,
            &format!("/api/users/{bob_guid}"),
            &admin,
            Some(json!({ "password": "reset-by-admin", "note": "friend", "is_admin": true })),
        )
        .await;
    assert_eq!(res["note"], "friend");
    assert_eq!(res["is_admin"], true);
    h.login("bob", "reset-by-admin").await;

    let (status, _) = h
        .send(Method::DELETE, &format!("/api/users/{bob_guid}"), &admin, None)
        .await;
    assert_eq!(status, 200);
    let (_, body) = h
        .login_from(
            "198.51.100.1",
            json!({ "username": "bob", "password": "reset-by-admin" }),
        )
        .await;
    assert_eq!(body["error"], "Wrong credentials");
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_a_device_id() {
    let h = harness(None).await;
    let uuid = b"machine-uid-1";
    h.register_peer("111222333", uuid).await;
    h.register_peer("taken-name", b"machine-uid-2").await;
    let token = h.login("admin", ADMIN_PASSWORD).await;
    h.send(
        Method::POST,
        "/api/sysinfo",
        "",
        Some(json!({ "id": "111222333", "uuid": b64(uuid), "hostname": "gene-mac" })),
    )
    .await;

    let change = |old: &'static str, new: &'static str, uuid: &'static [u8], ip: &'static str| {
        let yd = h.yd.clone();
        async move { change_id::change_id(&yd, old, new, uuid, ip).await }
    };
    // Too short, starting with a digit, or with characters outside letters, digits, _ and -.
    for bad in ["abc", "1abcdef", "has space", "way-too-long-for-an-id"] {
        assert_eq!(
            change("111222333", bad, uuid, "198.51.100.1").await,
            RkResult::INVALID_ID_FORMAT
        );
    }
    assert_eq!(
        change("111222333", "gene-mac", b"not-my-uuid", "198.51.100.2").await,
        RkResult::UUID_MISMATCH
    );
    assert_eq!(
        change("no-such-id", "gene-mac", uuid, "198.51.100.3").await,
        RkResult::UUID_MISMATCH
    );
    // Ids differing only in letter case count as the same.
    assert_eq!(
        change("111222333", "Taken-Name", uuid, "198.51.100.4").await,
        RkResult::ID_EXISTS
    );
    assert!(h.yd.pm.get("111222333").await.is_some());

    assert_eq!(
        change("111222333", "gene-mac", uuid, "198.51.100.5").await,
        RkResult::OK
    );
    assert!(h.yd.pm.get("111222333").await.is_none());
    let peer = h.yd.pm.get("gene-mac").await.unwrap();
    assert_eq!(&peer.read().await.uuid[..], uuid);
    // What the device had reported moves with it.
    let (_, list) = h.json(Method::GET, "/api/devices", &token, None).await;
    let ids: Vec<&str> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["gene-mac", "taken-name"]);
    assert_eq!(list["data"][0]["device_name"], "gene-mac");
    // The device keeps reporting under its new id.
    let (_, text) = h
        .send(
            Method::POST,
            "/api/sysinfo",
            "",
            Some(json!({ "id": "gene-mac", "uuid": b64(uuid), "hostname": "gene-mac" })),
        )
        .await;
    assert_eq!(text, "SYSINFO_UPDATED");

    // Repeated attempts on one id are cut off.
    let mut results = Vec::new();
    for _ in 0..6 {
        results.push(change("taken-name", "other-name", b"guess", "198.51.100.6").await);
    }
    assert_eq!(results[0], RkResult::UUID_MISMATCH);
    assert_eq!(results[5], RkResult::TOO_FREQUENT);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_api_paths_are_404_json() {
    let h = harness(None).await;
    // The client takes a 404 for "this server has no such feature" and carries on without
    // it, so an API path nobody serves must not fall through to the console.
    let (status, body) = h.json(Method::POST, "/api/record", "", None).await;
    assert_eq!(status, 404);
    assert!(body["error"].is_string());
    // No console files installed in this test.
    let (status, text) = h.send(Method::GET, "/", "", None).await;
    assert_eq!(status, 404);
    assert!(text.contains("WEB_DIR"));
    let (status, _) = h.send(Method::GET, "/assets/missing.js", "", None).await;
    assert_eq!(status, 404);

    std::fs::create_dir_all(h.yd.cfg.web_dir.join("assets")).unwrap();
    std::fs::write(h.yd.cfg.web_dir.join("index.html"), "<html>console</html>").unwrap();
    std::fs::write(h.yd.cfg.web_dir.join("assets/app.js"), "console.log(1)").unwrap();
    let resp = h.http.get(h.url("/devices")).send().await.unwrap();
    assert_eq!(resp.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(resp.text().await.unwrap(), "<html>console</html>");
    let resp = h.http.get(h.url("/assets/app.js")).send().await.unwrap();
    assert_eq!(resp.headers()["content-type"], "text/javascript; charset=utf-8");
    assert!(resp.headers()["cache-control"].to_str().unwrap().contains("immutable"));
    let (status, _) = h.send(Method::GET, "/..%2f..%2fdb.sqlite3", "", None).await;
    assert_ne!(status, 200);
}

// ------------------------------------------------------------------ single sign-on

/// Throwaway P-384 key used only to sign ID tokens in these tests.
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAd3lWzrHfYljnPBy4T
VPYE07W/SRAh4z9NJ9+ONpnegELSZ3ZO8yAzHCDJ3DYrKqOhZANiAARHazglwozL
kMUIaF/iyO9joAOHqZWC5BWrGncbNTUNKapXvmsWP5oQK1KFApdxf+YVVh+JZusd
4sYwEz+KMz1uJT8KjauPhtNwrypm/Ysu3mHMzSL8VTq/2vebK0eDTKI=
-----END PRIVATE KEY-----
";
const TEST_KEY_X: &str = "R2s4JcKMy5DFCGhf4sjvY6ADh6mVguQVqxp3GzU1DSmqV75rFj-aECtShQKXcX_m";
const TEST_KEY_Y: &str = "FVYfiWbrHeLGMBM_ijM9biU_Co2rj4bTcK8qZv2LLt5hzM0i_FU6v9r3mytHg0yi";
const CLIENT_ID: &str = "yu-desk-app";
const CLIENT_SECRET: &str = "app-secret";

fn test_jwks() -> Value {
    json!({ "keys": [{
        "kty": "EC", "crv": "P-384", "kid": "test-key", "use": "sig", "alg": "ES384",
        "x": TEST_KEY_X, "y": TEST_KEY_Y,
    }] })
}

fn sign_id_token(claims: &Value) -> String {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES384);
    header.kid = Some("test-key".to_owned());
    let key = jsonwebtoken::EncodingKey::from_ec_pem(TEST_KEY_PEM.as_bytes()).unwrap();
    jsonwebtoken::encode(&header, claims, &key).unwrap()
}

/// What the pretend provider should say about whoever is signing in.
#[derive(Default)]
struct MockIdp {
    issuer: String,
    nonce: String,
    challenge: String,
    claims: Value,
}

type Idp = Arc<Mutex<MockIdp>>;

async fn idp_discovery(Extension(idp): Extension<Idp>) -> Json<Value> {
    let issuer = idp.lock().unwrap().issuer.clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/auth"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/me"),
        "jwks_uri": format!("{issuer}/jwks"),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }))
}

async fn idp_token(
    Extension(idp): Extension<Idp>,
    TypedHeader(basic): TypedHeader<Authorization<Basic>>,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let idp = idp.lock().unwrap();
    let refuse = |why: &str| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant", "error_description": why })),
        )
    };
    if basic.username() != CLIENT_ID || basic.password() != CLIENT_SECRET {
        return refuse("bad client");
    }
    let field = |key: &str| form.get(key).map(|x| x.as_str()).unwrap_or_default();
    if field("grant_type") != "authorization_code" || field("code") != "good-code" {
        return refuse("bad code");
    }
    if !field("redirect_uri").ends_with("/api/oidc/callback") {
        return refuse("bad redirect");
    }
    // The proof that whoever redeems the code is whoever started the sign-in.
    if auth::sha256_b64url(field("code_verifier")) != idp.challenge {
        return refuse("bad verifier");
    }
    let mut claims = idp.claims.clone();
    claims["iss"] = json!(idp.issuer);
    claims["aud"] = json!(CLIENT_ID);
    claims["nonce"] = json!(idp.nonce);
    claims["exp"] = json!(crate::common::now() + 600);
    (
        StatusCode::OK,
        Json(json!({
            "access_token": "idp-access-token",
            "token_type": "Bearer",
            "id_token": sign_id_token(&claims),
        })),
    )
}

async fn idp_userinfo(Extension(idp): Extension<Idp>) -> Json<Value> {
    let idp = idp.lock().unwrap();
    Json(json!({ "sub": idp.claims["sub"], "roles": idp.claims["extra_roles"] }))
}

fn spawn_idp() -> (Idp, OidcConfig) {
    let idp: Idp = Default::default();
    let app = Router::new()
        .route("/oidc/.well-known/openid-configuration", get(idp_discovery))
        .route("/oidc/jwks", get(|| async { Json(test_jwks()) }))
        .route("/oidc/token", post(idp_token))
        .route("/oidc/me", get(idp_userinfo))
        .layer(Extension(idp.clone()));
    let issuer = format!("{}/oidc", spawn_app(app));
    idp.lock().unwrap().issuer = issuer.clone();
    let cfg = OidcConfig {
        name: "Logto".to_owned(),
        issuer,
        client_id: CLIENT_ID.to_owned(),
        client_secret: CLIENT_SECRET.to_owned(),
        scopes: "openid profile email".to_owned(),
        auto_register: true,
        admin_role: String::new(),
    };
    (idp, cfg)
}

struct SignIn {
    code: String,
    state: String,
    /// The cookie handed to a browser that starts a sign-in.
    cookie: Option<String>,
}

fn confirm_token(html: &str) -> Option<String> {
    let marker = "name=\"token\" value=\"";
    let start = html.find(marker)? + marker.len();
    let end = html[start..].find('"')?;
    Some(html[start..start + end].to_owned())
}

impl Harness {
    /// The client asking where to send the browser; records what the provider would have
    /// been shown.
    async fn start_sign_in(&self, idp: &Idp, id: &str, uuid: &str) -> SignIn {
        self.start_sign_in_from(idp, id, uuid, "client").await
    }

    async fn start_sign_in_from(&self, idp: &Idp, id: &str, uuid: &str, kind: &str) -> SignIn {
        let resp = self
            .http
            .post(self.url("/api/oidc/auth"))
            .json(&json!({
                "op": "Logto", "id": id, "uuid": uuid,
                "deviceInfo": { "os": "macos", "type": kind, "name": "gene's <mac>" },
                "apiDomain": self.base,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let cookie = resp
            .headers()
            .get("set-cookie")
            .map(|x| x.to_str().unwrap().split(';').next().unwrap().to_owned());
        let body: Value = resp.json().await.unwrap();
        assert!(body["url"].is_string(), "{body}");
        let url = reqwest::Url::parse(body["url"].as_str().unwrap()).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert!(url.as_str().starts_with(&format!("{}/auth?", idp.lock().unwrap().issuer)));
        assert_eq!(q["client_id"], CLIENT_ID);
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["scope"], "openid profile email");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], format!("{}/api/oidc/callback", self.base));
        let mut idp = idp.lock().unwrap();
        idp.nonce = q["nonce"].clone();
        idp.challenge = q["code_challenge"].clone();
        SignIn {
            code: body["code"].as_str().unwrap().to_owned(),
            state: q["state"].clone(),
            cookie,
        }
    }

    /// The provider sending the browser back, optionally a browser holding `cookie`.
    async fn callback_raw(&self, state: &str, cookie: Option<&str>) -> (u16, String, String) {
        let mut req = self.http.get(self.url(&format!(
            "/api/oidc/callback?code=good-code&state={state}"
        )));
        if let Some(cookie) = cookie {
            req = req.header("cookie", cookie);
        }
        let resp = req.send().await.unwrap();
        let location = resp
            .headers()
            .get("location")
            .map(|x| x.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (resp.status().as_u16(), resp.text().await.unwrap(), location)
    }

    /// The person at the browser answering the confirmation page.
    async fn confirm(&self, token: &str, action: &str) -> (u16, String) {
        let resp = self
            .http
            .post(self.url("/api/oidc/confirm"))
            .form(&[("token", token), ("action", action)])
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }

    /// The browser coming back and, when asked, allowing the device.
    async fn callback(&self, state: &str) -> (u16, String) {
        let (status, html, _) = self.callback_raw(state, None).await;
        match confirm_token(&html) {
            Some(token) => self.confirm(&token, "allow").await,
            None => (status, html),
        }
    }

    async fn poll(&self, code: &str, id: &str, uuid: &str) -> Value {
        let (status, body) = self
            .json(
                Method::GET,
                &format!(
                    "/api/oidc/auth-query?code={code}&id={id}&uuid={}",
                    uuid.replace('+', "%2B").replace('=', "%3D")
                ),
                "",
                None,
            )
            .await;
        assert_eq!(status, 200);
        body
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on() {
    let (idp, cfg) = spawn_idp();
    let h = harness(Some(cfg)).await;
    let uuid = b64(b"machine-uid-1");
    h.register_peer("111222333", b"machine-uid-1").await;
    idp.lock().unwrap().claims = json!({
        "sub": "logto-user-1", "username": "alice", "name": "Alice A.",
        "email": "alice@example.com", "email_verified": true,
        "picture": "https://example.com/a.png",
    });

    let (_, options) = h.json(Method::GET, "/api/login-options", "", None).await;
    assert_eq!(
        options,
        json!(["common-oidc/[{\"name\":\"Logto\"}]", "oidc/Logto"])
    );

    let s = h.start_sign_in(&idp, "111222333", &uuid).await;
    // Until the browser part is done the client must be told to keep waiting, in exactly
    // the words it looks for.
    let waiting = h.poll(&s.code, "111222333", &uuid).await;
    assert_eq!(waiting["error"], "No authed oidc is found");
    // Another device cannot collect somebody else's login.
    let other = h.poll(&s.code, "999999999", &uuid).await;
    assert_ne!(other["error"], "No authed oidc is found");
    assert!(other["error"].is_string());

    // The browser that comes back did not start this sign-in as far as we can tell, so it is
    // shown which device is asking and nothing happens until it agrees.
    let (status, html, _) = h.callback_raw(&s.state, None).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Confirm sign-in"));
    assert!(html.contains("Alice A."));
    // Text supplied by the device is shown, never interpreted.
    assert!(html.contains("gene&#39;s &lt;mac&gt;"));
    assert!(!html.contains("<mac>"));
    let waiting = h.poll(&s.code, "111222333", &uuid).await;
    assert_eq!(waiting["error"], "No authed oidc is found");
    let token = confirm_token(&html).unwrap();
    let (status, html) = h.confirm(&token, "allow").await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("Signed in"));
    // Neither the confirmation nor the address the provider redirected to works twice.
    assert_eq!(h.confirm(&token, "allow").await.0, 400);
    let (status, _) = h.callback(&s.state).await;
    assert_eq!(status, 400);

    let done = h.poll(&s.code, "111222333", &uuid).await;
    assert_eq!(done["type"], "access_token");
    assert_eq!(done["user"]["name"], "alice");
    assert_eq!(done["user"]["display_name"], "Alice A.");
    assert_eq!(done["user"]["email"], "alice@example.com");
    assert_eq!(done["user"]["status"], 1);
    assert_eq!(done["user"]["is_admin"], false);
    assert!(done["user"]["info"].is_object());
    let token = done["access_token"].as_str().unwrap().to_owned();
    // Collected once, then gone.
    let again = h.poll(&s.code, "111222333", &uuid).await;
    assert!(again["error"].is_string());
    assert_ne!(again["error"], "No authed oidc is found");

    let (status, me) = h.json(Method::POST, "/api/currentUser", &token, None).await;
    assert_eq!(status, 200);
    assert_eq!(me["name"], "alice");
    // The device it signed in on now belongs to alice.
    let (_, list) = h.json(Method::GET, "/api/devices", &token, None).await;
    assert_eq!(list["total"], 1);
    assert_eq!(list["data"][0]["user_name"], "alice");

    // Signing in again finds the same account, and follows profile changes.
    idp.lock().unwrap().claims["name"] = json!("Alice B.");
    let s = h.start_sign_in(&idp, "111222333", &uuid).await;
    assert_eq!(h.callback(&s.state).await.0, 200);
    let done = h.poll(&s.code, "111222333", &uuid).await;
    assert_eq!(done["user"]["guid"], me["guid"]);
    assert_eq!(done["user"]["display_name"], "Alice B.");
    assert_eq!(h.yd.db.user_count().await.unwrap(), 2);

    // A second person whose preferred name is taken still gets an account.
    idp.lock().unwrap().claims = json!({ "sub": "logto-user-2", "username": "alice" });
    let s = h.start_sign_in(&idp, "", "").await;
    assert_eq!(h.callback(&s.state).await.0, 200);
    let done = h.poll(&s.code, "", "").await;
    assert_eq!(done["user"]["name"], "alice-2");

    // A token minted for a different sign-in attempt is refused.
    let s = h.start_sign_in(&idp, "", "").await;
    idp.lock().unwrap().nonce = "somebody-elses-nonce".to_owned();
    let (status, html) = h.callback(&s.state).await;
    assert_eq!(status, 400);
    assert!(html.contains("Sign-in failed"));
    let failed = h.poll(&s.code, "", "").await;
    assert!(failed["error"].as_str().unwrap().contains("identity"));

    // So is a code redeemed by somebody who did not start the sign-in.
    let s = h.start_sign_in(&idp, "", "").await;
    idp.lock().unwrap().challenge = "not-the-challenge".to_owned();
    assert_eq!(h.callback(&s.state).await.0, 400);

    // The provider reporting a refusal, and made-up states.
    let s = h.start_sign_in(&idp, "", "").await;
    let (status, _) = h
        .send(
            Method::GET,
            &format!("/api/oidc/callback?error=access_denied&state={}", s.state),
            "",
            None,
        )
        .await;
    assert_eq!(status, 400);
    assert!(h.poll(&s.code, "", "").await["error"].is_string());
    assert_eq!(h.callback("made-up-state").await.0, 400);
    assert_eq!(h.callback("").await.0, 400);

    let (_, body) = h
        .json(Method::POST, "/api/oidc/auth", "", Some(json!({ "op": "github" })))
        .await;
    assert_eq!(body["error"], "Unknown sign-on provider");
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on_needs_consent_from_a_foreign_browser() {
    let (idp, cfg) = spawn_idp();
    let h = harness(Some(cfg)).await;
    idp.lock().unwrap().claims = json!({ "sub": "logto-user-1", "username": "alice" });

    // Somebody is sent a sign-in link they did not ask for and says no.
    let s = h.start_sign_in(&idp, "", "").await;
    assert!(s.cookie.is_none());
    let (status, html, _) = h.callback_raw(&s.state, None).await;
    assert_eq!(status, 200);
    let token = confirm_token(&html).unwrap();
    let (status, html) = h.confirm(&token, "deny").await;
    assert_eq!(status, 400);
    assert!(html.contains("Denied"));
    let denied = h.poll(&s.code, "", "").await;
    assert_eq!(denied["error"], "The sign-in was denied");
    assert!(denied.get("access_token").is_none());
    // Saying yes afterwards changes nothing.
    assert_eq!(h.confirm(&token, "allow").await.0, 400);
    assert!(h.yd.db.user_by_name("alice").await.unwrap().is_none());
    assert_eq!(h.confirm("made-up-token", "allow").await.0, 400);
    assert_eq!(h.confirm("", "allow").await.0, 400);

    // The web console continues in the browser that started the sign-in: no question asked.
    let s = h.start_sign_in_from(&idp, "", "", "browser").await;
    let cookie = s.cookie.clone().unwrap();
    assert!(cookie.starts_with("yd_oidc="));
    let (status, _, location) = h.callback_raw(&s.state, Some(&cookie)).await;
    assert_eq!((status, location.as_str()), (302, "/"));
    let done = h.poll(&s.code, "", "").await;
    assert_eq!(done["user"]["name"], "alice");

    // A console sign-in link opened in a different browser is treated like any other.
    let s = h.start_sign_in_from(&idp, "", "", "browser").await;
    let (status, html, _) = h.callback_raw(&s.state, None).await;
    assert_eq!(status, 200);
    assert!(confirm_token(&html).is_some());
    assert_eq!(h.poll(&s.code, "", "").await["error"], "No authed oidc is found");
    let s = h.start_sign_in_from(&idp, "", "", "browser").await;
    let (_, html, _) = h
        .callback_raw(&s.state, Some("yd_oidc=somebody-elses-cookie"))
        .await;
    assert!(confirm_token(&html).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on_without_self_registration() {
    let (idp, mut cfg) = spawn_idp();
    cfg.auto_register = false;
    cfg.admin_role = "desk-admin".to_owned();
    let h = harness(Some(cfg)).await;
    h.yd.db
        .create_user(NewUser {
            name: "bob",
            email: "bob@example.com",
            ..Default::default()
        })
        .await
        .unwrap();

    // A stranger is turned away.
    idp.lock().unwrap().claims = json!({
        "sub": "stranger", "username": "mallory",
        "email": "mallory@example.com", "email_verified": true,
    });
    let s = h.start_sign_in(&idp, "", "").await;
    let (status, html) = h.callback(&s.state).await;
    assert_eq!(status, 400);
    assert!(html.contains("No account"));
    assert!(h.yd.db.user_by_name("mallory").await.unwrap().is_none());

    // An address the provider has not verified does not open somebody else's account.
    idp.lock().unwrap().claims = json!({
        "sub": "impostor", "email": "bob@example.com", "email_verified": false,
    });
    let s = h.start_sign_in(&idp, "", "").await;
    assert_eq!(h.callback(&s.state).await.0, 400);

    // A verified address matches the account made beforehand; the role makes bob an admin.
    idp.lock().unwrap().claims = json!({
        "sub": "bob-at-logto", "email": "Bob@Example.com", "email_verified": true,
        "extra_roles": ["desk-admin"],
    });
    let s = h.start_sign_in(&idp, "", "").await;
    assert_eq!(h.callback(&s.state).await.0, 200);
    let done = h.poll(&s.code, "", "").await;
    assert_eq!(done["user"]["name"], "bob");
    assert_eq!(done["user"]["is_admin"], true);

    // Losing the role at the provider takes the rights away at the next sign-in.
    idp.lock().unwrap().claims["extra_roles"] = json!([]);
    let s = h.start_sign_in(&idp, "", "").await;
    assert_eq!(h.callback(&s.state).await.0, 200);
    let done = h.poll(&s.code, "", "").await;
    assert_eq!(done["user"]["is_admin"], false);
}

#[test]
fn id_token_checks() {
    let now = crate::common::now();
    let claims = |iss: &str, aud: &str, exp: u64| {
        json!({ "sub": "u1", "iss": iss, "aud": aud, "exp": exp })
    };
    let jwks = test_jwks();
    let good = sign_id_token(&claims("https://id.example/oidc", CLIENT_ID, now + 600));
    let verified =
        oidc::verify_id_token(&good, &jwks, "https://id.example/oidc", CLIENT_ID).unwrap();
    assert_eq!(verified["sub"], "u1");

    assert!(oidc::verify_id_token(&good, &jwks, "https://evil.example/oidc", CLIENT_ID).is_err());
    assert!(oidc::verify_id_token(&good, &jwks, "https://id.example/oidc", "other-app").is_err());
    let expired = sign_id_token(&claims("https://id.example/oidc", CLIENT_ID, now - 3600));
    assert!(oidc::verify_id_token(&expired, &jwks, "https://id.example/oidc", CLIENT_ID).is_err());

    // Altering the payload breaks the signature.
    let mut parts: Vec<String> = good.split('.').map(|x| x.to_owned()).collect();
    parts[1] = base64::encode_config(
        claims("https://id.example/oidc", CLIENT_ID, now + 600)
            .to_string()
            .replace("u1", "u2"),
        base64::URL_SAFE_NO_PAD,
    );
    assert!(
        oidc::verify_id_token(&parts.join("."), &jwks, "https://id.example/oidc", CLIENT_ID)
            .is_err()
    );

    // A token signed with the client secret instead of the provider's key.
    let forged = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims("https://id.example/oidc", CLIENT_ID, now + 600),
        &jsonwebtoken::EncodingKey::from_secret(CLIENT_SECRET.as_bytes()),
    )
    .unwrap();
    assert!(oidc::verify_id_token(&forged, &jwks, "https://id.example/oidc", CLIENT_ID).is_err());

    // A key the provider does not publish.
    let other = json!({ "keys": [{ "kty": "EC", "kid": "another", "x": TEST_KEY_X, "y": TEST_KEY_Y }] });
    assert!(oidc::verify_id_token(&good, &other, "https://id.example/oidc", CLIENT_ID).is_err());
}

#[tokio::test]
async fn oidc_settings_from_console() {
    let (idp, cfg) = spawn_idp();
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let (_, options) = h.json(Method::GET, "/api/login-options", "", None).await;
    assert_eq!(options, json!([]));
    let (_, s) = h.json(Method::GET, "/api/settings/oidc", &admin, None).await;
    assert_eq!(s["source"], "none");
    assert_eq!(s["active"], false);

    // A provider that does not answer is not taken.
    let (_, s) = h
        .json(
            Method::PUT,
            "/api/settings/oidc",
            &admin,
            Some(json!({
                "enabled": true, "issuer": "http://127.0.0.1:1/oidc",
                "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
            })),
        )
        .await;
    assert!(s["error"].as_str().unwrap().contains("Cannot reach"), "{s}");

    // A Logto endpoint given without `/oidc` gains it; the secret is never shown back.
    let endpoint = cfg.issuer.trim_end_matches("/oidc").to_owned();
    let (_, s) = h
        .json(
            Method::PUT,
            "/api/settings/oidc",
            &admin,
            Some(json!({
                "enabled": true, "name": "Logto", "issuer": endpoint,
                "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "auto_register": true,
            })),
        )
        .await;
    assert_eq!(s["issuer"], cfg.issuer, "{s}");
    assert_eq!(s["source"], "saved");
    assert_eq!(s["has_secret"], true);
    assert_eq!(s["active"], true);
    assert!(!s.to_string().contains(CLIENT_SECRET));
    let (_, options) = h.json(Method::GET, "/api/login-options", "", None).await;
    assert_eq!(options, json!(["common-oidc/[{\"name\":\"Logto\"}]", "oidc/Logto"]));

    // Saving again without a secret keeps the stored one, and sign-in works at once.
    let (_, s) = h
        .json(
            Method::PUT,
            "/api/settings/oidc",
            &admin,
            Some(json!({
                "enabled": true, "name": "Logto", "issuer": cfg.issuer,
                "client_id": CLIENT_ID, "auto_register": true,
            })),
        )
        .await;
    assert_eq!(s["has_secret"], true, "{s}");
    idp.lock().unwrap().claims = json!({
        "sub": "logto-user-9", "username": "bob", "email": "bob@example.com", "email_verified": true,
    });
    let uuid = b64(b"machine-uid-9");
    h.register_peer("111222999", b"machine-uid-9").await;
    let sign_in = h.start_sign_in_from(&idp, "111222999", &uuid, "browser").await;
    let cookie = sign_in.cookie.clone().unwrap();
    assert_eq!(h.callback_raw(&sign_in.state, Some(&cookie)).await.0, 302);
    let done = h.poll(&sign_in.code, "111222999", &uuid).await;
    assert_eq!(done["user"]["name"], "bob", "{done}");

    // Only full administrators see or change it.
    let bob = h.yd.db.user_by_name("bob").await.unwrap().unwrap();
    assert!(!bob.is_admin);
    let (_, denied) = h.json(Method::GET, "/api/settings/oidc", "", None).await;
    assert!(denied.get("issuer").is_none());

    // Turned off, the button goes away; reset, it is back to the (empty) environment.
    let (_, s) = h
        .json(Method::PUT, "/api/settings/oidc", &admin, Some(json!({ "enabled": false, "issuer": cfg.issuer })))
        .await;
    assert_eq!(s["active"], false, "{s}");
    let (_, options) = h.json(Method::GET, "/api/login-options", "", None).await;
    assert_eq!(options, json!([]));
    let (_, s) = h.json(Method::DELETE, "/api/settings/oidc", &admin, None).await;
    assert_eq!(s["source"], "none", "{s}");
}

#[tokio::test]
async fn oidc_settings_saved_win_over_environment() {
    let (_idp, cfg) = spawn_idp();
    let h = harness(Some(cfg.clone())).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let (_, s) = h.json(Method::GET, "/api/settings/oidc", &admin, None).await;
    assert_eq!(s["source"], "env");
    assert_eq!(s["issuer"], cfg.issuer);
    assert_eq!(s["has_secret"], true);
    let (_, s) = h
        .json(Method::PUT, "/api/settings/oidc", &admin, Some(json!({ "enabled": false })))
        .await;
    assert_eq!(s["source"], "saved", "{s}");
    let loaded = oidc::load(&h.yd.db, Some(&cfg)).await.unwrap();
    assert!(loaded.is_none());
    let (_, s) = h.json(Method::DELETE, "/api/settings/oidc", &admin, None).await;
    assert_eq!(s["source"], "env");
    assert_eq!(s["active"], true);
}
