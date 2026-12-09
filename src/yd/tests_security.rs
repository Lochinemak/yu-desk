//! Two-factor sign-in, email, administrator roles, API tokens, deployment and switching
//! sides, with requests shaped the way the desktop client and the admin scripts send them.

use super::{
    access,
    deploy::{self, Registration},
    tests::{b64, harness, harness_at, Harness, ADMIN_PASSWORD},
    tfa,
};
use crate::common::now;
use hbb_common::{bytes::Bytes, tokio};
use reqwest::Method;
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;

impl Harness {
    async fn ok(&self, method: Method, path: &str, token: &str, body: Value) -> Value {
        let (status, text) = self.send(method, path, token, Some(body)).await;
        assert_eq!(status, 200, "{path}: {text}");
        if text.is_empty() {
            return Value::Null;
        }
        let v: Value = serde_json::from_str(&text).unwrap();
        assert!(v.get("error").is_none(), "{path}: {v}");
        v
    }

    async fn get_ok(&self, path: &str, token: &str) -> Value {
        let (status, v) = self.json(Method::GET, path, token, None).await;
        assert_eq!(status, 200, "{path}: {v}");
        assert!(v.get("error").is_none(), "{path}: {v}");
        v
    }

    async fn error(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> String {
        let (status, v) = self.json(method, path, token, body).await;
        assert_eq!(status, 200, "{path}: {v}");
        v["error"]
            .as_str()
            .unwrap_or_else(|| panic!("{path} was not refused: {v}"))
            .to_owned()
    }

    /// Signs in the way the desktop client or the console does; returns the raw answer.
    async fn sign_in(&self, name: &str, password: &str, console: bool) -> Value {
        let mut body = json!({ "username": name, "password": password, "type": "account" });
        if console {
            body["deviceInfo"] = json!({ "type": "browser", "os": "test" });
        } else {
            body["id"] = json!("123456789");
            body["uuid"] = json!(b64(b"no-such-device"));
            body["deviceInfo"] = json!({ "type": "client", "os": "linux" });
        }
        let (status, v) = self.json(Method::POST, "/api/login", "", Some(body)).await;
        assert_eq!(status, 200, "{v}");
        v
    }

    /// The second step, as the client's verification dialog sends it.
    async fn second(&self, name: &str, secret: &str, code: &str, app: bool) -> Value {
        let mut body = json!({
            "username": name, "secret": secret, "verificationCode": code,
            "type": "email_code", "id": "123456789", "uuid": b64(b"no-such-device"),
            "autoLogin": true, "deviceInfo": {},
        });
        if app {
            body["tfaCode"] = json!(code);
        }
        let (status, v) = self.json(Method::POST, "/api/login", "", Some(body)).await;
        assert_eq!(status, 200, "{v}");
        v
    }

    async fn guid_of(&self, admin: &str, name: &str) -> String {
        let list = self.get_ok(&format!("/api/users?name={name}"), admin).await;
        list["data"][0]["guid"].as_str().unwrap().to_owned()
    }

    async fn register_with_pk(&self, id: &str, uuid: &[u8], pk: &[u8]) {
        let mut pm = self.yd.pm.clone();
        let peer = pm.get_or(id).await;
        pm.update_pk(
            id.to_owned(),
            peer,
            "203.0.113.9:21116".parse().unwrap(),
            Bytes::copy_from_slice(uuid),
            Bytes::copy_from_slice(pk),
            "203.0.113.9".to_owned(),
        )
        .await;
    }

    async fn set_smtp(&self, admin: &str) {
        self.ok(
            Method::PUT,
            "/api/settings/smtp",
            admin,
            json!({ "host": "smtp.example.com", "security": "starttls", "username": "u",
                    "password": "secret", "from": "Desk <desk@example.com>" }),
        )
        .await;
    }

    fn last_mail(&self) -> (String, String, String) {
        self.yd.outbox.sent.lock().unwrap().last().cloned().unwrap()
    }
}

fn names(list: &Value) -> Vec<String> {
    let mut out: Vec<String> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().or(x["id"].as_str()).unwrap().to_owned())
        .collect();
    out.sort();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticator_app() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;

    let setup = h.ok(Method::POST, "/api/user/tfa/totp/setup", &bob, json!({})).await;
    let secret = setup["secret"].as_str().unwrap().to_owned();
    assert!(setup["url"].as_str().unwrap().starts_with("otpauth://totp/yu-desk:bob?secret="));
    assert!(setup["qr"].as_str().unwrap().contains("<svg"));
    let err = h
        .error(Method::POST, "/api/user/tfa/totp/enable", &bob, Some(json!({ "code": "000000" })))
        .await;
    assert_eq!(err, "Wrong verification code");
    let t = now();
    let enabled = h
        .ok(Method::POST, "/api/user/tfa/totp/enable", &bob, json!({ "code": tfa::code_at(&secret, t) }))
        .await;
    let codes: Vec<String> = serde_json::from_value(enabled["backup_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    assert_eq!(h.get_ok("/api/user/tfa", &bob).await["backup_codes"], 10);
    assert_eq!(h.ok(Method::POST, "/api/currentUser", &bob, json!({})).await["tfa_enabled"], true);

    // The desktop client: password, then the code from the app.
    let first = h.sign_in("bob", "bob-password", false).await;
    assert_eq!(first["type"], "email_check");
    assert_eq!(first["tfa_type"], "tfa_check");
    assert!(first.get("access_token").is_none_or(|x| x.is_null()));
    let pending = first["secret"].as_str().unwrap();
    let wrong = h.second("bob", pending, "123456", true).await;
    assert_eq!(wrong["error"], "Wrong verification code");
    // The code just used for setting up does not work twice; the next one does.
    let reused = h.second("bob", pending, &tfa::code_at(&secret, t), true).await;
    assert_eq!(reused["error"], "Wrong verification code");
    let done = h.second("bob", pending, &tfa::code_at(&secret, t + 30), true).await;
    assert_eq!(done["type"], "access_token", "{done}");
    let token = done["access_token"].as_str().unwrap();
    assert_eq!(h.ok(Method::POST, "/api/currentUser", token, json!({})).await["name"], "bob");
    // A finished sign-in cannot be finished again.
    let again = h.second("bob", pending, &tfa::code_at(&secret, t + 60), true).await;
    assert!(again["error"].as_str().unwrap().contains("expired"));

    // A backup code works in the console, once; the desktop client cannot type one.
    let first = h.sign_in("bob", "bob-password", true).await;
    let pending = first["secret"].as_str().unwrap().to_owned();
    let done = h.second("bob", &pending, &codes[0], false).await;
    assert_eq!(done["type"], "access_token", "{done}");
    let first = h.sign_in("bob", "bob-password", true).await;
    let pending = first["secret"].as_str().unwrap().to_owned();
    assert_eq!(h.second("bob", &pending, &codes[0], false).await["error"], "Wrong verification code");
    let first = h.sign_in("bob", "bob-password", false).await;
    let pending = first["secret"].as_str().unwrap().to_owned();
    assert_eq!(h.second("bob", &pending, &codes[1], false).await["error"], "Wrong verification code");

    // Five wrong codes end the attempt.
    let first = h.sign_in("bob", "bob-password", false).await;
    let pending = first["secret"].as_str().unwrap().to_owned();
    for _ in 0..4 {
        assert_eq!(h.second("bob", &pending, "000000", true).await["error"], "Wrong verification code");
    }
    let last = h.second("bob", &pending, "000000", true).await;
    assert!(last["error"].as_str().unwrap().contains("sign in again"), "{last}");

    // Turning it off takes a code.
    let err = h
        .error(Method::POST, "/api/user/tfa/totp/disable", &bob, Some(json!({ "code": "000000" })))
        .await;
    assert_eq!(err, "Wrong verification code");
    h.ok(Method::POST, "/api/user/tfa/totp/disable", &bob, json!({ "code": codes[2] })).await;
    assert_eq!(h.sign_in("bob", "bob-password", false).await["type"], "access_token");
}

#[tokio::test(flavor = "multi_thread")]
async fn emailed_codes_and_invitations() {
    let h = harness_at(None, "https://desk.example.com").await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let bob_guid = h.guid_of(&admin, "bob").await;

    let err = h.error(Method::PUT, "/api/user/tfa/email", &bob, Some(json!({ "enabled": true }))).await;
    assert!(err.contains("no email"), "{err}");
    h.ok(Method::PUT, &format!("/api/users/{bob_guid}"), &admin, json!({ "email": "bob@example.com" })).await;
    let bob = h.login("bob", "bob-password").await;
    let err = h.error(Method::PUT, "/api/user/tfa/email", &bob, Some(json!({ "enabled": true }))).await;
    assert!(err.contains("cannot send email"), "{err}");
    h.set_smtp(&admin).await;
    // The password does not come back.
    let smtp = h.get_ok("/api/settings/smtp", &admin).await;
    assert_eq!(smtp["has_password"], true);
    assert!(smtp.get("password").is_none());
    let err = h.error(Method::GET, "/api/settings/smtp", &bob, None).await;
    assert_eq!(err, "Admin required!");
    h.ok(Method::PUT, "/api/user/tfa/email", &bob, json!({ "enabled": true })).await;
    assert_eq!(h.ok(Method::POST, "/api/currentUser", &bob, json!({})).await["info"]["email_verification"], true);

    let first = h.sign_in("bob", "bob-password", false).await;
    assert_eq!(first["tfa_type"], "email_check");
    assert_eq!(first["user"]["email"], "bob@example.com");
    let (to, _, body) = h.last_mail();
    assert_eq!(to, "bob@example.com");
    let code: String = body.split("code is ").nth(1).unwrap().chars().take(6).collect();
    let pending = first["secret"].as_str().unwrap();
    assert_eq!(h.second("bob", pending, "000000", false).await["error"], "Wrong verification code");
    let done = h.second("bob", pending, &code, false).await;
    assert_eq!(done["type"], "access_token", "{done}");

    // An administrator can turn it off for somebody.
    h.ok(
        Method::PUT,
        "/api/users/disable_login_verification",
        &admin,
        json!({ "user_guids": [bob_guid], "type": "email" }),
    )
    .await;
    assert_eq!(h.sign_in("bob", "bob-password", false).await["type"], "access_token");

    // Invitations: the account waits for its owner to choose a password.
    let invited = h
        .ok(Method::POST, "/api/users/invite", &admin, json!({ "email": "carol@example.com", "name": "carol" }))
        .await;
    assert_eq!(invited["status"], 2);
    let (to, _, body) = h.last_mail();
    assert_eq!(to, "carol@example.com");
    let token = body.split("?invite=").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
    let refused = h.sign_in("carol", "anything-at-all", false).await;
    assert!(refused["error"].as_str().unwrap().contains("Wrong credentials"));
    let info = h.get_ok(&format!("/api/invite?token={token}"), "").await;
    assert_eq!(info["name"], "carol");
    let err = h.error(Method::POST, "/api/invite", "", Some(json!({ "token": token, "password": "short" }))).await;
    assert!(err.contains("8 characters"));
    h.ok(Method::POST, "/api/invite", "", json!({ "token": token, "password": "carol-password" })).await;
    assert_eq!(h.sign_in("carol", "carol-password", false).await["type"], "access_token");
    let err = h.error(Method::GET, &format!("/api/invite?token={token}"), "", None).await;
    assert!(err.contains("invalid"));
}

#[tokio::test(flavor = "multi_thread")]
async fn required_two_factor() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let carol = h.user(&admin, "carol").await;
    let guid = h.guid_of(&admin, "carol").await;
    h.ok(
        Method::PUT,
        "/api/users/tfa/totp/enforce",
        &admin,
        json!({ "user_guids": [guid], "enforce": true, "url": "" }),
    )
    .await;
    // Logins made before still work; new ones from the desktop client do not.
    assert_eq!(h.ok(Method::POST, "/api/currentUser", &carol, json!({})).await["tfa_enforced"], true);
    let refused = h.sign_in("carol", "carol-password", false).await;
    assert!(refused["error"].as_str().unwrap().contains("requires two-factor"), "{refused}");
    // The console gets in, but only to set it up.
    let console = h.sign_in("carol", "carol-password", true).await;
    let token = console["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.ok(Method::POST, "/api/currentUser", &token, json!({})).await["tfa_required"], true);
    let err = h.error(Method::GET, "/api/devices", &token, None).await;
    assert!(err.contains("requires two-factor"));
    // Not good enough for connections either.
    assert!(h.yd.db.session_user(&super::auth::token_hash(&token), 3600).await.unwrap().is_none());
    let setup = h.ok(Method::POST, "/api/user/tfa/totp/setup", &token, json!({})).await;
    let secret = setup["secret"].as_str().unwrap();
    h.ok(Method::POST, "/api/user/tfa/totp/enable", &token, json!({ "code": tfa::code_at(secret, now()) })).await;
    h.get_ok("/api/devices", &token).await;
    assert_eq!(h.ok(Method::POST, "/api/currentUser", &token, json!({})).await["tfa_required"], false);
    let err = h
        .error(Method::POST, "/api/user/tfa/totp/disable", &token, Some(json!({ "code": "000000" })))
        .await;
    assert!(err.contains("requires"));

    // Resetting it, and signing somebody out everywhere.
    h.ok(
        Method::PUT,
        "/api/users/disable_login_verification",
        &admin,
        json!({ "user_guids": [guid], "type": "2fa" }),
    )
    .await;
    assert_eq!(h.ok(Method::POST, "/api/currentUser", &token, json!({})).await["tfa_enabled"], false);
    h.ok(Method::POST, "/api/users/force-logout", &admin, json!({ "user_guids": [guid] })).await;
    let (status, _) = h.json(Method::POST, "/api/currentUser", &token, Some(json!({}))).await;
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn administrator_roles() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    for name in ["dave", "erin", "frank"] {
        h.user(&admin, name).await;
    }
    let team = h.ok(Method::POST, "/api/user-groups", &admin, json!({ "name": "Team" })).await;
    let team_guid = team["guid"].as_str().unwrap();
    let erin = h.guid_of(&admin, "erin").await;
    let frank = h.guid_of(&admin, "frank").await;
    h.ok(Method::POST, &format!("/api/user-groups/{team_guid}"), &admin, json!([erin])).await;

    // As `res/admin-roles.py add --type group --permissions ...` sends it.
    h.ok(
        Method::POST,
        "/api/admin-roles",
        &admin,
        json!({ "name": "Team lead", "type": 3,
                "permissions": [0x0101, 0x0106, 0x0201], "user_groups": ["Team"] }),
    )
    .await;
    let roles = h.get_ok("/api/admin-roles?name=Team%20lead", &admin).await;
    assert_eq!(roles["total"], 1);
    let role = &roles["data"][0];
    assert_eq!(role["user_groups"], json!(["Team"]));
    let role_guid = role["guid"].as_str().unwrap();
    h.ok(Method::POST, &format!("/api/admin-roles/{role_guid}/users"), &admin, json!({ "users": ["dave"] })).await;
    let holders = h.get_ok(&format!("/api/users?admin_role_guid={role_guid}"), &admin).await;
    assert_eq!(names(&holders), vec!["dave"]);
    assert_eq!(holders["data"][0]["admin_roles"], json!(["Team lead"]));

    let dave = h.login("dave", "dave-password").await;
    let me = h.ok(Method::POST, "/api/currentUser", &dave, json!({})).await;
    assert_eq!(me["permissions"], json!([0x0101, 0x0106, 0x0201]));
    // Dave sees and manages his team, not the others and never the administrator.
    assert_eq!(names(&h.get_ok("/api/users", &dave).await), vec!["erin"]);
    h.ok(Method::POST, &format!("/api/users/{erin}/disable"), &dave, json!({})).await;
    h.ok(Method::POST, &format!("/api/users/{erin}/enable"), &dave, json!({})).await;
    let err = h.error(Method::POST, &format!("/api/users/{frank}/disable"), &dave, None).await;
    assert_eq!(err, "User not found");
    let err = h.error(Method::DELETE, &format!("/api/users/{erin}"), &dave, None).await;
    assert_eq!(err, "Admin required!");
    let err = h.error(Method::GET, "/api/admin-roles", &dave, None).await;
    assert_eq!(err, "Admin required!");
    let err = h.error(Method::GET, "/api/strategies", &dave, None).await;
    assert_eq!(err, "Admin required!");
    // The desktop client's group tab keeps working as before.
    h.get_ok("/api/users?accessible=&status=1", &dave).await;

    // Taking the role away takes the rights with it.
    h.ok(Method::DELETE, &format!("/api/admin-roles/{role_guid}/users"), &admin, json!({ "users": ["dave"] })).await;
    let err = h.error(Method::GET, "/api/users", &dave, None).await;
    assert_eq!(err, "Admin required!");
    h.ok(Method::DELETE, "/api/admin-roles", &admin, json!({ "guids": [role_guid] })).await;
    assert_eq!(h.get_ok("/api/admin-roles", &admin).await["total"], 0);
    let err = h
        .error(Method::POST, "/api/admin-roles", &admin, Some(json!({ "name": "x", "permissions": [0x0901] })))
        .await;
    assert!(err.contains("Unknown permission"));
}

#[tokio::test(flavor = "multi_thread")]
async fn api_tokens() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let created = h
        .ok(Method::POST, "/api/tokens", &admin, json!({ "name": "script", "permissions": [0x0101], "expires_days": 30 }))
        .await;
    let token = created["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("ydt_"));
    assert_eq!(names(&h.get_ok("/api/users", &token).await), vec!["admin", "bob"]);
    // Only what it was given, only where tokens go.
    assert_eq!(h.error(Method::GET, "/api/devices?x=1", &token, None).await, "Admin required!");
    assert!(h.error(Method::GET, "/api/user/tfa", &token, None).await.contains("API token"));
    assert!(h.error(Method::GET, "/api/tokens", &token, None).await.contains("API token"));
    assert!(h.error(Method::POST, "/api/ab/personal", &token, Some(json!({}))).await.contains("API token"));
    assert!(access::check(&h.yd, &token, "123456789").await.is_ok());
    // Administrator roles only with the token permission that only full administrators hold.
    assert_eq!(h.error(Method::GET, "/api/admin-roles", &token, None).await, "Admin required!");
    let roles = h
        .ok(Method::POST, "/api/tokens", &admin, json!({ "name": "roles", "permissions": [0x0A01] }))
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(h.get_ok("/api/admin-roles", &roles).await["total"], 0);
    assert_eq!(h.error(Method::GET, "/api/users", &roles, None).await, "Admin required!");
    // Nobody hands out what they do not have.
    let err = h.error(Method::POST, "/api/tokens", &bob, Some(json!({ "name": "x", "permissions": [0x0101] }))).await;
    assert!(err.contains("do not have"));
    let err = h.error(Method::POST, "/api/tokens", &bob, Some(json!({ "name": "x", "permissions": [0x0A01] }))).await;
    assert!(err.contains("do not have"));
    let mine = h.ok(Method::POST, "/api/tokens", &bob, json!({ "name": "books", "permissions": [0x0901] })).await;
    let books = mine["token"].as_str().unwrap();
    h.ok(Method::POST, "/api/ab/personal", books, json!({})).await;
    assert_eq!(h.get_ok("/api/tokens", &bob).await["total"], 1);
    assert_eq!(h.get_ok("/api/tokens", &admin).await["total"], 3);
    let guid = created["guid"].as_str().unwrap();
    h.ok(Method::DELETE, &format!("/api/tokens/{guid}"), &admin, json!({})).await;
    let (status, _) = h.json(Method::GET, "/api/users", &token, None).await;
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn deployment_and_assignment() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    h.user(&admin, "bob").await;
    let old_uuid = b"already-here";
    h.register_peer("100000001", old_uuid).await;
    let token = h
        .ok(Method::POST, "/api/tokens", &admin, json!({ "name": "deploy", "permissions": [0x0209, 0x0206, 0x0205, 0x0901, 0x0902] }))
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let pk = b64(&[7u8; 32]);
    let new_uuid = b"brand-new-machine";
    let deploy = |id: &str, uuid: &[u8]| json!({ "id": id, "uuid": b64(uuid), "pk": pk });
    let res = h.ok(Method::POST, "/api/devices/deploy", &token, deploy("200000002", new_uuid)).await;
    assert_eq!(res["result"], "NOT_ENABLED");

    h.ok(Method::PUT, "/api/settings/access", &admin, json!({ "require_deploy": true })).await;
    assert_eq!(h.get_ok("/api/settings/access", &admin).await["require_deploy"], true);
    // Whoever was registered before counts as deployed.
    assert_eq!(deploy::may_register(&h.yd, "100000001", old_uuid).await, Registration::Allowed);
    assert_eq!(deploy::may_register(&h.yd, "200000002", new_uuid).await, Registration::NotDeployed);
    let res = h.ok(Method::POST, "/api/devices/deploy", &token, deploy("100000001", new_uuid)).await;
    assert_eq!(res["result"], "ID_TAKEN");
    let res = h.ok(Method::POST, "/api/devices/deploy", &token, deploy("x", new_uuid)).await;
    assert_eq!(res["result"], "INVALID_INPUT");
    let res = h.ok(Method::POST, "/api/devices/deploy", &token, deploy("200000002", new_uuid)).await;
    assert_eq!(res["result"], "OK");
    assert_eq!(deploy::may_register(&h.yd, "200000002", new_uuid).await, Registration::Allowed);
    assert_eq!(deploy::may_register(&h.yd, "200000002", b"other").await, Registration::NotDeployed);
    // Deployed again under another id, the machine leaves the old one.
    let res = h.ok(Method::POST, "/api/devices/deploy", &token, deploy("200000003", new_uuid)).await;
    assert_eq!(res["result"], "OK");
    assert_eq!(deploy::may_register(&h.yd, "200000002", new_uuid).await, Registration::NotDeployed);
    // Without the permission, nothing.
    let bob = h.login("bob", "bob-password").await;
    assert_eq!(h.error(Method::POST, "/api/devices/deploy", &bob, Some(deploy("200000004", b"z"))).await, "Admin required!");

    // `rustdesk --assign`.
    h.register_peer("200000003", new_uuid).await;
    let shared = h.ok(Method::POST, "/api/ab/shared/add", &admin, json!({ "name": "Office" })).await;
    let ab_guid = shared["guid"].as_str().unwrap();
    let assign = json!({
        "id": "200000003", "uuid": b64(new_uuid), "user_name": "bob", "note": "front desk",
        "address_book_name": "Office", "address_book_tag": "reception", "address_book_alias": "Desk",
    });
    let (status, text) = h.send(Method::POST, "/api/devices/cli", &token, Some(assign.clone())).await;
    assert_eq!((status, text.as_str()), (200, ""));
    let devices = h.get_ok("/api/devices?id=200000003", &admin).await;
    assert_eq!(devices["data"][0]["user_name"], "bob");
    assert_eq!(devices["data"][0]["note"], "front desk");
    let peers = h.ok(Method::POST, &format!("/api/ab/peers?ab={ab_guid}"), &admin, json!({})).await;
    assert_eq!(peers["data"][0]["alias"], "Desk", "{peers}");
    assert_eq!(peers["data"][0]["tags"], json!(["reception"]));
    let mut wrong = assign.clone();
    wrong["uuid"] = json!(b64(b"someone-else"));
    assert!(h.error(Method::POST, "/api/devices/cli", &token, Some(wrong)).await.contains("not registered"));
    let err = h
        .error(Method::POST, "/api/devices/cli", &token, Some(json!({ "id": "200000003", "uuid": b64(new_uuid), "strategy_name": "x" })))
        .await;
    assert_eq!(err, "Admin required!");
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_sides() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let (pk, sk) = sign::gen_keypair();
    h.register_with_pk("300000003", b"switcher", &pk.0).await;
    h.ok(Method::PUT, "/api/settings/access", &admin, json!({ "require_login": true })).await;
    assert!(access::check(&h.yd, "", "300000003").await.is_err());

    let switch_code = "c3dpdGNoLWNvZGU=";
    let verifier = deploy::switch_verifier(switch_code);
    let grant = |ts: i64, key: &sign::SecretKey| {
        let mut msg = b"switch-grant\0300000003\0".to_vec();
        msg.extend_from_slice(verifier.as_bytes());
        msg.push(0);
        msg.extend_from_slice(ts.to_string().as_bytes());
        json!({
            "id": "300000003", "switch_code_verifier": verifier, "timestamp": ts.to_string(),
            "signature": b64(&sign::sign_detached(&msg, key).to_bytes()),
        })
    };
    let ts = now() as i64;
    let (_, other_sk) = sign::gen_keypair();
    let res = h.ok(Method::POST, "/api/switch-grant", "", grant(ts, &other_sk)).await;
    assert_eq!(res, json!({ "accepted": false }));
    let res = h.ok(Method::POST, "/api/switch-grant", "", grant(ts - 3600, &sk)).await;
    assert_eq!(res["accepted"], false);
    assert!(res["server_time"].as_i64().unwrap() >= ts);
    assert!(access::check_with(&h.yd, "", "300000003", switch_code).await.is_err());
    let res = h.ok(Method::POST, "/api/switch-grant", "", grant(ts, &sk)).await;
    assert_eq!(res, json!({ "accepted": true }));
    assert!(access::check_with(&h.yd, "", "300000003", switch_code).await.is_ok());
    assert!(access::check_with(&h.yd, "", "300000003", "another-code").await.is_err());
    assert!(access::check(&h.yd, "", "300000003").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn control_roles_script() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let bob_guid = h.guid_of(&admin, "bob").await;
    h.register_peer("400000004", b"roles").await;
    let role = h
        .ok(Method::POST, "/api/control-roles", &admin, json!({ "name": "Viewer", "note": "n", "permissions": { "keyboard": false } }))
        .await;
    let guid = role["guid"].as_str().unwrap();
    // `update` sends only what changes.
    h.ok(Method::PUT, &format!("/api/control-roles/{guid}"), &admin, json!({ "note": "watch only" })).await;
    let got = h.get_ok(&format!("/api/control-roles/{guid}"), &admin).await;
    assert_eq!((got["note"].as_str(), got["name"].as_str()), (Some("watch only"), Some("Viewer")));
    assert_eq!(got["permissions"]["keyboard"], false);
    h.ok(Method::POST, &format!("/api/control-roles/{guid}/users"), &admin, json!({ "user_guids": [bob_guid] })).await;
    let holders = h.get_ok(&format!("/api/users?control_role_guid={guid}"), &admin).await;
    assert_eq!(names(&holders), vec!["bob"]);
    assert_eq!(access::check(&h.yd, &bob, "400000004").await.unwrap().permissions, Some(1));
    h.ok(Method::PUT, "/api/control-roles/enable", &admin, json!({ "guids": [guid], "disable": true })).await;
    assert_eq!(h.get_ok("/api/control-roles?status=0", &admin).await["total"], 1);
    assert_eq!(access::check(&h.yd, &bob, "400000004").await.unwrap().permissions, None);
    h.ok(Method::PUT, "/api/control-roles/enable", &admin, json!({ "guids": [guid], "disable": false })).await;
    h.ok(Method::DELETE, "/api/control-roles/users", &admin, json!({ "user_guids": [bob_guid] })).await;
    assert_eq!(access::check(&h.yd, &bob, "400000004").await.unwrap().permissions, None);
    h.ok(Method::DELETE, "/api/control-roles", &admin, json!({ "guids": [guid] })).await;
    assert_eq!(h.get_ok("/api/control-roles?pageSize=10&current=1", &admin).await["total"], 0);
}
