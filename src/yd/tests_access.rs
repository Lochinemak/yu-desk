//! Who is put through to which device, and the groups, rules and roles that decide it.

use super::{
    access::{self, Grant},
    tests::{harness, Harness, ADMIN_PASSWORD},
    tests_ab::peer,
};
use hbb_common::tokio;
use reqwest::Method;
use serde_json::{json, Value};

impl Harness {
    async fn allowed(&self, token: &str, id: &str) -> Grant {
        access::check(&self.yd, token, id)
            .await
            .unwrap_or_else(|reason| panic!("refused {id}: {reason}"))
    }

    async fn refusal(&self, token: &str, id: &str) -> String {
        match access::check(&self.yd, token, id).await {
            Ok(_) => panic!("{id} was not refused"),
            Err(reason) => reason,
        }
    }

    async fn own(&self, id: &str, user: &str) {
        let user = self.yd.db.user_by_name(user).await.unwrap().unwrap();
        self.yd.db.assign_device(id, Some(user.id)).await.unwrap();
    }

    async fn created(&self, path: &str, admin: &str, body: Value) -> Value {
        let (status, res) = self.json(Method::POST, path, admin, Some(body)).await;
        assert_eq!(status, 200, "{res}");
        assert!(res["guid"].is_string(), "{path}: {res}");
        res
    }

    async fn listed(&self, path: &str, token: &str) -> Value {
        let (status, res) = self.json(Method::GET, path, token, None).await;
        assert_eq!(status, 200, "{res}");
        res
    }
}

fn names(list: &Value) -> Vec<&str> {
    list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().or(x["id"].as_str()).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn who_is_put_through() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let dave = h.user(&admin, "dave").await;
    let carol = h.user(&admin, "carol").await;
    for (id, uuid) in [
        ("100000001", b"u1".as_slice()), // nobody's
        ("100000002", b"u2".as_slice()), // bob's
        ("100000003", b"u3".as_slice()), // carol's
        ("100000004", b"u4".as_slice()), // in a device group
    ] {
        h.register_peer(id, uuid).await;
    }
    h.own("100000002", "bob").await;
    h.own("100000003", "carol").await;
    let family = h
        .created("/api/user-groups", &admin, json!({ "name": "Family" }))
        .await;
    let family_guid = family["guid"].as_str().unwrap().to_owned();
    let carol_guid = h.listed("/api/users?name=carol", &admin).await["data"][0]["guid"].clone();
    h.act(
        Method::POST,
        &format!("/api/user-groups/{family_guid}"),
        &admin,
        json!([carol_guid]),
    )
    .await;
    let servers = h
        .created("/api/device-groups", &admin, json!({ "name": "Servers" }))
        .await;
    let servers_guid = servers["guid"].as_str().unwrap().to_owned();
    h.act(
        Method::POST,
        &format!("/api/device-groups/{servers_guid}"),
        &admin,
        json!(["100000004"]),
    )
    .await;

    // A device nobody owns is open to all, as on a server without accounts; one that
    // belongs somewhere needs a login. An id the server has never seen is not this
    // check's business.
    assert_eq!(h.allowed("", "100000001").await, Grant::default());
    assert_eq!(h.allowed("", "999999999").await, Grant::default());
    for id in ["100000002", "100000004"] {
        assert!(h.refusal("", id).await.contains("log in"), "{id}");
        // A token that is no login is as good as none.
        assert!(h.refusal("not-a-token", id).await.contains("log in"), "{id}");
    }

    // The owner, the owner's group, and administrators.
    h.allowed(&bob, "100000002").await;
    h.allowed(&dave, "100000002").await;
    h.allowed(&admin, "100000003").await;
    h.allowed(&carol, "100000003").await;
    h.allowed(&bob, "100000001").await;
    // Another group's devices and a device group stay closed until a rule opens them.
    for (token, id) in [
        (&bob, "100000003"),
        (&carol, "100000002"),
        (&bob, "100000004"),
    ] {
        assert!(h.refusal(token, id).await.contains("not allowed"), "{id}");
    }
    h.allowed(&admin, "100000004").await;

    // One user let into a group.
    let family_path = format!("/api/user-groups/{family_guid}");
    h.act(
        Method::PATCH,
        &family_path,
        &admin,
        json!({ "allowed_incomings": [{ "type": 2, "name": "bob" }] }),
    )
    .await;
    h.allowed(&bob, "100000003").await;
    assert!(h.refusal(&dave, "100000003").await.contains("not allowed"));
    // A whole group let in, written from the other side: what Default may go to.
    let groups = h.listed("/api/user-groups?name=Default", &admin).await;
    let default_guid = groups["data"][0]["guid"].as_str().unwrap().to_owned();
    h.act(
        Method::PATCH,
        &format!("/api/user-groups/{default_guid}"),
        &admin,
        json!({ "allowed_outgoings": [
            { "type": 0, "name": "Family" }, { "type": 1, "name": "Servers" },
        ] }),
    )
    .await;
    h.allowed(&dave, "100000003").await;
    h.allowed(&dave, "100000004").await;
    // Rules have a direction.
    assert!(h.refusal(&carol, "100000002").await.contains("not allowed"));
    // Both views show the same rules.
    let groups = h.listed("/api/user-groups", &admin).await;
    let of = |name: &str| {
        groups["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(
        of("Family")["allowed_incomings"],
        json!([{ "type": 0, "name": "Default" }, { "type": 2, "name": "bob" }])
    );
    assert_eq!(of("Family")["user_count"], 1);
    assert_eq!(of("Default")["is_default"], true);
    assert_eq!(
        of("Default")["allowed_outgoings"],
        json!([{ "type": 0, "name": "Family" }, { "type": 1, "name": "Servers" }])
    );
    let dgs = h.listed("/api/device-groups", &admin).await;
    assert_eq!(dgs["data"][0]["device_count"], 1);
    assert_eq!(
        dgs["data"][0]["allowed_incomings"],
        json!([{ "type": 0, "name": "Default" }])
    );
    // Taking the rules away closes the doors again.
    h.act(
        Method::PATCH,
        &format!("/api/user-groups/{default_guid}"),
        &admin,
        json!({ "allowed_outgoings": [] }),
    )
    .await;
    assert!(h.refusal(&dave, "100000004").await.contains("not allowed"));
    h.allowed(&bob, "100000003").await;
    h.act(
        Method::PATCH,
        &format!("/api/device-groups/{servers_guid}"),
        &admin,
        json!({ "allowed_incomings": [{ "type": 2, "name": "dave" }] }),
    )
    .await;
    h.allowed(&dave, "100000004").await;
    assert!(h.refusal(&bob, "100000004").await.contains("not allowed"));

    // The server-wide switches.
    let (_, settings) = h
        .json(
            Method::PUT,
            "/api/settings/access",
            &admin,
            Some(json!({ "admin_only_unassigned": true })),
        )
        .await;
    assert_eq!(
        settings,
        json!({ "require_login": false, "admin_only_unassigned": true, "require_deploy": false })
    );
    assert!(h.refusal("", "100000001").await.contains("administrators"));
    assert!(h.refusal(&bob, "100000001").await.contains("administrators"));
    h.allowed(&admin, "100000001").await;
    h.act_json(
        "/api/settings/access",
        &admin,
        json!({ "admin_only_unassigned": false, "require_login": true }),
    )
    .await;
    assert!(h.refusal("", "100000001").await.contains("signed-in"));
    h.allowed(&bob, "100000001").await;
    assert_eq!(
        h.listed("/api/settings/access", &admin).await,
        json!({ "require_login": true, "admin_only_unassigned": false, "require_deploy": false })
    );
    let (_, res) = h
        .json(Method::GET, "/api/settings/access", &bob, None)
        .await;
    assert_eq!(res["error"], "Admin required!");

    // A disabled device is closed to everybody; a disabled account is nobody.
    let devices = h.listed("/api/devices?id=100000002", &admin).await;
    let device_guid = devices["data"][0]["guid"].as_str().unwrap().to_owned();
    let (status, _) = h
        .send(
            Method::POST,
            &format!("/api/devices/{device_guid}/disable"),
            &admin,
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        h.listed("/api/devices?id=100000002", &admin).await["data"][0]["status"],
        0
    );
    for token in [&bob, &admin] {
        assert!(h.refusal(token, "100000002").await.contains("disabled"));
    }
    h.send(
        Method::POST,
        &format!("/api/devices/{device_guid}/enable"),
        &admin,
        None,
    )
    .await;
    h.allowed(&bob, "100000002").await;
    let dave_guid = h.listed("/api/users?name=dave", &admin).await["data"][0]["guid"]
        .as_str()
        .unwrap()
        .to_owned();
    h.send(
        Method::POST,
        &format!("/api/users/{dave_guid}/disable"),
        &admin,
        None,
    )
    .await;
    assert!(h.refusal(&dave, "100000002").await.contains("log in"));
}

impl Harness {
    async fn act_json(&self, path: &str, token: &str, body: Value) {
        let (status, res) = self.json(Method::PUT, path, token, Some(body)).await;
        assert_eq!(status, 200, "{res}");
        assert!(res.get("error").is_none(), "{res}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn control_roles() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let dave = h.user(&admin, "dave").await;
    h.register_peer("100000001", b"u1").await;

    // Without a role nothing is said about permissions: the device's own settings apply.
    assert_eq!(h.allowed(&bob, "100000001").await.permissions, None);

    let role = h
        .created(
            "/api/control-roles",
            &admin,
            json!({ "name": "View only", "permissions": {
                "keyboard": false, "clipboard": false, "file": false, "audio": true,
            } }),
        )
        .await;
    assert_eq!(role["permissions"]["keyboard"], false);
    let full = h
        .created(
            "/api/control-roles",
            &admin,
            json!({ "name": "Everything", "permissions": { "keyboard": true, "file": true } }),
        )
        .await;
    for (body, needle) in [
        (json!({ "name": "view ONLY" }), "taken"),
        (json!({ "name": "x", "permissions": { "fly": true } }), "Unknown permission"),
        (json!({ "name": "" }), "name"),
    ] {
        let err = h.refused(Method::POST, "/api/control-roles", &admin, body).await;
        assert!(err.contains(needle), "{err}");
    }

    // A role on the group applies to its members, their own role goes before it.
    let groups = h.listed("/api/user-groups", &admin).await;
    let default_guid = groups["data"][0]["guid"].as_str().unwrap().to_owned();
    h.act(
        Method::PATCH,
        &format!("/api/user-groups/{default_guid}"),
        &admin,
        json!({ "control_role": "View only" }),
    )
    .await;
    // keyboard (0), clipboard (2) and file (3) off, audio (4) on: two bits each.
    let view_only = 1 | (1 << 4) | (1 << 6) | (2 << 8);
    assert_eq!(h.allowed(&bob, "100000001").await.permissions, Some(view_only));
    assert_eq!(h.allowed(&dave, "100000001").await.permissions, Some(view_only));
    let users = h.listed("/api/users?name=bob", &admin).await;
    let bob_guid = users["data"][0]["guid"].as_str().unwrap().to_owned();
    let (_, res) = h
        .json(
            Method::PUT,
            &format!("/api/users/{bob_guid}"),
            &admin,
            Some(json!({ "control_role": "Everything" })),
        )
        .await;
    assert_eq!(res["control_role"], "Everything");
    assert_eq!(h.allowed(&bob, "100000001").await.permissions, Some(2 | (2 << 6)));
    assert_eq!(h.allowed(&dave, "100000001").await.permissions, Some(view_only));
    // Somebody not signed in has no role.
    assert_eq!(h.allowed("", "100000001").await.permissions, None);

    // Changing a role changes what its holders get; deleting it frees them.
    h.act(
        Method::PUT,
        &format!("/api/control-roles/{}", full["guid"].as_str().unwrap()),
        &admin,
        json!({ "name": "Everything", "permissions": { "keyboard": true } }),
    )
    .await;
    assert_eq!(h.allowed(&bob, "100000001").await.permissions, Some(2));
    let (status, _) = h
        .send(
            Method::DELETE,
            &format!("/api/control-roles/{}", role["guid"].as_str().unwrap()),
            &admin,
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(h.allowed(&dave, "100000001").await.permissions, None);
    assert_eq!(h.listed("/api/control-roles", &admin).await["total"], 1);
    let (_, res) = h.json(Method::GET, "/api/control-roles", &bob, None).await;
    assert_eq!(res["error"], "Admin required!");
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_as_the_admin_scripts_use_them() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    h.register_peer("100000001", b"u1").await;
    h.register_peer("100000002", b"u2").await;

    // Everybody starts in the default group, which stays.
    let groups = h.listed("/api/user-groups?pageSize=50&current=1", &admin).await;
    assert_eq!(names(&groups), ["Default"]);
    let default_guid = groups["data"][0]["guid"].as_str().unwrap().to_owned();
    let (_, res) = h
        .json(
            Method::DELETE,
            &format!("/api/user-groups/{default_guid}"),
            &admin,
            None,
        )
        .await;
    assert!(res["error"].as_str().unwrap().contains("default"), "{res}");

    let friends = h
        .created(
            "/api/user-groups",
            &admin,
            json!({ "name": "Friends", "note": "weekend crew",
                    "allowed_incomings": [{ "type": 0, "name": "Default" }] }),
        )
        .await;
    assert_eq!(friends["note"], "weekend crew");
    let friends_guid = friends["guid"].as_str().unwrap().to_owned();
    for (body, needle) in [
        (json!({ "name": "friends" }), "taken"),
        (json!({ "name": "X", "allowed_incomings": [{ "type": 0, "name": "Nope" }] }), "not found"),
        (json!({ "name": "X", "allowed_incomings": [{ "type": 1, "name": "Nope" }] }), "not possible"),
    ] {
        let err = h.refused(Method::POST, "/api/user-groups", &admin, body).await;
        assert!(err.contains(needle), "{err}");
    }
    // A refused request leaves nothing behind.
    assert_eq!(h.listed("/api/user-groups", &admin).await["total"], 2);

    // New users can be created straight into a group, and moved later.
    let (_, eve) = h
        .json(
            Method::POST,
            "/api/users",
            &admin,
            Some(json!({ "name": "eve", "password": "eve-password", "group_name": "Friends" })),
        )
        .await;
    assert_eq!(eve["group_name"], "Friends");
    let users = h.listed("/api/users?name=bob&pageSize=50", &admin).await;
    assert_eq!(users["data"][0]["group_name"], "Default");
    let bob_guid = users["data"][0]["guid"].clone();
    h.act(
        Method::POST,
        &format!("/api/user-groups/{friends_guid}"),
        &admin,
        json!([bob_guid]),
    )
    .await;
    let in_friends = h.listed("/api/users?group_name=Friends", &admin).await;
    assert_eq!(names(&in_friends), ["bob", "eve"]);
    let (_, res) = h
        .json(
            Method::POST,
            "/api/users",
            &admin,
            Some(json!({ "name": "zed", "password": "zed-password", "group_name": "Nope" })),
        )
        .await;
    assert_eq!(res["error"], "User group not found");

    // Renaming keeps members and rules; deleting sends the members back to the default.
    h.act(
        Method::PATCH,
        &format!("/api/user-groups/{friends_guid}"),
        &admin,
        json!({ "name": "Pals" }),
    )
    .await;
    let groups = h.listed("/api/user-groups?name=Pals", &admin).await;
    assert_eq!(groups["data"][0]["user_count"], 2);
    assert_eq!(
        groups["data"][0]["allowed_incomings"],
        json!([{ "type": 0, "name": "Default" }])
    );
    let (status, _) = h
        .send(
            Method::DELETE,
            &format!("/api/user-groups/{friends_guid}"),
            &admin,
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(h.listed("/api/users?group_name=Default", &admin).await["total"], 3);

    // Device groups: devices go in and out by id, or by an assignment on the device.
    let lab = h
        .created("/api/device-groups", &admin, json!({ "name": "Lab" }))
        .await;
    let lab_guid = lab["guid"].as_str().unwrap().to_owned();
    let lab_path = format!("/api/device-groups/{lab_guid}");
    h.act(Method::POST, &lab_path, &admin, json!(["100000001"])).await;
    let err = h
        .refused(Method::POST, &lab_path, &admin, json!(["424242424"]))
        .await;
    assert!(err.contains("not found"), "{err}");
    let devices = h.listed("/api/devices?id=100000002", &admin).await;
    let device_guid = devices["data"][0]["guid"].as_str().unwrap().to_owned();
    h.act(
        Method::POST,
        &format!("/api/devices/{device_guid}/assign"),
        &admin,
        json!({ "type": "device_group_name", "value": "Lab" }),
    )
    .await;
    let in_lab = h.listed("/api/devices?device_group_name=Lab", &admin).await;
    assert_eq!(names(&in_lab), ["100000001", "100000002"]);
    assert_eq!(in_lab["data"][0]["device_group_name"], "Lab");
    h.act(
        Method::DELETE,
        &format!("{lab_path}/devices"),
        &admin,
        json!(["100000001"]),
    )
    .await;
    assert_eq!(h.listed("/api/devices?device_group_name=Lab", &admin).await["total"], 1);
    let (status, _) = h.send(Method::DELETE, &lab_path, &admin, None).await;
    assert_eq!(status, 200);
    assert_eq!(h.listed("/api/devices?device_group_name=-", &admin).await["total"], 2);

    // None of this is for ordinary users.
    for path in ["/api/user-groups", "/api/device-groups"] {
        let (_, res) = h.json(Method::GET, path, &bob, None).await;
        assert_eq!(res["error"], "Admin required!", "{path}");
        let (_, res) = h
            .json(Method::POST, path, &bob, Some(json!({ "name": "Mine" })))
            .await;
        assert_eq!(res["error"], "Admin required!", "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_group_tab_and_address_books_show() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let dave = h.user(&admin, "dave").await;
    let (_, carol) = h
        .json(
            Method::POST,
            "/api/users",
            &admin,
            Some(json!({ "name": "carol", "password": "carol-password" })),
        )
        .await;
    assert_eq!(carol["name"], "carol");
    h.created("/api/user-groups", &admin, json!({ "name": "Family" }))
        .await;
    let (_, res) = h
        .json(
            Method::PUT,
            &format!("/api/users/{}", carol["guid"].as_str().unwrap()),
            &admin,
            Some(json!({ "group_name": "Family" })),
        )
        .await;
    assert_eq!(res["group_name"], "Family");
    let carol = h.login("carol", "carol-password").await;
    for (id, uuid, hostname, owner) in [
        ("100000002", b"u2".as_slice(), "bob-pc", Some("bob")),
        ("100000003", b"u3".as_slice(), "carol-pc", Some("carol")),
        ("100000004", b"u4".as_slice(), "rack-1", None),
    ] {
        h.register_peer(id, uuid).await;
        let (_, text) = h
            .send(
                Method::POST,
                "/api/sysinfo",
                "",
                Some(json!({
                    "id": id, "uuid": super::tests::b64(uuid), "hostname": hostname,
                    "username": "u", "os": "linux / Debian 13",
                })),
            )
            .await;
        assert_eq!(text, "SYSINFO_UPDATED");
        if let Some(owner) = owner {
            h.own(id, owner).await;
        }
    }
    let servers = h
        .created(
            "/api/device-groups",
            &admin,
            json!({ "name": "Servers", "allowed_incomings": [{ "type": 2, "name": "dave" }] }),
        )
        .await;
    h.act(
        Method::POST,
        &format!("/api/device-groups/{}", servers["guid"].as_str().unwrap()),
        &admin,
        json!(["100000004"]),
    )
    .await;

    // The group tab lists the users and devices one may connect to.
    let users = "/api/users?current=1&pageSize=100&accessible=&status=1";
    let peers = "/api/peers?current=1&pageSize=100&accessible=&status=1";
    let dgs = "/api/device-group/accessible?current=1&pageSize=100";
    assert_eq!(names(&h.listed(users, &bob).await), ["admin", "bob", "dave"]);
    assert_eq!(names(&h.listed(peers, &bob).await), ["100000002"]);
    assert_eq!(h.listed(dgs, &bob).await, json!({ "total": 0, "data": [] }));
    assert_eq!(names(&h.listed(users, &carol).await), ["carol"]);
    assert_eq!(names(&h.listed(peers, &carol).await), ["100000003"]);
    let seen = h.listed(peers, &dave).await;
    assert_eq!(names(&seen), ["100000002", "100000004"]);
    assert_eq!(seen["data"][1]["device_group_name"], "Servers");
    assert_eq!(h.listed(dgs, &dave).await["data"], json!([{ "name": "Servers" }]));
    assert_eq!(h.listed(users, &admin).await["total"], 4);
    assert_eq!(h.listed(peers, &admin).await["total"], 3);
    assert_eq!(h.listed(dgs, &admin).await["total"], 1);

    // In an address book the same rule decides whose reported details show.
    let guid = h.personal_guid(&dave).await;
    for id in ["100000002", "100000003", "100000004"] {
        h.act(
            Method::POST,
            &format!("/api/ab/peer/add/{guid}"),
            &dave,
            json!({ "id": id }),
        )
        .await;
    }
    let list = h.ab_peers(&dave, &guid).await;
    assert_eq!(peer(&list, "100000002")["hostname"], "bob-pc");
    assert_eq!(peer(&list, "100000004")["hostname"], "rack-1");
    assert_eq!(peer(&list, "100000003")["hostname"], "");

    // Sharing an address book with a user group: a rule for the user goes before the
    // one for their group, and that before the one for everybody.
    let (_, team) = h
        .json(
            Method::POST,
            "/api/ab/shared/add",
            &admin,
            Some(json!({ "name": "Team" })),
        )
        .await;
    let team_guid = team["guid"].as_str().unwrap().to_owned();
    for body in [
        json!({ "guid": team_guid, "rule": 1 }),
        json!({ "guid": team_guid, "group": "Default", "rule": 2 }),
        json!({ "guid": team_guid, "user": "dave", "rule": 3 }),
    ] {
        let (_, rule) = h.json(Method::POST, "/api/ab/rule", &admin, Some(body)).await;
        assert!(rule["guid"].is_string(), "{rule}");
    }
    assert_eq!(h.shared(&carol).await["data"][0]["rule"], 1);
    assert_eq!(h.shared(&bob).await["data"][0]["rule"], 2);
    assert_eq!(h.shared(&dave).await["data"][0]["rule"], 3);
    h.act(
        Method::POST,
        &format!("/api/ab/peer/add/{team_guid}"),
        &bob,
        json!({ "id": "555" }),
    )
    .await;
    let err = h
        .refused(
            Method::POST,
            &format!("/api/ab/peer/add/{team_guid}"),
            &carol,
            json!({ "id": "556" }),
        )
        .await;
    assert!(err.contains("only read"), "{err}");
    let rules = h
        .listed(&format!("/api/ab/rules?ab={team_guid}"), &admin)
        .await;
    assert_eq!(rules["data"][1]["group"], "Default");
    let err = h
        .refused(
            Method::POST,
            "/api/ab/rule",
            &admin,
            json!({ "guid": team_guid, "group": "Default", "rule": 1 }),
        )
        .await;
    assert!(err.contains("already"), "{err}");
}
