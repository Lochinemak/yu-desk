//! Address books and the group tab, exercised the way the desktop client and the admin
//! script of the client repository call them.

use super::tests::{b64, harness, Harness, ADMIN_PASSWORD};
use hbb_common::tokio;
use reqwest::Method;
use serde_json::{json, Value};

impl Harness {
    /// Creates a user and signs them in.
    pub(super) async fn user(&self, admin: &str, name: &str) -> String {
        let password = format!("{name}-password");
        let (_, res) = self
            .json(
                Method::POST,
                "/api/users",
                admin,
                Some(json!({ "name": name, "password": password })),
            )
            .await;
        assert_eq!(res["name"], name, "{res}");
        self.login(name, &password).await
    }

    /// An action of the client: success is 200 with nothing in the body.
    pub(super) async fn act(&self, method: Method, path: &str, token: &str, body: Value) {
        let (status, text) = self.send(method, path, token, Some(body)).await;
        assert_eq!((status, text.as_str()), (200, ""), "{path}");
    }

    /// The same action when it has to be refused; returns the reason.
    pub(super) async fn refused(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Value,
    ) -> String {
        let (status, res) = self.json(method, path, token, Some(body)).await;
        assert_eq!(status, 200, "{path}: {res}");
        res["error"]
            .as_str()
            .unwrap_or_else(|| panic!("{path} was not refused: {res}"))
            .to_owned()
    }

    pub(super) async fn personal_guid(&self, token: &str) -> String {
        // The client reads with POST and no body.
        let (status, res) = self.json(Method::POST, "/api/ab/personal", token, None).await;
        assert_eq!(status, 200, "{res}");
        res["guid"].as_str().unwrap().to_owned()
    }

    pub(super) async fn ab_peers(&self, token: &str, guid: &str) -> Value {
        let path = format!("/api/ab/peers?current=1&pageSize=100&ab={guid}");
        let (status, res) = self.json(Method::POST, &path, token, None).await;
        assert_eq!(status, 200, "{res}");
        res
    }

    async fn ab_tags(&self, token: &str, guid: &str) -> Value {
        let (status, res) = self
            .json(Method::POST, &format!("/api/ab/tags/{guid}"), token, None)
            .await;
        assert_eq!(status, 200, "{res}");
        res
    }

    pub(super) async fn shared(&self, token: &str) -> Value {
        let (status, res) = self
            .json(
                Method::POST,
                "/api/ab/shared/profiles?current=1&pageSize=100",
                token,
                None,
            )
            .await;
        assert_eq!(status, 200, "{res}");
        res
    }
}

pub(super) fn peer<'a>(list: &'a Value, id: &str) -> &'a Value {
    list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .unwrap_or_else(|| panic!("{id} is not in {list}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn personal_address_book() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;

    // Without a login the client must be told to sign in again, not that the feature is
    // missing: a 404 here would switch it to the old address book API.
    let (status, _) = h.json(Method::POST, "/api/ab/personal", "", None).await;
    assert_eq!(status, 401);

    let (_, settings) = h.json(Method::POST, "/api/ab/settings", &bob, None).await;
    assert!(settings["max_peer_one_ab"].as_i64().unwrap() > 0);
    let guid = h.personal_guid(&bob).await;
    assert_eq!(h.personal_guid(&bob).await, guid);
    assert_ne!(h.personal_guid(&admin).await, guid);
    assert_eq!(h.shared(&bob).await, json!({ "total": 0, "data": [] }));
    assert_eq!(h.ab_peers(&bob, &guid).await, json!({ "total": 0, "data": [] }));
    assert_eq!(h.ab_tags(&bob, &guid).await, json!([]));

    let add = format!("/api/ab/peer/add/{guid}");
    let update = format!("/api/ab/peer/update/{guid}");
    h.act(
        Method::POST,
        &format!("/api/ab/tag/add/{guid}"),
        &bob,
        json!({ "name": "home", "color": 4294901760u32 }),
    )
    .await;
    // What the client sends is a whole peer, with fields the server has no use for.
    h.act(
        Method::POST,
        &add,
        &bob,
        json!({
            "id": "111222333", "hash": "saved-hash", "password": "must-not-be-kept",
            "username": "gene", "hostname": "gene-mac", "platform": "Mac OS", "alias": "",
            "tags": ["home"], "forceAlwaysRelay": "false", "rdpPort": "", "rdpUsername": "",
            "loginName": "", "device_group_name": "", "note": null, "same_server": null,
        }),
    )
    .await;
    // The admin script sends only what was given on its command line.
    h.act(Method::POST, &add, &bob, json!({ "id": "desk@example.com", "note": "office" }))
        .await;

    let list = h.ab_peers(&bob, &guid).await;
    assert_eq!(list["total"], 2);
    let p = peer(&list, "111222333");
    assert_eq!(p["hash"], "saved-hash");
    assert_eq!(p["password"], "");
    assert_eq!(p["hostname"], "gene-mac");
    assert_eq!(p["platform"], "Mac OS");
    assert_eq!(p["tags"], json!(["home"]));
    assert_eq!(p["note"], "");
    assert!(p.get("same_server").is_none());
    assert_eq!(peer(&list, "desk@example.com")["note"], "office");

    let err = h
        .refused(Method::POST, &add, &bob, json!({ "id": "111222333" }))
        .await;
    assert!(err.contains("already"), "{err}");
    let err = h
        .refused(Method::POST, &add, &bob, json!({ "id": "has space" }))
        .await;
    assert_eq!(err, "Invalid ID");

    // An update changes the fields it names and nothing else.
    h.act(Method::PUT, &update, &bob, json!({ "id": "111222333", "alias": "Mac" }))
        .await;
    h.act(Method::PUT, &update, &bob, json!({ "id": "111222333", "note": "upstairs" }))
        .await;
    h.act(
        Method::PUT,
        &update,
        &bob,
        json!({ "id": "111222333", "tags": ["home", "work"] }),
    )
    .await;
    h.act(
        Method::PUT,
        &update,
        &bob,
        json!({ "id": "111222333", "hash": "newer-hash", "username": "root" }),
    )
    .await;
    let list = h.ab_peers(&bob, &guid).await;
    let p = peer(&list, "111222333");
    assert_eq!(p["alias"], "Mac");
    assert_eq!(p["note"], "upstairs");
    assert_eq!(p["hash"], "newer-hash");
    assert_eq!(p["username"], "root");
    assert_eq!(p["hostname"], "gene-mac");
    assert_eq!(p["tags"], json!(["home", "work"]));
    let err = h
        .refused(Method::PUT, &update, &bob, json!({ "id": "000", "alias": "x" }))
        .await;
    assert!(err.contains("not in the address book"), "{err}");

    // A tag first seen on a peer becomes a tag of the address book.
    let tags = h.ab_tags(&bob, &guid).await;
    assert_eq!(tags[0], json!({ "name": "home", "color": 4294901760u32 }));
    assert_eq!(tags[1]["name"], "work");
    assert!(tags[1]["color"].as_i64().unwrap() > 0);

    // Listing filters, as the admin script sends them.
    let (_, res) = h
        .json(
            Method::GET,
            &format!("/api/ab/peers?ab={guid}&id=%25desk%25&pageSize=30&current=1"),
            &bob,
            None,
        )
        .await;
    assert_eq!(res["total"], 1);
    assert_eq!(res["data"][0]["id"], "desk@example.com");

    // Renaming, recolouring and deleting a tag carry over to the peers that have it.
    let tag = |action: &str| format!("/api/ab/tag/{action}/{guid}");
    h.act(Method::PUT, &tag("rename"), &bob, json!({ "old": "work", "new": "office" }))
        .await;
    h.act(Method::PUT, &tag("update"), &bob, json!({ "name": "office", "color": 255 }))
        .await;
    let err = h
        .refused(Method::PUT, &tag("rename"), &bob, json!({ "old": "office", "new": "home" }))
        .await;
    assert!(err.contains("in use"), "{err}");
    let list = h.ab_peers(&bob, &guid).await;
    assert_eq!(peer(&list, "111222333")["tags"], json!(["home", "office"]));
    assert_eq!(
        h.ab_tags(&bob, &guid).await[1],
        json!({ "name": "office", "color": 255 })
    );
    h.act(Method::DELETE, &format!("/api/ab/tag/{guid}"), &bob, json!(["home"]))
        .await;
    let list = h.ab_peers(&bob, &guid).await;
    assert_eq!(peer(&list, "111222333")["tags"], json!(["office"]));
    assert_eq!(h.ab_tags(&bob, &guid).await.as_array().unwrap().len(), 1);

    // Nobody else gets in, the administrator included.
    for path in [
        format!("/api/ab/peers?ab={guid}"),
        format!("/api/ab/tags/{guid}"),
    ] {
        let (_, res) = h.json(Method::POST, &path, &admin, None).await;
        assert_eq!(res["error"], "Address book not found", "{path}");
    }
    let err = h
        .refused(Method::POST, &add, &admin, json!({ "id": "777" }))
        .await;
    assert_eq!(err, "Address book not found");
    let err = h
        .refused(
            Method::POST,
            "/api/ab/rule",
            &bob,
            json!({ "guid": guid, "rule": 1 }),
        )
        .await;
    assert!(err.contains("personal"), "{err}");

    h.act(
        Method::DELETE,
        &format!("/api/ab/peer/{guid}"),
        &bob,
        json!(["111222333", "not-there"]),
    )
    .await;
    assert_eq!(h.ab_peers(&bob, &guid).await["total"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_address_books() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let carol = h.user(&admin, "carol").await;
    let dave = h.user(&admin, "dave").await;

    let (_, team) = h
        .json(
            Method::POST,
            "/api/ab/shared/add",
            &bob,
            Some(json!({ "name": "Team", "note": "servers", "info": { "password": "pw" } })),
        )
        .await;
    assert_eq!(team["name"], "Team");
    assert_eq!(team["owner"], "bob");
    assert_eq!(team["rule"], 3);
    assert_eq!(team["info"], json!({ "password": "pw" }));
    let guid = team["guid"].as_str().unwrap().to_owned();
    for (name, needle) in [("team", "taken"), ("My address book", "reserved"), ("", "name")] {
        let err = h
            .refused(Method::POST, "/api/ab/shared/add", &carol, json!({ "name": name }))
            .await;
        assert!(err.contains(needle), "{name:?}: {err}");
    }

    let add = format!("/api/ab/peer/add/{guid}");
    h.act(
        Method::POST,
        &add,
        &bob,
        json!({ "id": "900900900", "password": "shared-secret", "hash": "not-kept" }),
    )
    .await;
    let list = h.ab_peers(&bob, &guid).await;
    assert_eq!(peer(&list, "900900900")["password"], "shared-secret");
    assert_eq!(peer(&list, "900900900")["hash"], "");

    // Until a rule says otherwise only the owner and administrators see it.
    assert_eq!(h.shared(&carol).await["total"], 0);
    let (_, res) = h
        .json(Method::POST, &format!("/api/ab/peers?ab={guid}"), &carol, None)
        .await;
    assert_eq!(res["error"], "Address book not found");
    let seen = h.shared(&admin).await;
    assert_eq!((&seen["total"], &seen["data"][0]["rule"]), (&json!(1), &json!(3)));
    // The admin script finds an address book by its exact name.
    let (_, res) = h
        .json(Method::GET, "/api/ab/shared/profiles?name=Team&pageSize=30", &admin, None)
        .await;
    assert_eq!(res["data"][0]["guid"], guid.as_str());
    let (_, res) = h
        .json(Method::GET, "/api/ab/shared/profiles?name=Tea", &admin, None)
        .await;
    assert_eq!(res["total"], 0);

    // Read only.
    let (_, rule) = h
        .json(
            Method::POST,
            "/api/ab/rule",
            &bob,
            Some(json!({ "guid": guid, "user": "carol", "rule": 1 })),
        )
        .await;
    assert_eq!(rule["user"], "carol");
    let carol_rule = rule["guid"].as_str().unwrap().to_owned();
    let seen = h.shared(&carol).await;
    assert_eq!(seen["data"][0]["rule"], 1);
    assert_eq!(seen["data"][0]["owner"], "bob");
    assert_eq!(peer(&h.ab_peers(&carol, &guid).await, "900900900")["password"], "shared-secret");
    let err = h
        .refused(Method::POST, &add, &carol, json!({ "id": "123123123" }))
        .await;
    assert!(err.contains("only read"), "{err}");

    // Read and write, but the rules stay with those who have full control.
    h.act(
        Method::PATCH,
        "/api/ab/rule",
        &bob,
        json!({ "guid": carol_rule, "rule": 2 }),
    )
    .await;
    h.act(Method::POST, &add, &carol, json!({ "id": "123123123" })).await;
    let (_, res) = h
        .json(Method::GET, &format!("/api/ab/rules?ab={guid}"), &carol, None)
        .await;
    assert!(res["error"].as_str().unwrap().contains("full control"), "{res}");
    let err = h
        .refused(
            Method::PATCH,
            "/api/ab/rule",
            &carol,
            json!({ "guid": carol_rule, "rule": 3 }),
        )
        .await;
    assert_eq!(err, "Rule not found");
    let err = h
        .refused(
            Method::PUT,
            "/api/ab/shared/update/profile",
            &carol,
            json!({ "guid": guid, "name": "Mine" }),
        )
        .await;
    assert!(err.contains("full control"), "{err}");

    // A rule for everybody reaches dave; the rule naming carol still decides for her.
    for (body, needle) in [
        (json!({ "guid": guid, "user": "carol", "rule": 3 }), "already"),
        (json!({ "guid": guid, "user": "bob", "rule": 1 }), "owner"),
        (json!({ "guid": guid, "user": "nobody", "rule": 1 }), "not found"),
        (json!({ "guid": guid, "group": "No such group", "rule": 1 }), "group not found"),
        (json!({ "guid": guid, "rule": 4 }), "permission"),
    ] {
        let err = h.refused(Method::POST, "/api/ab/rule", &bob, body).await;
        assert!(err.contains(needle), "{needle}: {err}");
    }
    let (_, everyone) = h
        .json(
            Method::POST,
            "/api/ab/rule",
            &bob,
            Some(json!({ "guid": guid, "rule": 3 })),
        )
        .await;
    assert_eq!(everyone["user"], Value::Null);
    assert_eq!(h.shared(&dave).await["data"][0]["rule"], 3);
    assert_eq!(h.shared(&carol).await["data"][0]["rule"], 2);
    let (_, rules) = h
        .json(
            Method::GET,
            &format!("/api/ab/rules?ab={guid}&pageSize=30&current=1"),
            &dave,
            None,
        )
        .await;
    assert_eq!(rules["total"], 2);
    assert_eq!(rules["data"][0]["rule"], 2);

    // Full control covers the profile and the rules, but not giving the book away or
    // deleting it.
    h.act(
        Method::PUT,
        "/api/ab/shared/update/profile",
        &dave,
        json!({ "guid": guid, "name": "Servers", "note": "" }),
    )
    .await;
    let seen = h.shared(&bob).await;
    assert_eq!(seen["data"][0]["name"], "Servers");
    assert_eq!(seen["data"][0]["note"], "");
    assert_eq!(seen["data"][0]["info"], json!({ "password": "pw" }));
    let err = h
        .refused(
            Method::PUT,
            "/api/ab/shared/update/profile",
            &dave,
            json!({ "guid": guid, "owner": "dave" }),
        )
        .await;
    assert!(err.contains("owner"), "{err}");
    let err = h
        .refused(Method::DELETE, "/api/ab/shared", &dave, json!([guid]))
        .await;
    assert!(err.contains("owner"), "{err}");
    h.act(
        Method::DELETE,
        "/api/ab/rules",
        &dave,
        json!([everyone["guid"]]),
    )
    .await;
    assert_eq!(h.shared(&dave).await["total"], 0);

    // The owner passes it on; the new owner's own rule is no longer needed.
    h.act(
        Method::PUT,
        "/api/ab/shared/update/profile",
        &bob,
        json!({ "guid": guid, "owner": "carol" }),
    )
    .await;
    assert_eq!(h.shared(&bob).await["total"], 0);
    let seen = h.shared(&carol).await;
    assert_eq!((&seen["data"][0]["owner"], &seen["data"][0]["rule"]), (&json!("carol"), &json!(3)));
    let (_, rules) = h
        .json(Method::GET, &format!("/api/ab/rules?ab={guid}"), &carol, None)
        .await;
    assert_eq!(rules["total"], 0);

    // When the owner's account is deleted, the book and its entries stay, with the
    // administrator who deleted it.
    let (_, users) = h.json(Method::GET, "/api/users?name=carol", &admin, None).await;
    let carol_guid = users["data"][0]["guid"].as_str().unwrap().to_owned();
    let carol_personal = h.personal_guid(&carol).await;
    let (status, _) = h
        .send(Method::DELETE, &format!("/api/users/{carol_guid}"), &admin, None)
        .await;
    assert_eq!(status, 200);
    let seen = h.shared(&admin).await;
    assert_eq!(seen["data"][0]["owner"], "admin");
    assert_eq!(h.ab_peers(&admin, &guid).await["total"], 2);
    assert!(h.yd.db.ab_by_guid(&carol_personal).await.unwrap().is_none());

    h.act(Method::DELETE, "/api/ab/shared", &admin, json!([guid])).await;
    assert_eq!(h.shared(&admin).await["total"], 0);
    let (_, res) = h
        .json(Method::POST, &format!("/api/ab/peers?ab={guid}"), &admin, None)
        .await;
    assert_eq!(res["error"], "Address book not found");
}

#[tokio::test(flavor = "multi_thread")]
async fn address_book_of_older_clients() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;

    let (_, res) = h.json(Method::GET, "/api/ab", &admin, None).await;
    let data: Value = serde_json::from_str(res["data"].as_str().unwrap()).unwrap();
    assert_eq!(data["peers"], json!([]));

    // The whole book in one request: JSON in a string, with the colours in another.
    let book = json!({
        "tags": ["home", "lab"],
        "peers": [
            { "id": "111222333", "hash": "h1", "username": "gene", "hostname": "gene-mac",
              "platform": "Mac OS", "alias": "Mac", "tags": ["home"] },
            { "id": "444555666", "hash": "", "username": "", "hostname": "", "platform": "",
              "alias": "", "tags": [] },
        ],
        "tag_colors": json!({ "home": 4278190335u32, "lab": 4294901760u32 }).to_string(),
    });
    h.act(Method::POST, "/api/ab", &admin, json!({ "data": book.to_string() }))
        .await;
    let (_, res) = h.json(Method::GET, "/api/ab", &admin, None).await;
    let data: Value = serde_json::from_str(res["data"].as_str().unwrap()).unwrap();
    assert_eq!(data["tags"], json!(["home", "lab"]));
    assert_eq!(data["peers"][0], book["peers"][0]);
    assert_eq!(data["peers"].as_array().unwrap().len(), 2);
    let colors: Value = serde_json::from_str(data["tag_colors"].as_str().unwrap()).unwrap();
    assert_eq!(colors, json!({ "home": 4278190335u32, "lab": 4294901760u32 }));

    // It is the same address book a current client opens.
    let guid = h.personal_guid(&admin).await;
    let list = h.ab_peers(&admin, &guid).await;
    assert_eq!(peer(&list, "111222333")["alias"], "Mac");

    // Saving again replaces everything.
    let book = json!({ "tags": [], "peers": [{ "id": "777888999" }], "tag_colors": "{}" });
    h.act(Method::POST, "/api/ab", &admin, json!({ "data": book.to_string() }))
        .await;
    let list = h.ab_peers(&admin, &guid).await;
    assert_eq!(list["total"], 1);
    assert_eq!(h.ab_tags(&admin, &guid).await, json!([]));
    let err = h
        .refused(Method::POST, "/api/ab", &admin, json!({ "data": "not json" }))
        .await;
    assert!(err.contains("could not be read"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn group_tab() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let bob_user = h.yd.db.user_by_name("bob").await.unwrap().unwrap();

    for (id, uuid, hostname) in [
        ("111222333", b"uid-1".as_slice(), "bob-pc"),
        ("444555666", b"uid-2".as_slice(), "spare-box"),
    ] {
        h.register_peer(id, uuid).await;
        let (_, text) = h
            .send(
                Method::POST,
                "/api/sysinfo",
                "",
                Some(json!({
                    "id": id, "uuid": b64(uuid), "hostname": hostname, "username": "bob",
                    "os": "windows / Windows 11 Pro",
                })),
            )
            .await;
        assert_eq!(text, "SYSINFO_UPDATED");
    }
    h.yd.db.assign_device("111222333", Some(bob_user.id)).await.unwrap();

    // What the client asks for when its group tab opens.
    let peers = "/api/peers?current=1&pageSize=100&accessible=&status=1";
    let (_, res) = h.json(Method::GET, peers, &bob, None).await;
    assert_eq!(res["total"], 1);
    assert_eq!(
        res["data"][0],
        json!({
            "id": "111222333",
            "info": { "username": "bob", "os": "windows / Windows 11 Pro", "device_name": "bob-pc" },
            "status": 1,
            "user": bob_user.guid,
            "user_name": "bob",
            "device_group_name": "",
            "note": "",
        })
    );
    let (_, res) = h.json(Method::GET, peers, &admin, None).await;
    assert_eq!(res["total"], 2);
    let users = "/api/users?current=1&pageSize=100&accessible=&status=1";
    let (_, res) = h.json(Method::GET, users, &bob, None).await;
    // Both are in the default group.
    assert_eq!((&res["total"], &res["data"][1]["name"]), (&json!(2), &json!("bob")));
    let (_, res) = h.json(Method::GET, users, &admin, None).await;
    assert_eq!(res["total"], 2);
    let (status, res) = h
        .json(
            Method::GET,
            "/api/device-group/accessible?current=1&pageSize=100",
            &bob,
            None,
        )
        .await;
    assert_eq!((status, res), (200, json!({ "total": 0, "data": [] })));
    let (status, _) = h.json(Method::GET, peers, "", None).await;
    assert_eq!(status, 401);

    // In an address book, a device the user may see shows what it reported itself; one
    // they may not see shows only what was saved with the entry.
    let guid = h.personal_guid(&bob).await;
    for id in ["111222333", "444555666"] {
        h.act(
            Method::POST,
            &format!("/api/ab/peer/add/{guid}"),
            &bob,
            json!({ "id": id, "hostname": "remembered" }),
        )
        .await;
    }
    let list = h.ab_peers(&bob, &guid).await;
    let own = peer(&list, "111222333");
    assert_eq!(own["hostname"], "bob-pc");
    assert_eq!(own["platform"], "Windows");
    assert_eq!(own["same_server"], true);
    let other = peer(&list, "444555666");
    assert_eq!(other["hostname"], "remembered");
    assert!(other.get("same_server").is_none());
}
