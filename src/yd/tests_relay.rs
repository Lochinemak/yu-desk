//! Relays, the IP location settings, the API's answers to other sites' pages, and the
//! client setup people copy into their clients.

use super::tests::{harness, harness_at, Harness, ADMIN_PASSWORD};
use hbb_common::tokio;
use reqwest::Method;
use serde_json::{json, Value};

impl Harness {
    async fn call(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Value {
        let (status, v) = self.json(method, path, token, body).await;
        assert_eq!(status, 200, "{path}: {v}");
        v
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_list_and_choice() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let v = h.call(Method::GET, "/api/relays", &admin, None).await;
    assert_eq!(v["source"], "args");
    assert_eq!(v["relays"], json!([]));
    assert_eq!(h.call(Method::GET, "/api/relays", &bob, None).await["error"], "Admin required!");

    // One relay that answers, one that does not.
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_host = up.local_addr().unwrap().to_string();
    let down = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let down_host = down.local_addr().unwrap().to_string();
    drop(down);
    let list = json!({ "relays": [
        { "host": up_host, "note": "home", "lat": 35.7, "lon": 139.7 },
        { "host": down_host },
        { "host": "spare.example.com", "enabled": false },
    ]});
    let v = h.call(Method::PUT, "/api/relays", &admin, Some(list)).await;
    assert_eq!(v["source"], "console");
    let relays = v["relays"].as_array().unwrap();
    assert_eq!(relays.len(), 3);
    assert_eq!(relays[0]["online"], true, "{v}");
    assert_eq!(relays[0]["place_from"], "manual");
    assert_eq!(relays[1]["online"], false, "{v}");
    assert_eq!(relays[2]["enabled"], false);

    // The one that answers gets the connection; the disabled one never does.
    let t = h
        .call(Method::POST, "/api/relays/test", &admin, Some(json!({ "a": "8.8.8.8", "b": "192.168.1.2" })))
        .await;
    assert_eq!(t["relay"], up_host.as_str(), "{t}");
    assert_eq!(t["reason"], "only");
    assert!(t["a"].is_null(), "no database is loaded: {t}");
    let picked = h.yd.relays.pick(&|_| None, "1.1.1.1".parse().unwrap(), "1.0.0.1".parse().unwrap());
    assert_eq!(picked.map(|x| x.0), Some(up_host.clone()));

    for (body, needle) in [
        (json!({ "relays": [{ "host": "http://x" }] }), "Not a relay address"),
        (json!({ "relays": [{ "host": "a.example.com" }, { "host": "A.example.com" }] }), "twice"),
        (json!({ "relays": [{ "host": "a.example.com", "lat": 10.0 }] }), "both"),
        (json!({ "relays": [{ "host": "a.example.com", "lat": 100.0, "lon": 0.0 }] }), "both"),
    ] {
        let v = h.call(Method::PUT, "/api/relays", &admin, Some(body)).await;
        assert!(v["error"].as_str().unwrap_or_default().contains(needle), "{v}");
    }
    let v = h.call(Method::POST, "/api/relays/test", &admin, Some(json!({ "a": "x", "b": "1.1.1.1" }))).await;
    assert!(v["error"].as_str().unwrap().contains("Not an IP"), "{v}");

    // An empty list goes back to the command line's.
    let v = h.call(Method::PUT, "/api/relays", &admin, Some(json!({ "relays": [] }))).await;
    assert_eq!(v["source"], "args");
    assert!(h.yd.relays.pick(&|_| None, "1.1.1.1".parse().unwrap(), "1.0.0.1".parse().unwrap()).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn location_database_settings() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let v = h.call(Method::GET, "/api/settings/geoip", &admin, None).await;
    assert_eq!(v["auto"], false);
    // `error` would read as a refusal to clients and the console.
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(v["loaded"], false);
    let v = h.call(Method::PUT, "/api/settings/geoip", &admin, Some(json!({ "auto": true }))).await;
    assert_eq!(v["auto"], true);
    assert_eq!(h.call(Method::GET, "/api/settings/geoip", &admin, None).await["auto"], true);
    let bob = h.user(&admin, "bob").await;
    let v = h.call(Method::PUT, "/api/settings/geoip", &bob, Some(json!({ "auto": false }))).await;
    assert_eq!(v["error"], "Admin required!");
}

#[tokio::test(flavor = "multi_thread")]
async fn other_sites_pages() {
    let h = harness(None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let preflight = |origin: &'static str| {
        h.http
            .request(Method::OPTIONS, h.url("/api/login"))
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .header("access-control-request-private-network", "true")
            .send()
    };
    let allowed = |r: &reqwest::Response| {
        r.headers().get("access-control-allow-origin").map(|v| v.to_str().unwrap().to_owned())
    };
    // Off by default.
    let r = preflight("https://rustdesk.com").await.unwrap();
    assert_eq!(allowed(&r), None);

    let v = h
        .call(
            Method::PUT,
            "/api/settings/web-client",
            &admin,
            Some(json!({ "public": true, "origins": ["https://desk.example.org/", " "] })),
        )
        .await;
    assert_eq!(v, json!({ "public": true, "origins": ["https://desk.example.org"] }));
    let r = preflight("https://rustdesk.com").await.unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(allowed(&r).as_deref(), Some("https://rustdesk.com"));
    assert_eq!(r.headers()["access-control-allow-credentials"], "true");
    assert_eq!(r.headers()["access-control-allow-private-network"], "true");
    assert!(r.headers()["access-control-allow-headers"].to_str().unwrap().contains("Authorization"));
    assert_eq!(allowed(&preflight("https://desk.example.org").await.unwrap()).as_deref(), Some("https://desk.example.org"));
    assert_eq!(allowed(&preflight("https://evil.example").await.unwrap()), None);

    // The real request carries it too, and only for the API.
    let r = h
        .http
        .get(h.url("/api/login-options"))
        .header("origin", "https://rustdesk.com")
        .send()
        .await
        .unwrap();
    assert_eq!(allowed(&r).as_deref(), Some("https://rustdesk.com"));
    assert_eq!(r.headers()["vary"], "Origin");
    let r = h.http.get(h.url("/")).header("origin", "https://rustdesk.com").send().await.unwrap();
    assert_eq!(allowed(&r), None);

    let v = h
        .call(Method::PUT, "/api/settings/web-client", &admin, Some(json!({ "origins": ["desk.example.org"] })))
        .await;
    assert!(v["error"].as_str().unwrap().contains("Not an origin"), "{v}");
    let v = h.call(Method::PUT, "/api/settings/web-client", &admin, Some(json!({ "public": false }))).await;
    assert_eq!(v, json!({ "public": false, "origins": [] }));
    assert_eq!(allowed(&preflight("https://rustdesk.com").await.unwrap()), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_setup() {
    let h = harness_at(None, "https://desk.example.com:8443").await;
    std::fs::write(&h.yd.cfg.key_file, "svqFcMT4joeU8nJmy5E78UiZebE+TczzwNamMlPbYx4=\n").unwrap();
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = h.user(&admin, "bob").await;
    let v = h.call(Method::GET, "/api/client-config", &bob, None).await;
    assert_eq!(v["host"], "desk.example.com", "{v}");
    assert_eq!(v["api"], "https://desk.example.com:8443");
    assert_eq!(v["relay"], "");
    assert_eq!(v["key"], "svqFcMT4joeU8nJmy5E78UiZebE+TczzwNamMlPbYx4=");
    let config = v["config"].as_str().unwrap();
    let reversed: String = config.chars().rev().collect();
    let decoded: Value =
        serde_json::from_slice(&base64::decode_config(&reversed, base64::URL_SAFE).unwrap()).unwrap();
    assert_eq!(decoded["host"], "desk.example.com");
    assert_eq!(decoded["key"], v["key"]);
    assert_eq!(v["file_name"], format!("rustdesk-licensed-{config}.exe"));
    assert_eq!(v["file_name_ok"], true);
    assert!(v["qr"].as_str().unwrap().contains("<svg"), "{v}");
    // Signed out: only when shared.
    let (_, v) = h.json(Method::GET, "/api/client-config/public", "", None).await;
    assert_eq!(v["error"], "The client setup is not shared");
    let (status, _) = h.json(Method::GET, "/api/client-config", "", None).await;
    assert_eq!(status, 401);

    let v = h
        .call(
            Method::PUT,
            "/api/settings/client-config",
            &admin,
            Some(json!({ "host": " id.example.com:21116 ", "api": "https://api.example.com/", "public": true })),
        )
        .await;
    assert_eq!(v["settings"]["host"], "id.example.com:21116", "{v}");
    assert_eq!(v["settings"]["api"], "https://api.example.com");
    assert_eq!(v["default_host"], "desk.example.com");
    let (_, v) = h.json(Method::GET, "/api/client-config/public", "", None).await;
    assert_eq!((&v["host"], &v["api"]), (&json!("id.example.com:21116"), &json!("https://api.example.com")), "{v}");
    for (body, needle) in [
        (json!({ "host": "https://x" }), "host or host:port"),
        (json!({ "relay": "a b" }), "host or host:port"),
        (json!({ "api": "desk.example.com" }), "https://"),
    ] {
        let v = h.call(Method::PUT, "/api/settings/client-config", &admin, Some(body)).await;
        assert!(v["error"].as_str().unwrap_or_default().contains(needle), "{v}");
    }
    let v = h.call(Method::PUT, "/api/settings/client-config", &bob, Some(json!({ "public": false }))).await;
    assert_eq!(v["error"], "Admin required!");
}
