//! Starts the real hbbs binary and talks to it the way a client does: register over UDP or on
//! a TCP or WebSocket connection, change the id over TCP, report in over HTTP, encrypt the TCP
//! connection, and reach the API through it.

use hbb_common::{
    config::Config,
    protobuf::Message as _,
    rendezvous_proto::{register_pk_response::Result as RkResult, *},
    tcp::FramedStream,
    tokio,
    udp::FramedSocket,
};
use sodiumoxide::crypto::{box_, secretbox, sign};
use std::{
    net::{SocketAddr, TcpListener, UdpSocket},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Server {
    child: Child,
    port: u16,
    dir: tempfile::TempDir,
}

const ADMIN_PASSWORD: &str = "wire-test-password";

impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// hbbs takes the two ports below its own and the one two above, so all must be free.
/// Candidates are taken from below the range the system hands out to outgoing connections,
/// so that nothing else is likely to grab one between this check and hbbs binding it.
/// Each call draws a new candidate: tests in the same process must not race for one port.
fn free_base_port() -> Option<u16> {
    static DRAWS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let draw = DRAWS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let seed = std::process::id()
        .wrapping_mul(2_654_435_761)
        .wrapping_add(draw.wrapping_mul(7919));
    let port = 10_000 + (seed % 20_000) as u16;
    let tcp_free = [port - 2, port - 1, port, port + 2]
        .iter()
        .all(|p| TcpListener::bind(("0.0.0.0", *p)).is_ok());
    (tcp_free && UdpSocket::bind(("0.0.0.0", port)).is_ok()).then_some(port)
}

async fn try_start(port: u16) -> Option<Server> {
    let dir = tempfile::tempdir().unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_hbbs"))
        .current_dir(dir.path())
        .args(["-p", &port.to_string()])
        .env("ADMIN_PASSWORD", ADMIN_PASSWORD)
        .env_remove("DB_URL")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        child,
        port,
        dir,
    };
    let started = Instant::now();
    let api = format!("http://127.0.0.1:{}/api/login-options", port - 2);
    while started.elapsed() < Duration::from_secs(30) {
        if let Ok(resp) = reqwest::get(&api).await {
            if resp.status().is_success() {
                return Some(server);
            }
        }
        // It exits at once if one of its ports was taken after all.
        if let Ok(Some(_)) = server.child.try_wait() {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

async fn start_server() -> Server {
    for _ in 0..20 {
        let Some(port) = free_base_port() else {
            continue;
        };
        if let Some(server) = try_start(port).await {
            return server;
        }
    }
    panic!("hbbs did not start");
}

fn register_pk(id: &str, old_id: &str, uuid: &[u8], pk: &[u8]) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_register_pk(RegisterPk {
        id: id.to_owned(),
        old_id: old_id.to_owned(),
        uuid: uuid.to_vec().into(),
        pk: pk.to_vec().into(),
        ..Default::default()
    });
    msg
}

async fn udp_register(addr: SocketAddr, id: &str, uuid: &[u8]) -> RkResult {
    let mut socket = FramedSocket::new(Config::get_any_listen_addr(true))
        .await
        .unwrap();
    socket
        .send(&register_pk(id, "", uuid, b"a-public-key"), addr)
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("no reply to RegisterPk");
    let (bytes, _) = reply.unwrap().unwrap();
    let msg = RendezvousMessage::parse_from_bytes(&bytes).unwrap();
    match msg.union {
        Some(rendezvous_message::Union::RegisterPkResponse(r)) => r.result.enum_value().unwrap(),
        other => panic!("unexpected reply {other:?}"),
    }
}

/// The next message that is not the server's offer to encrypt, which clients that do not
/// take it up skip in the same way.
async fn next_message(stream: &mut FramedStream) -> Option<RendezvousMessage> {
    for _ in 0..2 {
        let bytes = stream.next_timeout(5000).await?.ok()?;
        let msg = RendezvousMessage::parse_from_bytes(&bytes).ok()?;
        if !matches!(msg.union, Some(rendezvous_message::Union::KeyExchange(_))) {
            return Some(msg);
        }
    }
    None
}

/// The key clients are configured with, as hbbs wrote it next to its database.
fn server_key(server: &Server) -> sign::PublicKey {
    let text = std::fs::read_to_string(server.dir.path().join("id_ed25519.pub")).unwrap();
    sign::PublicKey::from_slice(&base64::decode(text.trim()).unwrap()).unwrap()
}

/// What a signed-in client does before it sends anything: waits for the server's offer,
/// checks that it is signed with the configured key, and answers with a sealed session key.
async fn connect_encrypted(addr: SocketAddr, server_pk: &sign::PublicKey) -> FramedStream {
    let mut stream = FramedStream::new(addr, None, 5000).await.unwrap();
    let bytes = stream
        .next_timeout(5000)
        .await
        .expect("the server did not offer a key exchange")
        .unwrap();
    let msg = RendezvousMessage::parse_from_bytes(&bytes).unwrap();
    let Some(rendezvous_message::Union::KeyExchange(ex)) = msg.union else {
        panic!("the first message is not a key exchange");
    };
    assert_eq!(ex.keys.len(), 1);
    let their_pk = sign::verify(&ex.keys[0], server_pk).expect("not signed by the server key");
    let their_pk = box_::PublicKey::from_slice(&their_pk).unwrap();
    let (our_pk, our_sk) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sealed = box_::seal(&key.0, &nonce, &their_pk, &our_sk);
    let mut answer = RendezvousMessage::new();
    answer.set_key_exchange(KeyExchange {
        keys: vec![our_pk.0.to_vec().into(), sealed.into()],
        ..Default::default()
    });
    stream.send(&answer).await.unwrap();
    stream.set_key(key);
    stream
}

async fn tunnel(
    stream: &mut FramedStream,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Option<HttpProxyResponse> {
    let mut msg = RendezvousMessage::new();
    msg.set_http_proxy_request(HttpProxyRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| HeaderEntry {
                name: name.to_string(),
                value: value.to_string(),
                ..Default::default()
            })
            .collect(),
        body: body.as_bytes().to_vec().into(),
        ..Default::default()
    });
    stream.send(&msg).await.unwrap();
    match next_message(stream).await?.union {
        Some(rendezvous_message::Union::HttpProxyResponse(resp)) => Some(resp),
        other => panic!("unexpected reply {other:?}"),
    }
}

/// What the desktop client does when the user types a new id.
async fn tcp_change_id(addr: SocketAddr, old_id: &str, new_id: &str, uuid: &[u8]) -> RkResult {
    let mut stream = FramedStream::new(addr, None, 5000).await.unwrap();
    stream
        .send(&register_pk(new_id, old_id, uuid, b""))
        .await
        .unwrap();
    let msg = next_message(&mut stream)
        .await
        .expect("no reply to the id change");
    match msg.union {
        Some(rendezvous_message::Union::RegisterPkResponse(r)) => r.result.enum_value().unwrap(),
        other => panic!("unexpected reply {other:?}"),
    }
}

async fn sysinfo(server: &Server, id: &str, uuid: &[u8]) -> String {
    reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}/api/sysinfo", server.port - 2))
        .json(&serde_json::json!({
            "id": id, "uuid": base64::encode(uuid), "hostname": "wire-test",
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn register_then_change_id() {
    let server = start_server().await;
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let uuid = b"wire-test-machine-uid";

    assert_eq!(udp_register(addr, "123456789", uuid).await, RkResult::OK);
    assert_eq!(sysinfo(&server, "123456789", uuid).await, "SYSINFO_UPDATED");

    assert_eq!(
        tcp_change_id(addr, "123456789", "bad id", uuid).await,
        RkResult::INVALID_ID_FORMAT
    );
    assert_eq!(
        tcp_change_id(addr, "123456789", "my-laptop", b"someone-else").await,
        RkResult::UUID_MISMATCH
    );
    assert_eq!(
        tcp_change_id(addr, "123456789", "my-laptop", uuid).await,
        RkResult::OK
    );

    // The old id is free again and the device is known under the new one.
    assert_eq!(sysinfo(&server, "123456789", uuid).await, "ID_NOT_FOUND");
    assert_eq!(sysinfo(&server, "my-laptop", uuid).await, "SYSINFO_UPDATED");
    // Registering again under the new id, as the client does next, is accepted.
    assert_eq!(udp_register(addr, "my-laptop", uuid).await, RkResult::OK);
    // Another machine cannot take the name now.
    assert_eq!(udp_register(addr, "987654321", b"second-machine").await, RkResult::OK);
    assert_eq!(
        tcp_change_id(addr, "987654321", "My-Laptop", b"second-machine").await,
        RkResult::ID_EXISTS
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_connection_and_api_tunnel() {
    let server = start_server().await;
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let server_pk = server_key(&server);

    // Once the exchange is done, requests and replies travel sealed.
    let mut stream = connect_encrypted(addr, &server_pk).await;
    let mut msg = RendezvousMessage::new();
    msg.set_test_nat_request(TestNatRequest::default());
    stream.send(&msg).await.unwrap();
    let reply = next_message(&mut stream).await.expect("no sealed reply");
    assert!(matches!(
        reply.union,
        Some(rendezvous_message::Union::TestNatResponse(_))
    ));

    // The API through the same kind of connection, for networks that block its own port.
    let mut stream = connect_encrypted(addr, &server_pk).await;
    let resp = tunnel(&mut stream, "GET", "/api/login-options", &[], "")
        .await
        .unwrap();
    assert_eq!((resp.status, &resp.body[..]), (200, &b"[]"[..]));
    assert_eq!(resp.headers[0].name, "content-type");
    let login = serde_json::json!({
        "username": "admin", "password": ADMIN_PASSWORD, "type": "account",
    });
    let resp = tunnel(&mut stream, "POST", "/api/login", &[], &login.to_string())
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = body["access_token"].as_str().expect("signed in").to_owned();
    let resp = tunnel(
        &mut stream,
        "POST",
        "/api/currentUser",
        &[("Authorization", &format!("Bearer {token}"))],
        "{}",
    )
    .await
    .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!((resp.status, &body["name"]), (200, &serde_json::json!("admin")));
    let resp = tunnel(&mut stream, "POST", "/api/currentUser", &[], "{}")
        .await
        .unwrap();
    assert_eq!(resp.status, 401);
    // Nothing but the API, and nothing the API does not serve.
    let resp = tunnel(&mut stream, "GET", "/index.html", &[], "").await.unwrap();
    assert!(!resp.error.is_empty());
    let resp = tunnel(&mut stream, "GET", "/api/no-such-thing", &[], "")
        .await
        .unwrap();
    assert_eq!(resp.status, 404);

    // A login must not cross the network in the clear: without the exchange there is no
    // tunnel, only a closed connection.
    let mut plain = FramedStream::new(addr, None, 5000).await.unwrap();
    assert!(tunnel(&mut plain, "GET", "/api/login-options", &[], "")
        .await
        .is_none());

    // A frame sealed with the wrong key ends the connection instead of being acted on.
    let mut stream = connect_encrypted(addr, &server_pk).await;
    stream.set_key(secretbox::gen_key());
    let mut msg = RendezvousMessage::new();
    msg.set_test_nat_request(TestNatRequest::default());
    stream.send(&msg).await.unwrap();
    assert!(stream.next_timeout(5000).await.is_none());
}

/// A device as hbbs sees one: registered over UDP, and reachable on that socket for what
/// the server passes on to it.
async fn udp_device(addr: SocketAddr, id: &str, uuid: &[u8]) -> FramedSocket {
    let mut socket = FramedSocket::new(Config::get_any_listen_addr(true))
        .await
        .unwrap();
    socket
        .send(&register_pk(id, "", uuid, b"a-public-key"), addr)
        .await
        .unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_register_peer(RegisterPeer {
        id: id.to_owned(),
        ..Default::default()
    });
    socket.send(&msg, addr).await.unwrap();
    socket
}

/// The next thing the server passes on to the device, skipping its replies to the
/// registration.
async fn passed_on(device: &mut FramedSocket) -> Option<rendezvous_message::Union> {
    use rendezvous_message::Union::*;
    for _ in 0..6 {
        let reply = tokio::time::timeout(Duration::from_secs(3), device.next())
            .await
            .ok()?;
        let (bytes, _) = reply?.ok()?;
        match RendezvousMessage::parse_from_bytes(&bytes).ok()?.union {
            Some(RegisterPkResponse(_)) | Some(RegisterPeerResponse(_)) => continue,
            other => return other,
        }
    }
    None
}

struct Api {
    base: String,
    http: reqwest::Client,
}

impl Api {
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
        body: serde_json::Value,
    ) -> serde_json::Value {
        let resp = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let text = resp.text().await.unwrap();
        let value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        assert!(value.get("error").is_none(), "{path}: {value}");
        value
    }

    async fn login(&self, name: &str, password: &str) -> String {
        let body = serde_json::json!({ "username": name, "password": password });
        let res = self.call(reqwest::Method::POST, "/api/login", "", body).await;
        res["access_token"].as_str().unwrap().to_owned()
    }
}

fn punch_request(id: &str, token: &str, key: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: id.to_owned(),
        token: token.to_owned(),
        licence_key: key.to_owned(),
        nat_type: NatType::ASYMMETRIC.into(),
        version: "1.4.6".to_owned(),
        ..Default::default()
    });
    msg
}

fn relay_request(id: &str, token: &str, key: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        id: id.to_owned(),
        token: token.to_owned(),
        licence_key: key.to_owned(),
        uuid: "0b0d7a43-5d9c-4a38-9d0e-5b0c33b0f4a1".to_owned(),
        relay_server: "127.0.0.1".to_owned(),
        secure: true,
        // Only the server may say what the controlling side is allowed to do.
        control_permissions: Some(ControlPermissions {
            permissions: 2,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    });
    msg
}

/// Sends the request as somebody signed in with `token` does, or as somebody who is not
/// when it is empty, and returns the reason if the server refuses there and then.
async fn ask(
    addr: SocketAddr,
    server_pk: &sign::PublicKey,
    token: &str,
    request: RendezvousMessage,
) -> Option<String> {
    let mut stream = if token.is_empty() {
        FramedStream::new(addr, None, 5000).await.unwrap()
    } else {
        connect_encrypted(addr, server_pk).await
    };
    stream.send(&request).await.unwrap();
    for _ in 0..2 {
        let bytes = stream.next_timeout(1500).await?.ok()?;
        match RendezvousMessage::parse_from_bytes(&bytes).ok()?.union {
            Some(rendezvous_message::Union::KeyExchange(_)) => continue,
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => {
                // Refusals for other reasons carry a code instead of words.
                if r.other_failure.is_empty() {
                    return Some(format!("{:?}", r.failure));
                }
                return Some(r.other_failure);
            }
            Some(rendezvous_message::Union::RelayResponse(r)) => return Some(r.refuse_reason),
            other => panic!("unexpected reply {other:?}"),
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread")]
async fn only_those_allowed_are_put_through() {
    use reqwest::Method;
    use serde_json::json;

    let server = start_server().await;
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let server_pk = server_key(&server);
    // The key every client of this server is configured with, sent along as it sends it.
    let key = base64::encode(server_pk.0);
    let key = key.as_str();
    let api = Api {
        base: format!("http://127.0.0.1:{}", server.port - 2),
        http: reqwest::Client::new(),
    };
    let id = "200000001";
    let mut device = udp_device(addr, id, b"wire-test-device").await;
    assert!(passed_on(&mut device).await.is_none());

    let admin = api.login("admin", ADMIN_PASSWORD).await;
    for (name, group) in [("bob", "Default"), ("carol", "Family")] {
        if group != "Default" {
            api.call(Method::POST, "/api/user-groups", &admin, json!({ "name": group }))
                .await;
        }
        api.call(
            Method::POST,
            "/api/users",
            &admin,
            json!({ "name": name, "password": "wire-user-password", "group_name": group }),
        )
        .await;
    }
    let bob = api.login("bob", "wire-user-password").await;

    // A device nobody owns: anybody is put through, as on a server without accounts.
    // Controller and device share an address here, so the server asks the device for its
    // local addresses instead of having it punch a hole.
    assert_eq!(ask(addr, &server_pk, "", punch_request(id, "", key)).await, None);
    match passed_on(&mut device).await {
        Some(rendezvous_message::Union::FetchLocalAddr(m)) => {
            assert!(m.control_permissions.is_none());
            // Nobody signed in: no account for the device to name in its audit records.
            assert!(m.controlled_context.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }

    // Once it is carol's, it takes a login that her group lets in.
    let devices = api
        .call(Method::GET, &format!("/api/devices?id={id}"), &admin, json!({}))
        .await;
    let guid = devices["data"][0]["guid"].as_str().unwrap().to_owned();
    api.call(
        Method::POST,
        &format!("/api/devices/{guid}/assign"),
        &admin,
        json!({ "type": "user_name", "value": "carol" }),
    )
    .await;
    for request in [punch_request, relay_request] {
        let reason = ask(addr, &server_pk, "", request(id, "", key)).await.unwrap();
        assert!(reason.contains("log in"), "{reason}");
        let reason = ask(addr, &server_pk, &bob, request(id, &bob, key)).await.unwrap();
        assert!(reason.contains("not allowed"), "{reason}");
    }
    assert!(passed_on(&mut device).await.is_none());

    // A rule lets bob in, and his group's control role travels with the connection.
    api.call(
        Method::POST,
        "/api/control-roles",
        &admin,
        json!({ "name": "View only", "permissions": { "keyboard": false } }),
    )
    .await;
    let groups = api.call(Method::GET, "/api/user-groups", &admin, json!({})).await;
    let guid_of = |name: &str| {
        let group = groups["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == name)
            .unwrap();
        group["guid"].as_str().unwrap().to_owned()
    };
    api.call(
        Method::PATCH,
        &format!("/api/user-groups/{}", guid_of("Default")),
        &admin,
        json!({ "control_role": "View only" }),
    )
    .await;
    api.call(
        Method::PATCH,
        &format!("/api/user-groups/{}", guid_of("Family")),
        &admin,
        json!({ "allowed_incomings": [{ "type": 2, "name": "bob" }] }),
    )
    .await;

    assert_eq!(ask(addr, &server_pk, &bob, punch_request(id, &bob, key)).await, None);
    match passed_on(&mut device).await {
        Some(rendezvous_message::Union::FetchLocalAddr(m)) => {
            assert_eq!(m.control_permissions.as_ref().map(|x| x.permissions), Some(1));
            let audit_ref = m.controlled_context.as_ref().map(|x| x.conn_audit_ref.clone());
            assert_eq!(audit_ref.map(|x| x.len()), Some(36));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(ask(addr, &server_pk, &bob, relay_request(id, &bob, key)).await, None);
    match passed_on(&mut device).await {
        Some(rendezvous_message::Union::RequestRelay(m)) => {
            // The login stays with the server, and so does the last word on permissions.
            assert_eq!(m.token, "");
            assert_eq!(m.control_permissions.as_ref().map(|x| x.permissions), Some(1));
            assert_eq!(m.uuid, "0b0d7a43-5d9c-4a38-9d0e-5b0c33b0f4a1");
            assert!(m.controlled_context.is_some());
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn deployment_is_enforced_on_registration() {
    use reqwest::Method;
    use serde_json::json;

    let server = start_server().await;
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let api = Api {
        base: format!("http://127.0.0.1:{}", server.port - 2),
        http: reqwest::Client::new(),
    };
    let known = b"registered-before";
    assert_eq!(udp_register(addr, "500000001", known).await, RkResult::OK);
    let admin = api.login("admin", ADMIN_PASSWORD).await;
    api.call(Method::PUT, "/api/settings/access", &admin, json!({ "require_deploy": true }))
        .await;

    // Devices registered before keep working; new ones are told to deploy first.
    assert_eq!(udp_register(addr, "500000001", known).await, RkResult::OK);
    let fresh = b"never-deployed";
    assert_eq!(udp_register(addr, "500000002", fresh).await, RkResult::NOT_DEPLOYED);

    // `rustdesk --deploy --token <token>`, with a token made for it.
    let token = api
        .call(
            Method::POST,
            "/api/tokens",
            &admin,
            json!({ "name": "deploy", "permissions": [0x0209] }),
        )
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = api
        .call(
            Method::POST,
            "/api/devices/deploy",
            &token,
            json!({ "id": "500000002", "uuid": base64::encode(fresh), "pk": base64::encode([1u8; 32]) }),
        )
        .await;
    assert_eq!(res["result"], "OK");
    assert_eq!(udp_register(addr, "500000002", fresh).await, RkResult::OK);
}

/// Behind a reverse proxy (WSS), the WebSocket port and the API see the proxy's address; the
/// proxy says whose request it carries in X-Real-IP or X-Forwarded-For, and that is the
/// address the records show.
#[tokio::test(flavor = "multi_thread")]
async fn websocket_behind_a_proxy() {
    use hbb_common::futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    let server = start_server().await;
    let mut req = format!("ws://127.0.0.1:{}/ws/id", server.port + 2)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert("X-Real-IP", "203.0.113.9".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    // The API through the WebSocket, as the web client signs in when only 443 is open.
    let login = serde_json::json!({
        "username": "admin", "password": ADMIN_PASSWORD, "type": "account",
    });
    let mut msg = RendezvousMessage::new();
    msg.set_http_proxy_request(HttpProxyRequest {
        method: "POST".to_owned(),
        path: "/api/login".to_owned(),
        body: login.to_string().into_bytes().into(),
        ..Default::default()
    });
    ws.send(Message::Binary(msg.write_to_bytes().unwrap().into())).await.unwrap();
    let reply = loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => break RendezvousMessage::parse_from_bytes(&bytes).unwrap(),
            Ok(Some(Ok(_))) => continue,
            other => panic!("no reply: {other:?}"),
        }
    };
    let Some(rendezvous_message::Union::HttpProxyResponse(resp)) = reply.union else {
        panic!("unexpected reply {reply:?}");
    };
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    let token = body["access_token"].as_str().expect("signed in").to_owned();

    // And over HTTP through a proxy that appends to X-Forwarded-For: its entry counts, not
    // the one the request brought along.
    let api = format!("http://127.0.0.1:{}", server.port - 2);
    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{api}/api/login"))
        .header("X-Forwarded-For", "6.6.6.6, 203.0.113.10")
        .body(login.to_string())
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let audits: serde_json::Value = http
        .get(format!("{api}/api/audits/console?pageSize=10"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ips: Vec<&str> = audits["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["ip"].as_str())
        .collect();
    assert!(ips.contains(&"203.0.113.9"), "{audits}");
    assert!(ips.contains(&"203.0.113.10"), "{audits}");
    assert!(!ips.contains(&"6.6.6.6"), "{audits}");
}

type WebSocket = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

/// The next frame the server sends down a WebSocket, empty for a heartbeat.
async fn ws_frame(ws: &mut WebSocket, secs: u64) -> Option<Vec<u8>> {
    use hbb_common::futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    loop {
        match tokio::time::timeout(Duration::from_secs(secs), ws.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => return Some(bytes.to_vec()),
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

async fn ws_send(ws: &mut WebSocket, msg: &RendezvousMessage) {
    use hbb_common::futures::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    ws.send(Message::Binary(msg.write_to_bytes().unwrap().into()))
        .await
        .unwrap();
}

/// The online states a WebSocket client gets for the peers, one bit each from the top.
async fn ws_online(server: &Server, peers: &[&str]) -> u8 {
    let (mut ws, _) =
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/ws/id", server.port + 2))
            .await
            .unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_online_request(OnlineRequest {
        id: "wire-test-asker".to_owned(),
        peers: peers.iter().map(|p| p.to_string()).collect(),
        ..Default::default()
    });
    ws_send(&mut ws, &msg).await;
    let bytes = ws_frame(&mut ws, 5).await.expect("no reply to the online query");
    match RendezvousMessage::parse_from_bytes(&bytes).unwrap().union {
        Some(rendezvous_message::Union::OnlineResponse(r)) => r.states[0],
        other => panic!("unexpected reply {other:?}"),
    }
}

fn rk_result(bytes: &[u8]) -> RkResult {
    match RendezvousMessage::parse_from_bytes(bytes).unwrap().union {
        Some(rendezvous_message::Union::RegisterPkResponse(r)) => r.result.enum_value().unwrap(),
        other => panic!("unexpected reply {other:?}"),
    }
}

/// Asks for a connection to the device the way a controlling client does, on a connection
/// of its own.
async fn request_connection(server: &Server, id: &str) -> FramedStream {
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let key = base64::encode(server_key(server).0);
    let mut stream = FramedStream::new(addr, None, 5000).await.unwrap();
    stream.send(&punch_request(id, "", &key)).await.unwrap();
    stream
}

fn is_connection_request(bytes: &[u8]) -> bool {
    use rendezvous_message::Union::*;
    matches!(
        RendezvousMessage::parse_from_bytes(bytes).unwrap().union,
        Some(PunchHole(_)) | Some(FetchLocalAddr(_))
    )
}

/// A client without UDP (WebSocket, a proxy, UDP turned off) registers on its connection to
/// the ID server and keeps it open: connection requests reach it there, and answering the
/// server's heartbeats keeps it online. It changes its id over WebSocket as well.
#[tokio::test(flavor = "multi_thread")]
async fn registered_on_a_connection() {
    let server = start_server().await;
    let id = "300000001";
    let uuid = b"wire-test-ws-device";
    let (mut ws, _) =
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/ws/id", server.port + 2))
            .await
            .unwrap();
    ws_send(&mut ws, &register_pk(id, "", uuid, b"a-public-key")).await;
    let reply = ws_frame(&mut ws, 5).await.expect("no reply to the registration");
    assert_eq!(rk_result(&reply), RkResult::OK);
    assert_eq!(ws_online(&server, &[id, "300000009"]).await, 0x80);
    let _asker = request_connection(&server, id).await;
    let passed_on = ws_frame(&mut ws, 5).await.expect("the request was not passed on");
    assert!(is_connection_request(&passed_on));

    // A client with UDP turned off registers on an encrypted connection; it is left without
    // answers below, so it gets heartbeats until the server gives up on it.
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let mut sealed = connect_encrypted(addr, &server_key(&server)).await;
    sealed
        .send(&register_pk("300000003", "", b"wire-test-sealed-device", b"a-public-key"))
        .await
        .unwrap();
    let reply = sealed.next_timeout(5000).await.unwrap().unwrap();
    assert_eq!(rk_result(&reply), RkResult::OK);

    // Past the time a registration lasts, answering heartbeats as the client does.
    let registered = Instant::now();
    let mut heartbeats = 0;
    while registered.elapsed() < Duration::from_secs(35) {
        let frame = ws_frame(&mut ws, 15).await.expect("the connection went quiet");
        if frame.is_empty() {
            heartbeats += 1;
            use hbb_common::futures::SinkExt;
            ws.send(tokio_tungstenite::tungstenite::Message::Binary(Vec::new().into()))
                .await
                .unwrap();
        }
    }
    assert!(heartbeats >= 3, "{heartbeats} heartbeats");
    assert_eq!(ws_online(&server, &[id]).await, 0x80);
    // Still online, so a request still reaches it rather than being told it is offline.
    let _asker = request_connection(&server, id).await;
    let passed_on = ws_frame(&mut ws, 5).await.expect("the request was not passed on");
    assert!(is_connection_request(&passed_on));

    // Changing the id over WebSocket, as the client does when that is all it has.
    let (mut change, _) =
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/ws/id", server.port + 2))
            .await
            .unwrap();
    ws_send(&mut change, &register_pk("ws-laptop", id, uuid, b"")).await;
    let reply = ws_frame(&mut change, 5).await.expect("no reply to the id change");
    assert_eq!(rk_result(&reply), RkResult::OK);

    // The encrypted connection got heartbeats, sealed like everything else on it, and was
    // closed when they went unanswered.
    let mut sealed_heartbeats = 0;
    while let Some(Ok(frame)) = sealed.next_timeout(1000).await {
        assert!(frame.is_empty());
        sealed_heartbeats += 1;
    }
    assert!(sealed_heartbeats >= 2, "{sealed_heartbeats} heartbeats");

    // Over plain TCP, after passing over the offer to encrypt.
    let mut tcp = FramedStream::new(addr, None, 5000).await.unwrap();
    let tcp_id = "300000002";
    tcp.send(&register_pk(tcp_id, "", b"wire-test-tcp-device", b"a-public-key"))
        .await
        .unwrap();
    let reply = next_message(&mut tcp).await.expect("no reply to the registration");
    let Some(rendezvous_message::Union::RegisterPkResponse(r)) = reply.union else {
        panic!("unexpected reply {reply:?}");
    };
    assert_eq!(r.result.enum_value().unwrap(), RkResult::OK);
    let _asker = request_connection(&server, tcp_id).await;
    let passed_on = tcp.next_timeout(5000).await.unwrap().unwrap();
    assert!(is_connection_request(&passed_on));
}

/// Two machines behind the same router, both registered over TCP (UDP turned off): asked for
/// a connection, the server has the target report its address on the LAN and hands that to
/// the asker, so the two connect directly instead of through the relay.
#[tokio::test(flavor = "multi_thread")]
async fn same_network_over_tcp_connects_directly() {
    let server = start_server().await;
    let addr: SocketAddr = format!("127.0.0.1:{}", server.port).parse().unwrap();
    let target = "300000011";
    let mut registration = FramedStream::new(addr, None, 5000).await.unwrap();
    registration
        .send(&register_pk(target, "", b"wire-test-lan-device", b"a-public-key"))
        .await
        .unwrap();
    let reply = next_message(&mut registration).await.expect("no reply to the registration");
    assert!(matches!(reply.union, Some(rendezvous_message::Union::RegisterPkResponse(_))));

    // Both are seen at the same address, so the target is asked where it is on the LAN.
    let mut asker = request_connection(&server, target).await;
    let asked = registration.next_timeout(5000).await.unwrap().unwrap();
    let Some(rendezvous_message::Union::FetchLocalAddr(fla)) =
        RendezvousMessage::parse_from_bytes(&asked).unwrap().union
    else {
        panic!(
            "not asked for the local address: {:?}",
            RendezvousMessage::parse_from_bytes(&asked).unwrap().union
        );
    };

    // It answers on a new connection, as the client does, naming its LAN address.
    let lan: SocketAddr = "192.168.1.20:52000".parse().unwrap();
    let mut answer = FramedStream::new(addr, None, 5000).await.unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_local_addr(LocalAddr {
        id: target.to_owned(),
        socket_addr: fla.socket_addr.clone(),
        local_addr: hbb_common::AddrMangle::encode(lan).into(),
        relay_server: fla.relay_server.clone(),
        version: "1.5.3".to_owned(),
        ..Default::default()
    });
    answer.send(&msg).await.unwrap();

    let reply = next_message(&mut asker).await.expect("the asker got no answer");
    let Some(rendezvous_message::Union::PunchHoleResponse(r)) = reply.union else {
        panic!("unexpected reply {reply:?}");
    };
    assert!(r.is_local(), "{r:?}");
    assert_eq!(hbb_common::AddrMangle::decode(&r.socket_addr), lan);
}
