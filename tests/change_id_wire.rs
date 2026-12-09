//! Starts the real hbbs binary and talks to it the way a client does: register over UDP,
//! change the id over TCP, report in over HTTP.

use hbb_common::{
    config::Config,
    protobuf::Message as _,
    rendezvous_proto::{register_pk_response::Result as RkResult, *},
    tcp::FramedStream,
    tokio,
    udp::FramedSocket,
};
use std::{
    net::{SocketAddr, TcpListener, UdpSocket},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Server {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// hbbs takes the two ports below its own and the one two above, so all must be free.
/// Candidates are taken from below the range the system hands out to outgoing connections,
/// so that nothing else is likely to grab one between this check and hbbs binding it.
fn free_base_port(attempt: u32) -> Option<u16> {
    let seed = std::process::id()
        .wrapping_mul(2_654_435_761)
        .wrapping_add(attempt.wrapping_mul(7919));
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
        .env("ADMIN_PASSWORD", "wire-test-password")
        .env_remove("DB_URL")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        child,
        port,
        _dir: dir,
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
    for attempt in 0..20 {
        let Some(port) = free_base_port(attempt) else {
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

/// What the desktop client does when the user types a new id.
async fn tcp_change_id(addr: SocketAddr, old_id: &str, new_id: &str, uuid: &[u8]) -> RkResult {
    let mut stream = FramedStream::new(addr, None, 5000).await.unwrap();
    stream
        .send(&register_pk(new_id, old_id, uuid, b""))
        .await
        .unwrap();
    let bytes = stream
        .next_timeout(5000)
        .await
        .expect("no reply to the id change")
        .unwrap();
    let msg = RendezvousMessage::parse_from_bytes(&bytes).unwrap();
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

    // A TCP registration that is not an id change stays unsupported, as before.
    assert_eq!(
        tcp_change_id(addr, "", "123456789", uuid).await,
        RkResult::NOT_SUPPORT
    );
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
