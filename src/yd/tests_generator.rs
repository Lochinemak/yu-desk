//! The custom client generator, against a stand-in for GitHub's API that behaves like the
//! fork's workflow: it reads the sealed secret, and its artifacts are encrypted with the key
//! the secret carried.

use super::{
    generator::GeneratorConfig,
    tests::{harness_with, Harness, ADMIN_PASSWORD},
};
use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use axum::{
    extract::{Extension, Path},
    http::{header, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use hbb_common::{
    sha2::{Digest, Sha256},
    sodiumoxide::crypto::{box_, sealedbox, sign},
    tokio,
};
use reqwest::Method;
use serde_json::{json, Value};
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

const REPO: &str = "someone/rustdesk";
const TOKEN: &str = "github-token-for-tests";

#[derive(Default)]
struct Fake {
    /// The secret, opened.
    secret: Option<Value>,
    secret_deleted: usize,
    dispatched: Option<Value>,
    run_polls: usize,
    artifacts: Vec<(u64, String, Vec<u8>)>,
    deleted_artifacts: Vec<u64>,
    /// Downloads of an artifact that fail before one works; `usize::MAX` never works.
    blob_failures: std::collections::HashMap<u64, usize>,
    /// Requests that fail before one works, as over a poor link.
    list_failures: usize,
    secret_delete_failures: usize,
    /// Every request carried the token.
    unauthorized: usize,
}

struct GitHub {
    state: Mutex<Fake>,
    pk: box_::PublicKey,
    sk: box_::SecretKey,
}

type Shared = Arc<GitHub>;

fn authorized(gh: &GitHub, headers: &axum::http::HeaderMap) {
    let ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {TOKEN}"));
    if !ok {
        gh.state.lock().unwrap().unauthorized += 1;
    }
}

fn encrypt(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let iv: [u8; 16] = rand_bytes();
    let mut out = iv.to_vec();
    out.extend(cbc::Encryptor::<aes::Aes256>::new(key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plain));
    out
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let v = super::auth::random_bytes(N);
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    out
}

/// What `encrypt.py` uploads for these outputs.
fn artifact_zip(key: &[u8; 32], outputs: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut manifest = Vec::new();
    for (i, (name, data)) in outputs.iter().enumerate() {
        let file = format!("{i}.bin");
        zip.start_file(&file, opts).unwrap();
        zip.write_all(&encrypt(key, data)).unwrap();
        let sha: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
        manifest.push(json!({ "file": file, "name": name, "size": data.len(), "sha256": sha }));
    }
    zip.start_file("manifest.bin", opts).unwrap();
    zip.write_all(&encrypt(key, json!(manifest).to_string().as_bytes())).unwrap();
    zip.finish().unwrap().into_inner()
}

async fn public_key(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap) -> Json<Value> {
    authorized(&gh, &headers);
    Json(json!({ "key_id": "kid-1", "key": base64::encode(gh.pk) }))
}

async fn put_secret(
    Extension(gh): Extension<Shared>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    authorized(&gh, &headers);
    assert_eq!(body["key_id"], "kid-1");
    let sealed = base64::decode(body["encrypted_value"].as_str().unwrap()).unwrap();
    let opened = sealedbox::open(&sealed, &gh.pk, &gh.sk).unwrap();
    let bundle: Value = serde_json::from_slice(&base64::decode(opened).unwrap()).unwrap();
    gh.state.lock().unwrap().secret = Some(bundle);
    StatusCode::CREATED
}

async fn delete_secret(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap) -> StatusCode {
    authorized(&gh, &headers);
    let mut s = gh.state.lock().unwrap();
    if s.secret_delete_failures > 0 {
        s.secret_delete_failures -= 1;
        return StatusCode::BAD_GATEWAY;
    }
    s.secret = None;
    s.secret_deleted += 1;
    StatusCode::NO_CONTENT
}

async fn dispatch(
    Extension(gh): Extension<Shared>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    authorized(&gh, &headers);
    let mut s = gh.state.lock().unwrap();
    // The workflow builds what it was asked for, encrypting with the key in the secret;
    // macOS on Apple silicon fails.
    let bundle = s.secret.clone().unwrap();
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&bundle["out_key"].as_str().unwrap()[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let platforms = body["inputs"]["platforms"].as_str().unwrap().to_owned();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    if platforms.contains("windows-x64") {
        s.artifacts.push((11, "yd-windows-x64".into(), artifact_zip(&key, &[("rustdesk-1.5.3-x86_64.exe", &big)])));
    }
    if platforms.contains("android-arm64") {
        s.artifacts.push((12, "yd-android-arm64".into(), artifact_zip(&key, &[("rustdesk-1.5.3-aarch64.apk", b"apk")])));
    }
    // Built, but its download never gets through.
    if platforms.contains("macos-x64") {
        s.artifacts.push((14, "yd-macos-x64".into(), artifact_zip(&key, &[("rustdesk-1.5.3-x86_64.dmg", b"dmg")])));
        s.blob_failures.insert(14, usize::MAX);
    }
    s.blob_failures.insert(11, 2);
    s.list_failures = 1;
    s.secret_delete_failures = 1;
    // Left by another workflow: not ours to take.
    s.artifacts.push((13, "bridge-artifact".into(), Vec::new()));
    s.dispatched = Some(body);
    StatusCode::NO_CONTENT
}

async fn runs(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap) -> Json<Value> {
    authorized(&gh, &headers);
    let s = gh.state.lock().unwrap();
    let mut runs = vec![json!({ "id": 1, "display_title": "yu-desk build 0000", "html_url": "https://github.example/1" })];
    if let Some(d) = &s.dispatched {
        runs.insert(0, json!({
            "id": 77,
            "display_title": format!("yu-desk build {}", d["inputs"]["build_id"].as_str().unwrap()),
            "html_url": "https://github.example/77",
        }));
    }
    Json(json!({ "workflow_runs": runs }))
}

async fn run(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap, Path(id): Path<u64>) -> Json<Value> {
    authorized(&gh, &headers);
    assert_eq!(id, 77);
    let mut s = gh.state.lock().unwrap();
    s.run_polls += 1;
    if s.run_polls < 3 {
        Json(json!({ "status": "in_progress" }))
    } else {
        Json(json!({ "status": "completed", "conclusion": "failure" }))
    }
}

async fn jobs(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap) -> Json<Value> {
    authorized(&gh, &headers);
    Json(json!({ "jobs": [
        { "name": "windows", "conclusion": "success" },
        { "name": "macos (arm64)", "conclusion": "failure" },
    ]}))
}

async fn artifacts(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap) -> Response {
    authorized(&gh, &headers);
    let mut s = gh.state.lock().unwrap();
    if s.list_failures > 0 {
        s.list_failures -= 1;
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let list: Vec<Value> = s
        .artifacts
        .iter()
        .filter(|a| !s.deleted_artifacts.contains(&a.0))
        .map(|a| json!({ "id": a.0, "name": a.1 }))
        .collect();
    Json(json!({ "artifacts": list })).into_response()
}

/// GitHub sends the zip from somewhere else.
async fn artifact_zip_redirect(
    Extension(gh): Extension<Shared>,
    headers: axum::http::HeaderMap,
    Path(id): Path<u64>,
) -> Redirect {
    authorized(&gh, &headers);
    Redirect::temporary(&format!("/blob/{id}"))
}

async fn blob(Extension(gh): Extension<Shared>, Path(id): Path<u64>) -> Response {
    let mut s = gh.state.lock().unwrap();
    if let Some(left) = s.blob_failures.get_mut(&id) {
        if *left > 0 {
            if *left != usize::MAX {
                *left -= 1;
            }
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    match s.artifacts.iter().find(|a| a.0 == id) {
        Some(a) => a.2.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn delete_artifact(Extension(gh): Extension<Shared>, headers: axum::http::HeaderMap, Path(id): Path<u64>) -> StatusCode {
    authorized(&gh, &headers);
    gh.state.lock().unwrap().deleted_artifacts.push(id);
    StatusCode::NO_CONTENT
}

fn fake_github() -> (String, Shared) {
    let (pk, sk) = box_::gen_keypair();
    let gh = Arc::new(GitHub { state: Default::default(), pk, sk });
    let base = format!("/repos/{REPO}");
    let app = Router::new()
        .route(&format!("{base}/actions/secrets/public-key"), get(public_key))
        .route(&format!("{base}/actions/secrets/YD_BUNDLE"), put(put_secret).delete(delete_secret))
        .route(&format!("{base}/actions/workflows/yu-desk-build.yml/dispatches"), post(dispatch))
        .route(&format!("{base}/actions/workflows/yu-desk-build.yml/runs"), get(runs))
        .route(&format!("{base}/actions/runs/:id"), get(run))
        .route(&format!("{base}/actions/runs/:id/jobs"), get(jobs))
        .route(&format!("{base}/actions/runs/:id/artifacts"), get(artifacts))
        .route(&format!("{base}/actions/artifacts/:id/zip"), get(artifact_zip_redirect))
        .route(&format!("{base}/actions/artifacts/:id"), delete(delete_artifact))
        .route("/blob/:id", get(blob))
        .layer(Extension(gh.clone()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::Server::from_tcp(listener).unwrap().serve(app.into_make_service()).await.unwrap();
    });
    (format!("http://{addr}"), gh)
}

async fn call(h: &Harness, method: Method, path: &str, token: &str, body: Option<Value>) -> Value {
    let (status, v) = h.json(method, path, token, body).await;
    assert_eq!(status, 200, "{path}: {v}");
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn builds_a_client_privately() {
    let (api, gh) = fake_github();
    let store = tempfile::tempdir().unwrap();
    let cfg = GeneratorConfig {
        repo: REPO.into(),
        token: TOKEN.into(),
        git_ref: "yu-desk".into(),
        workflow: "yu-desk-build.yml".into(),
        api,
        dir: store.path().to_path_buf(),
        poll: Duration::from_millis(50),
        proxy: None,
    };
    let h = harness_with(None, "https://desk.example.com", Some(cfg)).await;
    // hbbs's key pair, as it keeps it.
    let (pk, sk) = sign::gen_keypair();
    std::fs::write(&h.yd.cfg.key_file, base64::encode(pk)).unwrap();
    std::fs::write(h.yd.cfg.key_file.with_extension(""), base64::encode(&sk)).unwrap();
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let bob = {
        let v = call(&h, Method::POST, "/api/users", &admin, Some(json!({
            "name": "bob", "password": "bob-password-1", "email": "", "note": "", "is_admin": false,
        }))).await;
        assert!(v.get("error").is_none(), "{v}");
        h.login("bob", "bob-password-1").await
    };

    let v = call(&h, Method::GET, "/api/generator", &admin, None).await;
    assert_eq!(v["configured"], true);
    assert_eq!(v["repo"], REPO);
    assert_eq!(v["server"]["host"], "desk.example.com");
    assert_eq!(v["settings"]["transport"], "tcp");
    assert_eq!(v["settings"]["image_quality"], "low");
    assert_eq!(call(&h, Method::GET, "/api/generator", &bob, None).await["error"], "Admin required!");
    // Nothing to build before the settings are saved.
    let v = call(&h, Method::POST, "/api/generator/builds", &admin, Some(json!({ "platforms": ["windows-x64"] }))).await;
    assert!(v["error"].as_str().unwrap().contains("settings"), "{v}");

    for bad in [
        json!({ "app_name": "RustDesk" }),
        json!({ "app_name": "Yu<Desk>" }),
        json!({ "app_name": "Yu Desk", "android_package": "desk" }),
        json!({ "app_name": "Yu Desk", "override_settings": { "key": "x" } }),
        json!({ "app_name": "Yu Desk", "default_settings": { "permanent-password": "x" } }),
        json!({ "app_name": "Yu Desk", "transport": "pigeon" }),
        json!({ "app_name": "Yu Desk", "image_quality": "ultra" }),
    ] {
        let v = call(&h, Method::PUT, "/api/generator/settings", &admin, Some(bad.clone())).await;
        assert!(v.get("error").is_some(), "{bad}: {v}");
    }
    let settings = json!({
        "app_name": "Yu Desk",
        "android_package": "com.example.yudesk",
        "transport": "tcp",
        "remote_config": true,
        "audio": false,
        "image_quality": "low",
        "hide_powered_by": true,
        "default_settings": { "enable-audio": "N" },
        "override_settings": { "enable-clipboard": "N" },
    });
    let v = call(&h, Method::PUT, "/api/generator/settings", &admin, Some(settings)).await;
    assert_eq!(v["settings"]["app_name"], "Yu Desk");

    let v = call(&h, Method::POST, "/api/generator/builds", &admin, Some(json!({
        "platforms": ["windows-x64", "android-arm64", "macos-arm64", "macos-x64", "beos"],
    }))).await;
    let id = v["id"].as_str().unwrap().to_owned();
    assert_eq!(v["platforms"], json!(["windows-x64", "macos-arm64", "macos-x64", "android-arm64"]));
    assert!(v.get("out_key").is_none() && v.get("download_token").is_none(), "{v}");
    // One at a time.
    let v = call(&h, Method::POST, "/api/generator/builds", &admin, Some(json!({ "platforms": ["windows-x64"] }))).await;
    assert_eq!(v["error"], "A build is already running");

    {
        let s = gh.state.lock().unwrap();
        let d = s.dispatched.as_ref().unwrap();
        // The run is told only the build id and the platforms.
        assert_eq!(d["ref"], "yu-desk");
        assert_eq!(d["inputs"], json!({ "build_id": id, "platforms": "windows-x64,macos-arm64,macos-x64,android-arm64" }));
        let b = s.secret.as_ref().unwrap();
        assert_eq!(b["key"], base64::encode(pk));
        assert_eq!(b["app_name"], "Yu Desk");
        assert_eq!(b["android_package"], "com.example.yudesk");
        assert_eq!(b["out_key"].as_str().unwrap().len(), 64);
        // custom.txt, signed with the server's key, as the client checks it.
        let custom = base64::decode(base64::decode(b["custom"].as_str().unwrap()).unwrap()).unwrap();
        let config: Value = serde_json::from_slice(&sign::verify(&custom, &pk).unwrap()).unwrap();
        assert_eq!(config["app-name"], "Yu Desk");
        assert_eq!(config["override-settings"]["custom-rendezvous-server"], "desk.example.com");
        assert_eq!(config["override-settings"]["api-server"], "https://desk.example.com");
        assert_eq!(config["override-settings"]["key"], base64::encode(pk));
        assert_eq!(config["override-settings"]["enable-clipboard"], "N");
        assert_eq!(
            config["default-settings"],
            json!({
                "disable-udp": "Y",
                "allow-remote-config-modification": "Y",
                "enable-audio": "N",
                "image-quality": "low",
            })
        );
    }

    let mut build = Value::Null;
    for _ in 0..200 {
        let v = call(&h, Method::GET, "/api/generator", &admin, None).await;
        build = v["builds"][0].clone();
        if build["status"] != "starting" && build["status"] != "building" && build["status"] != "collecting" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(build["status"], "done", "{build}");
    assert_eq!(build["run_url"], "https://github.example/77");
    // The poor link cost only the download that never got through.
    assert_eq!(
        build["message"],
        "Not built: macos-arm64 (failed jobs: macos (arm64)); Could not download from GitHub: macos-x64"
    );
    let files = build["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{build}");
    assert_eq!(files[0]["name"], "Yu-Desk-1.5.3-x86_64.exe");
    assert_eq!(files[0]["platform"], "windows-x64");
    assert_eq!(files[0]["size"], 300_000);
    assert_eq!(files[1]["name"], "Yu-Desk-1.5.3-aarch64.apk");
    {
        let s = gh.state.lock().unwrap();
        assert!(s.secret.is_none());
        assert!(s.secret_deleted >= 1);
        assert_eq!(s.deleted_artifacts, vec![11, 12]);
        assert_eq!(s.unauthorized, 0);
    }

    // The link works without an account; a wrong token or name finds nothing.
    let url = files[0]["url"].as_str().unwrap();
    let resp = h.http.get(h.url(url)).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()["content-disposition"],
        "attachment; filename=\"Yu-Desk-1.5.3-x86_64.exe\""
    );
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.len(), 300_000);
    assert!(body.iter().enumerate().all(|(i, b)| *b == (i as u32 % 253) as u8));
    let wrong = url.replace("?t=", "?t=x");
    assert_eq!(h.http.get(h.url(&wrong)).send().await.unwrap().status(), 404);
    let other = format!("/api/generator/files/{id}/..%2Fdb.sqlite3?t=x");
    assert_eq!(h.http.get(h.url(&other)).send().await.unwrap().status(), 404);

    // Removing the build removes its files.
    assert!(store.path().join(&id).join("Yu-Desk-1.5.3-x86_64.exe").exists());
    // Nothing is left of the download that failed.
    assert!(!store.path().join(&id).join(".14.zip").exists());
    let v = call(&h, Method::DELETE, &format!("/api/generator/builds/{id}"), &admin, None).await;
    assert_eq!(v["builds"], json!([]));
    assert!(!store.path().join(&id).exists());
    assert_eq!(h.http.get(h.url(url)).send().await.unwrap().status(), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn builds_through_the_proxy() {
    // GitHub can only be reached through the proxy, which here forwards to the stand-in.
    let (proxy, gh) = fake_github();
    let store = tempfile::tempdir().unwrap();
    let cfg = GeneratorConfig {
        repo: REPO.into(),
        token: TOKEN.into(),
        git_ref: "yu-desk".into(),
        workflow: "yu-desk-build.yml".into(),
        api: "http://github.invalid".into(),
        dir: store.path().to_path_buf(),
        poll: Duration::from_millis(50),
        proxy: Some(proxy),
    };
    let h = harness_with(None, "https://desk.example.com", Some(cfg)).await;
    let (pk, sk) = sign::gen_keypair();
    std::fs::write(&h.yd.cfg.key_file, base64::encode(pk)).unwrap();
    std::fs::write(h.yd.cfg.key_file.with_extension(""), base64::encode(&sk)).unwrap();
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    call(&h, Method::PUT, "/api/generator/settings", &admin, Some(json!({
        "app_name": "Yu Desk", "android_package": "com.example.yudesk",
    }))).await;
    let v = call(&h, Method::POST, "/api/generator/builds", &admin, Some(json!({ "platforms": ["android-arm64"] }))).await;
    assert!(v.get("error").is_none(), "{v}");
    let mut build = Value::Null;
    for _ in 0..200 {
        build = call(&h, Method::GET, "/api/generator", &admin, None).await["builds"][0].clone();
        if build["status"] == "done" || build["status"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(build["status"], "done", "{build}");
    assert_eq!(build["files"][0]["name"], "Yu-Desk-1.5.3-aarch64.apk");
    let s = gh.state.lock().unwrap();
    assert!(s.secret.is_none());
    assert_eq!(s.unauthorized, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_fork_nothing_builds() {
    let h = harness_with(None, "https://desk.example.com", None).await;
    let admin = h.login("admin", ADMIN_PASSWORD).await;
    let v = call(&h, Method::GET, "/api/generator", &admin, None).await;
    assert_eq!(v["configured"], false);
    call(&h, Method::PUT, "/api/generator/settings", &admin, Some(json!({ "app_name": "Yu Desk" }))).await;
    let v = call(&h, Method::POST, "/api/generator/builds", &admin, Some(json!({ "platforms": ["windows-x64"] }))).await;
    assert_eq!(v["error"], "The generator is not configured on this server");
}
