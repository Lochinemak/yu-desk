//! Custom clients: the official client, built from a fork that trusts this server's key, with a
//! `custom.txt` this server signs (app name, server address and key, default and enforced
//! settings).
//!
//! The fork is public, so the config must not show there. For each build this server
//!
//! 1. writes the config, sealed, into the fork's `YD_BUNDLE` Actions secret;
//! 2. starts the fork's `yu-desk-build.yml` with nothing but a random build id;
//! 3. waits for the run; its jobs encrypt every output with a key that came in the secret;
//! 4. downloads the encrypted artifacts, decrypts them into its data folder and deletes them,
//!    and the secret, from GitHub.
//!
//! Only one build runs at a time, as there is one secret. Builds survive a restart: the
//! records, with the key their outputs are encrypted with, are kept in the database.

use super::{
    audit::{self, Op},
    auth,
    client_setup::{self, ClientConfig},
    http::{ApiError, ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use axum::{
    body::{self, Body},
    extract::{Extension, Path, Query},
    http::{header, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use hbb_common::{
    anyhow::{anyhow, bail, Context},
    log,
    sha2::{Digest, Sha256},
    sodiumoxide::crypto::{box_, sealedbox, sign},
    tokio, ResultType,
};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    time::Duration,
};
use tower_service::Service;

const SETTINGS_KEY: &str = "generator";
const BUILDS_KEY: &str = "generator_builds";
const SECRET: &str = "YD_BUNDLE";
/// Records kept; the oldest finished build goes, with its files, to make room.
const MAX_BUILDS: usize = 10;
/// A run that has not finished by then is cancelled.
const MAX_BUILD_TIME: Duration = Duration::from_secs(6 * 3600);
/// How long GitHub may take to list a run it was asked to start.
const FIND_RUN_TIME: Duration = Duration::from_secs(300);
/// Checks in a row that may fail before a running build is given up.
const MAX_POLL_FAILURES: u32 = 30;
/// Tries of a request that is safe to repeat, such as a download over a poor link.
const MAX_ATTEMPTS: u32 = 5;
/// A connection that sends nothing for this long is dropped, and the request retried.
const STALL_TIME: Duration = Duration::from_secs(120);
const TRANSPORTS: [&str; 3] = ["tcp", "udp", "websocket"];
const IMAGE_QUALITIES: [&str; 3] = ["best", "balanced", "low"];
pub(crate) const PLATFORMS: [&str; 4] = ["windows-x64", "macos-arm64", "macos-x64", "android-arm64"];

/// Where the builds are made, from the environment.
#[derive(Clone, Debug)]
pub(crate) struct GeneratorConfig {
    /// `owner/name` of the fork.
    pub(crate) repo: String,
    pub(crate) token: String,
    /// Branch the workflow runs on.
    pub(crate) git_ref: String,
    pub(crate) workflow: String,
    /// GitHub's API, replaced in tests.
    pub(crate) api: String,
    /// Where finished builds are kept.
    pub(crate) dir: PathBuf,
    /// How often a running build is checked; retries wait a multiple of it, up to 10 s.
    pub(crate) poll: Duration,
    /// `http://`, `https://` or `socks5://` proxy for reaching GitHub.
    pub(crate) proxy: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct GenSettings {
    /// Name the client shows instead of RustDesk.
    pub(crate) app_name: String,
    /// Android application id; the stock one is on some security apps' lists.
    pub(crate) android_package: String,
    /// How clients reach the server at first: `tcp` (UDP off: works where UDP is dropped
    /// and still connects directly on the LAN), `udp` (the client's own default) or
    /// `websocket` (through the web server only, so always relayed).
    pub(crate) transport: String,
    /// Clients start allowing their settings to be changed from a remote session.
    pub(crate) remote_config: bool,
    /// Clients start sending sound; off by default.
    pub(crate) audio: bool,
    /// Image quality of a new session: `best`, `balanced` or `low` (fastest).
    pub(crate) image_quality: String,
    pub(crate) hide_powered_by: bool,
    /// Client settings the user may still change.
    pub(crate) default_settings: BTreeMap<String, String>,
    /// Client settings the user cannot change.
    pub(crate) override_settings: BTreeMap<String, String>,
}

impl Default for GenSettings {
    fn default() -> Self {
        Self {
            app_name: String::new(),
            android_package: String::new(),
            transport: "tcp".to_owned(),
            remote_config: true,
            audio: false,
            image_quality: "low".to_owned(),
            hide_powered_by: false,
            default_settings: Default::default(),
            override_settings: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct BuildFile {
    pub(crate) platform: String,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Build {
    pub(crate) id: String,
    pub(crate) created_at: i64,
    pub(crate) created_by: String,
    pub(crate) app_name: String,
    pub(crate) platforms: Vec<String>,
    /// starting, building, collecting, done, failed or cancelled.
    pub(crate) status: String,
    pub(crate) run_id: u64,
    pub(crate) run_url: String,
    /// Why it failed, or which platforms did not build.
    pub(crate) message: String,
    pub(crate) files: Vec<BuildFile>,
    pub(crate) finished_at: i64,
    /// Lets people without an account download the files.
    pub(crate) download_token: String,
    /// The outputs are encrypted with this; never shown.
    pub(crate) out_key: String,
}

impl Build {
    fn active(&self) -> bool {
        matches!(self.status.as_str(), "starting" | "building" | "collecting")
    }
}

/// Serialises changes to the build records.
#[derive(Default)]
pub(crate) struct State {
    lock: tokio::sync::Mutex<()>,
}

/// Compares without stopping at the first difference.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

async fn settings(yd: &Yd) -> ResultType<GenSettings> {
    Ok(match yd.db.meta(SETTINGS_KEY).await? {
        Some(x) if !x.is_empty() => serde_json::from_str(&x)?,
        _ => GenSettings::default(),
    })
}

async fn builds(yd: &Yd) -> ResultType<Vec<Build>> {
    Ok(match yd.db.meta(BUILDS_KEY).await? {
        Some(x) if !x.is_empty() => serde_json::from_str(&x)?,
        _ => Vec::new(),
    })
}

async fn save_builds(yd: &Yd, list: &[Build]) -> ResultType<()> {
    yd.db.set_meta(BUILDS_KEY, &serde_json::to_string(list)?).await
}

/// Applies `f` to the record of build `id`, if it is still there.
async fn update(yd: &Yd, id: &str, f: impl FnOnce(&mut Build)) -> ResultType<Option<Build>> {
    let _guard = yd.generator.lock.lock().await;
    let mut list = builds(yd).await?;
    let Some(build) = list.iter_mut().find(|b| b.id == id) else {
        return Ok(None);
    };
    f(build);
    let build = build.clone();
    save_builds(yd, &list).await?;
    Ok(Some(build))
}

fn valid_app_name(name: &str) -> bool {
    let len = name.chars().count();
    (1..=40).contains(&len)
        && name.chars().all(|c| c.is_alphanumeric() || " -_.".contains(c))
        && name.trim() == name
        && !name.eq_ignore_ascii_case("RustDesk")
}

fn valid_package(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    name.len() <= 100
        && parts.len() >= 2
        && parts.iter().all(|p| {
            p.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Keys the server fills in itself, and keys that would put a secret into a file anybody
/// with the client can read.
fn reserved_option(key: &str) -> bool {
    matches!(
        key,
        "custom-rendezvous-server" | "relay-server" | "api-server" | "key" | "app-name"
    ) || key.contains("password")
}

fn check_options(options: &BTreeMap<String, String>) -> ApiResult<()> {
    for (k, v) in options {
        let key_ok = !k.is_empty()
            && k.len() <= 64
            && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !key_ok || v.len() > 512 {
            return Err(ApiError::msg(format!("The setting {k} is not valid")));
        }
        if reserved_option(k) {
            return Err(ApiError::msg(format!("The setting {k} cannot be set here")));
        }
    }
    Ok(())
}

/// The JSON the client reads from `custom.txt`.
pub(crate) fn custom_config(s: &GenSettings, c: &ClientConfig) -> Value {
    let mut over = Map::new();
    over.insert("custom-rendezvous-server".into(), json!(c.host));
    if !c.relay.is_empty() {
        over.insert("relay-server".into(), json!(c.relay));
    }
    over.insert("api-server".into(), json!(c.api));
    over.insert("key".into(), json!(c.key));
    if s.hide_powered_by {
        over.insert("hide-powered-by-me".into(), json!("Y"));
    }
    for (k, v) in &s.override_settings {
        over.insert(k.clone(), json!(v));
    }
    // What the form chose, which the default settings typed in below may still change.
    let mut defaults = Map::new();
    match s.transport.as_str() {
        "tcp" => {
            defaults.insert("disable-udp".into(), json!("Y"));
        }
        "websocket" => {
            defaults.insert("allow-websocket".into(), json!("Y"));
        }
        _ => {}
    }
    if s.remote_config {
        defaults.insert("allow-remote-config-modification".into(), json!("Y"));
    }
    if !s.audio {
        defaults.insert("enable-audio".into(), json!("N"));
    }
    defaults.insert("image-quality".into(), json!(s.image_quality));
    for (k, v) in &s.default_settings {
        defaults.insert(k.clone(), json!(v));
    }
    json!({
        "app-name": s.app_name,
        "default-settings": defaults,
        "override-settings": over,
    })
}

/// The server's signing key, next to the public key clients are given.
fn secret_key(yd: &Yd) -> ResultType<sign::SecretKey> {
    let path = yd.cfg.key_file.with_extension("");
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("Failed to read the private key {}", path.display()))?;
    let bytes = base64::decode(text.trim()).context("Malformed private key")?;
    sign::SecretKey::from_slice(&bytes).ok_or_else(|| anyhow!("Malformed private key"))
}

/// `custom.txt`: the config signed in sodium's combined form, base64.
pub(crate) fn signed_custom(sk: &sign::SecretKey, config: &Value) -> String {
    base64::encode(sign::sign(config.to_string().as_bytes(), sk))
}

/// The value of the `YD_BUNDLE` secret, as `.github/yu-desk/apply_config.py` reads it.
fn bundle(key: &str, custom: &str, s: &GenSettings, out_key: &str) -> String {
    base64::encode(
        json!({
            "key": key,
            "custom": base64::encode(custom),
            "app_name": s.app_name,
            "android_package": s.android_package,
            "out_key": out_key,
        })
        .to_string(),
    )
}

/// What reaches GitHub, through its REST API.
struct GitHub<'a> {
    cfg: &'a GeneratorConfig,
    http: reqwest::Client,
}

impl<'a> GitHub<'a> {
    fn new(cfg: &'a GeneratorConfig) -> ResultType<Self> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(STALL_TIME)
            .user_agent("yu-desk");
        if let Some(proxy) = &cfg.proxy {
            let proxy = reqwest::Proxy::all(proxy.as_str())
                .map_err(|err| anyhow!("GENERATOR_PROXY is not a valid proxy address: {err}"))?;
            builder = builder.proxy(proxy);
        }
        Ok(Self { cfg, http: builder.build()? })
    }

    /// Runs `f` until it succeeds, up to `MAX_ATTEMPTS` times: only for requests that do
    /// the same thing however often they are sent.
    async fn retry<T, F, Fut>(&self, what: &str, mut f: F) -> ResultType<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = ResultType<T>>,
    {
        let mut attempt = 1;
        loop {
            match f().await {
                Ok(v) => return Ok(v),
                Err(err) if attempt < MAX_ATTEMPTS => {
                    log::warn!("{what} failed, try {attempt} of {MAX_ATTEMPTS}: {err:#}");
                    tokio::time::sleep(self.cfg.poll.min(Duration::from_secs(10)) * attempt).await;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn get(&self, path: &str) -> ResultType<Value> {
        self.retry(&format!("GET {path}"), || self.send(self.req(reqwest::Method::GET, path)))
            .await
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}/repos/{}/{path}", self.cfg.api, self.cfg.repo))
            .bearer_auth(&self.cfg.token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .timeout(Duration::from_secs(60))
    }

    async fn send(&self, rb: reqwest::RequestBuilder) -> ResultType<Value> {
        let resp = rb.send().await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let message = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_owned))
                .unwrap_or_default();
            bail!("GitHub answered {status}: {message}");
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn set_secret(&self, value: &str) -> ResultType<()> {
        let pk = self.get("actions/secrets/public-key").await?;
        let key = base64::decode(pk["key"].as_str().unwrap_or_default())?;
        let key = box_::PublicKey::from_slice(&key).ok_or_else(|| anyhow!("GitHub sent a malformed key"))?;
        let sealed = sealedbox::seal(value.as_bytes(), &key);
        self.send(
            self.req(reqwest::Method::PUT, &format!("actions/secrets/{SECRET}"))
                .json(&json!({ "encrypted_value": base64::encode(sealed), "key_id": pk["key_id"] })),
        )
        .await?;
        Ok(())
    }

    async fn delete_secret(&self) -> ResultType<()> {
        let path = format!("actions/secrets/{SECRET}");
        self.retry("Deleting the build secret", || self.delete(&path)).await
    }

    /// Deletes what `path` names; it being gone already is fine.
    async fn delete(&self, path: &str) -> ResultType<()> {
        let resp = self.req(reqwest::Method::DELETE, path).send().await?;
        if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NOT_FOUND {
            bail!("GitHub answered {} to deleting {path}", resp.status());
        }
        Ok(())
    }

    async fn dispatch(&self, id: &str, platforms: &[String]) -> ResultType<()> {
        self.send(
            self.req(
                reqwest::Method::POST,
                &format!("actions/workflows/{}/dispatches", self.cfg.workflow),
            )
            .json(&json!({
                "ref": self.cfg.git_ref,
                "inputs": { "build_id": id, "platforms": platforms.join(",") },
            })),
        )
        .await?;
        Ok(())
    }

    /// The run started for build `id`, by the title the workflow gives it.
    async fn find_run(&self, id: &str) -> ResultType<Option<(u64, String)>> {
        let runs = self
            .get(&format!(
                "actions/workflows/{}/runs?event=workflow_dispatch&per_page=30",
                self.cfg.workflow
            ))
            .await?;
        let title = format!("yu-desk build {id}");
        Ok(runs["workflow_runs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["display_title"].as_str() == Some(title.as_str()))
            .and_then(|r| {
                Some((r["id"].as_u64()?, r["html_url"].as_str().unwrap_or_default().to_owned()))
            }))
    }

    async fn run(&self, run_id: u64) -> ResultType<Value> {
        self.get(&format!("actions/runs/{run_id}")).await
    }

    /// Names of the jobs that did not succeed.
    async fn failed_jobs(&self, run_id: u64) -> ResultType<Vec<String>> {
        let jobs = self.get(&format!("actions/runs/{run_id}/jobs?per_page=100")).await?;
        Ok(jobs["jobs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|j| matches!(j["conclusion"].as_str(), Some("failure" | "timed_out" | "cancelled")))
            .filter_map(|j| j["name"].as_str().map(str::to_owned))
            .collect())
    }

    async fn cancel(&self, run_id: u64) -> ResultType<()> {
        self.send(self.req(reqwest::Method::POST, &format!("actions/runs/{run_id}/cancel")))
            .await?;
        Ok(())
    }

    /// `(id, name)` of the run's artifacts.
    async fn artifacts(&self, run_id: u64) -> ResultType<Vec<(u64, String)>> {
        let list = self.get(&format!("actions/runs/{run_id}/artifacts?per_page=100")).await?;
        Ok(list["artifacts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| Some((a["id"].as_u64()?, a["name"].as_str()?.to_owned())))
            .collect())
    }

    /// Saves an artifact's zip to `path`. GitHub redirects to its storage, and the client
    /// drops the token on the way there.
    /// Each try starts over, with a fresh link from GitHub.
    async fn download(&self, artifact: u64, path: &std::path::Path) -> ResultType<()> {
        let result = self
            .retry(&format!("Downloading artifact {artifact}"), || self.download_once(artifact, path))
            .await;
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    async fn download_once(&self, artifact: u64, path: &std::path::Path) -> ResultType<()> {
        // A slow link may take long; one that stalls is cut off by the read timeout.
        let mut resp = self
            .req(reqwest::Method::GET, &format!("actions/artifacts/{artifact}/zip"))
            .timeout(MAX_BUILD_TIME)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("GitHub answered {} to downloading an artifact", resp.status());
        }
        let mut file = std::fs::File::create(path)?;
        while let Some(chunk) = resp.chunk().await? {
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        Ok(())
    }

    async fn delete_artifact(&self, artifact: u64) -> ResultType<()> {
        let path = format!("actions/artifacts/{artifact}");
        self.retry(&format!("Deleting artifact {artifact}"), || self.delete(&path)).await
    }
}

/// Decrypts what `.github/yu-desk/encrypt.py` wrote: a 16-byte IV, then AES-256-CBC with
/// PKCS#7 padding. Streams, as outputs run to hundreds of megabytes. Returns the size and
/// SHA-256 of what it wrote.
pub(crate) fn decrypt(mut input: impl Read, key: &[u8; 32], out: &mut impl Write) -> ResultType<(u64, String)> {
    let mut iv = [0u8; 16];
    input.read_exact(&mut iv)?;
    let mut dec = cbc::Decryptor::<aes::Aes256>::new(key.into(), &iv.into());
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut held: Option<aes::Block> = None;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
        let whole = carry.len() / 16 * 16;
        for chunk in carry[..whole].chunks_exact(16) {
            let mut block = aes::Block::clone_from_slice(chunk);
            dec.decrypt_block_mut(&mut block);
            // The last block carries the padding, so each one waits for the next.
            if let Some(prev) = held.replace(block) {
                out.write_all(&prev)?;
                hasher.update(prev);
                size += 16;
            }
        }
        carry.drain(..whole);
    }
    if !carry.is_empty() {
        bail!("The encrypted file is cut short");
    }
    let last = held.ok_or_else(|| anyhow!("The encrypted file is empty"))?;
    let pad = last[15] as usize;
    if pad == 0 || pad > 16 || !last[16 - pad..].iter().all(|b| *b as usize == pad) {
        bail!("The file does not decrypt with this build's key");
    }
    out.write_all(&last[..16 - pad])?;
    hasher.update(&last[..16 - pad]);
    size += (16 - pad) as u64;
    out.flush()?;
    Ok((size, to_hex(&hasher.finalize())))
}

#[derive(Deserialize)]
struct ManifestEntry {
    file: String,
    name: String,
    size: u64,
    sha256: String,
}

/// A file name for the download: the app's name instead of `rustdesk`.
fn output_name(app_name: &str, name: &str) -> String {
    let app: String = app_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let rest = name.strip_prefix("rustdesk").unwrap_or(name);
    let rest: String = rest
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
        .collect();
    format!("{app}{rest}")
}

/// Unpacks one artifact's zip into `dir`.
/// Downloads, decrypts and checks one platform's artifact into `dir`.
async fn fetch(
    gh: &GitHub<'_>,
    artifact: u64,
    platform: &str,
    app_name: &str,
    key: &[u8; 32],
    dir: &std::path::Path,
) -> ResultType<Vec<BuildFile>> {
    let zip_path = dir.join(format!(".{artifact}.zip"));
    gh.download(artifact, &zip_path).await?;
    let (platform, app_name, key, dir, zip2) =
        (platform.to_owned(), app_name.to_owned(), *key, dir.to_path_buf(), zip_path.clone());
    let unpacked = tokio::task::spawn_blocking(move || unpack(&zip2, &key, &platform, &app_name, &dir)).await;
    let _ = tokio::fs::remove_file(&zip_path).await;
    unpacked?
}

fn unpack(zip_path: &std::path::Path, key: &[u8; 32], platform: &str, app_name: &str, dir: &std::path::Path) -> ResultType<Vec<BuildFile>> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(zip_path)?)?;
    let mut manifest = Vec::new();
    decrypt(archive.by_name("manifest.bin")?, key, &mut manifest)?;
    let entries: Vec<ManifestEntry> = serde_json::from_slice(&manifest)?;
    let mut files = Vec::new();
    for e in entries {
        let name = output_name(app_name, &e.name);
        let path = dir.join(&name);
        let partial = dir.join(format!(".{name}.part"));
        let (size, sha256) = {
            let mut out = std::io::BufWriter::new(std::fs::File::create(&partial)?);
            decrypt(archive.by_name(&e.file)?, key, &mut out)?
        };
        if size != e.size || sha256 != e.sha256 {
            let _ = std::fs::remove_file(&partial);
            bail!("{} did not decrypt intact", e.name);
        }
        std::fs::rename(&partial, &path)?;
        files.push(BuildFile { platform: platform.to_owned(), name, size, sha256 });
    }
    Ok(files)
}

fn build_dir(cfg: &GeneratorConfig, id: &str) -> PathBuf {
    cfg.dir.join(id)
}

/// Runs build `id` to its end, from wherever it is. Errors end it as failed.
async fn drive(yd: Yd, id: String) {
    if let Err(err) = drive_inner(&yd, &id).await {
        log::warn!("Client build {id} failed: {err:#}");
        let message = format!("{err:#}");
        let run_id = builds(&yd)
            .await
            .ok()
            .and_then(|list| list.into_iter().find(|b| b.id == id && b.active()))
            .map(|b| b.run_id)
            .unwrap_or_default();
        if let Some(cfg) = &yd.cfg.generator {
            if let Ok(gh) = GitHub::new(cfg) {
                if run_id != 0 {
                    let _ = gh.cancel(run_id).await;
                }
                if let Err(err) = gh.delete_secret().await {
                    log::warn!("Failed to delete the build secret: {err:#}");
                }
            }
        }
        let _ = update(&yd, &id, |b| {
            if b.active() {
                b.status = "failed".into();
                b.message = message;
                b.finished_at = now();
            }
        })
        .await;
    }
}

async fn drive_inner(yd: &Yd, id: &str) -> ResultType<()> {
    let cfg = yd
        .cfg
        .generator
        .as_ref()
        .ok_or_else(|| anyhow!("The generator is not configured"))?;
    let gh = GitHub::new(cfg)?;
    let Some(mut build) = builds(yd).await?.into_iter().find(|b| b.id == id) else {
        return Ok(());
    };
    if build.status == "starting" && build.run_id == 0 {
        let started = std::time::Instant::now();
        loop {
            if let Some((run_id, url)) = gh.find_run(id).await? {
                build = match update(yd, id, |b| {
                    b.run_id = run_id;
                    b.run_url = url;
                    b.status = "building".into();
                })
                .await?
                {
                    Some(b) => b,
                    None => return Ok(()),
                };
                break;
            }
            if started.elapsed() > FIND_RUN_TIME {
                bail!("GitHub did not start the build");
            }
            tokio::time::sleep(cfg.poll.min(Duration::from_secs(10))).await;
        }
    }
    let run_id = build.run_id;
    let mut failures = 0;
    let conclusion = loop {
        match gh.run(run_id).await {
            Ok(run) if run["status"].as_str() == Some("completed") => {
                break run["conclusion"].as_str().unwrap_or_default().to_owned();
            }
            Ok(_) => failures = 0,
            // GitHub, or the way there, may be down for a while during a long build.
            Err(err) => {
                failures += 1;
                if failures >= MAX_POLL_FAILURES {
                    return Err(err.context("GitHub stopped answering"));
                }
                log::warn!("Failed to check client build {id}: {err:#}");
            }
        }
        if now() - build.created_at > MAX_BUILD_TIME.as_secs() as i64 {
            let _ = gh.cancel(run_id).await;
            bail!("The build took too long and was cancelled");
        }
        // Stopped from the console in the meantime.
        match builds(yd).await?.into_iter().find(|b| b.id == id) {
            Some(b) if b.active() => {}
            _ => return Ok(()),
        }
        tokio::time::sleep(cfg.poll).await;
    };
    // Kept going if this fails: the builds are still worth fetching, and the record says so.
    let secret_left = match gh.delete_secret().await {
        Ok(()) => false,
        Err(err) => {
            log::warn!("Failed to delete the secret of client build {id}: {err:#}");
            true
        }
    };
    if update(yd, id, |b| b.status = "collecting".into()).await?.is_none() {
        return Ok(());
    }
    let key: [u8; 32] = from_hex(&build.out_key)
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| anyhow!("The build's key is malformed"))?;
    let dir = build_dir(cfg, id);
    tokio::fs::create_dir_all(&dir).await?;
    let mut files = Vec::new();
    // Built, but not fetched: one platform failing does not cost the others.
    let mut unfetched = Vec::new();
    for (artifact, name) in gh.artifacts(run_id).await? {
        let Some(platform) = name.strip_prefix("yd-") else {
            continue;
        };
        match fetch(&gh, artifact, platform, &build.app_name, &key, &dir).await {
            Ok(unpacked) => files.extend(unpacked),
            Err(err) => {
                log::warn!("Failed to fetch {name} of client build {id}: {err:#}");
                unfetched.push(platform.to_owned());
                continue;
            }
        }
        if let Err(err) = gh.delete_artifact(artifact).await {
            log::warn!("Failed to delete artifact {artifact} from GitHub: {err:#}");
        }
    }
    let missing: Vec<String> = build
        .platforms
        .iter()
        .filter(|p| !files.iter().any(|f| &f.platform == *p) && !unfetched.contains(p))
        .cloned()
        .collect();
    let mut notes = Vec::new();
    if !missing.is_empty() {
        let failed = gh.failed_jobs(run_id).await.unwrap_or_default();
        let mut note = format!("Not built: {}", missing.join(", "));
        if !failed.is_empty() {
            note.push_str(&format!(" (failed jobs: {})", failed.join(", ")));
        } else if conclusion != "success" {
            note.push_str(&format!(" (the run ended as {conclusion})"));
        }
        notes.push(note);
    }
    if !unfetched.is_empty() {
        notes.push(format!("Could not download from GitHub: {}", unfetched.join(", ")));
    }
    if secret_left {
        notes.push(format!("Could not delete the secret {SECRET} from the fork; delete it there by hand"));
    }
    let message = notes.join("; ");
    let ok = !files.is_empty();
    update(yd, id, |b| {
        // Cancelled meanwhile: what was fetched is still kept, to be deleted with the record.
        if b.active() {
            b.status = if ok { "done" } else { "failed" }.into();
        }
        b.files = files;
        b.message = message;
        b.finished_at = now();
    })
    .await?;
    log::info!("Client build {id} finished");
    Ok(())
}

/// Picks up builds a restart interrupted.
pub(crate) async fn resume(yd: &Yd) {
    if yd.cfg.generator.is_none() {
        return;
    }
    match builds(yd).await {
        Ok(list) => {
            for b in list.into_iter().filter(Build::active) {
                tokio::spawn(drive(yd.clone(), b.id));
            }
        }
        Err(err) => log::warn!("Failed to read the client builds: {err:#}"),
    }
}

fn build_json(b: &Build) -> Value {
    let files: Vec<Value> = b
        .files
        .iter()
        .map(|f| {
            json!({
                "platform": f.platform,
                "name": f.name,
                "size": f.size,
                "sha256": f.sha256,
                "url": format!("/api/generator/files/{}/{}?t={}", b.id, f.name, b.download_token),
            })
        })
        .collect();
    json!({
        "id": b.id,
        "created_at": b.created_at,
        "created_by": b.created_by,
        "app_name": b.app_name,
        "platforms": b.platforms,
        "status": b.status,
        "run_url": b.run_url,
        "message": b.message,
        "files": files,
        "finished_at": b.finished_at,
    })
}

async fn overview(yd: &Yd) -> ApiResult<Value> {
    let s = settings(yd).await?;
    let list = builds(yd).await?;
    let client = ClientConfig::of(yd, &client_setup::settings(yd).await?);
    Ok(json!({
        "configured": yd.cfg.generator.is_some(),
        "repo": yd.cfg.generator.as_ref().map(|g| g.repo.clone()),
        "settings": s,
        "server": { "host": client.host, "relay": client.relay, "api": client.api, "has_key": !client.key.is_empty() },
        "platforms": PLATFORMS,
        "builds": list.iter().rev().map(build_json).collect::<Vec<_>>(),
    }))
}

pub(crate) async fn get(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    Ok(Json(overview(&yd).await?))
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let mut s: GenSettings = body.json()?;
    s.app_name = s.app_name.trim().to_owned();
    s.android_package = s.android_package.trim().to_owned();
    if !valid_app_name(&s.app_name) {
        return Err(ApiError::msg(
            "The app name is 1 to 40 letters, digits, spaces, dots, - or _, and not RustDesk",
        ));
    }
    if !s.android_package.is_empty() && !valid_package(&s.android_package) {
        return Err(ApiError::msg("The Android package is a name like com.example.desk"));
    }
    if !TRANSPORTS.contains(&s.transport.as_str()) {
        return Err(ApiError::msg("The connection is tcp, udp or websocket"));
    }
    if !IMAGE_QUALITIES.contains(&s.image_quality.as_str()) {
        return Err(ApiError::msg("The image quality is best, balanced or low"));
    }
    check_options(&s.default_settings)?;
    check_options(&s.override_settings)?;
    yd.db
        .set_meta(SETTINGS_KEY, &serde_json::to_string(&s).map_err(|_| ApiError::internal())?)
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "generator", json!(s)).await;
    Ok(Json(overview(&yd).await?))
}

#[derive(Deserialize)]
struct NewBuild {
    platforms: Vec<String>,
}

pub(crate) async fn create(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let Some(cfg) = yd.cfg.generator.clone() else {
        return Err(ApiError::msg("The generator is not configured on this server"));
    };
    let req: NewBuild = body.json()?;
    let mut platforms: Vec<String> = PLATFORMS
        .iter()
        .filter(|p| req.platforms.iter().any(|x| x == *p))
        .map(|p| p.to_string())
        .collect();
    platforms.dedup();
    if platforms.is_empty() {
        return Err(ApiError::msg("Choose at least one platform"));
    }
    let s = settings(&yd).await?;
    if !valid_app_name(&s.app_name) {
        return Err(ApiError::msg("Save the generator settings first"));
    }
    if platforms.iter().any(|p| p.starts_with("android")) && s.android_package.is_empty() {
        return Err(ApiError::msg("Set the Android package before building for Android"));
    }
    let client = ClientConfig::of(&yd, &client_setup::settings(&yd).await?);
    if client.host.is_empty() || client.key.is_empty() {
        return Err(ApiError::msg(
            "The ID server address is not known: set it under Client setup, or set PUBLIC_URL",
        ));
    }
    let sk = secret_key(&yd)?;
    let custom = signed_custom(&sk, &custom_config(&s, &client));
    let out_key = to_hex(&auth::random_bytes(32));
    let id = to_hex(&auth::random_bytes(8));
    let build = Build {
        id: id.clone(),
        created_at: now(),
        created_by: authed.user.name.clone(),
        app_name: s.app_name.clone(),
        platforms: platforms.clone(),
        status: "starting".into(),
        download_token: auth::random_token(24),
        out_key: out_key.clone(),
        ..Default::default()
    };
    {
        let _guard = yd.generator.lock.lock().await;
        let mut list = builds(&yd).await?;
        if list.iter().any(Build::active) {
            return Err(ApiError::msg("A build is already running"));
        }
        while list.len() >= MAX_BUILDS {
            let old = list.remove(0);
            let _ = tokio::fs::remove_dir_all(build_dir(&cfg, &old.id)).await;
        }
        list.push(build.clone());
        save_builds(&yd, &list).await?;
    }
    let gh = GitHub::new(&cfg)?;
    let started = async {
        gh.set_secret(&bundle(&client.key, &custom, &s, &out_key)).await?;
        gh.dispatch(&id, &platforms).await
    }
    .await;
    if let Err(err) = started {
        log::warn!("Failed to start client build {id}: {err:#}");
        let _ = gh.delete_secret().await;
        let message = format!("{err:#}");
        update(&yd, &id, |b| {
            b.status = "failed".into();
            b.message = message.clone();
            b.finished_at = now();
        })
        .await?;
        return Err(ApiError::msg(format!("GitHub refused the build: {message}")));
    }
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "generator_build", json!({ "id": id, "platforms": platforms })).await;
    log::info!("{} started client build {id} for {}", authed.user.name, platforms.join(", "));
    tokio::spawn(drive(yd.clone(), id));
    Ok(Json(build_json(&build)))
}

/// Stops a running build, or removes a finished one with its files.
pub(crate) async fn delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let Some(build) = builds(&yd).await?.into_iter().find(|b| b.id == id) else {
        return Err(ApiError::msg("No such build"));
    };
    if build.active() {
        if let Some(cfg) = &yd.cfg.generator {
            let gh = GitHub::new(cfg)?;
            if build.run_id != 0 {
                if let Err(err) = gh.cancel(build.run_id).await {
                    log::warn!("Failed to cancel run {}: {err:#}", build.run_id);
                }
            }
            if let Err(err) = gh.delete_secret().await {
                log::warn!("Failed to delete the build secret: {err:#}");
            }
        }
        update(&yd, &id, |b| {
            b.status = "cancelled".into();
            b.finished_at = now();
        })
        .await?;
    } else {
        {
            let _guard = yd.generator.lock.lock().await;
            let mut list = builds(&yd).await?;
            list.retain(|b| b.id != id);
            save_builds(&yd, &list).await?;
        }
        if let Some(cfg) = &yd.cfg.generator {
            let _ = tokio::fs::remove_dir_all(build_dir(cfg, &id)).await;
        }
    }
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "generator_build", json!({ "id": id, "removed": true })).await;
    Ok(Json(overview(&yd).await?))
}

#[derive(Deserialize)]
pub(crate) struct DownloadQuery {
    #[serde(default)]
    t: String,
}

/// A finished file, for whoever has the build's link.
pub(crate) async fn download(
    Extension(yd): Extension<Yd>,
    Path((id, name)): Path<(String, String)>,
    Query(q): Query<DownloadQuery>,
    req: Request<Body>,
) -> Response {
    let not_found = || (StatusCode::NOT_FOUND, "Not found").into_response();
    let Some(cfg) = &yd.cfg.generator else {
        return not_found();
    };
    let Ok(list) = builds(&yd).await else {
        return not_found();
    };
    let Some(build) = list.into_iter().find(|b| b.id == id) else {
        return not_found();
    };
    let token_ok = !build.download_token.is_empty()
        && same_secret(q.t.as_bytes(), build.download_token.as_bytes());
    if !token_ok || !build.files.iter().any(|f| f.name == name) {
        return not_found();
    }
    let path = build_dir(cfg, &id).join(&name);
    let mut serve = tower_http::services::ServeFile::new(path);
    match serve.call(req).await {
        Ok(resp) => {
            let mut resp = resp.map(body::boxed);
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
            }
            resp
        }
        Err(_) => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut};

    #[test]
    fn says_when_the_proxy_is_not_valid() {
        let mut cfg = GeneratorConfig {
            repo: "someone/rustdesk".into(),
            token: "t".into(),
            git_ref: "yu-desk".into(),
            workflow: "yu-desk-build.yml".into(),
            api: "https://api.github.com".into(),
            dir: PathBuf::from("generator"),
            poll: Duration::from_secs(60),
            proxy: Some("socks5://127.0.0.1:1080".into()),
        };
        assert!(GitHub::new(&cfg).is_ok());
        cfg.proxy = Some("http://[proxy".into());
        let err = GitHub::new(&cfg).err().unwrap();
        assert!(err.to_string().starts_with("GENERATOR_PROXY is not a valid proxy address"), "{err}");
    }

    #[test]
    fn decrypts_what_openssl_writes() {
        // printf 'yu-desk custom client' | openssl enc -aes-256-cbc -K <0x11..> -iv <0x22..>
        let key = [0x11u8; 32];
        let mut file = vec![0x22u8; 16];
        file.extend(from_hex("75eb1631cc51152a7b0b757e675dc3d912f994ddbb03517acbec2f7900c3b224").unwrap());
        let mut out = Vec::new();
        let (size, sha) = decrypt(&file[..], &key, &mut out).unwrap();
        assert_eq!(out, b"yu-desk custom client");
        assert_eq!(size, 21);
        assert_eq!(sha, to_hex(&Sha256::digest(b"yu-desk custom client")));
        // Another key: the padding gives it away.
        let mut out = Vec::new();
        assert!(decrypt(&file[..], &[0x12u8; 32], &mut out).is_err());
    }

    #[test]
    fn decrypts_long_files_across_reads() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        for len in [0usize, 1, 15, 16, 17, 65535, 65536, 200_001] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let enc = cbc::Encryptor::<aes::Aes256>::new(&key.into(), &iv.into())
                .encrypt_padded_vec_mut::<Pkcs7>(&plain);
            let mut file = iv.to_vec();
            file.extend(enc);
            let mut out = Vec::new();
            let (size, sha) = decrypt(&file[..], &key, &mut out).unwrap();
            assert_eq!(out, plain, "length {len}");
            assert_eq!(size, len as u64);
            assert_eq!(sha, to_hex(&Sha256::digest(&plain)));
        }
    }

    #[test]
    fn names_and_settings() {
        assert_eq!(output_name("My Desk", "rustdesk-1.5.3-x86_64.exe"), "My-Desk-1.5.3-x86_64.exe");
        assert_eq!(output_name("Desk", "rustdesk-1.5.3-aarch64.dmg"), "Desk-1.5.3-aarch64.dmg");
        assert_eq!(output_name("Desk", "../x.apk"), "Desk..x.apk");
        assert!(valid_app_name("Yu Desk"));
        assert!(!valid_app_name("RustDesk"));
        assert!(!valid_app_name("A<b>"));
        assert!(!valid_app_name(""));
        assert!(valid_package("com.example.desk"));
        assert!(!valid_package("desk"));
        assert!(!valid_package("com.1x.desk"));
        assert!(reserved_option("key"));
        assert!(reserved_option("permanent-password"));
        assert!(!reserved_option("enable-clipboard"));
    }

    #[test]
    fn custom_config_is_signed_by_the_server() {
        let (pk, sk) = sign::gen_keypair();
        let s = GenSettings {
            app_name: "Yu Desk".into(),
            hide_powered_by: true,
            override_settings: [("enable-clipboard".to_owned(), "N".to_owned())].into(),
            ..Default::default()
        };
        let c = ClientConfig {
            host: "desk.example.com".into(),
            relay: String::new(),
            api: "https://desk.example.com".into(),
            key: base64::encode(pk),
        };
        let custom = signed_custom(&sk, &custom_config(&s, &c));
        // What the client's read_custom_client does.
        let data = sign::verify(&base64::decode(&custom).unwrap(), &pk).unwrap();
        let v: Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(v["app-name"], "Yu Desk");
        assert_eq!(v["override-settings"]["custom-rendezvous-server"], "desk.example.com");
        assert_eq!(v["override-settings"]["api-server"], "https://desk.example.com");
        assert_eq!(v["override-settings"]["key"], c.key);
        assert_eq!(v["override-settings"]["hide-powered-by-me"], "Y");
        assert_eq!(v["override-settings"]["enable-clipboard"], "N");
        assert!(v["override-settings"].get("relay-server").is_none());
        // The form's defaults: UDP off, remote changes allowed, no sound, speed first.
        assert_eq!(
            v["default-settings"],
            json!({
                "disable-udp": "Y",
                "allow-remote-config-modification": "Y",
                "enable-audio": "N",
                "image-quality": "low",
            })
        );
        let ws = GenSettings { transport: "websocket".into(), audio: true, ..s };
        let v = custom_config(&ws, &c);
        assert_eq!(v["default-settings"]["allow-websocket"], "Y");
        assert!(v["default-settings"].get("disable-udp").is_none());
        assert!(v["default-settings"].get("enable-audio").is_none());
    }
}
