//! What a RustDesk client needs to use this server (ID server, relay, API server, key), in
//! the forms the official client imports without typing:
//!
//! - a config string: the settings as JSON, base64url-encoded and reversed, which the
//!   desktop client takes from the clipboard and `rustdesk --config` takes as an argument;
//! - a QR code of `config=<string>`, which the mobile client scans;
//! - a Windows installer named `rustdesk-licensed-<string>.exe`, which configures itself.
//!
//! The client accepts the string unsigned. Nothing in it is secret: the key is the public one.

use super::{
    audit::{self, Op},
    http::{ApiError, ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use axum::{extract::Extension, Json};
use hbb_common::{log, ResultType};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};

const KEY: &str = "client_config";
/// Longest file name Windows takes.
const MAX_FILE_NAME: usize = 255;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ClientSettings {
    /// Empty: the host of `PUBLIC_URL`.
    pub(crate) host: String,
    /// Usually empty: the ID server tells clients which relay to use.
    pub(crate) relay: String,
    /// Empty: `PUBLIC_URL`.
    pub(crate) api: String,
    /// Also show it to people who are not signed in, on the login page.
    pub(crate) public: bool,
}

/// The values clients get, with the defaults filled in.
#[derive(Debug, PartialEq)]
pub(crate) struct ClientConfig {
    pub(crate) host: String,
    pub(crate) relay: String,
    pub(crate) api: String,
    pub(crate) key: String,
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // The port of the web address is not the ID server's.
    if let Some(v6) = authority.strip_prefix('[') {
        return match v6.split_once(']') {
            Some((ip, _)) => format!("[{ip}]"),
            None => authority.to_owned(),
        };
    }
    authority.split(':').next().unwrap_or_default().to_owned()
}

fn server_key(yd: &Yd) -> String {
    std::fs::read_to_string(&yd.cfg.key_file)
        .map(|x| x.trim().to_owned())
        .unwrap_or_default()
}

impl ClientConfig {
    pub(crate) fn of(yd: &Yd, s: &ClientSettings) -> Self {
        let public_url = &yd.cfg.public_url;
        Self {
            host: if s.host.is_empty() { host_of(public_url) } else { s.host.clone() },
            relay: s.relay.clone(),
            api: if s.api.is_empty() { public_url.clone() } else { s.api.clone() },
            key: server_key(yd),
        }
    }

    /// The string the client decodes. Its file-name parser splits on `--`, so the JSON is
    /// spaced until the encoding has none.
    pub(crate) fn encode(&self) -> String {
        let body = format!(
            r#""host":{},"relay":{},"api":{},"key":{}}}"#,
            json!(self.host),
            json!(self.relay),
            json!(self.api),
            json!(self.key)
        );
        let mut out = String::new();
        for spaces in 0..64 {
            let text = format!("{{{}{body}", " ".repeat(spaces));
            out = base64::encode_config(text.as_bytes(), base64::URL_SAFE)
                .chars()
                .rev()
                .collect();
            if !out.contains("--") {
                break;
            }
        }
        out
    }
}

pub(crate) async fn settings(yd: &Yd) -> ResultType<ClientSettings> {
    Ok(match yd.db.meta(KEY).await? {
        Some(x) if !x.is_empty() => serde_json::from_str(&x)?,
        _ => ClientSettings::default(),
    })
}

fn payload(yd: &Yd, s: &ClientSettings) -> Value {
    let c = ClientConfig::of(yd, s);
    let config = c.encode();
    let file_name = format!("rustdesk-licensed-{config}.exe");
    json!({
        "host": c.host,
        "relay": c.relay,
        "api": c.api,
        "key": c.key,
        "config": config,
        "file_name": file_name,
        "file_name_ok": file_name.len() <= MAX_FILE_NAME,
        "qr": super::tfa::qr_svg(&format!("config={config}")).unwrap_or_default(),
    })
}

/// For anybody signed in.
pub(crate) async fn get(Extension(yd): Extension<Yd>, _authed: Authed) -> ApiResult<Json<Value>> {
    Ok(Json(payload(&yd, &settings(&yd).await?)))
}

/// For the login page, when the administrator shares it there.
pub(crate) async fn get_public(Extension(yd): Extension<Yd>) -> ApiResult<Json<Value>> {
    let s = settings(&yd).await?;
    if !s.public {
        return Err(ApiError::msg("The client setup is not shared"));
    }
    Ok(Json(payload(&yd, &s)))
}

pub(crate) async fn get_settings(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let s = settings(&yd).await?;
    Ok(Json(json!({
        "settings": s,
        "default_host": host_of(&yd.cfg.public_url),
        "default_api": yd.cfg.public_url,
    })))
}

fn valid_host(host: &str) -> bool {
    host.is_empty()
        || (host.len() <= 255
            && !host.contains("://")
            && !host.chars().any(|c| c.is_whitespace() || ",/\"'".contains(c)))
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let mut s: ClientSettings = body.json()?;
    s.host = s.host.trim().to_owned();
    s.relay = s.relay.trim().to_owned();
    s.api = s.api.trim().trim_end_matches('/').to_owned();
    if !valid_host(&s.host) || !valid_host(&s.relay) {
        return Err(ApiError::msg("Give the ID server and relay as host or host:port"));
    }
    let api_ok = s.api.is_empty()
        || ((s.api.starts_with("https://") || s.api.starts_with("http://"))
            && s.api.len() <= 255
            && !s.api.chars().any(|c| c.is_whitespace() || c == '"'));
    if !api_ok {
        return Err(ApiError::msg("The API server is an address starting with http:// or https://"));
    }
    yd.db
        .set_meta(KEY, &serde_json::to_string(&s).map_err(|_| ApiError::internal())?)
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "client_config", json!(s)).await;
    log::info!("{} changed the client setup: {:?}", authed.user.name, s);
    Ok(Json(json!({
        "settings": s,
        "default_host": host_of(&yd.cfg.public_url),
        "default_api": yd.cfg.public_url,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the client does with the string, after `custom_server.rs`.
    fn decode(s: &str) -> Value {
        let reversed: String = s.chars().rev().collect();
        let bytes = base64::decode_config(&reversed, base64::URL_SAFE).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn config_strings() {
        assert_eq!(host_of("https://desk.example.com"), "desk.example.com");
        assert_eq!(host_of("https://desk.example.com:8443/x"), "desk.example.com");
        assert_eq!(host_of("http://[2001:db8::1]:8080"), "[2001:db8::1]");
        assert_eq!(host_of(""), "");
        // Keys and hosts of many shapes: the string always decodes and never holds `--`.
        for i in 0..200 {
            let c = ClientConfig {
                host: format!("desk{i}.example.com"),
                relay: if i % 3 == 0 { String::new() } else { format!("r{i}.example.com:21117") },
                api: format!("https://desk{i}.example.com"),
                key: base64::encode([i as u8 ^ 0x5a; 32]),
            };
            let s = c.encode();
            assert!(!s.contains("--"), "{s}");
            let v = decode(&s);
            assert_eq!(v["host"], c.host);
            assert_eq!(v["relay"], c.relay);
            assert_eq!(v["api"], c.api);
            assert_eq!(v["key"], c.key);
        }
    }
}
