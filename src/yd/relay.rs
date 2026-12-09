//! Relay servers: the list the administrator keeps in the console (or, while it is empty, the
//! `-r` argument), whether each one answers, and which one a relayed connection should use.
//!
//! A connection goes to the answering relay with the shortest way from both of its sides,
//! when the IP location database places them and the relays have a position (set by hand or
//! looked up from their address). Without that, connections take turns over the answering
//! relays, as upstream hbbs does.

use super::{
    audit::{self, Op},
    geoip::Place,
    http::{ApiError, ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use axum::{extract::Extension, Json};
use hbb_common::{config::RELAY_PORT, log, tokio, ResultType};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        RwLock,
    },
    time::{Duration, Instant},
};

const KEY: &str = "relays";
const MAX_RELAYS: usize = 50;
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct RelayEntry {
    /// `host` or `host:port`, as clients get it.
    pub(crate) host: String,
    #[serde(default)]
    pub(crate) note: String,
    #[serde(default = "yes")]
    pub(crate) enabled: bool,
    /// A position set by hand, for when the address says nothing or the wrong thing.
    #[serde(default)]
    pub(crate) lat: Option<f64>,
    #[serde(default)]
    pub(crate) lon: Option<f64>,
}

impl RelayEntry {
    fn from_arg(host: &str) -> Self {
        Self { host: host.to_owned(), note: String::new(), enabled: true, lat: None, lon: None }
    }
}

#[derive(Clone, Debug, Default)]
struct Health {
    /// `None` until the first check.
    online: Option<bool>,
    latency_ms: Option<u64>,
    checked_at: i64,
    ip: Option<IpAddr>,
}

#[derive(Default)]
pub(crate) struct Relays {
    /// From the `-r` argument.
    args: RwLock<Vec<RelayEntry>>,
    /// From the console; replaces `args` when not empty.
    console: RwLock<Vec<RelayEntry>>,
    health: RwLock<HashMap<String, Health>>,
    rotation: AtomicUsize,
}

/// Why a relay was picked, for the console's test.
#[derive(Debug, PartialEq)]
pub(crate) enum Reason {
    Only,
    Nearest(f64),
    Rotation,
}

impl Relays {
    pub(crate) fn new(args: &[String], console: Vec<RelayEntry>) -> Self {
        Self {
            args: RwLock::new(args.iter().map(|x| RelayEntry::from_arg(x)).collect()),
            console: RwLock::new(console),
            ..Default::default()
        }
    }

    fn from_console(&self) -> bool {
        !self.console.read().unwrap().is_empty()
    }

    pub(crate) fn effective(&self) -> Vec<RelayEntry> {
        let console = self.console.read().unwrap();
        if console.is_empty() {
            self.args.read().unwrap().clone()
        } else {
            console.clone()
        }
    }

    fn position(&self, e: &RelayEntry, locate: &dyn Fn(IpAddr) -> Option<Place>) -> Option<Place> {
        if let (Some(lat), Some(lon)) = (e.lat, e.lon) {
            return Some(Place { lat, lon, label: String::new() });
        }
        let ip = self.health.read().unwrap().get(&e.host)?.ip?;
        locate(ip)
    }

    /// The relay for a connection between `a` and `b`.
    pub(crate) fn pick(
        &self,
        locate: &dyn Fn(IpAddr) -> Option<Place>,
        a: IpAddr,
        b: IpAddr,
    ) -> Option<(String, Reason)> {
        let enabled: Vec<RelayEntry> = self.effective().into_iter().filter(|e| e.enabled).collect();
        let answering: Vec<RelayEntry> = {
            let health = self.health.read().unwrap();
            enabled
                .iter()
                .filter(|e| health.get(&e.host).and_then(|h| h.online) != Some(false))
                .cloned()
                .collect()
        };
        // When none answers, trying one still beats giving the client nothing.
        let candidates = if answering.is_empty() { enabled } else { answering };
        match candidates.len() {
            0 => return None,
            1 => return Some((candidates[0].host.clone(), Reason::Only)),
            _ => {}
        }
        let sides: Vec<Place> = [a, b].into_iter().filter_map(|ip| locate(ip)).collect();
        if !sides.is_empty() {
            let best = candidates
                .iter()
                .filter_map(|e| {
                    let at = self.position(e, locate)?;
                    Some((e, sides.iter().map(|s| s.km_to(&at)).sum::<f64>()))
                })
                .min_by(|x, y| x.1.total_cmp(&y.1));
            if let Some((e, km)) = best {
                return Some((e.host.clone(), Reason::Nearest(km)));
            }
        }
        let i = self.rotation.fetch_add(1, Ordering::Relaxed) % candidates.len();
        Some((candidates[i].host.clone(), Reason::Rotation))
    }

    fn set_health(&self, results: Vec<(String, Health)>) {
        let mut health = self.health.write().unwrap();
        health.clear();
        health.extend(results);
    }
}

/// Where to connect for a check: `host`, `host:port`, `ip` or `[ipv6]:port`.
fn split_host(host: &str) -> Option<(String, u16)> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some((ip.to_string(), RELAY_PORT as u16));
    }
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    match host.rsplit_once(':') {
        Some((h, p)) => Some((h.to_owned(), p.parse().ok().filter(|p| *p > 0)?)),
        None => Some((host.to_owned(), RELAY_PORT as u16)),
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.contains("://")
        && !host.chars().any(|c| c.is_whitespace() || c == ',' || c == '/')
        && split_host(host).is_some_and(|(h, _)| !h.is_empty())
}

async fn check_one(host: String) -> (String, Health) {
    let mut health = Health { online: Some(false), checked_at: crate::common::now() as i64, ..Default::default() };
    let Some((h, port)) = split_host(&host) else {
        return (host, health);
    };
    let addrs = match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((h.as_str(), port))).await {
        Ok(Ok(addrs)) => addrs.collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    let Some(addr) = addrs.first().copied() else {
        return (host, health);
    };
    health.ip = Some(addr.ip());
    let started = Instant::now();
    if let Ok(Ok(_)) = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
        health.online = Some(true);
        health.latency_ms = Some(started.elapsed().as_millis() as u64);
    }
    (host, health)
}

/// Checks every relay in the list once.
pub(crate) async fn check_all(yd: &Yd) {
    let entries = yd.relays.effective();
    let checks = entries.into_iter().map(|e| tokio::spawn(check_one(e.host)));
    let mut results = Vec::new();
    for check in checks {
        if let Ok(r) = check.await {
            results.push(r);
        }
    }
    let down: Vec<&str> = results
        .iter()
        .filter(|(_, h)| h.online == Some(false))
        .map(|(host, _)| host.as_str())
        .collect();
    if !down.is_empty() {
        log::debug!("Relays not answering: {}", down.join(", "));
    }
    yd.relays.set_health(results);
}

pub(crate) async fn load(db: &super::db::Db) -> ResultType<Vec<RelayEntry>> {
    Ok(match db.meta(KEY).await? {
        Some(x) if !x.is_empty() => serde_json::from_str(&x)?,
        _ => Vec::new(),
    })
}

// ------------------------------------------------------------------ API

fn payload(yd: &Yd) -> Value {
    let locate = |ip| yd.geoip.locate(ip);
    let health = yd.relays.health.read().unwrap().clone();
    let relays: Vec<Value> = yd
        .relays
        .effective()
        .into_iter()
        .map(|e| {
            let h = health.get(&e.host).cloned().unwrap_or_default();
            let manual = e.lat.is_some() && e.lon.is_some();
            let place = yd.relays.position(&e, &locate);
            json!({
                "host": e.host,
                "note": e.note,
                "enabled": e.enabled,
                "lat": e.lat,
                "lon": e.lon,
                "online": h.online,
                "latency_ms": h.latency_ms,
                "checked_at": h.checked_at,
                "ip": h.ip.map(|x| x.to_string()),
                "place": place,
                "place_from": if manual { "manual" } else if place.is_some() { "geoip" } else { "" },
            })
        })
        .collect();
    json!({
        "source": if yd.relays.from_console() { "console" } else { "args" },
        "relays": relays,
    })
}

pub(crate) async fn list(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    Ok(Json(payload(&yd)))
}

#[derive(Deserialize)]
struct SaveReq {
    relays: Vec<RelayEntry>,
}

/// Replaces the list; an empty one goes back to the `-r` argument.
pub(crate) async fn save(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: SaveReq = body.json()?;
    if req.relays.len() > MAX_RELAYS {
        return Err(ApiError::msg(format!("At most {MAX_RELAYS} relays")));
    }
    let mut relays = Vec::new();
    for mut e in req.relays {
        e.host = e.host.trim().to_owned();
        e.note = super::admin::clip(&e.note, 300);
        if !valid_host(&e.host) {
            return Err(ApiError::msg(format!("Not a relay address: {}", e.host)));
        }
        if relays.iter().any(|x: &RelayEntry| x.host.eq_ignore_ascii_case(&e.host)) {
            return Err(ApiError::msg(format!("{} is in the list twice", e.host)));
        }
        match (e.lat, e.lon) {
            (None, None) => {}
            (Some(lat), Some(lon)) if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) => {}
            _ => return Err(ApiError::msg(format!("Give {} both a latitude and a longitude, or neither", e.host))),
        }
        relays.push(e);
    }
    yd.db.set_meta(KEY, &serde_json::to_string(&relays).map_err(|_| ApiError::internal())?).await?;
    let hosts: Vec<&str> = relays.iter().map(|e| e.host.as_str()).collect();
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "relays", json!({ "relays": hosts })).await;
    log::info!("{} set the relays to {:?}", authed.user.name, hosts);
    *yd.relays.console.write().unwrap() = relays;
    check_all(&yd).await;
    Ok(Json(payload(&yd)))
}

/// Checks the relays now instead of waiting for the next round.
pub(crate) async fn check(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    check_all(&yd).await;
    Ok(Json(payload(&yd)))
}

#[derive(Deserialize)]
struct TestReq {
    a: String,
    b: String,
}

/// Which relay a connection between two addresses would get, and why.
pub(crate) async fn test(Extension(yd): Extension<Yd>, authed: Authed, body: RawBody) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: TestReq = body.json()?;
    let parse = |x: &str| {
        x.trim()
            .parse::<IpAddr>()
            .map_err(|_| ApiError::msg(format!("Not an IP address: {x}")))
    };
    let (a, b) = (parse(&req.a)?, parse(&req.b)?);
    let locate = |ip| yd.geoip.locate(ip);
    let (relay, reason) = match yd.relays.pick(&locate, a, b) {
        Some((relay, reason)) => (Some(relay), reason),
        None => (None, Reason::Only),
    };
    let (how, km) = match reason {
        Reason::Only => ("only", None),
        Reason::Nearest(km) => ("nearest", Some(km.round())),
        Reason::Rotation => ("rotation", None),
    };
    Ok(Json(json!({
        "a": locate(a),
        "b": locate(b),
        "relay": relay,
        "reason": how,
        "km": km,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(lat: f64, lon: f64) -> Place {
        Place { lat, lon, label: String::new() }
    }

    #[test]
    fn nearest_answering_relay() {
        let mut tokyo = RelayEntry::from_arg("tokyo.example.com");
        (tokyo.lat, tokyo.lon) = (Some(35.7), Some(139.7));
        let mut frankfurt = RelayEntry::from_arg("fra.example.com:21117");
        (frankfurt.lat, frankfurt.lon) = (Some(50.1), Some(8.7));
        let nowhere = RelayEntry::from_arg("10.0.0.9");
        let relays = Relays::new(&[], vec![tokyo, frankfurt, nowhere]);
        let osaka: IpAddr = "203.0.113.1".parse().unwrap();
        let paris: IpAddr = "203.0.113.2".parse().unwrap();
        let berlin: IpAddr = "203.0.113.3".parse().unwrap();
        let lan: IpAddr = "192.168.1.5".parse().unwrap();
        let locate = |ip: IpAddr| match ip.to_string().as_str() {
            "203.0.113.1" => Some(place(34.7, 135.5)),
            "203.0.113.2" => Some(place(48.9, 2.35)),
            "203.0.113.3" => Some(place(52.5, 13.4)),
            _ => None,
        };
        let pick = |a, b| relays.pick(&locate, a, b).map(|(h, _)| h);
        assert_eq!(pick(osaka, osaka).as_deref(), Some("tokyo.example.com"));
        assert_eq!(pick(paris, berlin).as_deref(), Some("fra.example.com:21117"));
        // One side unknown: the other decides.
        assert_eq!(pick(lan, osaka).as_deref(), Some("tokyo.example.com"));
        // Nothing known: they take turns, the one without a position included.
        let turns: std::collections::HashSet<_> = (0..3).filter_map(|_| pick(lan, lan)).collect();
        assert_eq!(turns.len(), 3);
        // A relay that does not answer is skipped, while another one does.
        relays.set_health(vec![("fra.example.com:21117".into(), Health { online: Some(false), ..Default::default() })]);
        assert_eq!(pick(paris, berlin).as_deref(), Some("tokyo.example.com"));
        let all_down = ["tokyo.example.com", "fra.example.com:21117", "10.0.0.9"]
            .map(|h| (h.to_owned(), Health { online: Some(false), ..Default::default() }));
        relays.set_health(all_down.to_vec());
        assert_eq!(pick(paris, berlin).as_deref(), Some("fra.example.com:21117"));
        // A disabled relay is never used; the argument list stands in for an empty console list.
        let args = Relays::new(&["a.example.com".into()], Vec::new());
        assert_eq!(args.pick(&locate, osaka, paris), Some(("a.example.com".into(), Reason::Only)));
        let mut off = RelayEntry::from_arg("b.example.com");
        off.enabled = false;
        let only_off = Relays::new(&["a.example.com".into()], vec![off]);
        assert_eq!(only_off.pick(&locate, osaka, paris), None);
    }

    #[test]
    fn relay_addresses() {
        assert_eq!(split_host("relay.example.com"), Some(("relay.example.com".into(), 21117)));
        assert_eq!(split_host("relay.example.com:443"), Some(("relay.example.com".into(), 443)));
        assert_eq!(split_host("[2001:db8::1]:21117"), Some(("2001:db8::1".into(), 21117)));
        assert_eq!(split_host("2001:db8::1"), Some(("2001:db8::1".into(), 21117)));
        assert!(valid_host("1.2.3.4:21117"));
        for bad in ["", "http://x", "a b", "x:0", "x:port", "a,b", "x/y"] {
            assert!(!valid_host(bad), "{bad}");
        }
    }
}
