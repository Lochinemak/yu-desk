//! Where an IP address is on the map, so that a relayed connection can use the relay nearest
//! to both of its sides.
//!
//! The data is a city database in MaxMind's format: the file `GEOIP_DB` names, or, once an
//! administrator turns it on, DB-IP's free "IP to City Lite" database (CC BY 4.0), which is
//! downloaded into `geoip/` next to the database and replaced when a newer month is out.

use super::{
    audit::{self, Op},
    http::{ApiResult, Authed, ClientIp, RawBody},
    Yd,
};
use axum::{extract::Extension, Json};
use hbb_common::{anyhow::bail, log, tokio, ResultType};
use maxminddb::{path, Mmap, Reader};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime},
};

const KEY_AUTO: &str = "geoip.auto";
const DIR: &str = "geoip";
const PREFIX: &str = "dbip-city-lite-";
const DOWNLOAD_URL: &str = "https://download.db-ip.com/free/";
/// A month's database is about 60 MB compressed and 130 MB unpacked.
const MAX_UNPACKED: u64 = 1 << 30;
/// Between two download attempts that did not bring a new month.
const RETRY_AFTER: Duration = Duration::from_secs(6 * 3600);

/// A spot on the map, with a name for people to read.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Place {
    pub(crate) lat: f64,
    pub(crate) lon: f64,
    pub(crate) label: String,
}

impl Place {
    /// Great-circle distance in kilometres.
    pub(crate) fn km_to(&self, other: &Place) -> f64 {
        let (la1, la2) = (self.lat.to_radians(), other.lat.to_radians());
        let dla = la2 - la1;
        let dlo = (other.lon - self.lon).to_radians();
        let h = (dla / 2.0).sin().powi(2) + la1.cos() * la2.cos() * (dlo / 2.0).sin().powi(2);
        2.0 * 6371.0 * h.sqrt().min(1.0).asin()
    }
}

/// What the database file is held in.
enum Data {
    /// A file the administrator provides, which may be overwritten at any time.
    Memory(Vec<u8>),
    /// A file downloaded here, which nothing writes to once it has its name.
    Mapped(Mmap),
}

impl AsRef<[u8]> for Data {
    fn as_ref(&self) -> &[u8] {
        match self {
            Data::Memory(v) => v,
            Data::Mapped(m) => m,
        }
    }
}

struct Loaded {
    reader: Reader<Data>,
    path: PathBuf,
    downloaded: bool,
    modified: Option<SystemTime>,
}

#[derive(Default)]
pub(crate) struct GeoIp {
    loaded: RwLock<Option<Arc<Loaded>>>,
    updating: AtomicBool,
    error: Mutex<String>,
    last_attempt: Mutex<Option<Instant>>,
}

/// Addresses no database places: this host, private networks and the like.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // 100.64.0.0/10, carrier-grade NAT.
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public(IpAddr::V4(v4)),
            None => {
                let s = v6.segments()[0];
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (s & 0xfe00) == 0xfc00
                    || (s & 0xffc0) == 0xfe80)
            }
        },
    }
}

impl GeoIp {
    fn current(&self) -> Option<Arc<Loaded>> {
        self.loaded.read().unwrap().clone()
    }

    fn set(&self, loaded: Option<Loaded>) {
        *self.loaded.write().unwrap() = loaded.map(Arc::new);
    }

    /// Where the address is, when a database is loaded and knows it.
    pub(crate) fn locate(&self, ip: IpAddr) -> Option<Place> {
        if !is_public(ip) {
            return None;
        }
        let loaded = self.current()?;
        let found = loaded.reader.lookup(ip).ok()?;
        let lat: f64 = found.decode_path(&path!["location", "latitude"]).ok()??;
        let lon: f64 = found.decode_path(&path!["location", "longitude"]).ok()??;
        let city: Option<String> = found.decode_path(&path!["city", "names", "en"]).ok().flatten();
        let country: Option<String> = found.decode_path(&path!["country", "iso_code"]).ok().flatten();
        let label = [city, country]
            .into_iter()
            .flatten()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        Some(Place { lat, lon, label })
    }

    fn status(&self, file: &str, auto: bool) -> Value {
        let loaded = self.current();
        let meta = loaded.as_ref().map(|l| l.reader.metadata());
        json!({
            "file": file,
            "auto": auto,
            "loaded": loaded.is_some(),
            "source": loaded.as_ref().map(|l| if l.downloaded { "db-ip" } else { "file" }),
            "path": loaded.as_ref().map(|l| l.path.display().to_string()),
            "database_type": meta.map(|m| m.database_type.clone()),
            "built_at": meta.map(|m| m.build_epoch),
            "updating": self.updating.load(Ordering::SeqCst),
            // Not `error`: that field marks a refused request.
            "last_error": self.error.lock().unwrap().clone(),
        })
    }
}

fn data_dir() -> PathBuf {
    let db = super::db::default_db_path();
    match Path::new(&db).parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(DIR),
        _ => PathBuf::from(DIR),
    }
}

/// Reads a file the administrator provides into memory: it may be replaced in place.
fn load_copy(path: PathBuf, modified: Option<SystemTime>) -> ResultType<Loaded> {
    let reader = Reader::from_source(Data::Memory(fs::read(&path)?))?;
    Ok(Loaded { reader, path, downloaded: false, modified })
}

/// Maps a downloaded file.
fn load_mapped(path: PathBuf) -> ResultType<Loaded> {
    let file = fs::File::open(&path)?;
    // SAFETY: files under `geoip/` are written in full under a temporary name and only then
    // renamed into place; nothing opens them for writing after that, and replacing one
    // removes the old name only, which leaves an existing mapping intact.
    let map = unsafe { Mmap::map(&file)? };
    let reader = Reader::from_source(Data::Mapped(map))?;
    Ok(Loaded { reader, path, downloaded: true, modified: None })
}

/// The newest downloaded month in the directory: `(YYYY-MM, path)`.
fn newest_local(dir: &Path) -> Option<(String, PathBuf)> {
    let mut best: Option<(String, PathBuf)> = None;
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(month) = name.strip_prefix(PREFIX).and_then(|x| x.strip_suffix(".mmdb")) else {
            continue;
        };
        if month.len() == 7 && best.as_ref().is_none_or(|(m, _)| month > m.as_str()) {
            best = Some((month.to_owned(), entry.path()));
        }
    }
    best
}

/// Removes every downloaded file but `keep`.
fn remove_others(dir: &Path, keep: Option<&Path>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ours = entry.file_name().to_string_lossy().starts_with(PREFIX);
        if ours && Some(path.as_path()) != keep {
            if let Err(err) = fs::remove_file(&path) {
                log::warn!("Failed to remove {}: {err}", path.display());
            }
        }
    }
}

fn months_to_try() -> [String; 2] {
    use chrono::{Datelike, Utc};
    let now = Utc::now();
    let (y, m) = if now.month() == 1 { (now.year() - 1, 12) } else { (now.year(), now.month() - 1) };
    // Early in a month the new file may not be out yet.
    [now.format("%Y-%m").to_string(), format!("{y:04}-{m:02}")]
}

/// Downloads one month; `None` when DB-IP has not published it.
async fn download(month: &str, dir: &Path) -> ResultType<Option<Loaded>> {
    let url = format!("{DOWNLOAD_URL}{PREFIX}{month}.mmdb.gz");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(900))
        .build()?;
    let resp = client.get(&url).send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        bail!("{url} answered {}", resp.status());
    }
    let gz = resp.bytes().await?;
    let part = dir.join(format!("{PREFIX}{month}.part"));
    let target = dir.join(format!("{PREFIX}{month}.mmdb"));
    let loaded = tokio::task::spawn_blocking(move || -> ResultType<Loaded> {
        {
            let mut out = fs::File::create(&part)?;
            let mut unpack = flate2::read::GzDecoder::new(&gz[..]).take(MAX_UNPACKED);
            std::io::copy(&mut unpack, &mut out)?;
            out.sync_all()?;
        }
        // Opened before it gets its name, so a broken download never takes the place of a
        // working file.
        let mut loaded = match load_mapped(part.clone()) {
            Ok(x) => x,
            Err(err) => {
                let _ = fs::remove_file(&part);
                return Err(err);
            }
        };
        fs::rename(&part, &target)?;
        loaded.path = target;
        Ok(loaded)
    })
    .await??;
    Ok(Some(loaded))
}

pub(crate) async fn auto_enabled(yd: &Yd) -> ResultType<bool> {
    Ok(yd.db.meta(KEY_AUTO).await?.as_deref() == Some("1"))
}

/// Loads what there is to load and downloads a newer month when one is due. `force` skips
/// the pause between download attempts.
pub(crate) async fn refresh(yd: &Yd, force: bool) {
    let geo = &yd.geoip;
    if geo.updating.swap(true, Ordering::SeqCst) {
        return;
    }
    let result = refresh_inner(yd, force).await;
    *geo.error.lock().unwrap() = match &result {
        Ok(()) => String::new(),
        Err(err) => {
            log::warn!("IP location database: {err:#}");
            format!("{err:#}")
        }
    };
    geo.updating.store(false, Ordering::SeqCst);
}

async fn refresh_inner(yd: &Yd, force: bool) -> ResultType<()> {
    let geo = &yd.geoip;
    let file = yd.cfg.geoip_db.clone();
    if !file.is_empty() {
        let path = PathBuf::from(&file);
        let modified = fs::metadata(&path).and_then(|m| m.modified()).ok();
        if let Some(l) = geo.current() {
            if l.path == path && l.modified == modified {
                return Ok(());
            }
        }
        let loaded = tokio::task::spawn_blocking(move || load_copy(path, modified)).await??;
        log::info!("IP location database: {file} ({})", loaded.reader.metadata().database_type);
        geo.set(Some(loaded));
        return Ok(());
    }
    let dir = data_dir();
    if !auto_enabled(yd).await? {
        if geo.current().is_some() {
            geo.set(None);
            log::info!("IP location database unloaded");
        }
        remove_others(&dir, None);
        return Ok(());
    }
    fs::create_dir_all(&dir)?;
    let newest = newest_local(&dir);
    if let Some((_, path)) = &newest {
        if geo.current().is_none_or(|l| &l.path != path) {
            let p = path.clone();
            geo.set(Some(tokio::task::spawn_blocking(move || load_mapped(p)).await??));
        }
    }
    let have = newest.as_ref().map(|(m, _)| m.clone()).unwrap_or_default();
    let [this_month, last_month] = months_to_try();
    if have >= this_month {
        return Ok(());
    }
    {
        let mut last = geo.last_attempt.lock().unwrap();
        if !force && last.is_some_and(|t| t.elapsed() < RETRY_AFTER) {
            return Ok(());
        }
        *last = Some(Instant::now());
    }
    for month in [this_month, last_month] {
        if have >= month {
            break;
        }
        log::info!("Downloading the IP location database for {month}");
        if let Some(loaded) = download(&month, &dir).await? {
            log::info!("IP location database for {month} is in place");
            let keep = loaded.path.clone();
            geo.set(Some(loaded));
            remove_others(&dir, Some(&keep));
            return Ok(());
        }
    }
    if newest.is_none() {
        bail!("DB-IP has no database for the last two months");
    }
    Ok(())
}

// ------------------------------------------------------------------ API

pub(crate) async fn get_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    Ok(Json(yd.geoip.status(&yd.cfg.geoip_db, auto_enabled(&yd).await?)))
}

#[derive(Deserialize)]
struct SettingsReq {
    auto: bool,
}

pub(crate) async fn put_settings(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    let req: SettingsReq = body.json()?;
    yd.db.set_meta(KEY_AUTO, if req.auto { "1" } else { "0" }).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, "geoip", json!({ "auto": req.auto })).await;
    log::info!("{} turned the IP location download {}", authed.user.name, if req.auto { "on" } else { "off" });
    start_refresh(&yd, true);
    Ok(Json(yd.geoip.status(&yd.cfg.geoip_db, req.auto)))
}

/// Checks for a newer database now.
pub(crate) async fn update(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    authed.grants.need_super()?;
    start_refresh(&yd, true);
    Ok(Json(yd.geoip.status(&yd.cfg.geoip_db, auto_enabled(&yd).await?)))
}

/// Refreshes in the background: a download takes a while. Tests never reach the network.
fn start_refresh(yd: &Yd, force: bool) {
    #[cfg(not(test))]
    {
        let yd = yd.clone();
        tokio::spawn(async move { refresh(&yd, force).await });
    }
    #[cfg(test)]
    let _ = (yd, force);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distances_and_public_addresses() {
        let tokyo = Place { lat: 35.68, lon: 139.69, label: String::new() };
        let frankfurt = Place { lat: 50.11, lon: 8.68, label: String::new() };
        let km = tokyo.km_to(&frankfurt);
        assert!((9300.0..9400.0).contains(&km), "{km}");
        assert_eq!(tokyo.km_to(&tokyo), 0.0);
        for ip in ["10.1.2.3", "192.168.0.1", "127.0.0.1", "100.64.1.1", "::1", "fd00::1", "fe80::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2001:4860::8888", "::ffff:8.8.8.8"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
