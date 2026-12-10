//! Account, device and console services that run inside the hbbs process.
//!
//! hbbs itself only knows peers and keys. Everything a client needs once somebody signs in
//! (the HTTP API on the port two below the rendezvous port, the web console, changing a
//! device id) lives here, next to the rendezvous code so that both share the peer table.

mod ab;
mod ab_store;
pub(crate) mod access;
mod account;
mod admin;
mod audit;
mod audit_store;
pub(crate) mod auth;
pub(crate) mod change_id;
pub mod cli;
mod client_setup;
mod config;
mod cors;
pub(crate) mod db;
pub(crate) mod deploy;
mod device;
mod generator;
pub(crate) mod geoip;
mod group_store;
mod groups;
mod http;
pub(crate) mod kx;
mod limiter;
mod live;
mod mail;
mod oidc;
mod perm;
pub(crate) mod relay;
mod strategy;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ab;
#[cfg(test)]
mod tests_access;
#[cfg(test)]
mod tests_audit;
#[cfg(test)]
mod tests_security;
#[cfg(test)]
mod tests_relay;
#[cfg(test)]
mod tests_generator;
mod tfa;
mod tokens;
pub(crate) mod tunnel;
mod web;

use crate::peer::PeerMap;
use config::Config;
use db::{Db, NewUser};
use hbb_common::{log, tokio, ResultType};
use std::{net::IpAddr, sync::Arc, time::Duration};

pub(crate) struct Inner {
    pub(crate) cfg: Config,
    pub(crate) db: Db,
    pub(crate) pm: PeerMap,
    /// The sign-on provider in use; the console can replace it while the server runs.
    pub(crate) oidc_slot: std::sync::RwLock<Option<Arc<oidc::Provider>>>,
    pub(crate) limiter: limiter::Limiter,
    pub(crate) live: live::Live,
    pub(crate) tfa: tfa::Pending,
    pub(crate) switch: deploy::SwitchGrants,
    pub(crate) geoip: geoip::GeoIp,
    pub(crate) relays: relay::Relays,
    pub(crate) cors: std::sync::RwLock<cors::CorsSettings>,
    pub(crate) generator: generator::State,
    #[cfg(test)]
    pub(crate) outbox: mail::Outbox,
}

#[derive(Clone)]
pub(crate) struct Yd(Arc<Inner>);

impl std::ops::Deref for Yd {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl Yd {
    /// Opens the database and prepares the services, without listening anywhere yet.
    pub(crate) async fn new(cfg: Config, db_path: &str, pm: PeerMap) -> ResultType<Self> {
        let db = Db::open(db_path).await?;
        let oidc = oidc::load(&db, cfg.oidc.as_ref())
            .await?
            .map(oidc::Provider::new)
            .transpose()?
            .map(Arc::new);
        let relay_args = crate::common::get_servers(&crate::common::get_arg("relay-servers"), "relay-servers");
        let relays = relay::Relays::new(&relay_args, relay::load(&db).await?);
        let cors = std::sync::RwLock::new(cors::load(&db).await?);
        let yd = Self(Arc::new(Inner {
            cfg,
            db,
            pm,
            oidc_slot: std::sync::RwLock::new(oidc),
            limiter: Default::default(),
            live: Default::default(),
            tfa: Default::default(),
            switch: Default::default(),
            geoip: Default::default(),
            relays,
            cors,
            generator: Default::default(),
            #[cfg(test)]
            outbox: Default::default(),
        }));
        yd.ensure_admin().await?;
        Ok(yd)
    }

    /// Called once by hbbs at startup.
    pub(crate) async fn start(
        bind_addr: Option<IpAddr>,
        rendezvous_port: i32,
        pm: PeerMap,
    ) -> ResultType<Self> {
        let cfg = Config::load(rendezvous_port);
        let yd = Self::new(cfg, &db::default_db_path(), pm).await?;
        let listener = crate::common::listen_tcp(bind_addr, yd.cfg.api_port).await?;
        log::info!("Listening on tcp {} for the API and web console", listener.local_addr()?);
        let oidc = yd.oidc();
        match &oidc {
            Some(oidc) => log::info!("Single sign-on: {} ({})", oidc.cfg.name, oidc.cfg.issuer),
            None => log::info!("Single sign-on: not configured"),
        }
        if oidc.is_some() && yd.cfg.public_url.is_empty() {
            log::warn!(
                "PUBLIC_URL is not set: the sign-on callback address is taken from what each client reports"
            );
        }
        let app = http::router(yd.clone());
        let std_listener = listener.into_std()?;
        tokio::spawn(async move {
            match axum::Server::from_tcp(std_listener) {
                Ok(server) => {
                    if let Err(err) = server
                        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                        .await
                    {
                        log::error!("API server stopped: {err}");
                    }
                }
                Err(err) => log::error!("Failed to start the API server: {err}"),
            }
        });
        generator::resume(&yd).await;
        let relays = yd.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(relay::CHECK_EVERY);
            loop {
                timer.tick().await;
                relay::check_all(&relays).await;
            }
        });
        let geo = yd.clone();
        tokio::spawn(async move {
            // Hourly: picks up a replaced GEOIP_DB file; downloads pause between attempts.
            let mut timer = tokio::time::interval(Duration::from_secs(3600));
            loop {
                timer.tick().await;
                geoip::refresh(&geo, false).await;
            }
        });
        let housekeeping = yd.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(3600));
            loop {
                timer.tick().await;
                if let Err(err) = housekeeping.db.purge_expired_sessions().await {
                    log::warn!("Failed to purge expired sessions: {err}");
                }
                housekeeping.limiter.purge();
                housekeeping.live.purge();
                housekeeping.tfa.purge();
                housekeeping.switch.purge();
                if let Err(err) = audit::purge(&housekeeping).await {
                    log::warn!("Failed to purge old audit records: {err}");
                }
                if let Some(oidc) = housekeeping.oidc() {
                    oidc.purge();
                }
            }
        });
        Ok(yd)
    }

    /// The sign-on provider in use, if any.
    pub(crate) fn oidc(&self) -> Option<Arc<oidc::Provider>> {
        self.oidc_slot.read().unwrap().clone()
    }

    /// A fresh install has nobody who could sign in, so the first start creates an admin.
    async fn ensure_admin(&self) -> ResultType<()> {
        if self.db.user_count().await? > 0 {
            return Ok(());
        }
        let preset = crate::common::get_arg("ADMIN_PASSWORD");
        let password = if preset.is_empty() {
            auth::random_password()
        } else {
            preset.clone()
        };
        let hash = auth::hash_password(&password).await?;
        self.db
            .create_user(NewUser {
                name: "admin",
                password_hash: &hash,
                is_admin: true,
                ..Default::default()
            })
            .await?;
        if preset.is_empty() {
            log::warn!(
                "Created the first account. User name: admin  Password: {password}  (shown only this once; change it after signing in)"
            );
        } else {
            log::info!("Created the first account 'admin' with the password from ADMIN_PASSWORD");
        }
        Ok(())
    }
}
