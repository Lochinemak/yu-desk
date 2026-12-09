//! Lets a device pick its own id.
//!
//! The client opens a TCP connection to the rendezvous port and sends a `RegisterPk` that
//! carries the id it has (`old_id`), the id it wants (`id`) and its machine uuid. The uuid is
//! what proves the request comes from the device that owns the old id.

use super::Yd;
use hbb_common::{log, rendezvous_proto::register_pk_response::Result as RkResult};
use std::time::Duration;

pub(crate) async fn change_id(yd: &Yd, old_id: &str, new_id: &str, uuid: &[u8], ip: &str) -> RkResult {
    if !hbb_common::is_valid_custom_id(new_id) {
        return RkResult::INVALID_ID_FORMAT;
    }
    // Guessing a uuid must stay slow, per address and per id being taken over.
    if !yd
        .limiter
        .hit(&format!("chid-ip:{ip}"), 10, Duration::from_secs(60))
        || !yd
            .limiter
            .hit(&format!("chid:{old_id}"), 5, Duration::from_secs(600))
    {
        return RkResult::TOO_FREQUENT;
    }
    if old_id == new_id {
        return RkResult::ID_EXISTS;
    }
    let Some(peer) = yd.pm.get(old_id).await else {
        // Same answer as a wrong uuid, so the reply does not reveal which ids exist.
        return RkResult::UUID_MISMATCH;
    };
    {
        let peer = peer.read().await;
        if uuid.is_empty() || peer.uuid.is_empty() || peer.uuid[..] != uuid[..] {
            log::warn!("Refused id change {old_id} -> {new_id} from {ip}: uuid mismatch");
            return RkResult::UUID_MISMATCH;
        }
    }
    match yd.db.peer_id_taken(new_id).await {
        Ok(false) => {}
        Ok(true) => return RkResult::ID_EXISTS,
        Err(err) => {
            log::error!("Id change {old_id} -> {new_id} failed: {err:?}");
            return RkResult::SERVER_ERROR;
        }
    }
    match yd.db.rename_peer(old_id, new_id, uuid).await {
        Ok(true) => {
            yd.pm.rename(old_id, new_id).await;
            log::info!("Device {old_id} changed its id to {new_id} (from {ip})");
            RkResult::OK
        }
        Ok(false) => RkResult::UUID_MISMATCH,
        Err(err) => {
            // Most likely another device took the id between the check and the update.
            log::error!("Id change {old_id} -> {new_id} failed: {err:?}");
            RkResult::SERVER_ERROR
        }
    }
}
