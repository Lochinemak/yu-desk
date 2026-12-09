//! Short-lived state that is not worth a database row: which signed-in user asked for a
//! connection, and which connections an administrator wants ended.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

/// A device reports a connection within seconds of being put through; a reference that
/// waited longer than this is not coming back.
const REF_TTL: Duration = Duration::from_secs(10 * 60);
/// A device that has not picked up a disconnect request by then is gone or ignores it.
const DISCONNECT_TTL: Duration = Duration::from_secs(2 * 60);
const MAX_REFS: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Controller {
    pub(crate) user_id: i64,
    pub(crate) user_name: String,
}

#[derive(Default)]
pub(crate) struct Live {
    refs: Mutex<HashMap<String, (Controller, Instant)>>,
    disconnects: Mutex<HashMap<String, Vec<(i64, Instant)>>>,
}

impl Live {
    /// Remembers who asked for a connection and returns the reference hbbs hands to the
    /// device, which quotes it in its audit records.
    pub(crate) fn new_ref(&self, controller: Controller) -> String {
        let r = uuid::Uuid::new_v4().to_string();
        let mut refs = self.refs.lock().unwrap();
        if refs.len() >= MAX_REFS {
            refs.retain(|_, (_, at)| at.elapsed() < REF_TTL);
        }
        if refs.len() < MAX_REFS {
            refs.insert(r.clone(), (controller, Instant::now()));
        }
        r
    }

    pub(crate) fn controller(&self, r: &str) -> Option<Controller> {
        if r.is_empty() {
            return None;
        }
        let refs = self.refs.lock().unwrap();
        match refs.get(r) {
            Some((c, at)) if at.elapsed() < REF_TTL => Some(c.clone()),
            _ => None,
        }
    }

    /// Asks the device to end the connection at its next heartbeat.
    pub(crate) fn request_disconnect(&self, device_id: &str, conn_id: i64) {
        let mut all = self.disconnects.lock().unwrap();
        let list = all.entry(device_id.to_owned()).or_default();
        list.retain(|(id, at)| *id != conn_id && at.elapsed() < DISCONNECT_TTL);
        list.push((conn_id, Instant::now()));
    }

    /// Connections the device should end, among those it says are alive. A request stays
    /// until the connection is gone, in case the reply carrying it is lost.
    pub(crate) fn disconnects_for(&self, device_id: &str, alive: &[i64]) -> Vec<i64> {
        let mut all = self.disconnects.lock().unwrap();
        let Some(list) = all.get_mut(device_id) else {
            return Vec::new();
        };
        list.retain(|(id, at)| alive.contains(id) && at.elapsed() < DISCONNECT_TTL);
        let out: Vec<i64> = list.iter().map(|(id, _)| *id).collect();
        if list.is_empty() {
            all.remove(device_id);
        }
        out
    }

    pub(crate) fn purge(&self) {
        self.refs
            .lock()
            .unwrap()
            .retain(|_, (_, at)| at.elapsed() < REF_TTL);
        self.disconnects.lock().unwrap().retain(|_, list| {
            list.retain(|(_, at)| at.elapsed() < DISCONNECT_TTL);
            !list.is_empty()
        });
    }
}
