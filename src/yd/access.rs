//! Deciding whether somebody may connect to a device.
//!
//! hbbs asks here whenever a client wants to be put through to another one, for a direct
//! connection or through the relay. The asking side is known by the access token of the
//! account it is signed in to, which it sends once the connection is encrypted; without
//! one it is nobody in particular.
//!
//! - A device that belongs to no user and no device group stays open to everybody, as on
//!   a server without accounts, unless the administrator reserved such devices.
//! - A device that does belong somewhere is for administrators, its owner, the owner's
//!   user group, and whoever a rule lets in. See `group_store` for the rules.
//!
//! Being put through is not being let in: the device still asks for its password or for
//! somebody to accept.

use super::{
    auth,
    config::SESSION_TTL_SECS,
    db::{Db, User},
    live::Controller,
    Yd,
};
use hbb_common::{log, ResultType};

const KEY_REQUIRE_LOGIN: &str = "access.require_login";
const KEY_ADMIN_ONLY_UNASSIGNED: &str = "access.admin_only_unassigned";

const MSG_LOGIN_REQUIRED: &str = "This server only connects signed-in users. Please log in first.";
const MSG_DEVICE_NEEDS_LOGIN: &str =
    "This device can only be reached by signed-in users. Please log in first.";
const MSG_DISABLED: &str = "This device has been disabled by the administrator";
const MSG_DENIED: &str = "Your account is not allowed to connect to this device";
const MSG_ADMIN_ONLY: &str = "Only administrators can connect to devices that have no owner";
const MSG_FAILED: &str = "The server could not check your access, please try again";

/// Server-wide switches, kept with the other settings in the database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    /// Nobody is put through without being signed in.
    pub(crate) require_login: bool,
    /// Devices without an owner or device group are for administrators only.
    pub(crate) admin_only_unassigned: bool,
    /// Only devices deployed with an API token may register.
    pub(crate) require_deploy: bool,
}

impl Db {
    pub(crate) async fn access_settings(&self) -> ResultType<Settings> {
        let on = |x: Option<String>| x.as_deref() == Some("1");
        Ok(Settings {
            require_login: on(self.meta(KEY_REQUIRE_LOGIN).await?),
            admin_only_unassigned: on(self.meta(KEY_ADMIN_ONLY_UNASSIGNED).await?),
            require_deploy: self.deploy_required().await?,
        })
    }

    pub(crate) async fn set_access_settings(&self, settings: Settings) -> ResultType<()> {
        let text = |x: bool| if x { "1" } else { "0" };
        self.set_meta(KEY_REQUIRE_LOGIN, text(settings.require_login))
            .await?;
        self.set_meta(
            KEY_ADMIN_ONLY_UNASSIGNED,
            text(settings.admin_only_unassigned),
        )
        .await?;
        self.set_deploy_required(settings.require_deploy).await
    }
}

/// Permission to be put through, with what the controlled device is told about it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Grant {
    /// Overrides of what the controlling side may do, in the two-bits-per-permission form
    /// of `ControlPermissions`; `None` leaves it to the device's own settings.
    pub(crate) permissions: Option<u64>,
    /// Handed to the device, which quotes it in its audit records so that they can name
    /// the account that asked for the connection.
    pub(crate) audit_ref: Option<String>,
}

/// Returns the grant, or the reason for the refusal in words for the user.
#[cfg(test)]
pub(crate) async fn check(yd: &Yd, token: &str, target_id: &str) -> Result<Grant, String> {
    check_with(yd, token, target_id, "").await
}

/// Like `check`, for a request that may quote the code of a switch of sides the target
/// granted.
pub(crate) async fn check_with(
    yd: &Yd,
    token: &str,
    target_id: &str,
    switch_code: &str,
) -> Result<Grant, String> {
    match decide(yd, token, target_id, switch_code).await {
        Ok(Ok(grant)) => Ok(grant),
        Ok(Err((who, reason))) => {
            log::info!("Refused {who} a connection to {target_id}: {reason}");
            Err(reason.to_owned())
        }
        Err(err) => {
            // Not knowing is no reason to let anybody through.
            log::error!("Access check for {target_id} failed: {err:?}");
            Err(MSG_FAILED.to_owned())
        }
    }
}

type Refusal = (String, &'static str);

async fn decide(
    yd: &Yd,
    token: &str,
    target_id: &str,
    switch_code: &str,
) -> ResultType<Result<Grant, Refusal>> {
    let user: Option<User> = if token.is_empty() {
        None
    } else {
        yd.db
            .session_user(&auth::token_hash(token), SESSION_TTL_SECS)
            .await?
    };
    let who = match &user {
        Some(user) => user.name.clone(),
        None => "somebody not signed in".to_owned(),
    };
    let refuse = |reason| Ok(Err((who.clone(), reason)));

    // hbbs itself answers for ids it does not know.
    let Some(target) = yd.db.access_target(target_id, user.as_ref()).await? else {
        return Ok(Ok(Grant::default()));
    };
    let settings = yd.db.access_settings().await?;
    if target.disabled {
        return refuse(MSG_DISABLED);
    }
    // The device itself asked for the other side to take control: that is consent enough.
    if yd.switch.granted(target_id, switch_code) {
        log::info!("Putting {who} through to {target_id} to switch sides");
        let audit_ref = user.map(|user| {
            yd.live.new_ref(Controller {
                user_id: user.id,
                user_name: user.name,
            })
        });
        return Ok(Ok(Grant {
            permissions: None,
            audit_ref,
        }));
    }
    let Some(user) = user else {
        if settings.require_login {
            return refuse(MSG_LOGIN_REQUIRED);
        }
        if target.assigned {
            return refuse(MSG_DEVICE_NEEDS_LOGIN);
        }
        if settings.admin_only_unassigned {
            return refuse(MSG_ADMIN_ONLY);
        }
        return Ok(Ok(Grant::default()));
    };
    if !user.is_admin {
        if target.assigned && !target.reachable {
            return refuse(MSG_DENIED);
        }
        if !target.assigned && settings.admin_only_unassigned {
            return refuse(MSG_ADMIN_ONLY);
        }
    }
    let permissions = yd.db.control_permissions(&user).await?.map(|x| x as u64);
    let audit_ref = Some(yd.live.new_ref(Controller {
        user_id: user.id,
        user_name: user.name.clone(),
    }));
    Ok(Ok(Grant {
        permissions,
        audit_ref,
    }))
}
