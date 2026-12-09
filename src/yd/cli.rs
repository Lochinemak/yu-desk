//! Maintenance commands run from a shell on the server, for when nobody can sign in.

use super::{
    auth,
    db::{self, Db, NewUser, UserPatch, STATUS_NORMAL},
};
use hbb_common::{bail, tokio, ResultType};

/// Sets the password of `name`, re-enables the account and turns off its two-factor sign-in,
/// so that somebody who lost their phone can get in again. On a database without any user
/// it creates `name` as the first administrator instead.
/// Works on the database in the current directory (or `DB_URL`), like hbbs does.
#[tokio::main(flavor = "current_thread")]
pub async fn set_password(name: &str, password: &str) -> ResultType<String> {
    if let Err(err) = auth::check_password_rules(password) {
        bail!("{err}");
    }
    let path = db::default_db_path();
    if !std::path::Path::new(path.trim_start_matches("sqlite://")).exists() {
        bail!("No database at {path}. Run this in the server's data directory or set DB_URL.");
    }
    let db = Db::open(&path).await?;
    let hash = auth::hash_password(password).await?;
    match db.user_by_name(name).await? {
        Some(user) => {
            db.update_user(
                user.id,
                UserPatch {
                    password_hash: Some(hash),
                    status: Some(STATUS_NORMAL),
                    email_verification: Some(false),
                    ..Default::default()
                },
            )
            .await?;
            db.clear_totp(user.id).await?;
            // Whoever knew the old password is signed out.
            db.delete_user_sessions(user.id, None).await?;
            Ok(format!(
                "Password of {} updated; two-factor sign-in is off until they set it up again",
                user.name
            ))
        }
        None if db.user_count().await? == 0 => {
            let user = db
                .create_user(NewUser {
                    name,
                    password_hash: &hash,
                    is_admin: true,
                    ..Default::default()
                })
                .await?;
            Ok(format!("Created administrator {}", user.name))
        }
        // A mistyped name must not quietly become a second administrator.
        None => bail!("No user named {name}"),
    }
}
