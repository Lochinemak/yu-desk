//! API tokens, for scripts and for `rustdesk --assign` and `--deploy`.
//!
//! A token acts for the account that created it, with at most the permissions it was given,
//! and never more than that account has at the time it is used. It reaches only the
//! management routes (and the address books, if it was given that), never the
//! self-service ones or the rendezvous server.

use super::{
    admin::clip,
    audit::{self, Op},
    auth,
    db::{Db, User, STATUS_NORMAL},
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, RawBody},
    perm::{self, ADDRESS_BOOKS_EDIT, ADDRESS_BOOKS_VIEW},
    Yd,
};
use crate::common::now;
use axum::{
    extract::{Extension, Path},
    http::Method,
    response::Response,
    Json,
};
use hbb_common::{log, ResultType};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeSet;

const PREFIX: &str = "ydt_";
const MAX_TOKENS_PER_USER: i64 = 50;
/// Last use is written at most this often, so that busy scripts do not write all the time.
const TOUCH_SECS: i64 = 60;

/// Management routes a token may call; each still checks the token's permissions.
const ADMIN_PREFIXES: [&str; 9] = [
    "/api/users",
    "/api/devices",
    "/api/user-groups",
    "/api/device-groups",
    "/api/control-roles",
    "/api/admin-roles",
    "/api/audits",
    "/api/strategies",
    "/api/permissions",
];

/// Address book routes that only read, whatever the method.
const AB_READS: [&str; 4] = [
    "/api/ab/settings",
    "/api/ab/personal",
    "/api/ab/shared/profiles",
    "/api/ab/peers",
];

fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a token with these permissions may call the route at all.
pub(crate) fn token_may(method: &Method, path: &str, perms: &BTreeSet<u16>) -> bool {
    if path == "/api/currentUser" || path == "/api/logout" {
        return true;
    }
    if under(path, "/api/ab") {
        let read = method == Method::GET
            || AB_READS.contains(&path)
            || path.starts_with("/api/ab/tags/");
        return perms.contains(&ADDRESS_BOOKS_VIEW) && (read || perms.contains(&ADDRESS_BOOKS_EDIT));
    }
    ADMIN_PREFIXES.iter().any(|p| under(path, p))
}

#[derive(Clone, Debug)]
pub(crate) struct ApiToken {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) name: String,
    pub(crate) user_id: i64,
    pub(crate) user_name: String,
    pub(crate) permissions: Vec<u16>,
    pub(crate) created_at: i64,
    pub(crate) expires_at: Option<i64>,
    pub(crate) last_used_at: Option<i64>,
}

const TOKEN_SELECT: &str = "select t.id, t.guid, t.name, t.user_id, u.name as user_name, \
     t.permissions, t.created_at, t.expires_at, t.last_used_at \
     from yd_api_token t join yd_user u on u.id = t.user_id";

fn token_of(row: &sqlx::sqlite::SqliteRow) -> ResultType<ApiToken> {
    Ok(ApiToken {
        id: row.try_get("id")?,
        guid: row.try_get("guid")?,
        name: row.try_get("name")?,
        user_id: row.try_get("user_id")?,
        user_name: row.try_get("user_name")?,
        permissions: serde_json::from_str(&row.try_get::<String, _>("permissions")?)
            .unwrap_or_default(),
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

impl Db {
    /// The account and the permissions of a token that is still valid.
    pub(crate) async fn api_token_user(
        &self,
        token_hash: &[u8],
    ) -> ResultType<Option<(User, BTreeSet<u16>)>> {
        let ts = now() as i64;
        let row = sqlx::query(
            "select id, user_id, permissions, last_used_at from yd_api_token \
             where token_hash = ? and (expires_at is null or expires_at > ?)",
        )
        .bind(token_hash)
        .bind(ts)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: i64 = row.try_get(0)?;
        let Some(user) = self.user_by_id(row.try_get(1)?).await? else {
            return Ok(None);
        };
        if user.status != STATUS_NORMAL {
            return Ok(None);
        }
        let perms: BTreeSet<u16> =
            serde_json::from_str(&row.try_get::<String, _>(2)?).unwrap_or_default();
        let last: Option<i64> = row.try_get(3)?;
        if last.is_none_or(|x| ts - x >= TOUCH_SECS) {
            sqlx::query("update yd_api_token set last_used_at = ? where id = ?")
                .bind(ts)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        Ok(Some((user, perms)))
    }

    pub(crate) async fn list_api_tokens(&self, user_id: Option<i64>) -> ResultType<Vec<ApiToken>> {
        let sql = match user_id {
            Some(_) => format!("{TOKEN_SELECT} where t.user_id = ? order by t.created_at desc"),
            None => format!("{TOKEN_SELECT} order by t.created_at desc"),
        };
        let mut q = sqlx::query(&sql);
        if let Some(id) = user_id {
            q = q.bind(id);
        }
        q.fetch_all(&self.pool).await?.iter().map(token_of).collect()
    }

    async fn api_token_by_guid(&self, guid: &str) -> ResultType<Option<ApiToken>> {
        let sql = format!("{TOKEN_SELECT} where t.guid = ?");
        sqlx::query(&sql)
            .bind(guid)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(token_of)
            .transpose()
    }

    async fn create_api_token(
        &self,
        user_id: i64,
        name: &str,
        token_hash: &[u8],
        perms: &BTreeSet<u16>,
        expires_at: Option<i64>,
    ) -> ResultType<String> {
        let guid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "insert into yd_api_token (guid, name, token_hash, user_id, permissions, \
             created_at, expires_at) values (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(name)
        .bind(token_hash)
        .bind(user_id)
        .bind(serde_json::to_string(perms)?)
        .bind(now() as i64)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(guid)
    }

    async fn delete_api_token(&self, id: i64) -> ResultType<()> {
        sqlx::query("delete from yd_api_token where id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn token_payload(t: &ApiToken) -> Value {
    json!({
        "guid": t.guid,
        "name": t.name,
        "user_name": t.user_name,
        "permissions": t.permissions,
        "created_at": t.created_at,
        "expires_at": t.expires_at,
        "last_used_at": t.last_used_at,
    })
}

fn own_login(authed: &Authed) -> ApiResult<()> {
    if authed.api_token {
        return Err(ApiError::msg("This API token cannot be used here"));
    }
    Ok(())
}

/// The caller's tokens; a full administrator sees everybody's.
pub(crate) async fn list(Extension(yd): Extension<Yd>, authed: Authed) -> ApiResult<Json<Value>> {
    own_login(&authed)?;
    let owner = (!authed.grants.is_super()).then_some(authed.user.id);
    let tokens = yd.db.list_api_tokens(owner).await?;
    let data: Vec<Value> = tokens.iter().map(token_payload).collect();
    Ok(Json(json!({ "total": data.len(), "data": data })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CreateReq {
    name: String,
    permissions: Vec<u16>,
    /// None for a token that does not expire.
    expires_days: Option<u32>,
}

pub(crate) async fn create(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    own_login(&authed)?;
    let req: CreateReq = body.json()?;
    let name = clip(&req.name, 64);
    if name.is_empty() {
        return Err(ApiError::msg("A name of at most 64 characters is needed"));
    }
    let mut perms = BTreeSet::new();
    for p in req.permissions {
        if !perm::ALL.iter().any(|(x, _)| *x == p) {
            return Err(ApiError::msg(format!("Unknown permission {p:#06x}")));
        }
        // A token cannot do what its owner cannot; the address books are everybody's own.
        if p >> 8 != 0x09 && !authed.grants.has(p) {
            return Err(ApiError::msg(format!(
                "You do not have the permission {p:#06x} yourself"
            )));
        }
        perms.insert(p);
    }
    if perms.is_empty() {
        return Err(ApiError::msg("Give the token at least one permission"));
    }
    let expires_at = match req.expires_days {
        Some(days) if (1..=3650).contains(&days) => Some(now() as i64 + i64::from(days) * 86_400),
        Some(_) => return Err(ApiError::msg("A token lasts 1 to 3650 days")),
        None => None,
    };
    if yd.db.list_api_tokens(Some(authed.user.id)).await?.len() as i64 >= MAX_TOKENS_PER_USER {
        return Err(ApiError::msg("You have too many tokens; delete some first"));
    }
    let token = format!("{PREFIX}{}", auth::random_token(32));
    let guid = yd
        .db
        .create_api_token(authed.user.id, &name, &auth::token_hash(&token), &perms, expires_at)
        .await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &name, json!({ "api_token": "add" })).await;
    log::info!("{} created API token {name:?}", authed.user.name);
    let mut out = match yd.db.api_token_by_guid(&guid).await? {
        Some(t) => token_payload(&t),
        None => return Err(ApiError::internal()),
    };
    // Shown this once; only its hash is kept.
    out["token"] = json!(token);
    Ok(Json(out))
}

pub(crate) async fn delete(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
) -> ApiResult<Response> {
    own_login(&authed)?;
    let token = yd
        .db
        .api_token_by_guid(&guid)
        .await?
        .filter(|t| t.user_id == authed.user.id || authed.grants.is_super())
        .ok_or_else(|| ApiError::msg("Token not found"))?;
    yd.db.delete_api_token(token.id).await?;
    audit::console(
        &yd,
        &authed.user,
        &ip,
        Op::ChangeSettings,
        &token.name,
        json!({ "api_token": "delete", "owner": token.user_name }),
    )
    .await;
    log::info!("{} deleted API token {:?}", authed.user.name, token.name);
    Ok(ok_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_for_tokens() {
        let admin: BTreeSet<u16> = [perm::USERS_VIEW].into();
        let ab: BTreeSet<u16> = [ADDRESS_BOOKS_VIEW].into();
        let get = Method::GET;
        let post = Method::POST;
        assert!(token_may(&get, "/api/users", &admin));
        assert!(token_may(&post, "/api/devices/cli", &admin));
        assert!(token_may(&get, "/api/audits/conn", &admin));
        assert!(!token_may(&get, "/api/user/tfa", &admin));
        assert!(!token_may(&get, "/api/tokens", &admin));
        assert!(!token_may(&post, "/api/audit/conn", &admin));
        assert!(!token_may(&get, "/api/usersx", &admin));
        assert!(!token_may(&get, "/api/peers", &admin));
        assert!(!token_may(&get, "/api/ab", &admin));
        assert!(token_may(&post, "/api/ab/peers", &ab));
        assert!(token_may(&post, "/api/ab/tags/x", &ab));
        assert!(!token_may(&post, "/api/ab/peer/add/x", &ab));
        let ab_write: BTreeSet<u16> = [ADDRESS_BOOKS_VIEW, ADDRESS_BOOKS_EDIT].into();
        assert!(token_may(&post, "/api/ab/peer/add/x", &ab_write));
        assert!(token_may(&get, "/api/currentUser", &BTreeSet::new()));
    }
}
