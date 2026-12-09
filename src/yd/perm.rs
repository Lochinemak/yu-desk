//! What an administrator may do.
//!
//! Users with `is_admin` may do everything. Anybody else may hold administrator roles, in
//! the shape of the admin script `res/admin-roles.py`: a role grants permissions, given by
//! the numbers that script names, over a scope. A global role covers everybody, an
//! individual one the holder's own account and devices, a group one the users of some user
//! groups and the devices of those users, of some device groups and, if it says so, the
//! devices that belong nowhere. Permissions about users and devices follow the scope; the
//! others (groups, audits, strategies, control roles) do not.
//!
//! An API token works for the account that created it, with at most the permissions it was
//! created with.

use super::{
    admin::clip,
    audit::{self, Op},
    db::{Db, User},
    http::{ok_empty, ApiError, ApiResult, Authed, ClientIp, Paging, RawBody},
    Yd,
};
use crate::common::now;
use axum::{
    extract::{Extension, Path, Query},
    response::Response,
    Json,
};
use hbb_common::{log, ResultType};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::{BTreeSet, HashMap};

pub(crate) const USERS_VIEW: u16 = 0x0101;
pub(crate) const USERS_CREATE: u16 = 0x0103;
pub(crate) const USERS_INVITE: u16 = 0x0104;
pub(crate) const USERS_DELETE: u16 = 0x0105;
pub(crate) const USERS_ENABLE_DISABLE: u16 = 0x0106;
pub(crate) const USERS_EDIT_EMAIL: u16 = 0x0107;
pub(crate) const USERS_EDIT_PASSWORD: u16 = 0x0108;
pub(crate) const USERS_EDIT_NOTE: u16 = 0x0109;
pub(crate) const USERS_MANAGE_2FA: u16 = 0x010A;
pub(crate) const USERS_FORCE_LOGOUT: u16 = 0x010B;
pub(crate) const USERS_CHANGE_GROUP: u16 = 0x010C;
pub(crate) const USERS_CHANGE_STRATEGY: u16 = 0x010D;
pub(crate) const USERS_CHANGE_CONTROL_ROLE: u16 = 0x010E;
pub(crate) const USERS_EDIT_DISPLAY_NAME: u16 = 0x010F;
pub(crate) const DEVICES_VIEW: u16 = 0x0201;
pub(crate) const DEVICES_ENABLE_DISABLE: u16 = 0x0203;
pub(crate) const DEVICES_DELETE: u16 = 0x0204;
pub(crate) const DEVICES_EDIT_INFO: u16 = 0x0205;
pub(crate) const DEVICES_ASSIGN_TO_USER: u16 = 0x0206;
pub(crate) const DEVICES_CHANGE_GROUP: u16 = 0x0207;
pub(crate) const DEVICES_CHANGE_STRATEGY: u16 = 0x0208;
/// This server's own: deploying devices with `rustdesk --deploy`.
pub(crate) const DEVICES_DEPLOY: u16 = 0x0209;
pub(crate) const USER_GROUPS_VIEW: u16 = 0x0301;
pub(crate) const USER_GROUPS_EDIT: u16 = 0x0302;
pub(crate) const DEVICE_GROUPS_VIEW: u16 = 0x0401;
pub(crate) const DEVICE_GROUPS_EDIT: u16 = 0x0402;
pub(crate) const DEVICE_GROUPS_CHANGE_STRATEGY: u16 = 0x0403;
pub(crate) const AUDITS_VIEW: u16 = 0x0501;
pub(crate) const AUDITS_EDIT: u16 = 0x0502;
pub(crate) const STRATEGIES_VIEW: u16 = 0x0601;
pub(crate) const STRATEGIES_EDIT: u16 = 0x0602;
pub(crate) const CONTROL_ROLES_VIEW: u16 = 0x0801;
pub(crate) const CONTROL_ROLES_EDIT: u16 = 0x0802;
/// This server's own, for API tokens: the address books of the token's account.
pub(crate) const ADDRESS_BOOKS_VIEW: u16 = 0x0901;
pub(crate) const ADDRESS_BOOKS_EDIT: u16 = 0x0902;
/// This server's own, for API tokens of full administrators: what the console's
/// administrator roles page does, so that `res/admin-roles.py` works with a token.
pub(crate) const ADMIN_ROLES_MANAGE: u16 = 0x0A01;

/// Every permission, with the name the admin script uses for it.
pub(crate) const ALL: &[(u16, &str)] = &[
    (USERS_VIEW, "users.view"),
    (USERS_CREATE, "users.create"),
    (USERS_INVITE, "users.invite"),
    (USERS_DELETE, "users.delete"),
    (USERS_ENABLE_DISABLE, "users.enable_disable"),
    (USERS_EDIT_EMAIL, "users.edit_email"),
    (USERS_EDIT_PASSWORD, "users.edit_password"),
    (USERS_EDIT_NOTE, "users.edit_note"),
    (USERS_MANAGE_2FA, "users.manage_2fa"),
    (USERS_FORCE_LOGOUT, "users.force_logout"),
    (USERS_CHANGE_GROUP, "users.change_group"),
    (USERS_CHANGE_STRATEGY, "users.change_strategy"),
    (USERS_CHANGE_CONTROL_ROLE, "users.change_control_role"),
    (USERS_EDIT_DISPLAY_NAME, "users.edit_display_name"),
    (DEVICES_VIEW, "devices.view"),
    (DEVICES_ENABLE_DISABLE, "devices.enable_disable"),
    (DEVICES_DELETE, "devices.delete"),
    (DEVICES_EDIT_INFO, "devices.edit_info"),
    (DEVICES_ASSIGN_TO_USER, "devices.assign_to_user"),
    (DEVICES_CHANGE_GROUP, "devices.change_group"),
    (DEVICES_CHANGE_STRATEGY, "devices.change_strategy"),
    (DEVICES_DEPLOY, "devices.deploy"),
    (USER_GROUPS_VIEW, "user_groups.view"),
    (USER_GROUPS_EDIT, "user_groups.edit"),
    (DEVICE_GROUPS_VIEW, "device_groups.view"),
    (DEVICE_GROUPS_EDIT, "device_groups.edit"),
    (DEVICE_GROUPS_CHANGE_STRATEGY, "device_groups.change_strategy"),
    (AUDITS_VIEW, "audits.view"),
    (AUDITS_EDIT, "audits.edit"),
    (STRATEGIES_VIEW, "strategies.view"),
    (STRATEGIES_EDIT, "strategies.edit"),
    (CONTROL_ROLES_VIEW, "control_roles.view"),
    (CONTROL_ROLES_EDIT, "control_roles.edit"),
    (ADDRESS_BOOKS_VIEW, "address_books.view"),
    (ADDRESS_BOOKS_EDIT, "address_books.edit"),
    (ADMIN_ROLES_MANAGE, "admin_roles.manage"),
];

/// Permissions an administrator role can grant; the address book and administrator role
/// ones are for tokens.
fn role_permission(p: u16) -> bool {
    ALL.iter().any(|(x, _)| *x == p) && p >> 8 != 0x09 && p >> 8 != 0x0A
}

pub(crate) const TYPE_GLOBAL: i64 = 1;
pub(crate) const TYPE_INDIVIDUAL: i64 = 2;
pub(crate) const TYPE_GROUP: i64 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    All,
    /// The holder's own account and devices.
    Own(i64),
    Groups {
        user_groups: Vec<i64>,
        device_groups: Vec<i64>,
        unassigned: bool,
    },
}

#[derive(Clone, Debug)]
struct RoleGrant {
    perms: BTreeSet<u16>,
    scope: Scope,
}

/// Everything the caller of a request may do.
#[derive(Clone, Debug, Default)]
pub(crate) struct Grants {
    super_admin: bool,
    roles: Vec<RoleGrant>,
    /// Set when the request comes with an API token: the most it may do.
    token: Option<BTreeSet<u16>>,
}

fn ids(list: &[i64]) -> String {
    if list.is_empty() {
        // Matches nothing, and keeps the statement valid.
        "null".to_owned()
    } else {
        list.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
    }
}

fn is_user_permission(p: u16) -> bool {
    p >> 8 == 0x01
}

impl Grants {
    #[cfg(test)]
    pub(crate) fn super_admin() -> Self {
        Self {
            super_admin: true,
            ..Default::default()
        }
    }

    fn token_allows(&self, p: u16) -> bool {
        self.token.as_ref().is_none_or(|t| t.contains(&p))
    }

    /// Whether the caller holds the permission for at least part of what it covers.
    pub(crate) fn has(&self, p: u16) -> bool {
        self.token_allows(p) && (self.super_admin || self.roles.iter().any(|r| r.perms.contains(&p)))
    }

    /// For what only full administrators do, and never with an API token.
    pub(crate) fn is_super(&self) -> bool {
        self.super_admin && self.token.is_none()
    }

    /// Whether the caller has any administrative permission at all.
    pub(crate) fn any(&self) -> bool {
        self.super_admin || self.roles.iter().any(|r| !r.perms.is_empty())
    }

    /// Permissions the caller holds, as numbers: for the console to show what it may do.
    pub(crate) fn list(&self) -> Vec<u16> {
        ALL.iter()
            .map(|(p, _)| *p)
            .filter(|p| self.has(*p) && (self.token.is_some() || role_permission(*p)))
            .collect()
    }

    fn scopes(&self, p: u16) -> Option<Vec<&Scope>> {
        if !self.has(p) {
            return None;
        }
        if self.super_admin {
            return Some(vec![&Scope::All]);
        }
        Some(
            self.roles
                .iter()
                .filter(|r| r.perms.contains(&p))
                .map(|r| &r.scope)
                .collect(),
        )
    }

    /// Condition on the user table `u` for the users `p` covers; `None` for none at all.
    pub(crate) fn user_sql(&self, p: u16, u: &str) -> Option<String> {
        let scopes = self.scopes(p)?;
        // Full administrators are out of reach of everybody else.
        let not_admin = if self.super_admin {
            String::new()
        } else {
            format!(" and {u}.is_admin = 0")
        };
        if !is_user_permission(p) || scopes.contains(&&Scope::All) {
            return Some(format!("(1{not_admin})"));
        }
        let parts: Vec<String> = scopes
            .iter()
            .map(|s| match s {
                Scope::All => "1".to_owned(),
                Scope::Own(id) => format!("{u}.id = {id}"),
                Scope::Groups { user_groups, .. } => format!("{u}.group_id in ({})", ids(user_groups)),
            })
            .collect();
        Some(format!("(({}){not_admin})", parts.join(" or ")))
    }

    /// Condition on device `d` and its owner `o` for the devices `p` covers.
    pub(crate) fn device_sql(&self, p: u16, d: &str, o: &str) -> Option<String> {
        let scopes = self.scopes(p)?;
        if scopes.contains(&&Scope::All) {
            return Some("1".to_owned());
        }
        let parts: Vec<String> = scopes
            .iter()
            .map(|s| match s {
                Scope::All => "1".to_owned(),
                Scope::Own(id) => format!("coalesce({d}.user_id = {id}, 0)"),
                Scope::Groups {
                    user_groups,
                    device_groups,
                    unassigned,
                } => {
                    let mut any = vec![
                        format!("coalesce({o}.group_id in ({}), 0)", ids(user_groups)),
                        format!("coalesce({d}.device_group_id in ({}), 0)", ids(device_groups)),
                    ];
                    if *unassigned {
                        any.push(format!(
                            "({d}.user_id is null and {d}.device_group_id is null)"
                        ));
                    }
                    format!("({})", any.join(" or "))
                }
            })
            .collect();
        Some(format!("({})", parts.join(" or ")))
    }

    /// Whether the permission covers this user. Full administrators are out of reach of
    /// everybody else.
    pub(crate) fn user_ok(&self, p: u16, user: &User) -> bool {
        if user.is_admin && !self.super_admin {
            return false;
        }
        self.covers_user(p, Some(user.id), user.group_id)
    }

    /// Whether the permission covers a user, existing or yet to be created, in this group.
    pub(crate) fn covers_user(&self, p: u16, id: Option<i64>, group_id: i64) -> bool {
        let Some(scopes) = self.scopes(p) else {
            return false;
        };
        !is_user_permission(p)
            || scopes.iter().any(|s| match s {
                Scope::All => true,
                Scope::Own(own) => id == Some(*own),
                Scope::Groups { user_groups, .. } => user_groups.contains(&group_id),
            })
    }

    /// Whether the caller may use the address books of the account; only API tokens can be
    /// short of that.
    pub(crate) fn address_books(&self, write: bool) -> bool {
        self.token_allows(ADDRESS_BOOKS_VIEW) && (!write || self.token_allows(ADDRESS_BOOKS_EDIT))
    }

    /// Refuses unless the permission covers this user.
    pub(crate) fn need_user(&self, p: u16, user: &User) -> ApiResult<()> {
        if self.user_ok(p, user) {
            Ok(())
        } else if self.has(p) {
            // Out of scope reads as absent, as it does in listings.
            Err(ApiError::msg("User not found"))
        } else {
            Err(ApiError::admin_required())
        }
    }

    pub(crate) fn need(&self, p: u16) -> ApiResult<()> {
        if self.has(p) {
            Ok(())
        } else {
            Err(ApiError::admin_required())
        }
    }

    pub(crate) fn need_super(&self) -> ApiResult<()> {
        if self.is_super() {
            Ok(())
        } else {
            Err(ApiError::admin_required())
        }
    }

    /// Refuses unless the permission covers this device.
    pub(crate) async fn need_device(&self, db: &Db, p: u16, id: &str) -> ApiResult<()> {
        let Some(cond) = self.device_sql(p, "d", "o") else {
            return Err(ApiError::admin_required());
        };
        if cond == "1" || db.device_matches(id, &cond).await? {
            Ok(())
        } else {
            Err(ApiError::msg("Device not found"))
        }
    }
}

fn parse_ids(text: &str) -> Vec<i64> {
    serde_json::from_str(text).unwrap_or_default()
}

impl Db {
    /// What `user` may administer, through the token if the request came with one.
    pub(crate) async fn grants(&self, user: &User, token: Option<BTreeSet<u16>>) -> ResultType<Grants> {
        if user.is_admin {
            return Ok(Grants {
                super_admin: true,
                roles: Vec::new(),
                token,
            });
        }
        let rows = sqlx::query(
            "select r.typ, r.permissions, r.user_groups, r.device_groups, r.unassigned \
             from yd_admin_role r join yd_user_admin_role ur on ur.role_id = r.id \
             where ur.user_id = ?",
        )
        .bind(user.id)
        .fetch_all(&self.pool)
        .await?;
        let mut roles = Vec::with_capacity(rows.len());
        for row in rows {
            let typ: i64 = row.try_get(0)?;
            let perms: Vec<u16> = serde_json::from_str(&row.try_get::<String, _>(1)?).unwrap_or_default();
            let scope = match typ {
                TYPE_GLOBAL => Scope::All,
                TYPE_INDIVIDUAL => Scope::Own(user.id),
                _ => Scope::Groups {
                    user_groups: parse_ids(&row.try_get::<String, _>(2)?),
                    device_groups: parse_ids(&row.try_get::<String, _>(3)?),
                    unassigned: row.try_get::<i64, _>(4)? != 0,
                },
            };
            roles.push(RoleGrant {
                perms: perms.into_iter().filter(|p| role_permission(*p)).collect(),
                scope,
            });
        }
        Ok(Grants {
            super_admin: false,
            roles,
            token,
        })
    }

    pub(crate) async fn device_matches(&self, id: &str, cond: &str) -> ResultType<bool> {
        let sql = format!(
            "select 1 from peer p left join yd_device d on d.id = p.id \
             left join yd_user o on o.id = d.user_id where p.id = ? and {cond} limit 1"
        );
        Ok(sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .is_some())
    }
}

// ------------------------------------------------------------ admin roles

#[derive(Clone, Debug)]
pub(crate) struct AdminRole {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) name: String,
    pub(crate) note: String,
    pub(crate) typ: i64,
    pub(crate) permissions: Vec<u16>,
    pub(crate) user_groups: Vec<i64>,
    pub(crate) device_groups: Vec<i64>,
    pub(crate) unassigned: bool,
}

const ROLE_COLUMNS: &str = "id, guid, name, note, typ, permissions, user_groups, device_groups, unassigned";

fn role_of(row: &sqlx::sqlite::SqliteRow) -> ResultType<AdminRole> {
    Ok(AdminRole {
        id: row.try_get("id")?,
        guid: row.try_get("guid")?,
        name: row.try_get("name")?,
        note: row.try_get("note")?,
        typ: row.try_get("typ")?,
        permissions: serde_json::from_str(&row.try_get::<String, _>("permissions")?).unwrap_or_default(),
        user_groups: parse_ids(&row.try_get::<String, _>("user_groups")?),
        device_groups: parse_ids(&row.try_get::<String, _>("device_groups")?),
        unassigned: row.try_get::<i64, _>("unassigned")? != 0,
    })
}

impl Db {
    pub(crate) async fn list_admin_roles(
        &self,
        name: Option<&str>,
        typ: Option<i64>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<AdminRole>)> {
        let mut wheres = Vec::new();
        let mut binds = Vec::new();
        if let Some(name) = name {
            super::db::text_filter("name", name, &mut wheres, &mut binds);
        }
        if let Some(typ) = typ {
            wheres.push(format!("typ = {typ}"));
        }
        let cond = super::db::where_clause(&wheres);
        let count_sql = format!("select count(*) from yd_admin_role{cond}");
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b);
        }
        let total: i64 = q.fetch_one(&self.pool).await?.get(0);
        let sql = format!(
            "select {ROLE_COLUMNS} from yd_admin_role{cond} order by name collate nocase limit ? offset ?"
        );
        let mut q = sqlx::query(&sql);
        for b in &binds {
            q = q.bind(b);
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((total, rows.iter().map(role_of).collect::<ResultType<_>>()?))
    }

    async fn admin_role_where(&self, cond: &str, value: &str) -> ResultType<Option<AdminRole>> {
        let row = sqlx::query(&format!("select {ROLE_COLUMNS} from yd_admin_role where {cond}"))
            .bind(value)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(role_of).transpose()
    }

    pub(crate) async fn admin_role_by_guid(&self, guid: &str) -> ResultType<Option<AdminRole>> {
        self.admin_role_where("guid = ?", guid).await
    }

    pub(crate) async fn admin_role_by_name(&self, name: &str) -> ResultType<Option<AdminRole>> {
        self.admin_role_where("name = ? collate nocase", name).await
    }

    /// Saves the role; a new one when its id is 0. Returns its guid.
    pub(crate) async fn save_admin_role(&self, r: &AdminRole) -> ResultType<String> {
        let ts = now() as i64;
        let perms = serde_json::to_string(&r.permissions)?;
        let ug = serde_json::to_string(&r.user_groups)?;
        let dg = serde_json::to_string(&r.device_groups)?;
        if r.id == 0 {
            let guid = uuid::Uuid::new_v4().to_string();
            sqlx::query(
                "insert into yd_admin_role (guid, name, note, typ, permissions, user_groups, \
                 device_groups, unassigned, created_at, updated_at) \
                 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&guid)
            .bind(&r.name)
            .bind(&r.note)
            .bind(r.typ)
            .bind(perms)
            .bind(ug)
            .bind(dg)
            .bind(r.unassigned)
            .bind(ts)
            .bind(ts)
            .execute(&self.pool)
            .await?;
            return Ok(guid);
        }
        sqlx::query(
            "update yd_admin_role set name = ?, note = ?, typ = ?, permissions = ?, \
             user_groups = ?, device_groups = ?, unassigned = ?, updated_at = ? where id = ?",
        )
        .bind(&r.name)
        .bind(&r.note)
        .bind(r.typ)
        .bind(perms)
        .bind(ug)
        .bind(dg)
        .bind(r.unassigned)
        .bind(ts)
        .bind(r.id)
        .execute(&self.pool)
        .await?;
        Ok(r.guid.clone())
    }

    pub(crate) async fn delete_admin_role(&self, id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("delete from yd_user_admin_role where role_id = ?")
            .bind(id)
            .execute(&mut tx)
            .await?;
        sqlx::query("delete from yd_admin_role where id = ?")
            .bind(id)
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn set_admin_role_member(&self, role: i64, user: i64, member: bool) -> ResultType<()> {
        let sql = if member {
            "insert or ignore into yd_user_admin_role (role_id, user_id) values (?, ?)"
        } else {
            "delete from yd_user_admin_role where role_id = ? and user_id = ?"
        };
        sqlx::query(sql).bind(role).bind(user).execute(&self.pool).await?;
        Ok(())
    }

    pub(crate) async fn admin_role_members(&self, role: i64) -> ResultType<Vec<String>> {
        Ok(sqlx::query(
            "select u.name from yd_user u join yd_user_admin_role ur on ur.user_id = u.id \
             where ur.role_id = ? order by u.name collate nocase",
        )
        .bind(role)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| r.get::<String, _>(0))
        .collect())
    }

    async fn group_names(&self, table: &str, ids: &[i64]) -> ResultType<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "select name from {table} where id in ({}) order by name collate nocase",
            super::perm::ids(ids)
        );
        Ok(sqlx::query(&sql)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| r.get::<String, _>(0))
            .collect())
    }
}

async fn role_payload(yd: &Yd, r: &AdminRole) -> ApiResult<Value> {
    Ok(json!({
        "guid": r.guid,
        "name": r.name,
        "note": r.note,
        "type": r.typ,
        "permissions": r.permissions,
        "user_groups": yd.db.group_names("yd_user_group", &r.user_groups).await?,
        "device_groups": yd.db.group_names("yd_device_group", &r.device_groups).await?,
        "unassigned": r.unassigned,
        "users": yd.db.admin_role_members(r.id).await?,
    }))
}

pub(crate) async fn list_roles(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Query(paging): Query<Paging>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(ADMIN_ROLES_MANAGE)?;
    let (limit, offset) = paging.limit_offset();
    let (total, roles) = yd
        .db
        .list_admin_roles(
            params.get("name").map(|x| x.as_str()),
            params.get("type").and_then(|x| x.parse().ok()),
            limit,
            offset,
        )
        .await?;
    let mut data = Vec::with_capacity(roles.len());
    for r in &roles {
        data.push(role_payload(&yd, r).await?);
    }
    Ok(Json(json!({ "total": total, "data": data })))
}

async fn target_role(yd: &Yd, guid: &str) -> ApiResult<AdminRole> {
    yd.db
        .admin_role_by_guid(guid)
        .await?
        .ok_or_else(|| ApiError::msg("Administrator role not found"))
}

pub(crate) async fn get_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    Path(guid): Path<String>,
) -> ApiResult<Json<Value>> {
    authed.grants.need(ADMIN_ROLES_MANAGE)?;
    let r = target_role(&yd, &guid).await?;
    Ok(Json(role_payload(&yd, &r).await?))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RoleReq {
    name: Option<String>,
    note: Option<String>,
    r#type: Option<i64>,
    permissions: Option<Vec<u16>>,
    user_groups: Option<Vec<String>>,
    device_groups: Option<Vec<String>>,
    unassigned: Option<bool>,
}

async fn apply(yd: &Yd, r: &mut AdminRole, req: RoleReq) -> ApiResult<()> {
    if let Some(name) = req.name {
        let name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(ApiError::msg("A name of at most 64 characters is needed"));
        }
        if let Some(other) = yd.db.admin_role_by_name(&name).await? {
            if other.id != r.id {
                return Err(ApiError::msg("This role name is taken"));
            }
        }
        r.name = name;
    }
    if let Some(note) = req.note {
        r.note = clip(&note, 300);
    }
    if let Some(typ) = req.r#type {
        if ![TYPE_GLOBAL, TYPE_INDIVIDUAL, TYPE_GROUP].contains(&typ) {
            return Err(ApiError::msg("A role is global (1), individual (2) or group (3)"));
        }
        r.typ = typ;
    }
    if let Some(perms) = req.permissions {
        if let Some(bad) = perms.iter().find(|p| !role_permission(**p)) {
            return Err(ApiError::msg(format!("Unknown permission {bad:#06x}")));
        }
        let set: BTreeSet<u16> = perms.into_iter().collect();
        r.permissions = set.into_iter().collect();
    }
    if let Some(names) = req.user_groups {
        let mut ids = Vec::new();
        for name in names.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
            let g = yd
                .db
                .user_group_by_name(name)
                .await?
                .ok_or_else(|| ApiError::msg(format!("User group {name} not found")))?;
            ids.push(g.id);
        }
        r.user_groups = ids;
    }
    if let Some(names) = req.device_groups {
        let mut ids = Vec::new();
        for name in names.iter().map(|x| x.trim()).filter(|x| !x.is_empty()) {
            let g = yd
                .db
                .device_group_by_name(name)
                .await?
                .ok_or_else(|| ApiError::msg(format!("Device group {name} not found")))?;
            ids.push(g.id);
        }
        r.device_groups = ids;
    }
    if let Some(u) = req.unassigned {
        r.unassigned = u;
    }
    Ok(())
}

pub(crate) async fn create_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Json<Value>> {
    authed.grants.need(ADMIN_ROLES_MANAGE)?;
    let req: RoleReq = body.json()?;
    if req.name.as_deref().is_none_or(|x| x.trim().is_empty()) {
        return Err(ApiError::msg("A name of at most 64 characters is needed"));
    }
    let mut r = AdminRole {
        id: 0,
        guid: String::new(),
        name: String::new(),
        note: String::new(),
        typ: TYPE_GLOBAL,
        permissions: Vec::new(),
        user_groups: Vec::new(),
        device_groups: Vec::new(),
        unassigned: false,
    };
    apply(&yd, &mut r, req).await?;
    let guid = yd.db.save_admin_role(&r).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &r.name, json!({ "admin_role": "add" })).await;
    log::info!("{} created administrator role {:?}", authed.user.name, r.name);
    let r = target_role(&yd, &guid).await?;
    Ok(Json(role_payload(&yd, &r).await?))
}

pub(crate) async fn update_role(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(ADMIN_ROLES_MANAGE)?;
    let req: RoleReq = body.json()?;
    let mut r = target_role(&yd, &guid).await?;
    apply(&yd, &mut r, req).await?;
    yd.db.save_admin_role(&r).await?;
    audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &r.name, json!({ "admin_role": "update" })).await;
    Ok(ok_empty())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GuidsReq {
    guids: Vec<String>,
}

pub(crate) async fn delete_roles(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    body: RawBody,
) -> ApiResult<Response> {
    authed.grants.need(ADMIN_ROLES_MANAGE)?;
    let req: GuidsReq = body.json()?;
    let mut roles = Vec::new();
    for guid in &req.guids {
        roles.push(target_role(&yd, guid).await?);
    }
    for r in &roles {
        yd.db.delete_admin_role(r.id).await?;
        audit::console(&yd, &authed.user, &ip, Op::ChangeSettings, &r.name, json!({ "admin_role": "delete" })).await;
    }
    Ok(ok_empty())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UsersReq {
    /// Users, by guid or name.
    users: Vec<String>,
}

async fn change_members(yd: &Yd, authed: &Authed, ip: &str, guid: &str, body: RawBody, member: bool) -> ApiResult<Response> {
    authed.grants.need(ADMIN_ROLES_MANAGE)?;
    let req: UsersReq = body.json()?;
    let role = target_role(yd, guid).await?;
    let mut users = Vec::new();
    for x in &req.users {
        let user = match yd.db.user_by_guid(x.trim()).await? {
            Some(u) => Some(u),
            None => yd.db.user_by_name(x.trim()).await?,
        };
        users.push(user.ok_or_else(|| ApiError::msg(format!("User {x} not found")))?);
    }
    for u in &users {
        yd.db.set_admin_role_member(role.id, u.id, member).await?;
    }
    let names: Vec<&str> = users.iter().map(|u| u.name.as_str()).collect();
    audit::console(
        yd,
        &authed.user,
        ip,
        Op::ChangeSettings,
        &role.name,
        json!({ if member { "add_users" } else { "remove_users" }: names }),
    )
    .await;
    Ok(ok_empty())
}

pub(crate) async fn add_members(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    change_members(&yd, &authed, &ip, &guid, body, true).await
}

pub(crate) async fn remove_members(
    Extension(yd): Extension<Yd>,
    authed: Authed,
    ClientIp(ip): ClientIp,
    Path(guid): Path<String>,
    body: RawBody,
) -> ApiResult<Response> {
    change_members(&yd, &authed, &ip, &guid, body, false).await
}

/// The permissions there are, for the console.
pub(crate) async fn catalog(authed: Authed) -> ApiResult<Json<Value>> {
    if !authed.grants.any() {
        return Err(ApiError::admin_required());
    }
    let list: Vec<Value> = ALL
        .iter()
        .map(|(id, name)| json!({ "id": id, "name": name, "role": role_permission(*id) }))
        .collect();
    Ok(Json(Value::Array(list)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: i64, group: i64) -> User {
        User {
            id,
            guid: String::new(),
            name: String::new(),
            display_name: String::new(),
            email: String::new(),
            avatar: String::new(),
            note: String::new(),
            password_hash: String::new(),
            is_admin: false,
            status: 1,
            created_at: 0,
            group_id: group,
            group_name: None,
            control_role_id: None,
            control_role: None,
            strategy_name: None,
            totp_enabled: false,
            totp_enforced: false,
            email_verification: false,
            admin_roles: None,
        }
    }

    #[test]
    fn scopes() {
        let g = Grants {
            super_admin: false,
            roles: vec![
                RoleGrant {
                    perms: [USERS_VIEW, DEVICES_VIEW].into(),
                    scope: Scope::Groups {
                        user_groups: vec![2],
                        device_groups: vec![5],
                        unassigned: true,
                    },
                },
                RoleGrant {
                    perms: [USERS_VIEW].into(),
                    scope: Scope::Own(7),
                },
            ],
            token: None,
        };
        assert!(g.has(USERS_VIEW) && !g.has(USERS_DELETE));
        assert!(g.user_ok(USERS_VIEW, &user(1, 2)));
        assert!(g.user_ok(USERS_VIEW, &user(7, 1)));
        assert!(!g.user_ok(USERS_VIEW, &user(8, 1)));
        assert_eq!(
            g.user_sql(USERS_VIEW, "u").unwrap(),
            "((u.group_id in (2) or u.id = 7) and u.is_admin = 0)"
        );
        let mut admin = user(1, 2);
        admin.is_admin = true;
        assert!(!g.user_ok(USERS_VIEW, &admin));
        assert!(Grants::super_admin().user_ok(USERS_VIEW, &admin));
        assert!(g.covers_user(USERS_VIEW, None, 2) && !g.covers_user(USERS_VIEW, None, 3));
        assert_eq!(
            g.device_sql(DEVICES_VIEW, "d", "o").unwrap(),
            "((coalesce(o.group_id in (2), 0) or coalesce(d.device_group_id in (5), 0) \
             or (d.user_id is null and d.device_group_id is null)))"
        );
        assert_eq!(g.device_sql(DEVICES_DELETE, "d", "o"), None);
        let token = Grants {
            token: Some([USERS_VIEW].into()),
            ..g.clone()
        };
        assert!(!token.has(DEVICES_VIEW));
        assert!(token.has(USERS_VIEW));
        assert!(!Grants::super_admin().roles.iter().any(|_| true));
        let admin_token = Grants {
            super_admin: true,
            roles: Vec::new(),
            token: Some([DEVICES_DEPLOY].into()),
        };
        assert!(admin_token.has(DEVICES_DEPLOY) && !admin_token.has(USERS_VIEW));
        assert!(!admin_token.is_super());
    }
}
