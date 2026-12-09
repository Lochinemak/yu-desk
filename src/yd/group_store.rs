//! Storage of what decides who may connect to which device: user groups, device groups,
//! the rules between them, and control roles.
//!
//! A device that belongs to a user or to a device group can be reached by
//!
//! - its owner and everybody in the owner's user group,
//! - whoever a rule lets into the owner's user group or into the device's device group.
//!
//! A rule names who comes in (a user group or one user) and where (a user group, meaning
//! the devices of its users, or a device group). `reach_sql` is the one place that spells
//! this out; listings and the check made when a connection is requested both use it.

use super::db::{Db, User, DEFAULT_GROUP_ID};
use crate::common::now;
use hbb_common::ResultType;
use sqlx::Row;

/// Kinds of rule ends, with the numbers the admin scripts use.
pub(crate) const KIND_USER_GROUP: i64 = 0;
pub(crate) const KIND_DEVICE_GROUP: i64 = 1;
pub(crate) const KIND_USER: i64 = 2;

/// Matches the rules whose source is this user or their group. `x` is the rule.
fn rule_source_sql(user: &User) -> String {
    format!(
        "((x.src_kind = {KIND_USER_GROUP} and x.src_id = {}) or \
         (x.src_kind = {KIND_USER} and x.src_id = {}))",
        user.group_id, user.id
    )
}

/// Condition that holds for the devices `user` may connect to, where `d` names the
/// `yd_device` row and `o` the `yd_user` row of its owner. Administrators are not handled
/// here: they reach everything.
pub(crate) fn reach_sql(user: &User, d: &str, o: &str) -> String {
    format!(
        "coalesce({d}.user_id = {uid} or {o}.group_id = {gid} or exists (\
         select 1 from yd_access_rule x where {src} and (\
         (x.dst_kind = {KIND_USER_GROUP} and x.dst_id = {o}.group_id) or \
         (x.dst_kind = {KIND_DEVICE_GROUP} and x.dst_id = {d}.device_group_id))), 0)",
        uid = user.id,
        gid = user.group_id,
        src = rule_source_sql(user),
    )
}

/// Condition on `yd_user` for the users whose devices `user` may connect to.
pub(crate) fn visible_users_sql(user: &User) -> String {
    format!(
        "(yd_user.group_id = {gid} or exists (select 1 from yd_access_rule x where {src} \
         and x.dst_kind = {KIND_USER_GROUP} and x.dst_id = yd_user.group_id))",
        gid = user.group_id,
        src = rule_source_sql(user),
    )
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct Group {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) name: String,
    pub(crate) note: String,
    /// Users in a user group, devices in a device group.
    pub(crate) members: i64,
    /// User groups only.
    pub(crate) control_role: Option<String>,
}

const USER_GROUP_SELECT: &str = "select g.id as id, g.guid as guid, g.name as name, \
     g.note as note, (select count(*) from yd_user u where u.group_id = g.id) as members, \
     (select r.name from yd_control_role r where r.id = g.control_role_id) as control_role \
     from yd_user_group g";

const DEVICE_GROUP_SELECT: &str = "select g.id as id, g.guid as guid, g.name as name, \
     g.note as note, \
     (select count(*) from yd_device d where d.device_group_id = g.id) as members, \
     null as control_role from yd_device_group g";

/// One end of a rule, by kind and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleEnd {
    pub(crate) kind: i64,
    pub(crate) name: String,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ControlRole {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) name: String,
    pub(crate) note: String,
    pub(crate) permissions: i64,
    /// A disabled role applies to nobody.
    pub(crate) enabled: bool,
    /// Users holding it themselves, not through their group.
    pub(crate) users: i64,
}

const ROLE_COLUMNS: &str = "id, guid, name, note, permissions, enabled, \
     (select count(*) from yd_user u where u.control_role_id = yd_control_role.id) as users";

/// What is known about a device when somebody asks to connect to it.
#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) disabled: bool,
    /// Whether it belongs to a user or a device group; rules apply only then.
    pub(crate) assigned: bool,
    /// Whether the asking user is let in by ownership, group or rule.
    pub(crate) reachable: bool,
}

fn end_name_sql(kind: &str, id: &str) -> String {
    format!(
        "case {kind} when {KIND_USER_GROUP} then (select name from yd_user_group where id = {id}) \
         when {KIND_DEVICE_GROUP} then (select name from yd_device_group where id = {id}) \
         else (select name from yd_user where id = {id}) end"
    )
}

impl Db {
    // ---------------------------------------------------------- user groups

    async fn groups(
        &self,
        select: &str,
        name: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<Group>)> {
        let mut wheres = Vec::new();
        let mut binds = Vec::new();
        if let Some(name) = name {
            super::db::text_filter("g.name", name, &mut wheres, &mut binds);
        }
        let cond = super::db::where_clause(&wheres);
        let count_sql = format!("select count(*) from ({select}{cond})");
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let total = q.fetch_one(&self.pool).await?.get::<i64, _>(0);
        let sql = format!("{select}{cond} order by g.id limit ? offset ?");
        let mut q = sqlx::query_as::<_, Group>(&sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((total, rows))
    }

    async fn group_where(&self, select: &str, cond: &str, value: &str) -> ResultType<Option<Group>> {
        let sql = format!("{select} where {cond} limit 1");
        Ok(sqlx::query_as::<_, Group>(&sql)
            .bind(value)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn list_user_groups(
        &self,
        name: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<Group>)> {
        self.groups(USER_GROUP_SELECT, name, limit, offset).await
    }

    pub(crate) async fn user_group_by_guid(&self, guid: &str) -> ResultType<Option<Group>> {
        self.group_where(USER_GROUP_SELECT, "g.guid = ?", guid).await
    }

    pub(crate) async fn user_group_by_name(&self, name: &str) -> ResultType<Option<Group>> {
        self.group_where(USER_GROUP_SELECT, "g.name = ? collate nocase", name)
            .await
    }

    pub(crate) async fn create_user_group(&self, name: &str, note: &str) -> ResultType<String> {
        let guid = uuid::Uuid::new_v4().to_string();
        sqlx::query("insert into yd_user_group (guid, name, note, created_at) values (?, ?, ?, ?)")
            .bind(&guid)
            .bind(name)
            .bind(note)
            .bind(now() as i64)
            .execute(&self.pool)
            .await?;
        Ok(guid)
    }

    pub(crate) async fn update_user_group(
        &self,
        id: i64,
        name: Option<&str>,
        note: Option<&str>,
        control_role_id: Option<Option<i64>>,
    ) -> ResultType<()> {
        if let Some(name) = name {
            sqlx::query("update yd_user_group set name = ? where id = ?")
                .bind(name)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        if let Some(note) = note {
            sqlx::query("update yd_user_group set note = ? where id = ?")
                .bind(note)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        if let Some(role) = control_role_id {
            sqlx::query("update yd_user_group set control_role_id = ? where id = ?")
                .bind(role)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Deletes a user group. Its users go back to the default group.
    pub(crate) async fn delete_user_group(&self, id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("update yd_user set group_id = ? where group_id = ?")
            .bind(DEFAULT_GROUP_ID)
            .bind(id)
            .execute(&mut tx)
            .await?;
        for sql in [
            "delete from yd_access_rule where src_kind = 0 and src_id = ?",
            "delete from yd_access_rule where dst_kind = 0 and dst_id = ?",
            "delete from yd_ab_rule where group_id = ?",
            "delete from yd_user_group where id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // -------------------------------------------------------- device groups

    pub(crate) async fn list_device_groups(
        &self,
        name: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<Group>)> {
        self.groups(DEVICE_GROUP_SELECT, name, limit, offset).await
    }

    /// The device groups a rule opens to this user.
    pub(crate) async fn reachable_device_groups(
        &self,
        user: &User,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<Group>)> {
        let select = if user.is_admin {
            DEVICE_GROUP_SELECT.to_owned()
        } else {
            format!(
                "{DEVICE_GROUP_SELECT} where exists (select 1 from yd_access_rule x where {} \
                 and x.dst_kind = {KIND_DEVICE_GROUP} and x.dst_id = g.id)",
                rule_source_sql(user)
            )
        };
        let total = sqlx::query(&format!("select count(*) from ({select})"))
            .fetch_one(&self.pool)
            .await?
            .get::<i64, _>(0);
        let sql = format!("{select} order by g.name collate nocase limit ? offset ?");
        let rows = sqlx::query_as::<_, Group>(&sql)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
        Ok((total, rows))
    }

    pub(crate) async fn device_group_by_guid(&self, guid: &str) -> ResultType<Option<Group>> {
        self.group_where(DEVICE_GROUP_SELECT, "g.guid = ?", guid).await
    }

    pub(crate) async fn device_group_by_name(&self, name: &str) -> ResultType<Option<Group>> {
        self.group_where(DEVICE_GROUP_SELECT, "g.name = ? collate nocase", name)
            .await
    }

    pub(crate) async fn create_device_group(&self, name: &str, note: &str) -> ResultType<String> {
        let guid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "insert into yd_device_group (guid, name, note, created_at) values (?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(name)
        .bind(note)
        .bind(now() as i64)
        .execute(&self.pool)
        .await?;
        Ok(guid)
    }

    pub(crate) async fn update_device_group(
        &self,
        id: i64,
        name: Option<&str>,
        note: Option<&str>,
    ) -> ResultType<()> {
        if let Some(name) = name {
            sqlx::query("update yd_device_group set name = ? where id = ?")
                .bind(name)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        if let Some(note) = note {
            sqlx::query("update yd_device_group set note = ? where id = ?")
                .bind(note)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn delete_device_group(&self, id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "update yd_device set device_group_id = null where device_group_id = ?",
            "delete from yd_access_rule where dst_kind = 1 and dst_id = ?",
            "delete from yd_device_group where id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Puts the device into a device group, or takes it out of its group with `None`,
    /// creating its row if the client has not reported anything yet.
    pub(crate) async fn set_device_group(&self, id: &str, group: Option<i64>) -> ResultType<()> {
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_device (id, device_group_id, created_at, updated_at) \
             values (?, ?, ?, ?) on conflict (id) do update set \
             device_group_id = excluded.device_group_id, updated_at = excluded.updated_at",
        )
        .bind(id)
        .bind(group)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The id of the registered device named by its id or its guid.
    pub(crate) async fn peer_id_of(&self, id_or_guid: &str) -> ResultType<Option<String>> {
        Ok(
            sqlx::query("select id from peer where id = ? or lower(hex(guid)) = ? limit 1")
                .bind(id_or_guid)
                .bind(id_or_guid.replace('-', "").to_lowercase())
                .fetch_optional(&self.pool)
                .await?
                .map(|row| row.get::<String, _>(0)),
        )
    }

    // ---------------------------------------------------------------- rules

    /// Who is let into the group: the sources of the rules that end at it.
    pub(crate) async fn rules_into(&self, kind: i64, id: i64) -> ResultType<Vec<RuleEnd>> {
        let sql = format!(
            "select x.src_kind, {} from yd_access_rule x where x.dst_kind = ? and x.dst_id = ? \
             order by x.src_kind, x.src_id",
            end_name_sql("x.src_kind", "x.src_id")
        );
        self.rule_ends(&sql, kind, id).await
    }

    /// Where the members of a user group are let in: the ends of the rules that start at it.
    pub(crate) async fn rules_out_of(&self, group_id: i64) -> ResultType<Vec<RuleEnd>> {
        let sql = format!(
            "select x.dst_kind, {} from yd_access_rule x where x.src_kind = ? and x.src_id = ? \
             order by x.dst_kind, x.dst_id",
            end_name_sql("x.dst_kind", "x.dst_id")
        );
        self.rule_ends(&sql, KIND_USER_GROUP, group_id).await
    }

    async fn rule_ends(&self, sql: &str, kind: i64, id: i64) -> ResultType<Vec<RuleEnd>> {
        let rows = sqlx::query(sql)
            .bind(kind)
            .bind(id)
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            // The name is gone if what the rule pointed at was deleted behind its back.
            if let Some(name) = row.try_get::<Option<String>, _>(1)? {
                out.push(RuleEnd {
                    kind: row.try_get(0)?,
                    name,
                });
            }
        }
        Ok(out)
    }

    /// Replaces the rules that end at the group with ones from `sources`, given as
    /// (kind, id).
    pub(crate) async fn set_rules_into(
        &self,
        kind: i64,
        id: i64,
        sources: &[(i64, i64)],
    ) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("delete from yd_access_rule where dst_kind = ? and dst_id = ?")
            .bind(kind)
            .bind(id)
            .execute(&mut tx)
            .await?;
        for (src_kind, src_id) in sources {
            sqlx::query(
                "insert or ignore into yd_access_rule (src_kind, src_id, dst_kind, dst_id) \
                 values (?, ?, ?, ?)",
            )
            .bind(src_kind)
            .bind(src_id)
            .bind(kind)
            .bind(id)
            .execute(&mut tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Replaces the rules that start at the user group with ones to `targets`, given as
    /// (kind, id).
    pub(crate) async fn set_rules_out_of(
        &self,
        group_id: i64,
        targets: &[(i64, i64)],
    ) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("delete from yd_access_rule where src_kind = ? and src_id = ?")
            .bind(KIND_USER_GROUP)
            .bind(group_id)
            .execute(&mut tx)
            .await?;
        for (dst_kind, dst_id) in targets {
            sqlx::query(
                "insert or ignore into yd_access_rule (src_kind, src_id, dst_kind, dst_id) \
                 values (?, ?, ?, ?)",
            )
            .bind(KIND_USER_GROUP)
            .bind(group_id)
            .bind(dst_kind)
            .bind(dst_id)
            .execute(&mut tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The device as the access check needs it, or `None` if no such device is registered.
    /// Without a `user` nothing is reachable by ownership, group or rule.
    pub(crate) async fn access_target(
        &self,
        id: &str,
        user: Option<&User>,
    ) -> ResultType<Option<Target>> {
        let reach = match user {
            Some(user) => reach_sql(user, "d", "o"),
            None => "0".to_owned(),
        };
        let sql = format!(
            "select coalesce(p.status, 1) = 0, \
             d.user_id is not null or d.device_group_id is not null, {reach} \
             from peer p left join yd_device d on d.id = p.id \
             left join yd_user o on o.id = d.user_id where p.id = ? limit 1"
        );
        let Some(row) = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(Target {
            disabled: row.try_get::<i64, _>(0)? != 0,
            assigned: row.try_get::<i64, _>(1)? != 0,
            reachable: row.try_get::<i64, _>(2)? != 0,
        }))
    }

    // -------------------------------------------------------- control roles

    pub(crate) async fn list_control_roles(
        &self,
        name: Option<&str>,
        enabled: Option<bool>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<ControlRole>)> {
        let mut wheres = Vec::new();
        let mut binds = Vec::new();
        if let Some(name) = name {
            super::db::text_filter("name", name, &mut wheres, &mut binds);
        }
        if let Some(on) = enabled {
            wheres.push(format!("enabled = {}", on as i64));
        }
        let cond = super::db::where_clause(&wheres);
        let count_sql = format!("select count(*) from yd_control_role{cond}");
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let total = q.fetch_one(&self.pool).await?.get::<i64, _>(0);
        let sql = format!(
            "select {ROLE_COLUMNS} from yd_control_role{cond} \
             order by name collate nocase limit ? offset ?"
        );
        let mut q = sqlx::query_as::<_, ControlRole>(&sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        Ok((total, q.bind(limit).bind(offset).fetch_all(&self.pool).await?))
    }

    pub(crate) async fn set_control_role_enabled(&self, id: i64, on: bool) -> ResultType<()> {
        sqlx::query("update yd_control_role set enabled = ? where id = ?")
            .bind(on)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn control_role_where(&self, cond: &str, value: &str) -> ResultType<Option<ControlRole>> {
        let sql = format!("select {ROLE_COLUMNS} from yd_control_role where {cond} limit 1");
        Ok(sqlx::query_as::<_, ControlRole>(&sql)
            .bind(value)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn control_role_by_guid(&self, guid: &str) -> ResultType<Option<ControlRole>> {
        self.control_role_where("guid = ?", guid).await
    }

    pub(crate) async fn control_role_by_name(&self, name: &str) -> ResultType<Option<ControlRole>> {
        self.control_role_where("name = ? collate nocase", name).await
    }

    pub(crate) async fn create_control_role(
        &self,
        name: &str,
        note: &str,
        permissions: i64,
    ) -> ResultType<String> {
        let guid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "insert into yd_control_role (guid, name, note, permissions, created_at) \
             values (?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(name)
        .bind(note)
        .bind(permissions)
        .bind(now() as i64)
        .execute(&self.pool)
        .await?;
        Ok(guid)
    }

    pub(crate) async fn update_control_role(
        &self,
        id: i64,
        name: &str,
        note: &str,
        permissions: i64,
    ) -> ResultType<()> {
        sqlx::query("update yd_control_role set name = ?, note = ?, permissions = ? where id = ?")
            .bind(name)
            .bind(note)
            .bind(permissions)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn delete_control_role(&self, id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "update yd_user set control_role_id = null where control_role_id = ?",
            "update yd_user_group set control_role_id = null where control_role_id = ?",
            "delete from yd_control_role where id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The permission overrides that apply when this user controls a device: those of
    /// their own control role, or else of their group's. `None` when neither has one.
    pub(crate) async fn control_permissions(&self, user: &User) -> ResultType<Option<i64>> {
        Ok(sqlx::query(
            "select r.permissions from yd_control_role r where r.enabled = 1 and r.id = coalesce(?, \
             (select g.control_role_id from yd_user_group g where g.id = ?))",
        )
        .bind(user.control_role_id)
        .bind(user.group_id)
        .fetch_optional(&self.pool)
        .await?
        .map(|row| row.get::<i64, _>(0)))
    }
}
