//! Storage of address books: the personal one every user has, shared ones, their entries,
//! tags and sharing rules.

use super::db::{text_filter, where_clause, Db, User};
use crate::common::now;
use hbb_common::{bail, ResultType};
use sqlx::{FromRow, Row, Sqlite, Transaction};

/// What somebody may do with an address book. The numbers are the ones clients use.
pub(crate) const RULE_NONE: i64 = 0;
pub(crate) const RULE_READ: i64 = 1;
pub(crate) const RULE_WRITE: i64 = 2;
pub(crate) const RULE_FULL: i64 = 3;

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct Ab {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) owner_id: i64,
    pub(crate) personal: bool,
    pub(crate) name: String,
    pub(crate) note: String,
    pub(crate) info: String,
    pub(crate) owner_name: Option<String>,
}

const AB_SELECT: &str = "select a.id as id, a.guid as guid, a.owner_id as owner_id, \
     a.personal as personal, a.name as name, a.note as note, a.info as info, \
     u.name as owner_name from yd_ab a left join yd_user u on u.id = a.owner_id";

/// An entry of an address book, with what the device itself reported if it is registered
/// on this server.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct AbPeer {
    pub(crate) id: String,
    pub(crate) alias: String,
    pub(crate) hash: String,
    pub(crate) password: String,
    pub(crate) username: String,
    pub(crate) hostname: String,
    pub(crate) platform: String,
    pub(crate) note: String,
    /// JSON array of tag names.
    pub(crate) tags: String,
    pub(crate) dev_hostname: Option<String>,
    pub(crate) dev_username: Option<String>,
    pub(crate) dev_os: Option<String>,
    /// Whether whoever asked may see what the device reported.
    pub(crate) dev_visible: bool,
}

/// `visible` is the condition under which the asking user may see the device, over `d`
/// (the device) and `o` (its owner).
fn ab_peer_select(visible: &str) -> String {
    format!(
        "select p.id as id, p.alias as alias, p.hash as hash, \
         p.password as password, p.username as username, p.hostname as hostname, \
         p.platform as platform, p.note as note, p.tags as tags, d.hostname as dev_hostname, \
         d.username as dev_username, d.os as dev_os, {visible} as dev_visible \
         from yd_ab_peer p left join yd_device d on d.id = p.id \
         left join yd_user o on o.id = d.user_id"
    )
}

/// Fields of an entry; `None` leaves the stored value alone.
#[derive(Default, Clone)]
pub(crate) struct AbPeerPatch {
    pub(crate) alias: Option<String>,
    pub(crate) hash: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) hostname: Option<String>,
    pub(crate) platform: Option<String>,
    pub(crate) note: Option<String>,
    pub(crate) tags: Option<Vec<String>>,
}

impl AbPeerPatch {
    fn columns(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for (column, value) in [
            ("alias", &self.alias),
            ("hash", &self.hash),
            ("password", &self.password),
            ("username", &self.username),
            ("hostname", &self.hostname),
            ("platform", &self.platform),
            ("note", &self.note),
        ] {
            if let Some(value) = value {
                out.push((column, value.clone()));
            }
        }
        if let Some(tags) = &self.tags {
            out.push(("tags", tags_json(tags)));
        }
        out
    }
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct AbTag {
    pub(crate) name: String,
    pub(crate) color: i64,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct AbRule {
    pub(crate) guid: String,
    pub(crate) ab_id: i64,
    pub(crate) rule: i64,
    pub(crate) user_name: Option<String>,
    pub(crate) group_name: Option<String>,
}

const AB_RULE_SELECT: &str = "select r.guid as guid, r.ab_id as ab_id, \
     r.rule as rule, u.name as user_name, \
     (select g.name from yd_user_group g where g.id = r.group_id) as group_name \
     from yd_ab_rule r left join yd_user u on u.id = r.user_id";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Added {
    Done,
    Exists,
    Full,
}

fn tags_json(tags: &[String]) -> String {
    serde_json::to_string(tags).unwrap_or_else(|_| "[]".to_owned())
}

pub(crate) fn parse_tags(tags: &str) -> Vec<String> {
    serde_json::from_str(tags).unwrap_or_default()
}

/// The colour a tag gets when nobody chose one: the same palette the clients pick from.
pub(crate) fn default_tag_color(name: &str) -> i64 {
    const PALETTE: [i64; 12] = [
        0xFFFF0000, 0xFF008000, 0xFF0000FF, 0xFFFF9800, 0xFF9C27B0, 0xFF9E9E9E, 0xFF00BCD4,
        0xFFCDDC39, 0xFF009688, 0xFFF48FB1, 0xFF3F51B5, 0xFF795548,
    ];
    let sum: usize = name.chars().map(|c| c as usize).sum();
    PALETTE[sum % PALETTE.len()]
}

type Tx<'a> = Transaction<'a, Sqlite>;

/// Starts a change to an address book. Writing first takes the database's write lock at
/// once, so the reads that follow in the same transaction cannot be overtaken by somebody
/// else's change.
async fn touch(tx: &mut Tx<'_>, ab_id: i64) -> ResultType<()> {
    sqlx::query("update yd_ab set updated_at = ? where id = ?")
        .bind(now() as i64)
        .bind(ab_id)
        .execute(tx)
        .await?;
    Ok(())
}

async fn ensure_tags(tx: &mut Tx<'_>, ab_id: i64, tags: &[String]) -> ResultType<()> {
    for tag in tags {
        sqlx::query("insert or ignore into yd_ab_tag (ab_id, name, color) values (?, ?, ?)")
            .bind(ab_id)
            .bind(tag.as_str())
            .bind(default_tag_color(tag))
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

async fn insert_peer(
    tx: &mut Tx<'_>,
    ab_id: i64,
    id: &str,
    peer: &AbPeerPatch,
) -> ResultType<bool> {
    let text = |x: &Option<String>| x.clone().unwrap_or_default();
    let ts = now() as i64;
    let res = sqlx::query(
        "insert or ignore into yd_ab_peer (ab_id, id, alias, hash, password, username, \
         hostname, platform, note, tags, created_at, updated_at) \
         values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(ab_id)
    .bind(id)
    .bind(text(&peer.alias))
    .bind(text(&peer.hash))
    .bind(text(&peer.password))
    .bind(text(&peer.username))
    .bind(text(&peer.hostname))
    .bind(text(&peer.platform))
    .bind(text(&peer.note))
    .bind(tags_json(peer.tags.as_deref().unwrap_or_default()))
    .bind(ts)
    .bind(ts)
    .execute(&mut *tx)
    .await?;
    Ok(res.rows_affected() > 0)
}

impl Db {
    // -------------------------------------------------------- address books

    /// The user's own address book, created the first time it is asked for.
    pub(crate) async fn personal_ab(&self, user_id: i64) -> ResultType<Ab> {
        let ts = now() as i64;
        sqlx::query(
            "insert or ignore into yd_ab (guid, owner_id, personal, created_at, updated_at) \
             values (?, ?, 1, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(user_id)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        let sql = format!("{AB_SELECT} where a.owner_id = ? and a.personal = 1 limit 1");
        match sqlx::query_as::<_, Ab>(&sql)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
        {
            Some(ab) => Ok(ab),
            None => bail!("Personal address book vanished right after being created"),
        }
    }

    pub(crate) async fn ab_by_guid(&self, guid: &str) -> ResultType<Option<Ab>> {
        let sql = format!("{AB_SELECT} where a.guid = ? limit 1");
        Ok(sqlx::query_as::<_, Ab>(&sql)
            .bind(guid)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn ab_by_id(&self, id: i64) -> ResultType<Option<Ab>> {
        let sql = format!("{AB_SELECT} where a.id = ? limit 1");
        Ok(sqlx::query_as::<_, Ab>(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// What the sharing rules of the address book give this user: a rule naming them wins
    /// over one for their user group, and that over the one for everybody.
    pub(crate) async fn ab_shared_rule(&self, ab_id: i64, user: &User) -> ResultType<i64> {
        Ok(sqlx::query(
            "select rule from yd_ab_rule where ab_id = ? and (user_id = ? or group_id = ? \
             or (user_id is null and group_id is null)) \
             order by user_id is null, group_id is null limit 1",
        )
        .bind(ab_id)
        .bind(user.id)
        .bind(user.group_id)
        .fetch_optional(&self.pool)
        .await?
        .map(|row| row.get::<i64, _>(0))
        .unwrap_or(RULE_NONE))
    }

    /// Shared address books the user can open, each with what they may do in it.
    pub(crate) async fn list_shared_abs(
        &self,
        user: &User,
        name: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<(Ab, i64)>)> {
        let uid = user.id;
        let gid = user.group_id;
        let all = user.is_admin as i64;
        let inner = format!(
            "select a.id as id, a.guid as guid, a.owner_id as owner_id, a.personal as personal, \
             a.name as name, a.note as note, a.info as info, u.name as owner_name, \
             case when {all} = 1 or a.owner_id = {uid} then {RULE_FULL} else coalesce( \
             (select r.rule from yd_ab_rule r where r.ab_id = a.id and r.user_id = {uid}), \
             (select r.rule from yd_ab_rule r where r.ab_id = a.id and r.group_id = {gid}), \
             (select r.rule from yd_ab_rule r where r.ab_id = a.id and r.user_id is null \
             and r.group_id is null), \
             {RULE_NONE}) end as rule \
             from yd_ab a left join yd_user u on u.id = a.owner_id where a.personal = 0"
        );
        let mut wheres = vec![format!("rule > {RULE_NONE}")];
        let mut binds = Vec::new();
        if let Some(name) = name {
            text_filter("name", name, &mut wheres, &mut binds);
        }
        let cond = where_clause(&wheres);
        let count_sql = format!("select count(*) from ({inner}){cond}");
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let total = q.fetch_one(&self.pool).await?.get::<i64, _>(0);
        let sql = format!(
            "select * from ({inner}){cond} order by name collate nocase limit ? offset ?"
        );
        let mut q = sqlx::query(&sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push((Ab::from_row(row)?, row.try_get::<i64, _>("rule")?));
        }
        Ok((total, out))
    }

    pub(crate) async fn shared_ab_by_name(&self, name: &str) -> ResultType<Option<Ab>> {
        let sql = format!("{AB_SELECT} where a.personal = 0 and a.name = ? collate nocase limit 1");
        Ok(sqlx::query_as::<_, Ab>(&sql)
            .bind(name)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn shared_ab_name_taken(&self, name: &str, except: i64) -> ResultType<bool> {
        Ok(sqlx::query(
            "select 1 from yd_ab where personal = 0 and name = ? collate nocase and id != ? limit 1",
        )
        .bind(name)
        .bind(except)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }

    pub(crate) async fn shared_ab_count(&self, owner_id: i64) -> ResultType<i64> {
        Ok(
            sqlx::query("select count(*) from yd_ab where personal = 0 and owner_id = ?")
                .bind(owner_id)
                .fetch_one(&self.pool)
                .await?
                .get::<i64, _>(0),
        )
    }

    pub(crate) async fn create_shared_ab(
        &self,
        owner_id: i64,
        name: &str,
        note: &str,
        info: &str,
    ) -> ResultType<Ab> {
        let guid = uuid::Uuid::new_v4().to_string();
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_ab (guid, owner_id, personal, name, note, info, created_at, updated_at) \
             values (?, ?, 0, ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(owner_id)
        .bind(name)
        .bind(note)
        .bind(info)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        match self.ab_by_guid(&guid).await? {
            Some(ab) => Ok(ab),
            None => bail!("Address book vanished right after being created"),
        }
    }

    pub(crate) async fn update_ab_profile(
        &self,
        ab_id: i64,
        name: Option<&str>,
        note: Option<&str>,
        info: Option<&str>,
        owner_id: Option<i64>,
    ) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        for (column, value) in [("name", name), ("note", note), ("info", info)] {
            if let Some(value) = value {
                let sql = format!("update yd_ab set {column} = ? where id = ?");
                sqlx::query(&sql)
                    .bind(value)
                    .bind(ab_id)
                    .execute(&mut tx)
                    .await?;
            }
        }
        if let Some(owner_id) = owner_id {
            sqlx::query("update yd_ab set owner_id = ? where id = ?")
                .bind(owner_id)
                .bind(ab_id)
                .execute(&mut tx)
                .await?;
            // An owner needs no rule for their own address book.
            sqlx::query("delete from yd_ab_rule where ab_id = ? and user_id = ?")
                .bind(ab_id)
                .bind(owner_id)
                .execute(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn delete_ab(&self, ab_id: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "delete from yd_ab_peer where ab_id = ?",
            "delete from yd_ab_tag where ab_id = ?",
            "delete from yd_ab_rule where ab_id = ?",
            "delete from yd_ab where id = ?",
        ] {
            sqlx::query(sql).bind(ab_id).execute(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // -------------------------------------------------------------- entries

    pub(crate) async fn list_ab_peers(
        &self,
        ab_id: i64,
        viewer: &User,
        id: Option<&str>,
        alias: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<AbPeer>)> {
        let mut wheres = vec![format!("p.ab_id = {ab_id}")];
        let mut binds = Vec::new();
        if let Some(id) = id {
            text_filter("p.id", id, &mut wheres, &mut binds);
        }
        if let Some(alias) = alias {
            text_filter("p.alias", alias, &mut wheres, &mut binds);
        }
        let cond = where_clause(&wheres);
        let count_sql = format!("select count(*) from yd_ab_peer p{cond}");
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let total = q.fetch_one(&self.pool).await?.get::<i64, _>(0);
        let visible = if viewer.is_admin {
            "(d.id is not null)".to_owned()
        } else {
            super::group_store::reach_sql(viewer, "d", "o")
        };
        let sql = format!(
            "{}{cond} order by p.created_at, p.id limit ? offset ?",
            ab_peer_select(&visible)
        );
        let mut q = sqlx::query_as::<_, AbPeer>(&sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((total, rows))
    }

    pub(crate) async fn add_ab_peer(
        &self,
        ab_id: i64,
        id: &str,
        peer: &AbPeerPatch,
        max_peers: i64,
    ) -> ResultType<Added> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        let count = sqlx::query("select count(*) from yd_ab_peer where ab_id = ?")
            .bind(ab_id)
            .fetch_one(&mut tx)
            .await?
            .get::<i64, _>(0);
        let exists = sqlx::query("select 1 from yd_ab_peer where ab_id = ? and id = ? limit 1")
            .bind(ab_id)
            .bind(id)
            .fetch_optional(&mut tx)
            .await?
            .is_some();
        if exists {
            return Ok(Added::Exists);
        }
        if count >= max_peers {
            return Ok(Added::Full);
        }
        insert_peer(&mut tx, ab_id, id, peer).await?;
        ensure_tags(&mut tx, ab_id, peer.tags.as_deref().unwrap_or_default()).await?;
        tx.commit().await?;
        Ok(Added::Done)
    }

    /// Returns false when the address book has no such entry.
    pub(crate) async fn update_ab_peer(
        &self,
        ab_id: i64,
        id: &str,
        patch: &AbPeerPatch,
    ) -> ResultType<bool> {
        let columns = patch.columns();
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        let mut sets = vec!["updated_at = ?".to_owned()];
        for (column, _) in &columns {
            sets.push(format!("{column} = ?"));
        }
        let sql = format!(
            "update yd_ab_peer set {} where ab_id = ? and id = ?",
            sets.join(", ")
        );
        let mut q = sqlx::query(&sql).bind(now() as i64);
        for (_, value) in &columns {
            q = q.bind(value.as_str());
        }
        let res = q.bind(ab_id).bind(id).execute(&mut tx).await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        ensure_tags(&mut tx, ab_id, patch.tags.as_deref().unwrap_or_default()).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn delete_ab_peers(&self, ab_id: i64, ids: &[String]) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        for id in ids {
            sqlx::query("delete from yd_ab_peer where ab_id = ? and id = ?")
                .bind(ab_id)
                .bind(id.as_str())
                .execute(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Replaces everything in the address book, which is how clients older than the
    /// multi-address-book API save theirs.
    pub(crate) async fn replace_ab(
        &self,
        ab_id: i64,
        tags: &[(String, i64)],
        peers: &[(String, AbPeerPatch)],
    ) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        sqlx::query("delete from yd_ab_peer where ab_id = ?")
            .bind(ab_id)
            .execute(&mut tx)
            .await?;
        sqlx::query("delete from yd_ab_tag where ab_id = ?")
            .bind(ab_id)
            .execute(&mut tx)
            .await?;
        for (name, color) in tags {
            sqlx::query("insert or ignore into yd_ab_tag (ab_id, name, color) values (?, ?, ?)")
                .bind(ab_id)
                .bind(name.as_str())
                .bind(color)
                .execute(&mut tx)
                .await?;
        }
        for (id, peer) in peers {
            insert_peer(&mut tx, ab_id, id, peer).await?;
            ensure_tags(&mut tx, ab_id, peer.tags.as_deref().unwrap_or_default()).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ----------------------------------------------------------------- tags

    pub(crate) async fn list_ab_tags(&self, ab_id: i64) -> ResultType<Vec<AbTag>> {
        Ok(sqlx::query_as::<_, AbTag>(
            "select name, color from yd_ab_tag where ab_id = ? order by id",
        )
        .bind(ab_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub(crate) async fn add_ab_tag(
        &self,
        ab_id: i64,
        name: &str,
        color: i64,
        max_tags: i64,
    ) -> ResultType<Added> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        let count = sqlx::query("select count(*) from yd_ab_tag where ab_id = ?")
            .bind(ab_id)
            .fetch_one(&mut tx)
            .await?
            .get::<i64, _>(0);
        let exists = sqlx::query("select 1 from yd_ab_tag where ab_id = ? and name = ? limit 1")
            .bind(ab_id)
            .bind(name)
            .fetch_optional(&mut tx)
            .await?
            .is_some();
        if exists {
            return Ok(Added::Exists);
        }
        if count >= max_tags {
            return Ok(Added::Full);
        }
        sqlx::query("insert into yd_ab_tag (ab_id, name, color) values (?, ?, ?)")
            .bind(ab_id)
            .bind(name)
            .bind(color)
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(Added::Done)
    }

    /// Returns false when there is no tag of that name.
    pub(crate) async fn set_ab_tag_color(
        &self,
        ab_id: i64,
        name: &str,
        color: i64,
    ) -> ResultType<bool> {
        let res = sqlx::query("update yd_ab_tag set color = ? where ab_id = ? and name = ?")
            .bind(color)
            .bind(ab_id)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Rewrites the tag lists of the entries that carry `tag`: renamed to `to`, or dropped.
    async fn retag_peers(
        tx: &mut Tx<'_>,
        ab_id: i64,
        tag: &str,
        to: Option<&str>,
    ) -> ResultType<()> {
        // Tag lists are stored as serde_json writes them, so the quoted name is what to find.
        let needle = serde_json::to_string(tag)?;
        let rows =
            sqlx::query("select id, tags from yd_ab_peer where ab_id = ? and instr(tags, ?) > 0")
                .bind(ab_id)
                .bind(needle)
                .fetch_all(&mut *tx)
                .await?;
        for row in rows {
            let id: String = row.try_get(0)?;
            let old = parse_tags(&row.try_get::<String, _>(1)?);
            let mut new: Vec<String> = Vec::with_capacity(old.len());
            for t in old {
                let t = if t == tag {
                    match to {
                        Some(to) => to.to_owned(),
                        None => continue,
                    }
                } else {
                    t
                };
                if !new.contains(&t) {
                    new.push(t);
                }
            }
            sqlx::query("update yd_ab_peer set tags = ? where ab_id = ? and id = ?")
                .bind(tags_json(&new))
                .bind(ab_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        Ok(())
    }

    /// Returns false when there is no tag named `old` or one named `new` exists already.
    pub(crate) async fn rename_ab_tag(&self, ab_id: i64, old: &str, new: &str) -> ResultType<bool> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        let res = sqlx::query("update or ignore yd_ab_tag set name = ? where ab_id = ? and name = ?")
            .bind(new)
            .bind(ab_id)
            .bind(old)
            .execute(&mut tx)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        Self::retag_peers(&mut tx, ab_id, old, Some(new)).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn delete_ab_tags(&self, ab_id: i64, names: &[String]) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        touch(&mut tx, ab_id).await?;
        for name in names {
            sqlx::query("delete from yd_ab_tag where ab_id = ? and name = ?")
                .bind(ab_id)
                .bind(name.as_str())
                .execute(&mut tx)
                .await?;
            Self::retag_peers(&mut tx, ab_id, name, None).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ---------------------------------------------------------------- rules

    pub(crate) async fn list_ab_rules(
        &self,
        ab_id: i64,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<AbRule>)> {
        let total = sqlx::query("select count(*) from yd_ab_rule where ab_id = ?")
            .bind(ab_id)
            .fetch_one(&self.pool)
            .await?
            .get::<i64, _>(0);
        let sql = format!("{AB_RULE_SELECT} where r.ab_id = ? order by r.id limit ? offset ?");
        let rows = sqlx::query_as::<_, AbRule>(&sql)
            .bind(ab_id)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
        Ok((total, rows))
    }

    pub(crate) async fn ab_rule_by_guid(&self, guid: &str) -> ResultType<Option<AbRule>> {
        let sql = format!("{AB_RULE_SELECT} where r.guid = ? limit 1");
        Ok(sqlx::query_as::<_, AbRule>(&sql)
            .bind(guid)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// Adds a rule for one user, for one user group, or for everybody when both are
    /// `None`. Returns `None` when that target has a rule already.
    pub(crate) async fn add_ab_rule(
        &self,
        ab_id: i64,
        user_id: Option<i64>,
        group_id: Option<i64>,
        rule: i64,
    ) -> ResultType<Option<AbRule>> {
        let guid = uuid::Uuid::new_v4().to_string();
        let res = sqlx::query(
            "insert or ignore into yd_ab_rule (guid, ab_id, user_id, group_id, rule, created_at) \
             values (?, ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(ab_id)
        .bind(user_id)
        .bind(group_id)
        .bind(rule)
        .bind(now() as i64)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.ab_rule_by_guid(&guid).await
    }

    pub(crate) async fn set_ab_rule(&self, guid: &str, rule: i64) -> ResultType<()> {
        sqlx::query("update yd_ab_rule set rule = ? where guid = ?")
            .bind(rule)
            .bind(guid)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn delete_ab_rule(&self, guid: &str) -> ResultType<()> {
        sqlx::query("delete from yd_ab_rule where guid = ?")
            .bind(guid)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
