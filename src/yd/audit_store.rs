//! Audit records: connections, file transfers and alarms as devices report them, and what
//! administrators do. See `audit` for how they arrive and are read.

use super::db::{text_filter, where_clause, Db};
use crate::common::now;
use hbb_common::ResultType;
use sqlx::{Row, Sqlite, Transaction};

/// Records older than this are no longer matched with later events of their connection.
const CONN_MATCH_WINDOW_SECS: i64 = 7 * 86400;

/// One event of a connection, from the device that was connected to.
#[derive(Default)]
pub(crate) struct ConnEvent {
    pub(crate) device_id: String,
    pub(crate) conn_id: i64,
    /// Empty until the controlling side has logged in.
    pub(crate) session_id: String,
    pub(crate) action: String,
    pub(crate) ip: String,
    /// The controlling device, once it has logged in: its id and name.
    pub(crate) peer: Option<(String, String)>,
    pub(crate) conn_type: Option<i64>,
    pub(crate) primary_auth: Option<i64>,
    pub(crate) two_factor: Option<i64>,
    /// The account the controlling side was signed in to, if hbbs knew it.
    pub(crate) user: Option<(i64, String)>,
}

pub(crate) struct FileRecord {
    pub(crate) device_id: String,
    pub(crate) peer_id: String,
    pub(crate) peer_name: String,
    pub(crate) ip: String,
    pub(crate) conn_id: i64,
    pub(crate) typ: i64,
    pub(crate) path: String,
    pub(crate) is_file: bool,
    pub(crate) num: i64,
    /// JSON array of `[name, size]`.
    pub(crate) files: String,
}

pub(crate) struct AlarmRecord {
    pub(crate) device_id: String,
    pub(crate) typ: i64,
    pub(crate) info: String,
    pub(crate) ip: String,
    pub(crate) conn_id: i64,
    pub(crate) user_name: String,
}

pub(crate) struct ConsoleRecord<'a> {
    pub(crate) operator_id: i64,
    pub(crate) operator: &'a str,
    pub(crate) typ: i64,
    pub(crate) iop: i64,
    pub(crate) target: &'a str,
    pub(crate) info: String,
    pub(crate) ip: &'a str,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ConnRow {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) device_id: String,
    pub(crate) device_name: Option<String>,
    pub(crate) conn_id: i64,
    pub(crate) session_id: String,
    pub(crate) ip: String,
    pub(crate) peer_id: String,
    pub(crate) peer_name: String,
    pub(crate) conn_type: Option<i64>,
    pub(crate) primary_auth: Option<i64>,
    pub(crate) two_factor: Option<i64>,
    pub(crate) user_id: Option<i64>,
    pub(crate) user_name: String,
    pub(crate) note: String,
    pub(crate) created_at: i64,
    pub(crate) end_time: Option<i64>,
}

const CONN_SELECT: &str = "select a.id as id, a.guid as guid, a.device_id as device_id, \
     d.hostname as device_name, a.conn_id as conn_id, a.session_id as session_id, a.ip as ip, \
     a.peer_id as peer_id, a.peer_name as peer_name, a.conn_type as conn_type, \
     a.primary_auth as primary_auth, a.two_factor as two_factor, a.user_id as user_id, \
     a.user_name as user_name, a.note as note, a.created_at as created_at, \
     a.end_time as end_time from yd_audit_conn a left join yd_device d on d.id = a.device_id";

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct FileRow {
    pub(crate) guid: String,
    pub(crate) device_id: String,
    pub(crate) device_name: Option<String>,
    pub(crate) peer_id: String,
    pub(crate) peer_name: String,
    pub(crate) ip: String,
    pub(crate) conn_id: i64,
    pub(crate) typ: i64,
    pub(crate) path: String,
    pub(crate) is_file: bool,
    pub(crate) num: i64,
    pub(crate) files: String,
    pub(crate) created_at: i64,
}

const FILE_SELECT: &str = "select a.guid as guid, a.device_id as device_id, \
     d.hostname as device_name, a.peer_id as peer_id, a.peer_name as peer_name, a.ip as ip, \
     a.conn_id as conn_id, a.typ as typ, a.path as path, a.is_file as is_file, a.num as num, \
     a.files as files, a.created_at as created_at \
     from yd_audit_file a left join yd_device d on d.id = a.device_id";

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct AlarmRow {
    pub(crate) guid: String,
    pub(crate) device_id: String,
    pub(crate) device_name: Option<String>,
    pub(crate) typ: i64,
    pub(crate) info: String,
    pub(crate) ip: String,
    pub(crate) conn_id: i64,
    pub(crate) user_name: String,
    pub(crate) created_at: i64,
}

const ALARM_SELECT: &str = "select a.guid as guid, a.device_id as device_id, \
     d.hostname as device_name, a.typ as typ, a.info as info, a.ip as ip, \
     a.conn_id as conn_id, a.user_name as user_name, a.created_at as created_at \
     from yd_audit_alarm a left join yd_device d on d.id = a.device_id";

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct ConsoleRow {
    pub(crate) guid: String,
    pub(crate) operator: String,
    pub(crate) typ: i64,
    pub(crate) iop: i64,
    pub(crate) target: String,
    pub(crate) info: String,
    pub(crate) ip: String,
    pub(crate) created_at: i64,
}

const CONSOLE_SELECT: &str = "select a.guid as guid, a.operator as operator, a.typ as typ, \
     a.iop as iop, a.target as target, a.info as info, a.ip as ip, a.created_at as created_at \
     from yd_audit_console a";

/// What a listing of audit records is narrowed to. Text filters take `%` patterns.
#[derive(Default)]
pub(crate) struct AuditFilter {
    /// Records created at or after this Unix time.
    pub(crate) since: Option<i64>,
    /// Records created before this Unix time.
    pub(crate) until: Option<i64>,
    /// The device the record is about (connections: the one connected to).
    pub(crate) device: Option<String>,
    /// The other side: the controlling device of a connection or a file transfer.
    pub(crate) remote: Option<String>,
    /// Signed-in user of the controlling side, or the operator of a console action.
    pub(crate) user: Option<String>,
    pub(crate) typ: Option<i64>,
    /// Connections only: still open.
    pub(crate) active: bool,
}

impl AuditFilter {
    fn sql(&self, user_column: &str, remote_column: Option<&str>) -> (String, Vec<String>) {
        let mut wheres = Vec::new();
        let mut texts = Vec::new();
        if let Some(device) = &self.device {
            text_filter("a.device_id", device, &mut wheres, &mut texts);
        }
        if let (Some(remote), Some(column)) = (&self.remote, remote_column) {
            text_filter(column, remote, &mut wheres, &mut texts);
        }
        if let Some(user) = &self.user {
            text_filter(user_column, user, &mut wheres, &mut texts);
        }
        // Numbers are written into the statement: they are integers, not user text.
        if let Some(since) = self.since {
            wheres.push(format!("a.created_at >= {since}"));
        }
        if let Some(until) = self.until {
            wheres.push(format!("a.created_at < {until}"));
        }
        (where_clause(&wheres), texts)
    }
}

async fn take_nonce(tx: &mut Transaction<'_, Sqlite>, nonce: &str) -> ResultType<bool> {
    if nonce.is_empty() {
        return Ok(true);
    }
    let res = sqlx::query("insert or ignore into yd_audit_nonce (nonce, created_at) values (?, ?)")
        .bind(nonce)
        .bind(now() as i64)
        .execute(&mut *tx)
        .await?;
    Ok(res.rows_affected() > 0)
}

fn new_guid() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Db {
    /// Stores one event of a connection. A repeated nonce is a retry of an event already
    /// stored, and changes nothing. Returns whether the event was new.
    pub(crate) async fn audit_conn_event(&self, nonce: &str, ev: &ConnEvent) -> ResultType<bool> {
        let mut tx = self.pool.begin().await?;
        if !take_nonce(&mut tx, nonce).await? {
            return Ok(false);
        }
        let ts = now() as i64;
        // Connection ids start again when the device's service restarts, so "new" always
        // opens a row and every later event goes to the latest row of the connection.
        let row: Option<i64> = if ev.action == "new" {
            None
        } else {
            sqlx::query(
                "select id from yd_audit_conn where device_id = ? and conn_id = ? \
                 and created_at >= ? order by id desc limit 1",
            )
            .bind(&ev.device_id)
            .bind(ev.conn_id)
            .bind(ts - CONN_MATCH_WINDOW_SECS)
            .fetch_optional(&mut tx)
            .await?
            .map(|r| r.get(0))
        };
        let id = match row {
            Some(id) => id,
            None => sqlx::query(
                "insert into yd_audit_conn (guid, device_id, conn_id, created_at, updated_at) \
                 values (?, ?, ?, ?, ?)",
            )
            .bind(new_guid())
            .bind(&ev.device_id)
            .bind(ev.conn_id)
            .bind(ts)
            .bind(ts)
            .execute(&mut tx)
            .await?
            .last_insert_rowid(),
        };
        let mut sets = vec!["updated_at = ?".to_owned()];
        let mut texts: Vec<String> = Vec::new();
        let mut nums: Vec<Option<i64>> = vec![Some(ts)];
        // Bound in the order the placeholders appear: all text first, then numbers.
        let mut set_text = |column: &str, value: &str, sets: &mut Vec<String>| {
            sets.insert(0, format!("{column} = ?"));
            texts.insert(0, value.to_owned());
        };
        if !ev.session_id.is_empty() {
            set_text("session_id", &ev.session_id, &mut sets);
        }
        if !ev.ip.is_empty() {
            set_text("ip", &ev.ip, &mut sets);
        }
        if let Some((peer_id, peer_name)) = &ev.peer {
            set_text("peer_id", peer_id, &mut sets);
            set_text("peer_name", peer_name, &mut sets);
        }
        if let Some((_, user_name)) = &ev.user {
            set_text("user_name", user_name, &mut sets);
        }
        if let Some((user_id, _)) = &ev.user {
            sets.push("user_id = ?".to_owned());
            nums.push(Some(*user_id));
        }
        if ev.conn_type.is_some() {
            sets.push("conn_type = ?".to_owned());
            nums.push(ev.conn_type);
            // Recorded together: the device sends both or neither.
            sets.push("primary_auth = ?".to_owned());
            nums.push(ev.primary_auth);
            sets.push("two_factor = ?".to_owned());
            nums.push(ev.two_factor);
        }
        if ev.action == "close" {
            sets.push("end_time = ?".to_owned());
            nums.push(Some(ts));
        }
        let sql = format!("update yd_audit_conn set {} where id = ?", sets.join(", "));
        let mut q = sqlx::query(&sql);
        for t in &texts {
            q = q.bind(t);
        }
        for n in &nums {
            q = q.bind(n);
        }
        q.bind(id).execute(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn audit_file(&self, nonce: &str, rec: &FileRecord) -> ResultType<bool> {
        let mut tx = self.pool.begin().await?;
        if !take_nonce(&mut tx, nonce).await? {
            return Ok(false);
        }
        sqlx::query(
            "insert into yd_audit_file (guid, device_id, peer_id, peer_name, ip, conn_id, typ, \
             path, is_file, num, files, created_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_guid())
        .bind(&rec.device_id)
        .bind(&rec.peer_id)
        .bind(&rec.peer_name)
        .bind(&rec.ip)
        .bind(rec.conn_id)
        .bind(rec.typ)
        .bind(&rec.path)
        .bind(rec.is_file)
        .bind(rec.num)
        .bind(&rec.files)
        .bind(now() as i64)
        .execute(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn audit_alarm(&self, nonce: &str, rec: &AlarmRecord) -> ResultType<bool> {
        let mut tx = self.pool.begin().await?;
        if !take_nonce(&mut tx, nonce).await? {
            return Ok(false);
        }
        sqlx::query(
            "insert into yd_audit_alarm (guid, device_id, typ, info, ip, conn_id, user_name, \
             created_at) values (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_guid())
        .bind(&rec.device_id)
        .bind(rec.typ)
        .bind(&rec.info)
        .bind(&rec.ip)
        .bind(rec.conn_id)
        .bind(&rec.user_name)
        .bind(now() as i64)
        .execute(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn audit_console(&self, rec: ConsoleRecord<'_>) -> ResultType<()> {
        sqlx::query(
            "insert into yd_audit_console (guid, operator_id, operator, typ, iop, target, info, \
             ip, created_at) values (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_guid())
        .bind(rec.operator_id)
        .bind(rec.operator)
        .bind(rec.typ)
        .bind(rec.iop)
        .bind(rec.target)
        .bind(&rec.info)
        .bind(rec.ip)
        .bind(now() as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The latest connection to `device_id` in the session the controlling side knows it by.
    pub(crate) async fn audit_conn_by_session(
        &self,
        device_id: &str,
        session_id: &str,
        conn_type: Option<i64>,
    ) -> ResultType<Option<ConnRow>> {
        let sql = format!(
            "{CONN_SELECT} where a.device_id = ? and a.session_id = ? and a.created_at >= ? \
             and (? is null or a.conn_type is null or a.conn_type = ?) \
             order by a.id desc limit 1"
        );
        Ok(sqlx::query_as::<_, ConnRow>(&sql)
            .bind(device_id)
            .bind(session_id)
            .bind(now() as i64 - CONN_MATCH_WINDOW_SECS)
            .bind(conn_type)
            .bind(conn_type)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn audit_conn_by_guid(&self, guid: &str) -> ResultType<Option<ConnRow>> {
        let sql = format!("{CONN_SELECT} where a.guid = ?");
        Ok(sqlx::query_as::<_, ConnRow>(&sql)
            .bind(guid)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn set_audit_conn_note(&self, id: i64, note: &str) -> ResultType<()> {
        sqlx::query("update yd_audit_conn set note = ?, updated_at = ? where id = ?")
            .bind(note)
            .bind(now() as i64)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Ends the open connections of a device that its latest heartbeat no longer lists, for
    /// when the device went away without reporting the end. Rows changed in the last
    /// `grace_secs` are left alone: the heartbeat may predate them.
    pub(crate) async fn end_vanished_conns(
        &self,
        device_id: &str,
        alive: &[i64],
        grace_secs: i64,
    ) -> ResultType<u64> {
        let ts = now() as i64;
        let alive: Vec<String> = alive.iter().map(|x| x.to_string()).collect();
        let keep = if alive.is_empty() {
            String::new()
        } else {
            format!(" and conn_id not in ({})", alive.join(", "))
        };
        let sql = format!(
            "update yd_audit_conn set end_time = ?, updated_at = ? \
             where device_id = ? and end_time is null and updated_at < ?{keep}"
        );
        let res = sqlx::query(&sql)
            .bind(ts)
            .bind(ts)
            .bind(device_id)
            .bind(ts - grace_secs)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    /// Open connections to a device that its latest heartbeat still lists.
    pub(crate) async fn open_conn_ids(&self, device_id: &str) -> ResultType<Vec<i64>> {
        Ok(
            sqlx::query("select conn_id from yd_audit_conn where device_id = ? and end_time is null")
                .bind(device_id)
                .fetch_all(&self.pool)
                .await?
                .iter()
                .map(|r| r.get(0))
                .collect(),
        )
    }

    pub(crate) async fn list_conn_audits(
        &self,
        f: &AuditFilter,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<ConnRow>)> {
        let (mut cond, texts) = f.sql("a.user_name", Some("a.peer_id"));
        let mut extra = Vec::new();
        if let Some(t) = f.typ {
            extra.push(format!("a.conn_type = {t}"));
        }
        if f.active {
            extra.push("a.end_time is null".to_owned());
        }
        if !extra.is_empty() {
            cond = if cond.is_empty() {
                format!(" where {}", extra.join(" and "))
            } else {
                format!("{cond} and {}", extra.join(" and "))
            };
        }
        self.page(CONN_SELECT, "yd_audit_conn a", &cond, &texts, limit, offset)
            .await
    }

    pub(crate) async fn list_file_audits(
        &self,
        f: &AuditFilter,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<FileRow>)> {
        let (mut cond, texts) = f.sql("a.peer_name", Some("a.peer_id"));
        if let Some(t) = f.typ {
            cond = and(cond, format!("a.typ = {t}"));
        }
        self.page(FILE_SELECT, "yd_audit_file a", &cond, &texts, limit, offset)
            .await
    }

    pub(crate) async fn list_alarm_audits(
        &self,
        f: &AuditFilter,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<AlarmRow>)> {
        let (mut cond, texts) = f.sql("a.user_name", None);
        if let Some(t) = f.typ {
            cond = and(cond, format!("a.typ = {t}"));
        }
        self.page(ALARM_SELECT, "yd_audit_alarm a", &cond, &texts, limit, offset)
            .await
    }

    pub(crate) async fn list_console_audits(
        &self,
        f: &AuditFilter,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<ConsoleRow>)> {
        // Console records are about no device; the device filter matches their target.
        let device = AuditFilter {
            device: None,
            since: f.since,
            until: f.until,
            user: f.user.clone(),
            ..Default::default()
        };
        let (mut cond, mut texts) = device.sql("a.operator", None);
        if let Some(target) = &f.device {
            let mut wheres = Vec::new();
            text_filter("a.target", target, &mut wheres, &mut texts);
            for w in wheres {
                cond = and(cond, w);
            }
        }
        if let Some(t) = f.typ {
            cond = and(cond, format!("a.typ = {t}"));
        }
        self.page(CONSOLE_SELECT, "yd_audit_console a", &cond, &texts, limit, offset)
            .await
    }

    async fn page<T>(
        &self,
        select: &str,
        table: &str,
        cond: &str,
        texts: &[String],
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<T>)>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow> + Send + Unpin,
    {
        let count_sql = format!("select count(*) from {table}{cond}");
        let mut q = sqlx::query(&count_sql);
        for t in texts {
            q = q.bind(t);
        }
        let total: i64 = q.fetch_one(&self.pool).await?.get(0);
        let sql = format!("{select}{cond} order by a.id desc limit ? offset ?");
        let mut q = sqlx::query_as::<_, T>(&sql);
        for t in texts {
            q = q.bind(t);
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((total, rows))
    }

    /// Deletes audit records older than `before`, and nonces nobody will retry any more.
    pub(crate) async fn purge_audits(&self, before: Option<i64>, nonces_before: i64) -> ResultType<()> {
        sqlx::query("delete from yd_audit_nonce where created_at < ?")
            .bind(nonces_before)
            .execute(&self.pool)
            .await?;
        if let Some(before) = before {
            for table in [
                "yd_audit_conn",
                "yd_audit_file",
                "yd_audit_alarm",
                "yd_audit_console",
            ] {
                sqlx::query(&format!("delete from {table} where created_at < ?"))
                    .bind(before)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }
}

fn and(cond: String, more: String) -> String {
    if cond.is_empty() {
        format!(" where {more}")
    } else {
        format!("{cond} and {more}")
    }
}
