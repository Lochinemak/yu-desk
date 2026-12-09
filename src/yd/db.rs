use crate::common::{get_arg_opt, now};
use hbb_common::{bail, log, ResultType};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions},
    ConnectOptions, Row,
};
use std::time::Duration;

/// Applied in order; the count already applied is kept in `yd_meta.schema_version`.
/// Never edit an entry that has shipped: append a new one.
const MIGRATIONS: &[&str] = &["
    create table yd_user (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null unique collate nocase,
        display_name text not null default '',
        email text not null default '',
        avatar text not null default '',
        note text not null default '',
        password_hash text not null default '',
        is_admin integer not null default 0,
        status integer not null default 1,
        created_at integer not null,
        updated_at integer not null
    );
    create index yd_user_email on yd_user (email collate nocase);

    create table yd_user_identity (
        issuer text not null,
        subject text not null,
        user_id integer not null,
        created_at integer not null,
        primary key (issuer, subject)
    ) without rowid;
    create index yd_user_identity_user on yd_user_identity (user_id);

    create table yd_session (
        token_hash blob primary key not null,
        user_id integer not null,
        device_id text not null default '',
        device_uuid text not null default '',
        device_info text not null default '{}',
        auth_type text not null default 'account',
        ip text not null default '',
        created_at integer not null,
        last_seen_at integer not null,
        expires_at integer not null
    ) without rowid;
    create index yd_session_user on yd_session (user_id);
    create index yd_session_expires on yd_session (expires_at);

    create table yd_device (
        id text primary key not null,
        uuid text not null default '',
        user_id integer,
        hostname text not null default '',
        username text not null default '',
        os text not null default '',
        cpu text not null default '',
        memory text not null default '',
        version text not null default '',
        info text not null default '{}',
        note text not null default '',
        ip text not null default '',
        conns text not null default '[]',
        last_online_at integer not null default 0,
        created_at integer not null,
        updated_at integer not null
    ) without rowid;
    create index yd_device_user on yd_device (user_id);
", "
    create table yd_ab (
        id integer primary key autoincrement,
        guid text not null unique,
        owner_id integer not null,
        personal integer not null default 0,
        name text not null default '',
        note text not null default '',
        info text not null default '{}',
        created_at integer not null,
        updated_at integer not null
    );
    create unique index yd_ab_personal on yd_ab (owner_id) where personal = 1;
    create unique index yd_ab_shared_name on yd_ab (name collate nocase) where personal = 0;
    create index yd_ab_owner on yd_ab (owner_id);

    create table yd_ab_peer (
        ab_id integer not null,
        id text not null,
        alias text not null default '',
        hash text not null default '',
        password text not null default '',
        username text not null default '',
        hostname text not null default '',
        platform text not null default '',
        note text not null default '',
        tags text not null default '[]',
        created_at integer not null,
        updated_at integer not null,
        primary key (ab_id, id)
    ) without rowid;

    create table yd_ab_tag (
        id integer primary key autoincrement,
        ab_id integer not null,
        name text not null,
        color integer not null default 0,
        unique (ab_id, name)
    );

    create table yd_ab_rule (
        id integer primary key autoincrement,
        guid text not null unique,
        ab_id integer not null,
        user_id integer,
        rule integer not null,
        created_at integer not null
    );
    create unique index yd_ab_rule_target on yd_ab_rule (ab_id, coalesce(user_id, 0));
    create index yd_ab_rule_user on yd_ab_rule (user_id);
"];

pub(crate) const STATUS_DISABLED: i64 = 0;
pub(crate) const STATUS_NORMAL: i64 = 1;

#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct User {
    pub(crate) id: i64,
    pub(crate) guid: String,
    pub(crate) name: String,
    pub(crate) display_name: String,
    pub(crate) email: String,
    pub(crate) avatar: String,
    pub(crate) note: String,
    pub(crate) password_hash: String,
    pub(crate) is_admin: bool,
    pub(crate) status: i64,
    pub(crate) created_at: i64,
}

const USER_COLUMNS: &str = "id, guid, name, display_name, email, avatar, note, password_hash, \
     is_admin, status, created_at";

#[derive(Default)]
pub(crate) struct NewUser<'a> {
    pub(crate) name: &'a str,
    pub(crate) display_name: &'a str,
    pub(crate) email: &'a str,
    pub(crate) avatar: &'a str,
    pub(crate) note: &'a str,
    pub(crate) password_hash: &'a str,
    pub(crate) is_admin: bool,
}

#[derive(Default)]
pub(crate) struct UserPatch {
    pub(crate) display_name: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) avatar: Option<String>,
    pub(crate) note: Option<String>,
    pub(crate) is_admin: Option<bool>,
    pub(crate) status: Option<i64>,
    pub(crate) password_hash: Option<String>,
}

#[derive(Default)]
pub(crate) struct NewSession<'a> {
    pub(crate) user_id: i64,
    pub(crate) device_id: &'a str,
    pub(crate) device_uuid: &'a str,
    pub(crate) device_info: &'a str,
    pub(crate) auth_type: &'a str,
    pub(crate) ip: &'a str,
    pub(crate) ttl_secs: i64,
}

#[derive(Default)]
pub(crate) struct SysInfo<'a> {
    pub(crate) id: &'a str,
    pub(crate) uuid: &'a str,
    pub(crate) hostname: &'a str,
    pub(crate) username: &'a str,
    pub(crate) os: &'a str,
    pub(crate) cpu: &'a str,
    pub(crate) memory: &'a str,
    pub(crate) version: &'a str,
    pub(crate) info: &'a str,
    pub(crate) ip: &'a str,
}

/// A registered peer joined with what its client reported and who owns it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub(crate) struct Device {
    pub(crate) guid: String,
    pub(crate) id: String,
    pub(crate) status: Option<i64>,
    pub(crate) peer_created_at: String,
    pub(crate) peer_info: String,
    pub(crate) user_name: Option<String>,
    pub(crate) user_guid: Option<String>,
    pub(crate) hostname: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) cpu: Option<String>,
    pub(crate) memory: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) note: Option<String>,
    pub(crate) ip: Option<String>,
    pub(crate) last_online_at: Option<i64>,
}

const DEVICE_SELECT: &str = "select lower(hex(p.guid)) as guid, p.id as id, p.status as status, \
     cast(p.created_at as text) as peer_created_at, p.info as peer_info, \
     u.name as user_name, u.guid as user_guid, d.hostname as hostname, d.username as username, \
     d.os as os, d.cpu as cpu, d.memory as memory, d.version as version, d.note as note, \
     d.ip as ip, d.last_online_at as last_online_at \
     from peer p left join yd_device d on d.id = p.id left join yd_user u on u.id = d.user_id";

#[derive(Default)]
pub(crate) struct DeviceFilter {
    pub(crate) id: Option<String>,
    pub(crate) device_name: Option<String>,
    pub(crate) user_name: Option<String>,
    /// Restrict the listing to devices owned by this user.
    pub(crate) owner: Option<i64>,
}

pub(crate) fn default_db_path() -> String {
    // Same rule as PeerMap::new, so both open the same file.
    get_arg_opt("DB_URL").unwrap_or_else(|| {
        let mut db = "db_v2.sqlite3".to_owned();
        #[cfg(all(windows, not(debug_assertions)))]
        {
            if let Some(path) = hbb_common::config::Config::icon_path().parent() {
                db = format!("{}\\{}", path.to_str().unwrap_or("."), db);
            }
        }
        #[cfg(not(windows))]
        {
            db = format!("./{db}");
        }
        db
    })
}

/// `%` in the value makes it a pattern, as the admin scripts send it; otherwise it must match
/// exactly. A lone `-` asks for rows where the column is empty.
pub(super) fn text_filter(
    column: &str,
    value: &str,
    wheres: &mut Vec<String>,
    binds: &mut Vec<String>,
) {
    if value == "-" {
        wheres.push(format!("coalesce({column}, '') = ''"));
    } else if value.contains('%') {
        wheres.push(format!("coalesce({column}, '') like ?"));
        binds.push(value.to_owned());
    } else {
        wheres.push(format!("coalesce({column}, '') = ? collate nocase"));
        binds.push(value.to_owned());
    }
}

pub(super) fn where_clause(wheres: &[String]) -> String {
    if wheres.is_empty() {
        String::new()
    } else {
        format!(" where {}", wheres.join(" and "))
    }
}

#[derive(Clone)]
pub(crate) struct Db {
    pub(super) pool: SqlitePool,
}

impl Db {
    pub(crate) async fn open(path: &str) -> ResultType<Self> {
        let path = path
            .trim_start_matches("sqlite://")
            .trim_start_matches("sqlite:");
        let mut opt = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            // hbbs keeps its own connection to this file; WAL lets both work without blocking.
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(10));
        opt.log_statements(log::LevelFilter::Debug);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opt)
            .await?;
        let db = Self { pool };
        db.migrate().await?;
        Ok(db)
    }

    async fn migrate(&self) -> ResultType<()> {
        sqlx::query(
            "create table if not exists yd_meta (
                key text primary key not null,
                value text not null
            ) without rowid",
        )
        .execute(&self.pool)
        .await?;
        let applied = self
            .meta("schema_version")
            .await?
            .and_then(|x| x.parse::<usize>().ok())
            .unwrap_or(0);
        if applied > MIGRATIONS.len() {
            bail!(
                "The database was written by a newer version (schema {applied}, this build knows {})",
                MIGRATIONS.len()
            );
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(applied) {
            let mut tx = self.pool.begin().await?;
            sqlx::query(sql).execute(&mut tx).await?;
            sqlx::query("insert or replace into yd_meta (key, value) values ('schema_version', ?)")
                .bind((i + 1).to_string())
                .execute(&mut tx)
                .await?;
            tx.commit().await?;
            log::info!("Database migrated to schema {}", i + 1);
        }
        Ok(())
    }

    pub(crate) async fn meta(&self, key: &str) -> ResultType<Option<String>> {
        Ok(sqlx::query("select value from yd_meta where key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?
            .map(|row| row.get::<String, _>(0)))
    }

    // ---------------------------------------------------------------- users

    pub(crate) async fn user_count(&self) -> ResultType<i64> {
        Ok(sqlx::query("select count(*) from yd_user")
            .fetch_one(&self.pool)
            .await?
            .get::<i64, _>(0))
    }

    pub(crate) async fn admin_count(&self) -> ResultType<i64> {
        Ok(
            sqlx::query("select count(*) from yd_user where is_admin = 1 and status = 1")
                .fetch_one(&self.pool)
                .await?
                .get::<i64, _>(0),
        )
    }

    pub(crate) async fn create_user(&self, new: NewUser<'_>) -> ResultType<User> {
        let guid = uuid::Uuid::new_v4().to_string();
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_user (guid, name, display_name, email, avatar, note, password_hash, \
             is_admin, status, created_at, updated_at) values (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
        )
        .bind(&guid)
        .bind(new.name)
        .bind(new.display_name)
        .bind(new.email)
        .bind(new.avatar)
        .bind(new.note)
        .bind(new.password_hash)
        .bind(new.is_admin)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        match self.user_by_guid(&guid).await? {
            Some(user) => Ok(user),
            None => bail!("User vanished right after being created"),
        }
    }

    async fn user_where(&self, cond: &str, value: &str) -> ResultType<Option<User>> {
        let sql = format!("select {USER_COLUMNS} from yd_user where {cond} limit 1");
        Ok(sqlx::query_as::<_, User>(&sql)
            .bind(value)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn user_by_id(&self, id: i64) -> ResultType<Option<User>> {
        let sql = format!("select {USER_COLUMNS} from yd_user where id = ?");
        Ok(sqlx::query_as::<_, User>(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn user_by_guid(&self, guid: &str) -> ResultType<Option<User>> {
        self.user_where("guid = ?", guid).await
    }

    pub(crate) async fn user_by_name(&self, name: &str) -> ResultType<Option<User>> {
        self.user_where("name = ? collate nocase", name).await
    }

    pub(crate) async fn user_by_email(&self, email: &str) -> ResultType<Option<User>> {
        if email.is_empty() {
            return Ok(None);
        }
        self.user_where("email = ? collate nocase", email).await
    }

    pub(crate) async fn list_users(
        &self,
        name: Option<&str>,
        email: Option<&str>,
        status: Option<i64>,
        only: Option<i64>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<User>)> {
        let mut wheres = Vec::new();
        let mut binds = Vec::new();
        if let Some(name) = name {
            text_filter("name", name, &mut wheres, &mut binds);
        }
        if let Some(email) = email {
            text_filter("email", email, &mut wheres, &mut binds);
        }
        if let Some(status) = status {
            wheres.push(format!("status = {status}"));
        }
        if let Some(id) = only {
            wheres.push(format!("id = {id}"));
        }
        let cond = where_clause(&wheres);
        let count_sql = format!("select count(*) from yd_user{cond}");
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let total = q.fetch_one(&self.pool).await?.get::<i64, _>(0);
        let sql = format!(
            "select {USER_COLUMNS} from yd_user{cond} order by name collate nocase limit ? offset ?"
        );
        let mut q = sqlx::query_as::<_, User>(&sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((total, rows))
    }

    pub(crate) async fn update_user(&self, id: i64, patch: UserPatch) -> ResultType<()> {
        let mut sets = vec!["updated_at = ?".to_owned()];
        let mut texts: Vec<String> = Vec::new();
        for (column, value) in [
            ("display_name", patch.display_name),
            ("email", patch.email),
            ("avatar", patch.avatar),
            ("note", patch.note),
            ("password_hash", patch.password_hash),
        ] {
            if let Some(value) = value {
                sets.push(format!("{column} = ?"));
                texts.push(value);
            }
        }
        if let Some(is_admin) = patch.is_admin {
            sets.push(format!("is_admin = {}", is_admin as i64));
        }
        if let Some(status) = patch.status {
            sets.push(format!("status = {status}"));
        }
        let sql = format!("update yd_user set {} where id = ?", sets.join(", "));
        let mut q = sqlx::query(&sql).bind(now() as i64);
        for t in &texts {
            q = q.bind(t.as_str());
        }
        q.bind(id).execute(&self.pool).await?;
        Ok(())
    }

    /// Removes the user together with what belongs to nobody else. Shared address books
    /// they own are in use by other people, so those pass to `heir` instead.
    pub(crate) async fn delete_user(&self, id: i64, heir: i64) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "delete from yd_session where user_id = ?",
            "delete from yd_user_identity where user_id = ?",
            "update yd_device set user_id = null where user_id = ?",
            "delete from yd_ab_peer where ab_id in \
             (select id from yd_ab where owner_id = ? and personal = 1)",
            "delete from yd_ab_tag where ab_id in \
             (select id from yd_ab where owner_id = ? and personal = 1)",
            "delete from yd_ab where owner_id = ? and personal = 1",
            "delete from yd_ab_rule where user_id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut tx).await?;
        }
        sqlx::query("update yd_ab set owner_id = ? where owner_id = ?")
            .bind(heir)
            .bind(id)
            .execute(&mut tx)
            .await?;
        // An owner needs no rule for their own address book.
        sqlx::query(
            "delete from yd_ab_rule where user_id = ? and ab_id in \
             (select id from yd_ab where owner_id = ?)",
        )
        .bind(heir)
        .bind(heir)
        .execute(&mut tx)
        .await?;
        sqlx::query("delete from yd_user where id = ?")
            .bind(id)
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    // ----------------------------------------------------------- identities

    pub(crate) async fn user_by_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> ResultType<Option<User>> {
        let row =
            sqlx::query("select user_id from yd_user_identity where issuer = ? and subject = ?")
                .bind(issuer)
                .bind(subject)
                .fetch_optional(&self.pool)
                .await?;
        match row {
            Some(row) => self.user_by_id(row.get::<i64, _>(0)).await,
            None => Ok(None),
        }
    }

    pub(crate) async fn link_identity(
        &self,
        issuer: &str,
        subject: &str,
        user_id: i64,
    ) -> ResultType<()> {
        sqlx::query(
            "insert or replace into yd_user_identity (issuer, subject, user_id, created_at) \
             values (?, ?, ?, ?)",
        )
        .bind(issuer)
        .bind(subject)
        .bind(user_id)
        .bind(now() as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------- sessions

    pub(crate) async fn create_session(
        &self,
        token_hash: &[u8],
        new: NewSession<'_>,
    ) -> ResultType<()> {
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_session (token_hash, user_id, device_id, device_uuid, device_info, \
             auth_type, ip, created_at, last_seen_at, expires_at) \
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(token_hash)
        .bind(new.user_id)
        .bind(new.device_id)
        .bind(new.device_uuid)
        .bind(new.device_info)
        .bind(new.auth_type)
        .bind(new.ip)
        .bind(ts)
        .bind(ts)
        .bind(ts + new.ttl_secs)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Resolves an access token to its user. Using a session pushes its expiry out again, at
    /// most once an hour so that reads stay cheap.
    pub(crate) async fn session_user(
        &self,
        token_hash: &[u8],
        ttl_secs: i64,
    ) -> ResultType<Option<User>> {
        let ts = now() as i64;
        let row = sqlx::query(
            "select user_id, last_seen_at from yd_session where token_hash = ? and expires_at > ?",
        )
        .bind(token_hash)
        .bind(ts)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let user_id = row.get::<i64, _>(0);
        let last_seen = row.get::<i64, _>(1);
        let Some(user) = self.user_by_id(user_id).await? else {
            return Ok(None);
        };
        if user.status != STATUS_NORMAL {
            return Ok(None);
        }
        if ts - last_seen > 3600 {
            sqlx::query(
                "update yd_session set last_seen_at = ?, expires_at = ? where token_hash = ?",
            )
            .bind(ts)
            .bind(ts + ttl_secs)
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        }
        Ok(Some(user))
    }

    pub(crate) async fn delete_session(&self, token_hash: &[u8]) -> ResultType<()> {
        sqlx::query("delete from yd_session where token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Signs the user out everywhere, optionally sparing the session making the request.
    pub(crate) async fn delete_user_sessions(
        &self,
        user_id: i64,
        keep: Option<&[u8]>,
    ) -> ResultType<()> {
        match keep {
            Some(keep) => {
                sqlx::query("delete from yd_session where user_id = ? and token_hash != ?")
                    .bind(user_id)
                    .bind(keep)
                    .execute(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("delete from yd_session where user_id = ?")
                    .bind(user_id)
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(())
    }

    pub(crate) async fn purge_expired_sessions(&self) -> ResultType<()> {
        sqlx::query("delete from yd_session where expires_at <= ?")
            .bind(now() as i64)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // -------------------------------------------------------------- devices

    pub(crate) async fn upsert_sysinfo(&self, s: SysInfo<'_>) -> ResultType<()> {
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_device (id, uuid, hostname, username, os, cpu, memory, version, info, \
             ip, last_online_at, created_at, updated_at) \
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             on conflict (id) do update set uuid = excluded.uuid, hostname = excluded.hostname, \
             username = excluded.username, os = excluded.os, cpu = excluded.cpu, \
             memory = excluded.memory, version = excluded.version, info = excluded.info, \
             ip = excluded.ip, last_online_at = excluded.last_online_at, \
             updated_at = excluded.updated_at",
        )
        .bind(s.id)
        .bind(s.uuid)
        .bind(s.hostname)
        .bind(s.username)
        .bind(s.os)
        .bind(s.cpu)
        .bind(s.memory)
        .bind(s.version)
        .bind(s.info)
        .bind(s.ip)
        .bind(ts)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns false when the device has not uploaded its system information yet.
    pub(crate) async fn touch_heartbeat(
        &self,
        id: &str,
        uuid: &str,
        ip: &str,
        conns: &str,
    ) -> ResultType<bool> {
        let res = sqlx::query(
            "update yd_device set last_online_at = ?, ip = ?, conns = ? where id = ? and uuid = ?",
        )
        .bind(now() as i64)
        .bind(ip)
        .bind(conns)
        .bind(id)
        .bind(uuid)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Makes `user_id` the owner of the device, creating its row if the client has not
    /// reported anything yet.
    pub(crate) async fn assign_device(&self, id: &str, user_id: Option<i64>) -> ResultType<()> {
        let ts = now() as i64;
        sqlx::query(
            "insert into yd_device (id, user_id, created_at, updated_at) values (?, ?, ?, ?) \
             on conflict (id) do update set user_id = excluded.user_id, \
             updated_at = excluded.updated_at",
        )
        .bind(id)
        .bind(user_id)
        .bind(ts)
        .bind(ts)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn set_device_text(
        &self,
        id: &str,
        column: &'static str,
        value: &str,
    ) -> ResultType<()> {
        if !["note", "hostname", "username"].contains(&column) {
            bail!("Unexpected device column {column}");
        }
        let ts = now() as i64;
        let sql = format!(
            "insert into yd_device (id, {column}, created_at, updated_at) values (?, ?, ?, ?) \
             on conflict (id) do update set {column} = excluded.{column}, \
             updated_at = excluded.updated_at"
        );
        sqlx::query(&sql)
            .bind(id)
            .bind(value)
            .bind(ts)
            .bind(ts)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn list_devices(
        &self,
        filter: &DeviceFilter,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<Device>)> {
        let mut wheres = Vec::new();
        let mut binds = Vec::new();
        if let Some(v) = &filter.id {
            text_filter("p.id", v, &mut wheres, &mut binds);
        }
        if let Some(v) = &filter.device_name {
            text_filter("d.hostname", v, &mut wheres, &mut binds);
        }
        if let Some(v) = &filter.user_name {
            text_filter("u.name", v, &mut wheres, &mut binds);
        }
        if let Some(owner) = filter.owner {
            wheres.push(format!("d.user_id = {owner}"));
        }
        let cond = where_clause(&wheres);
        let count_sql = format!(
            "select count(*) from peer p left join yd_device d on d.id = p.id \
             left join yd_user u on u.id = d.user_id{cond}"
        );
        let mut q = sqlx::query(&count_sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let total = q.fetch_one(&self.pool).await?.get::<i64, _>(0);
        let sql = format!("{DEVICE_SELECT}{cond} order by p.id limit ? offset ?");
        let mut q = sqlx::query_as::<_, Device>(&sql);
        for b in &binds {
            q = q.bind(b.as_str());
        }
        let rows = q.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        Ok((total, rows))
    }

    pub(crate) async fn device_by_guid(&self, guid: &str) -> ResultType<Option<Device>> {
        let sql = format!("{DEVICE_SELECT} where lower(hex(p.guid)) = ? limit 1");
        Ok(sqlx::query_as::<_, Device>(&sql)
            .bind(guid.replace('-', "").to_lowercase())
            .fetch_optional(&self.pool)
            .await?)
    }

    pub(crate) async fn delete_device(&self, id: &str) -> ResultType<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("delete from yd_device where id = ?")
            .bind(id)
            .execute(&mut tx)
            .await?;
        sqlx::query("delete from peer where id = ?")
            .bind(id)
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// True when some peer already uses this id, ignoring letter case so that two devices can
    /// never differ only by capitalisation.
    pub(crate) async fn peer_id_taken(&self, id: &str) -> ResultType<bool> {
        Ok(
            sqlx::query("select 1 from peer where id = ? collate nocase limit 1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
                .is_some(),
        )
    }

    /// Moves everything stored under `old_id` to `new_id`. Returns false if the old id is gone
    /// or its uuid does not match.
    pub(crate) async fn rename_peer(
        &self,
        old_id: &str,
        new_id: &str,
        uuid: &[u8],
    ) -> ResultType<bool> {
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query("update peer set id = ? where id = ? and uuid = ?")
            .bind(new_id)
            .bind(old_id)
            .bind(uuid)
            .execute(&mut tx)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        // A leftover row from an id that was deleted earlier must not block the rename.
        sqlx::query("delete from yd_device where id = ?")
            .bind(new_id)
            .execute(&mut tx)
            .await?;
        sqlx::query("update yd_device set id = ?, updated_at = ? where id = ?")
            .bind(new_id)
            .bind(now() as i64)
            .bind(old_id)
            .execute(&mut tx)
            .await?;
        sqlx::query("update yd_session set device_id = ? where device_id = ?")
            .bind(new_id)
            .bind(old_id)
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }
}
