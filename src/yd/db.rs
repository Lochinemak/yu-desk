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
", "
    create table yd_control_role (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null unique collate nocase,
        note text not null default '',
        permissions integer not null default 0,
        created_at integer not null
    );

    create table yd_user_group (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null unique collate nocase,
        note text not null default '',
        control_role_id integer,
        created_at integer not null
    );
    insert into yd_user_group (id, guid, name, created_at)
        values (1, lower(hex(randomblob(16))), 'Default', cast(strftime('%s', 'now') as integer));
    alter table yd_user add column group_id integer not null default 1;
    alter table yd_user add column control_role_id integer;
    create index yd_user_group_id on yd_user (group_id);

    create table yd_device_group (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null unique collate nocase,
        note text not null default '',
        created_at integer not null
    );
    alter table yd_device add column device_group_id integer;
    create index yd_device_group_id on yd_device (device_group_id);

    create table yd_access_rule (
        src_kind integer not null,
        src_id integer not null,
        dst_kind integer not null,
        dst_id integer not null,
        primary key (src_kind, src_id, dst_kind, dst_id)
    ) without rowid;
    create index yd_access_rule_dst on yd_access_rule (dst_kind, dst_id);

    alter table yd_ab_rule add column group_id integer;
    drop index yd_ab_rule_target;
    create unique index yd_ab_rule_target
        on yd_ab_rule (ab_id, coalesce(user_id, 0), coalesce(group_id, 0));
", "
    -- One row per incoming connection, as the controlled device reports it. The device
    -- posts several events for a connection; they all land in its row.
    create table yd_audit_conn (
        id integer primary key autoincrement,
        guid text not null unique,
        device_id text not null,
        conn_id integer not null,
        session_id text not null default '',
        ip text not null default '',
        peer_id text not null default '',
        peer_name text not null default '',
        conn_type integer,
        primary_auth integer,
        two_factor integer,
        user_id integer,
        user_name text not null default '',
        note text not null default '',
        created_at integer not null,
        updated_at integer not null,
        end_time integer
    );
    create index yd_audit_conn_created on yd_audit_conn (created_at);
    create index yd_audit_conn_device on yd_audit_conn (device_id, conn_id);
    create index yd_audit_conn_open on yd_audit_conn (device_id) where end_time is null;

    create table yd_audit_file (
        id integer primary key autoincrement,
        guid text not null unique,
        device_id text not null,
        peer_id text not null default '',
        peer_name text not null default '',
        ip text not null default '',
        conn_id integer not null default 0,
        typ integer not null,
        path text not null default '',
        is_file integer not null default 0,
        num integer not null default 0,
        files text not null default '[]',
        created_at integer not null
    );
    create index yd_audit_file_created on yd_audit_file (created_at);

    create table yd_audit_alarm (
        id integer primary key autoincrement,
        guid text not null unique,
        device_id text not null,
        typ integer not null,
        info text not null default '{}',
        ip text not null default '',
        conn_id integer not null default 0,
        user_name text not null default '',
        created_at integer not null
    );
    create index yd_audit_alarm_created on yd_audit_alarm (created_at);

    -- What administrators did in the console and through the API.
    create table yd_audit_console (
        id integer primary key autoincrement,
        guid text not null unique,
        operator_id integer,
        operator text not null default '',
        typ integer not null,
        iop integer not null,
        target text not null default '',
        info text not null default '{}',
        ip text not null default '',
        created_at integer not null
    );
    create index yd_audit_console_created on yd_audit_console (created_at);

    -- Devices retry an audit post they are not sure arrived, with the same nonce.
    create table yd_audit_nonce (
        nonce text primary key not null,
        created_at integer not null
    ) without rowid;

    create table yd_strategy (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null unique collate nocase,
        note text not null default '',
        enabled integer not null default 1,
        options text not null default '{}',
        created_at integer not null,
        updated_at integer not null
    );
    alter table yd_device add column strategy_id integer;
    -- Options the server has set on the device, so that it can clear them again.
    alter table yd_device add column strategy_keys text not null default '[]';
    alter table yd_user add column strategy_id integer;
    alter table yd_device_group add column strategy_id integer;
", "
    -- Base32 secret of the authenticator app; empty while two-factor sign-in is off.
    alter table yd_user add column totp_secret text not null default '';
    -- The last time step a code was accepted for, so that no code works twice.
    alter table yd_user add column totp_step integer not null default 0;
    alter table yd_user add column totp_enforced integer not null default 0;
    alter table yd_user add column email_verification integer not null default 0;
    create table yd_backup_code (
        user_id integer not null,
        code_hash blob not null,
        primary key (user_id, code_hash)
    ) without rowid;

    -- A session that may only finish setting up two-factor sign-in.
    alter table yd_session add column restricted integer not null default 0;

    create table yd_admin_role (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null unique collate nocase,
        note text not null default '',
        typ integer not null default 1,
        permissions text not null default '[]',
        user_groups text not null default '[]',
        device_groups text not null default '[]',
        unassigned integer not null default 0,
        created_at integer not null,
        updated_at integer not null
    );
    create table yd_user_admin_role (
        user_id integer not null,
        role_id integer not null,
        primary key (user_id, role_id)
    ) without rowid;
    create index yd_user_admin_role_role on yd_user_admin_role (role_id);

    create table yd_api_token (
        id integer primary key autoincrement,
        guid text not null unique,
        name text not null,
        token_hash blob not null unique,
        user_id integer not null,
        permissions text not null default '[]',
        created_at integer not null,
        expires_at integer,
        last_used_at integer
    );

    create table yd_invite (
        token_hash blob primary key not null,
        user_id integer not null,
        created_at integer not null,
        expires_at integer not null
    ) without rowid;

    -- Devices an API token has deployed, for servers that require deployment.
    create table yd_deployed (
        id text primary key not null,
        uuid blob not null,
        pk blob,
        user_id integer,
        created_at integer not null
    ) without rowid;

    alter table yd_control_role add column enabled integer not null default 1;
"];

/// The group every user is in until an administrator moves them. It cannot be deleted.
pub(crate) const DEFAULT_GROUP_ID: i64 = 1;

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
    pub(crate) group_id: i64,
    pub(crate) group_name: Option<String>,
    pub(crate) control_role_id: Option<i64>,
    pub(crate) control_role: Option<String>,
    pub(crate) strategy_name: Option<String>,
    /// Two-factor sign-in with an authenticator app is set up.
    pub(crate) totp_enabled: bool,
    /// An administrator requires two-factor sign-in.
    pub(crate) totp_enforced: bool,
    /// Signing in with a password also asks for a code sent by email.
    pub(crate) email_verification: bool,
    /// Names of the administrator roles held, separated by U+001F.
    pub(crate) admin_roles: Option<String>,
}

impl User {
    pub(crate) fn admin_role_names(&self) -> Vec<String> {
        self.admin_roles
            .as_deref()
            .unwrap_or_default()
            .split('\u{1f}')
            .filter(|x| !x.is_empty())
            .map(|x| x.to_owned())
            .collect()
    }
}

/// An account that was invited and has not chosen a password yet.
pub(crate) const STATUS_UNVERIFIED: i64 = 2;

const USER_GROUP_NAME: &str = "(select g.name from yd_user_group g where g.id = yd_user.group_id)";

const USER_COLUMNS: &str = "id, guid, name, display_name, email, avatar, note, password_hash, \
     is_admin, status, created_at, group_id, control_role_id, \
     (select g.name from yd_user_group g where g.id = yd_user.group_id) as group_name, \
     (select r.name from yd_control_role r where r.id = yd_user.control_role_id) as control_role, \
     (select s.name from yd_strategy s where s.id = yd_user.strategy_id) as strategy_name, \
     (totp_secret != '') as totp_enabled, totp_enforced, email_verification, \
     (select group_concat(r.name, char(31)) from yd_admin_role r \
      join yd_user_admin_role ur on ur.role_id = r.id where ur.user_id = yd_user.id) as admin_roles";

#[derive(Default)]
pub(crate) struct NewUser<'a> {
    pub(crate) name: &'a str,
    pub(crate) display_name: &'a str,
    pub(crate) email: &'a str,
    pub(crate) avatar: &'a str,
    pub(crate) note: &'a str,
    pub(crate) password_hash: &'a str,
    pub(crate) is_admin: bool,
    /// `None` puts the user in the default group.
    pub(crate) group_id: Option<i64>,
    /// `None` for an ordinary account; invited ones start unverified.
    pub(crate) status: Option<i64>,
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
    pub(crate) group_id: Option<i64>,
    /// `Some(None)` takes the user's own control role away.
    pub(crate) control_role_id: Option<Option<i64>>,
    pub(crate) totp_enforced: Option<bool>,
    pub(crate) email_verification: Option<bool>,
}

/// Which users a listing shows.
#[derive(Default)]
pub(crate) struct UserFilter<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) email: Option<&'a str>,
    pub(crate) group_name: Option<&'a str>,
    pub(crate) status: Option<i64>,
    pub(crate) admin_role_guid: Option<&'a str>,
    pub(crate) control_role_guid: Option<&'a str>,
    /// Restricts the listing to the users this one may see.
    pub(crate) viewer: Option<&'a User>,
    /// Condition on `yd_user` from the permissions of the caller.
    pub(crate) scope: Option<String>,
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
    /// The login may only set up two-factor sign-in.
    pub(crate) restricted: bool,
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
    pub(crate) device_group_name: Option<String>,
    pub(crate) hostname: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) os: Option<String>,
    pub(crate) cpu: Option<String>,
    pub(crate) memory: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) note: Option<String>,
    pub(crate) ip: Option<String>,
    pub(crate) last_online_at: Option<i64>,
    pub(crate) strategy_name: Option<String>,
}

const DEVICE_SELECT: &str = "select lower(hex(p.guid)) as guid, p.id as id, p.status as status, \
     cast(p.created_at as text) as peer_created_at, p.info as peer_info, \
     u.name as user_name, u.guid as user_guid, \
     (select dg.name from yd_device_group dg where dg.id = d.device_group_id) as device_group_name, \
     d.hostname as hostname, d.username as username, \
     d.os as os, d.cpu as cpu, d.memory as memory, d.version as version, d.note as note, \
     d.ip as ip, d.last_online_at as last_online_at, \
     (select s.name from yd_strategy s where s.id = d.strategy_id) as strategy_name \
     from peer p left join yd_device d on d.id = p.id left join yd_user u on u.id = d.user_id";

#[derive(Default)]
pub(crate) struct DeviceFilter {
    pub(crate) id: Option<String>,
    pub(crate) device_name: Option<String>,
    pub(crate) user_name: Option<String>,
    pub(crate) device_username: Option<String>,
    /// Name of the owner's user group.
    pub(crate) group_name: Option<String>,
    pub(crate) device_group_name: Option<String>,
    /// Restrict the listing to devices owned by this user.
    pub(crate) owner: Option<i64>,
    /// Restrict the listing to devices this user may connect to.
    pub(crate) reachable_by: Option<User>,
    /// Condition on device `d` and owner `u` from the permissions of the caller.
    pub(crate) scope: Option<String>,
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

    pub(crate) async fn set_meta(&self, key: &str, value: &str) -> ResultType<()> {
        sqlx::query("insert or replace into yd_meta (key, value) values (?, ?)")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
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
             is_admin, status, group_id, created_at, updated_at) \
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&guid)
        .bind(new.name)
        .bind(new.display_name)
        .bind(new.email)
        .bind(new.avatar)
        .bind(new.note)
        .bind(new.password_hash)
        .bind(new.is_admin)
        .bind(new.status.unwrap_or(STATUS_NORMAL))
        .bind(new.group_id.unwrap_or(DEFAULT_GROUP_ID))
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
        f: &UserFilter<'_>,
        limit: i64,
        offset: i64,
    ) -> ResultType<(i64, Vec<User>)> {
        let mut wheres = Vec::new();
        let mut binds = Vec::new();
        if let Some(name) = f.name {
            text_filter("name", name, &mut wheres, &mut binds);
        }
        if let Some(email) = f.email {
            text_filter("email", email, &mut wheres, &mut binds);
        }
        if let Some(group_name) = f.group_name {
            text_filter(USER_GROUP_NAME, group_name, &mut wheres, &mut binds);
        }
        if let Some(status) = f.status {
            wheres.push(format!("status = {status}"));
        }
        if let Some(guid) = f.admin_role_guid {
            wheres.push(
                "id in (select ur.user_id from yd_user_admin_role ur \
                 join yd_admin_role r on r.id = ur.role_id where r.guid = ?)"
                    .to_owned(),
            );
            binds.push(guid.to_owned());
        }
        if let Some(guid) = f.control_role_guid {
            wheres.push(
                "control_role_id = (select r.id from yd_control_role r where r.guid = ?)".to_owned(),
            );
            binds.push(guid.to_owned());
        }
        if let Some(viewer) = f.viewer {
            wheres.push(super::group_store::visible_users_sql(viewer));
        }
        if let Some(scope) = &f.scope {
            wheres.push(scope.clone());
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
        if let Some(group_id) = patch.group_id {
            sets.push(format!("group_id = {group_id}"));
        }
        match patch.control_role_id {
            Some(Some(role)) => sets.push(format!("control_role_id = {role}")),
            Some(None) => sets.push("control_role_id = null".to_owned()),
            None => {}
        }
        if let Some(on) = patch.totp_enforced {
            sets.push(format!("totp_enforced = {}", on as i64));
        }
        if let Some(on) = patch.email_verification {
            sets.push(format!("email_verification = {}", on as i64));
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
            "delete from yd_backup_code where user_id = ?",
            "delete from yd_user_admin_role where user_id = ?",
            "delete from yd_api_token where user_id = ?",
            "delete from yd_invite where user_id = ?",
            "update yd_device set user_id = null where user_id = ?",
            "delete from yd_ab_peer where ab_id in \
             (select id from yd_ab where owner_id = ? and personal = 1)",
            "delete from yd_ab_tag where ab_id in \
             (select id from yd_ab where owner_id = ? and personal = 1)",
            "delete from yd_ab where owner_id = ? and personal = 1",
            "delete from yd_ab_rule where user_id = ?",
            "delete from yd_access_rule where src_kind = 2 and src_id = ?",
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
             auth_type, ip, created_at, last_seen_at, expires_at, restricted) \
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
        .bind(new.restricted)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Resolves an access token to its user, leaving out logins that may only finish setting
    /// up two-factor sign-in.
    pub(crate) async fn session_user(
        &self,
        token_hash: &[u8],
        ttl_secs: i64,
    ) -> ResultType<Option<User>> {
        Ok(match self.session(token_hash, ttl_secs).await? {
            Some((user, false)) => Some(user),
            _ => None,
        })
    }

    /// Resolves an access token to its user, and whether the login is restricted to setting
    /// up two-factor sign-in. Using a session pushes its expiry out again, at most once an
    /// hour so that reads stay cheap.
    pub(crate) async fn session(
        &self,
        token_hash: &[u8],
        ttl_secs: i64,
    ) -> ResultType<Option<(User, bool)>> {
        let ts = now() as i64;
        let row = sqlx::query(
            "select user_id, last_seen_at, restricted from yd_session \
             where token_hash = ? and expires_at > ?",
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
        let restricted = row.get::<i64, _>(2) != 0;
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
        Ok(Some((user, restricted)))
    }

    /// Lifts the restriction once two-factor sign-in is set up.
    pub(crate) async fn unrestrict_session(&self, token_hash: &[u8]) -> ResultType<()> {
        sqlx::query("update yd_session set restricted = 0 where token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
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

    /// Disabled devices stay registered but nobody can connect to them.
    pub(crate) async fn set_peer_status(&self, id: &str, status: i64) -> ResultType<()> {
        sqlx::query("update peer set status = ? where id = ?")
            .bind(status)
            .bind(id)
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
        if let Some(v) = &filter.device_username {
            text_filter("d.username", v, &mut wheres, &mut binds);
        }
        if let Some(v) = &filter.group_name {
            text_filter(
                "(select g.name from yd_user_group g where g.id = u.group_id)",
                v,
                &mut wheres,
                &mut binds,
            );
        }
        if let Some(v) = &filter.device_group_name {
            text_filter(
                "(select dg.name from yd_device_group dg where dg.id = d.device_group_id)",
                v,
                &mut wheres,
                &mut binds,
            );
        }
        if let Some(owner) = filter.owner {
            wheres.push(format!("d.user_id = {owner}"));
        }
        if let Some(user) = &filter.reachable_by {
            wheres.push(super::group_store::reach_sql(user, "d", "u"));
        }
        if let Some(scope) = &filter.scope {
            wheres.push(scope.clone());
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
        sqlx::query("delete from yd_deployed where id = ?")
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
        sqlx::query("delete from yd_deployed where id = ?")
            .bind(new_id)
            .execute(&mut tx)
            .await?;
        sqlx::query("update yd_deployed set id = ? where id = ?")
            .bind(new_id)
            .bind(old_id)
            .execute(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }
}
