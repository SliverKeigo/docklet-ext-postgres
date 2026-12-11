//! PostgreSQL driver for Docklet, backed by pure-Rust `postgres`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use docklet_driver_api::{
    ColumnInfo, ConnectionConfig, ConnectionId, ConnectionSummary, ConstraintInfo, ConstraintKind,
    DatabaseDriver, DatabaseError, DatabaseKind, ExportedDdl, ForeignKeyTarget, IndexColumn,
    IndexInfo, ObjectKind, QueryColumn, QueryId, QueryRequest, QueryResult, QueryRow,
    ReferencingKey, SchemaInfo, SchemaObject, Secret, SslMode, TableDescription, TableDetails,
    TableInfo, TableStats, TriggerInfo, Value,
};
use native_tls::TlsConnector;
use postgres::{CancelToken, Client, Config, NoTls, SimpleQueryMessage};
use postgres_native_tls::MakeTlsConnector;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

struct Session {
    client: Mutex<Client>,
    cancel_token: CancelToken,
    ssl_mode: SslMode,
    auto_commit: AtomicBool,
    in_tx: AtomicBool,
    active: Mutex<(Option<QueryId>, HashSet<QueryId>)>,
}

fn build_tls_connector() -> Result<MakeTlsConnector, DatabaseError> {
    let connector = TlsConnector::builder().danger_accept_invalid_certs(true).build()
        .map_err(|e| DatabaseError::ConnectionFailed { message: format!("TLS 初始化失败：{e}") })?;
    Ok(MakeTlsConnector::new(connector))
}

impl Session {
    fn open(host: &str, port: u16, db: &str, user: &str, pass: Option<&str>, ssl_mode: SslMode) -> Result<Self, DatabaseError> {
        if host.trim().is_empty() { return Err(DatabaseError::InvalidConfig { message: "host is required".into() }); }
        if port == 0 { return Err(DatabaseError::InvalidConfig { message: "port is required".into() }); }
        if user.trim().is_empty() { return Err(DatabaseError::InvalidConfig { message: "user is required".into() }); }
        let mut cfg = Config::new();
        cfg.host(host.trim()).port(port).user(user.trim())
            .dbname(if db.trim().is_empty() { "postgres" } else { db.trim() })
            .application_name("Docklet").connect_timeout(Duration::from_secs(15));
        if let Some(pw) = pass { cfg.password(pw); }
        let client = match ssl_mode {
            SslMode::Disable => { cfg.ssl_mode(postgres::config::SslMode::Disable); cfg.connect(NoTls).map_err(connect_error)? }
            SslMode::Prefer | SslMode::Require => {
                cfg.ssl_mode(if ssl_mode == SslMode::Require { postgres::config::SslMode::Require } else { postgres::config::SslMode::Prefer });
                cfg.connect(build_tls_connector()?).map_err(connect_error)?
            }
        };
        let cancel_token = client.cancel_token();
        Ok(Self { client: Mutex::new(client), cancel_token, ssl_mode, auto_commit: AtomicBool::new(true), in_tx: AtomicBool::new(false), active: Mutex::new((None, HashSet::new())) })
    }

    fn server_version(&self) -> Option<String> {
        let row = self.client.lock().ok()?.query_one("SHOW server_version", &[]).ok()?;
        Some(format!("PostgreSQL {}", row.get::<_, String>(0)))
    }

    fn begin_if_needed(&self, client: &mut Client) -> Result<(), DatabaseError> {
        if !self.auto_commit.load(Ordering::SeqCst) && !self.in_tx.load(Ordering::SeqCst) {
            client.batch_execute("BEGIN").map_err(query_error)?;
            self.in_tx.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn end_tx(&self, client: &mut Client, commit: bool) -> Result<(), DatabaseError> {
        if !self.in_tx.load(Ordering::SeqCst) { return Ok(()); }
        client.batch_execute(if commit { "COMMIT" } else { "ROLLBACK" }).map_err(query_error)?;
        self.in_tx.store(false, Ordering::SeqCst);
        Ok(())
    }
}

pub struct PostgresDriver {
    sessions: Mutex<HashMap<ConnectionId, Arc<Session>>>,
    running: Mutex<HashMap<(ConnectionId, QueryId), Arc<Session>>>,
    next: AtomicU64,
}

impl Default for PostgresDriver { fn default() -> Self { Self::new() } }

impl PostgresDriver {
    pub fn new() -> Self {
        Self { sessions: Mutex::default(), running: Mutex::default(), next: AtomicU64::new(1) }
    }

    fn session(&self, id: &ConnectionId) -> Result<Arc<Session>, DatabaseError> {
        lock(&self.sessions).get(id).cloned().ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })
    }

    fn with_client<T>(&self, id: &ConnectionId, f: impl FnOnce(&mut Client) -> Result<T, DatabaseError>) -> Result<T, DatabaseError> {
        let session = self.session(id)?;
        let mut client = lock(&session.client);
        f(&mut client)
    }
}

fn open_pg(config: ConnectionConfig, secret: Option<Secret>) -> Result<Session, DatabaseError> {
    match config {
        ConnectionConfig::Postgres { host, port, database, user, ssl_mode } => {
            Session::open(&host, port, &database, &user, secret.as_ref().map(Secret::expose), ssl_mode.unwrap_or_default())
        }
        other => Err(DatabaseError::InvalidConfig { message: format!("expected a Postgres config, got {:?}", other.kind()) }),
    }
}

fn connect_error(err: postgres::Error) -> DatabaseError {
    if err.as_db_error().is_some_and(|db| matches!(db.code().code(), "28P01" | "28000")) { return DatabaseError::AuthenticationFailed; }
    let msg = err.to_string();
    let lc = msg.to_ascii_lowercase();
    if lc.contains("password authentication failed") || lc.contains("no password") { DatabaseError::AuthenticationFailed }
    else { DatabaseError::ConnectionFailed { message: msg } }
}

fn query_error(err: postgres::Error) -> DatabaseError {
    let sql_state = err.as_db_error().map(|db| db.code().code().to_owned());
    let message = err.as_db_error()
        .map(|db| db.detail().map_or_else(|| db.message().to_owned(), |d| format!("{}\nDETAIL: {d}", db.message())))
        .unwrap_or_else(|| err.to_string());
    DatabaseError::Query { message, sql_state }
}

fn map_cancel_or_query(err: postgres::Error, qid: &QueryId) -> DatabaseError {
    if err.as_db_error().is_some_and(|db| db.code().code() == "57014") { DatabaseError::Cancelled { query: qid.clone() } } else { query_error(err) }
}

pub fn quote_ident(name: &str) -> String { format!("\"{}\"", name.replace('"', "\"\"")) }
fn strip_terminator(sql: &str) -> &str { sql.strip_prefix('\u{FEFF}').unwrap_or(sql).trim().trim_end_matches(';').trim() }

fn scan_pg_words(sql: &str) -> (Vec<String>, bool) {
    let s = sql.strip_prefix('\u{FEFF}').unwrap_or(sql);
    let (b, len) = (s.as_bytes(), s.len());
    let (mut i, mut words, mut saw_semi, mut multi) = (0, Vec::new(), false, false);
    while i < len {
        let c = b[i];
        if c.is_ascii_whitespace() { i += 1; }
        else if c == b'-' && i + 1 < len && b[i + 1] == b'-' { while i < len && b[i] != b'\n' { i += 1; } }
        else if c == b'/' && i + 1 < len && b[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if b[i] == b'/' && i + 1 < len && b[i + 1] == b'*' { depth += 1; i += 2; }
                else if b[i] == b'*' && i + 1 < len && b[i + 1] == b'/' { depth -= 1; i += 2; }
                else { i += 1; }
            }
        } else if (c == b'e' || c == b'E') && i + 1 < len && b[i + 1] == b'\'' {
            if saw_semi { multi = true; }
            i += 2;
            while i < len {
                if b[i] == b'\\' && i + 1 < len { i += 2; }
                else if b[i] == b'\'' { if i + 1 < len && b[i + 1] == b'\'' { i += 2; } else { i += 1; break; } }
                else { i += 1; }
            }
        } else if matches!(c, b'\'' | b'"') {
            if saw_semi { multi = true; }
            i += 1;
            while i < len {
                if b[i] == c { if i + 1 < len && b[i + 1] == c { i += 2; } else { i += 1; break; } } else { i += 1; }
            }
        } else if c == b'$' {
            if saw_semi { multi = true; }
            let mut j = i + 1;
            while j < len && (b[j].is_ascii_alphanumeric() || b[j] == b'_') { j += 1; }
            if j < len && b[j] == b'$' {
                let tag = &s[i..=j];
                i = s[j + 1..].find(tag).map_or(len, |rel| j + 1 + rel + tag.len());
            } else { i += 1; }
        } else if c == b';' { saw_semi = true; i += 1; }
        else {
            if saw_semi { multi = true; }
            if c.is_ascii_alphabetic() || c == b'_' {
                let start = i;
                i += 1;
                while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                words.push(s[start..i].to_ascii_uppercase());
            } else { i += 1; }
        }
    }
    (words, multi)
}

pub fn is_read_sql(sql: &str) -> bool {
    let (words, multi) = scan_pg_words(sql);
    if multi || words.is_empty() { return false; }
    let has_mod = |ws: &[String]| ws.iter().any(|w| matches!(w.as_str(), "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "GRANT" | "REVOKE" | "CALL" | "COPY" | "DO" | "LOCK" | "SET" | "VACUUM" | "INTO"));
    match words[0].as_str() {
        "SHOW" | "VALUES" => true,
        "SELECT" => !words.iter().any(|w| w == "INTO") && !words.windows(2).any(|w| w[0] == "FOR" && matches!(w[1].as_str(), "UPDATE" | "SHARE" | "NO" | "KEY")),
        "WITH" => !has_mod(&words[1..]),
        "EXPLAIN" => !words[1..].iter().any(|w| w == "ANALYZE" || w == "ANALYSE") && !has_mod(&words[1..]),
        _ => false,
    }
}

pub fn transaction_control(sql: &str) -> Option<&'static str> {
    let (words, multi) = scan_pg_words(sql);
    if multi { return None; }
    match words.as_slice() {
        [w] | [w, _] if matches!(w.as_str(), "COMMIT" | "END") && words.get(1).is_none_or(|x| x == "WORK" || x == "TRANSACTION") => Some("commit"),
        [w] | [w, _] if w == "ROLLBACK" && words.get(1).is_none_or(|x| x == "WORK" || x == "TRANSACTION") => Some("rollback"),
        _ => None,
    }
}

fn delete_action(code: i8) -> &'static str {
    match code as u8 as char { 'c' => "CASCADE", 'n' => "SET NULL", 'd' => "SET DEFAULT", 'r' => "RESTRICT", _ => "NO ACTION" }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

pub fn decode_pg_bytea(s: &str) -> Vec<u8> {
    if let Some(hb) = s.strip_prefix("\\x").map(str::as_bytes).filter(|h| h.len() % 2 == 0) {
        let mut out = Vec::with_capacity(hb.len() / 2);
        if hb.chunks_exact(2).all(|p| match (hex_nibble(p[0]), hex_nibble(p[1])) {
            (Some(hi), Some(lo)) => { out.push((hi << 4) | lo); true }
            _ => false,
        }) {
            return out;
        }
    }
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            if b[i + 1] == b'\\' { out.push(b'\\'); i += 2; continue; }
            if i + 3 < b.len() && (b'0'..=b'3').contains(&b[i + 1]) && (b'0'..=b'7').contains(&b[i + 2]) && (b'0'..=b'7').contains(&b[i + 3]) {
                out.push(((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0'));
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

pub fn decode_pg_text(raw: Option<&str>, type_name: &str) -> Value {
    let Some(s) = raw else { return Value::Null };
    match type_name {
        "bool" => Value::Bool(s == "t" || s.eq_ignore_ascii_case("true")),
        "int2" | "int4" | "int8" | "oid" => s.parse::<i64>().map(Value::Int).unwrap_or_else(|_| Value::Text(s.into())),
        "float4" | "float8" => s.parse::<f64>().ok().filter(|f| f.is_finite()).map(Value::Float).unwrap_or_else(|| Value::Text(s.into())),
        "bytea" => Value::Bytes(decode_pg_bytea(s)),
        _ => Value::Text(s.into()),
    }
}

pub fn strip_check_condition(def: &str) -> String {
    let body = def.trim().strip_prefix("CHECK").map_or(def.trim(), str::trim);
    let b = body.as_bytes();
    if b.len() >= 2 && b[0] == b'(' && b[b.len() - 1] == b')' {
        let mut depth = 0i32;
        if b.iter().enumerate().all(|(idx, &ch)| {
            if ch == b'(' { depth += 1; } else if ch == b')' { depth -= 1; }
            depth > 0 || idx + 1 == b.len()
        }) && depth == 0 {
            return body[1..body.len() - 1].to_owned();
        }
    }
    body.to_owned()
}

pub fn decode_pg_trigger_type(tgtype: i16) -> (String, String) {
    let timing = if (tgtype & 64) != 0 { "INSTEAD OF" } else if (tgtype & 2) != 0 { "BEFORE" } else { "AFTER" }.into();
    let event = [(4, "INSERT"), (16, "UPDATE"), (8, "DELETE"), (32, "TRUNCATE")].into_iter()
        .filter(|(bit, _)| (tgtype & bit) != 0).map(|(_, n)| n).collect::<Vec<_>>().join(" OR ");
    (timing, event)
}

pub fn parse_pg_index_col(def: &str) -> IndexColumn {
    let mut s = def.trim();
    for suffix in [" NULLS FIRST", " NULLS LAST"] {
        if s.to_ascii_uppercase().ends_with(suffix) { s = s[..s.len() - suffix.len()].trim_end(); break; }
    }
    let upper = s.to_ascii_uppercase();
    let descending = upper.ends_with(" DESC");
    if descending { s = s[..s.len() - 5].trim_end(); } else if upper.ends_with(" ASC") { s = s[..s.len() - 4].trim_end(); }
    let (name, expression) = if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        (s[1..s.len() - 1].replace("\"\"", "\""), false)
    } else {
        (s.to_owned(), s.contains('(') || s.contains(' '))
    };
    IndexColumn { name, descending, expression }
}

fn read_columns_meta(client: &mut Client, schema: &str, table: &str) -> Result<(u32, String, Vec<ColumnInfo>), DatabaseError> {
    let meta = client.query_opt(
        "SELECT c.oid, c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p', 'f', 'v', 'm')",
        &[&schema, &table],
    ).map_err(query_error)?.ok_or_else(|| DatabaseError::Query { message: format!("table or view {schema}.{table} not found"), sql_state: None })?;
    let (oid, relkind): (u32, String) = (meta.get(0), meta.get(1));
    let rows = client.query(
        "SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, \
         CASE WHEN a.attidentity = '' THEN pg_get_expr(d.adbin, d.adrelid) END, col_description(a.attrelid, a.attnum), \
         EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conrelid = a.attrelid AND con.contype = 'p' AND a.attnum = ANY(con.conkey)) \
         FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
         WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
        &[&oid],
    ).map_err(query_error)?;
    let cols = rows.into_iter().map(|r| ColumnInfo { name: r.get(0), data_type: r.get(1), nullable: r.get(2), default_value: r.get(3), comment: r.get(4), primary_key: r.get(5) }).collect();
    Ok((oid, relkind, cols))
}

fn list_by_relkind(client: &mut Client, schema: &str, relkinds: &str, kind: ObjectKind) -> Result<Vec<TableInfo>, DatabaseError> {
    let sql = format!("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relkind IN ({relkinds}) ORDER BY c.relname");
    Ok(client.query(&sql, &[&schema]).map_err(query_error)?.into_iter().map(|r| TableInfo { schema: schema.into(), name: r.get(0), kind }).collect())
}

fn empty_result(query_id: QueryId, rows_affected: Option<u64>, started: Instant, in_transaction: bool) -> QueryResult {
    QueryResult { query_id, columns: Vec::new(), rows: Vec::new(), rows_affected, truncated: false, elapsed_ms: started.elapsed().as_millis() as u64, in_transaction }
}

#[async_trait]
impl DatabaseDriver for PostgresDriver {
    fn kind(&self) -> DatabaseKind { DatabaseKind::Postgres }
    async fn check(&self) -> Result<String, DatabaseError> { Ok("内置 Rust 实现（postgres），无需安装 libpq".into()) }

    async fn connect(&self, config: ConnectionConfig, secret: Option<Secret>) -> Result<ConnectionSummary, DatabaseError> {
        let session = Arc::new(open_pg(config, secret)?);
        let server_version = session.server_version();
        let id = ConnectionId(format!("postgres-{}", self.next.fetch_add(1, Ordering::SeqCst)));
        lock(&self.sessions).insert(id.clone(), session);
        Ok(ConnectionSummary { id, kind: DatabaseKind::Postgres, server_version })
    }

    async fn test_connection(&self, config: ConnectionConfig, secret: Option<Secret>) -> Result<ConnectionSummary, DatabaseError> {
        let session = open_pg(config, secret)?;
        Ok(ConnectionSummary { id: ConnectionId("test".into()), kind: DatabaseKind::Postgres, server_version: session.server_version() })
    }

    async fn disconnect(&self, id: &ConnectionId) -> Result<(), DatabaseError> {
        let session = lock(&self.sessions).remove(id).ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })?;
        if let Ok(mut client) = session.client.lock() { let _ = session.end_tx(&mut client, false); }
        Ok(())
    }

    async fn list_schemas(&self, id: &ConnectionId) -> Result<Vec<SchemaInfo>, DatabaseError> {
        self.with_client(id, |c| Ok(c.query("SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema' ORDER BY nspname", &[]).map_err(query_error)?.into_iter().map(|r| SchemaInfo { name: r.get(0) }).collect()))
    }

    async fn list_tables(&self, id: &ConnectionId, s: &str) -> Result<Vec<TableInfo>, DatabaseError> { self.with_client(id, |c| list_by_relkind(c, s, "'r', 'p', 'f'", ObjectKind::Table)) }
    async fn list_views(&self, id: &ConnectionId, s: &str) -> Result<Vec<TableInfo>, DatabaseError> { self.with_client(id, |c| list_by_relkind(c, s, "'v', 'm'", ObjectKind::View)) }

    async fn describe_table(&self, id: &ConnectionId, schema: &str, table: &str) -> Result<TableDescription, DatabaseError> {
        self.with_client(id, |c| {
            let (_, rk, columns) = read_columns_meta(c, schema, table)?;
            let kind = if rk == "v" || rk == "m" { ObjectKind::View } else { ObjectKind::Table };
            Ok(TableDescription { table: TableInfo { schema: schema.into(), name: table.into(), kind }, columns })
        })
    }

    async fn describe_details(&self, id: &ConnectionId, schema: &str, table: &str) -> Result<TableDetails, DatabaseError> {
        self.with_client(id, |client| {
            let m = client.query_opt(
                "SELECT c.oid, c.relkind::text, obj_description(c.oid, 'pg_class'), c.reltuples::bigint, pg_total_relation_size(c.oid)::bigint, \
                 ts.spcname, c.relpersistence::text, to_char(st.last_analyze, 'YYYY-MM-DD HH24:MI:SS'), CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid, true) END \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_tablespace ts ON ts.oid = c.reltablespace LEFT JOIN pg_stat_user_tables st ON st.relid = c.oid \
                 WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p', 'f', 'v', 'm')",
                &[&schema, &table],
            ).map_err(query_error)?.ok_or_else(|| DatabaseError::Query { message: format!("{schema}.{table} 不存在"), sql_state: None })?;
            let (oid, relkind): (u32, String) = (m.get(0), m.get(1));
            let mut details = TableDetails {
                comment: m.get(2), view_query: m.get(8),
                stats: TableStats { num_rows: m.get::<_, Option<i64>>(3).filter(|n| *n >= 0), size_bytes: m.get(4), tablespace: m.get(5), partitioned: relkind == "p", temporary: m.get::<_, String>(6) == "t", created: None, last_ddl: None, last_analyzed: m.get(7) },
                ..TableDetails::default()
            };
            if relkind == "v" { return Ok(details); }

            for r in client.query(
                "SELECT ic.relname, i.indisunique, am.amname, i.indisvalid, con.conname, \
                 ARRAY(SELECT pg_get_indexdef(i.indexrelid, k, true) FROM generate_series(1, i.indnatts) AS k ORDER BY k) \
                 FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_am am ON am.oid = ic.relam LEFT JOIN pg_constraint con ON con.conindid = i.indexrelid \
                 WHERE i.indrelid = $1 ORDER BY ic.relname", &[&oid],
            ).map_err(query_error)? {
                let key_defs: Vec<String> = r.get(5);
                details.indexes.push(IndexInfo {
                    name: r.get(0), unique: r.get(1), index_type: r.get::<_, String>(2).to_ascii_uppercase(),
                    status: if r.get::<_, bool>(3) { "VALID" } else { "INVALID" }.into(), constraint: r.get(4),
                    columns: key_defs.iter().map(|d| parse_pg_index_col(d)).collect(),
                });
            }
            for r in client.query(
                "SELECT con.conname, con.contype::text, con.convalidated, pg_get_constraintdef(con.oid, true), \
                 ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                 rn.nspname, rc.relname, \
                 ARRAY(SELECT a.attname FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                 con.confdeltype \
                 FROM pg_constraint con LEFT JOIN pg_class rc ON rc.oid = con.confrelid LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace \
                 WHERE con.conrelid = $1 AND con.contype IN ('p', 'u', 'c', 'f') ORDER BY CASE con.contype WHEN 'p' THEN 1 WHEN 'u' THEN 2 WHEN 'f' THEN 3 ELSE 4 END, con.conname", &[&oid],
            ).map_err(query_error)? {
                let kind = match r.get::<_, String>(1).as_str() { "p" => ConstraintKind::PrimaryKey, "u" => ConstraintKind::Unique, "f" => ConstraintKind::ForeignKey, _ => ConstraintKind::Check };
                let condition = (kind == ConstraintKind::Check).then(|| strip_check_condition(&r.get::<_, String>(3)));
                let references = (kind == ConstraintKind::ForeignKey).then(|| Some(ForeignKeyTarget {
                    schema: r.get::<_, Option<String>>(5)?, table: r.get::<_, Option<String>>(6)?, columns: r.get(7), on_delete: delete_action(r.get(8)).into(),
                })).flatten();
                details.constraints.push(ConstraintInfo { name: r.get(0), kind, columns: r.get(4), enabled: true, validated: r.get(2), generated_name: false, condition, references });
            }
            for r in client.query(
                "SELECT con.conname, fn.nspname, fc.relname, \
                 ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                 ARRAY(SELECT a.attname FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord) JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum ORDER BY u.ord), \
                 con.confdeltype FROM pg_constraint con JOIN pg_class fc ON fc.oid = con.conrelid JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
                 WHERE con.confrelid = $1 AND con.contype = 'f' ORDER BY fn.nspname, fc.relname, con.conname", &[&oid],
            ).map_err(query_error)? {
                details.referenced_by.push(ReferencingKey { name: r.get(0), schema: r.get(1), table: r.get(2), columns: r.get(3), referenced_columns: r.get(4), on_delete: delete_action(r.get(5)).into(), enabled: true });
            }
            for r in client.query("SELECT t.tgname, t.tgenabled::text, t.tgtype, pg_get_triggerdef(t.oid, true) FROM pg_trigger t WHERE t.tgrelid = $1 AND NOT t.tgisinternal ORDER BY t.tgname", &[&oid]).map_err(query_error)? {
                let (timing, event) = decode_pg_trigger_type(r.get(2));
                details.triggers.push(TriggerInfo { name: r.get(0), timing, event, enabled: r.get::<_, String>(1) != "D", source: r.get(3) });
            }
            Ok(details)
        })
    }

    async fn object_ddl(&self, id: &ConnectionId, schema: &str, name: &str) -> Result<String, DatabaseError> {
        let e = self.export_ddl(id, schema, "AUTO", name).await?;
        Ok(if e.foreign_keys.is_empty() { e.ddl } else { format!("{}\n\n{}", e.ddl, e.foreign_keys) })
    }

    async fn list_objects(&self, id: &ConnectionId, schema: &str) -> Result<Vec<SchemaObject>, DatabaseError> {
        self.with_client(id, |c| {
            let rows = c.query(
                "SELECT CASE c.relkind WHEN 'r' THEN 'TABLE' WHEN 'p' THEN 'TABLE' WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'VIEW' WHEN 'S' THEN 'SEQUENCE' END AS kind, c.relname, \
                 COALESCE(ARRAY_AGG(DISTINCT rc.relname ORDER BY rc.relname) FILTER (WHERE rn.oid IS NOT NULL), ARRAY[]::text[]) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 LEFT JOIN pg_constraint con ON con.conrelid = c.oid AND con.contype = 'f' \
                 LEFT JOIN pg_class rc ON rc.oid = con.confrelid \
                 LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace AND rn.nspname = $1 \
                 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'S') GROUP BY c.oid, c.relkind, c.relname ORDER BY kind, c.relname",
                &[&schema],
            ).map_err(query_error)?;
            Ok(rows.into_iter().map(|r| SchemaObject { kind: r.get(0), name: r.get(1), references: r.get(2) }).collect())
        })
    }

    async fn export_ddl(&self, id: &ConnectionId, schema: &str, kind: &str, name: &str) -> Result<ExportedDdl, DatabaseError> {
        self.with_client(id, |client| {
            let qname = format!("{}.{}", quote_ident(schema), quote_ident(name));
            if kind.eq_ignore_ascii_case("SEQUENCE") { return Ok(ExportedDdl { ddl: format!("CREATE SEQUENCE {qname};"), foreign_keys: String::new() }); }
            let (oid, relkind, cols) = read_columns_meta(client, schema, name)?;
            if relkind == "v" || relkind == "m" {
                let def: String = client.query_one("SELECT pg_get_viewdef($1::oid, true)", &[&oid]).map_err(query_error)?.get(0);
                let head = if relkind == "m" { "CREATE MATERIALIZED VIEW" } else { "CREATE OR REPLACE VIEW" };
                return Ok(ExportedDdl { ddl: format!("{head} {qname} AS\n{};", def.trim().trim_end_matches(';')), foreign_keys: String::new() });
            }
            let mut col_lines: Vec<String> = cols.iter().map(|c| {
                let mut l = format!("  {} {}", quote_ident(&c.name), c.data_type);
                if let Some(d) = &c.default_value { l.push_str(&format!(" DEFAULT {d}")); }
                if !c.nullable { l.push_str(" NOT NULL"); }
                l
            }).collect();
            let mut fks = Vec::new();
            for r in client.query(
                "SELECT con.contype::text, con.conname, pg_get_constraintdef(con.oid, true) FROM pg_constraint con \
                 WHERE con.conrelid = $1 AND con.contype IN ('p', 'u', 'c', 'f') ORDER BY CASE con.contype WHEN 'p' THEN 1 WHEN 'u' THEN 2 WHEN 'c' THEN 3 ELSE 4 END, con.conname",
                &[&oid],
            ).map_err(query_error)? {
                let (ct, cn, def): (String, String, String) = (r.get(0), r.get(1), r.get(2));
                if ct == "f" { fks.push(format!("ALTER TABLE {qname} ADD CONSTRAINT {} {def};", quote_ident(&cn))); }
                else { col_lines.push(format!("  CONSTRAINT {} {def}", quote_ident(&cn))); }
            }
            let mut parts = vec![format!("CREATE TABLE {qname} (\n{}\n);", col_lines.join(",\n"))];
            for r in client.query("SELECT pg_get_indexdef(i.indexrelid) FROM pg_index i LEFT JOIN pg_constraint con ON con.conindid = i.indexrelid WHERE i.indrelid = $1 AND con.oid IS NULL", &[&oid]).map_err(query_error)? {
                parts.push(format!("{};", r.get::<_, String>(0).trim().trim_end_matches(';')));
            }
            Ok(ExportedDdl { ddl: parts.join("\n\n"), foreign_keys: fks.join("\n") })
        })
    }

    async fn execute_query(&self, id: &ConnectionId, request: QueryRequest) -> Result<QueryResult, DatabaseError> {
        let sql = strip_terminator(&request.sql);
        let (is_read, tx_cmd) = (is_read_sql(sql), transaction_control(sql));
        if !is_read && !request.allow_mutation && tx_cmd.is_none() { return Err(DatabaseError::MutationNotConfirmed); }
        let session = self.session(id)?;
        let key = (id.clone(), request.query_id.clone());
        lock(&self.running).insert(key.clone(), session.clone());
        struct RunGuard<'a>(&'a PostgresDriver, (ConnectionId, QueryId), Arc<Session>);
        impl Drop for RunGuard<'_> {
            fn drop(&mut self) {
                lock(&self.0.running).remove(&self.1);
                let mut st = lock(&self.2.active);
                if st.0.as_ref() == Some(&self.1.1) { st.0 = None; }
                st.1.remove(&self.1.1);
            }
        }
        let _guard = RunGuard(self, key, session.clone());
        let started = Instant::now();
        let mut client = lock(&session.client);
        {
            let mut st = lock(&session.active);
            if st.1.remove(&request.query_id) { return Err(DatabaseError::Cancelled { query: request.query_id }); }
            st.0 = Some(request.query_id.clone());
        }
        if let Some(cmd) = tx_cmd {
            session.end_tx(&mut client, cmd == "commit")?;
            return Ok(empty_result(request.query_id, None, started, session.in_tx.load(Ordering::SeqCst)));
        }
        if !is_read { session.begin_if_needed(&mut client)?; }
        let mut columns: Vec<QueryColumn> = if is_read && !session.in_tx.load(Ordering::SeqCst) {
            client.prepare(sql).ok().map(|s| s.columns().iter().map(|c| QueryColumn { name: c.name().into(), data_type: c.type_().name().into() }).collect()).unwrap_or_default()
        } else { Vec::new() };
        let (mut out_rows, mut rows_affected, mut truncated) = (Vec::with_capacity((request.max_rows as usize).min(1024)), None, false);
        for msg in client.simple_query(sql).map_err(|e| map_cancel_or_query(e, &request.query_id))? {
            match msg {
                SimpleQueryMessage::RowDescription(desc) if columns.len() != desc.len() => {
                    columns = desc.iter().map(|c| QueryColumn { name: c.name().into(), data_type: "text".into() }).collect();
                    out_rows.clear();
                    truncated = false;
                }
                SimpleQueryMessage::Row(row) => {
                    if columns.len() != row.columns().len() {
                        columns = row.columns().iter().map(|c| QueryColumn { name: c.name().into(), data_type: "text".into() }).collect();
                    }
                    if out_rows.len() as u32 >= request.max_rows { truncated = true; continue; }
                    out_rows.push(QueryRow(columns.iter().enumerate().map(|(i, c)| decode_pg_text(row.try_get(i).ok().flatten(), &c.data_type)).collect()));
                }
                SimpleQueryMessage::CommandComplete(n) if columns.is_empty() => rows_affected = Some(n),
                _ => {}
            }
        }
        Ok(QueryResult { query_id: request.query_id, columns, rows: out_rows, rows_affected, truncated, elapsed_ms: started.elapsed().as_millis() as u64, in_transaction: session.in_tx.load(Ordering::SeqCst) })
    }

    async fn cancel_query(&self, id: &ConnectionId, query: &QueryId) -> Result<(), DatabaseError> {
        let session = lock(&self.running).get(&(id.clone(), query.clone())).cloned().ok_or_else(|| DatabaseError::UnknownQuery { query: query.clone() })?;
        let is_active = {
            let mut st = lock(&session.active);
            if st.0.as_ref() == Some(query) { true } else { st.1.insert(query.clone()); false }
        };
        if is_active {
            match session.ssl_mode {
                SslMode::Disable => session.cancel_token.cancel_query(NoTls).map_err(query_error)?,
                SslMode::Prefer | SslMode::Require => session.cancel_token.cancel_query(build_tls_connector()?).map_err(query_error)?,
            }
        }
        Ok(())
    }

    async fn set_auto_commit(&self, id: &ConnectionId, on: bool) -> Result<(), DatabaseError> {
        let session = self.session(id)?;
        let mut client = lock(&session.client);
        if on { session.end_tx(&mut client, true)?; }
        session.auto_commit.store(on, Ordering::SeqCst);
        Ok(())
    }

    async fn commit(&self, id: &ConnectionId) -> Result<(), DatabaseError> { let s = self.session(id)?; let mut c = lock(&s.client); s.end_tx(&mut c, true) }
    async fn rollback(&self, id: &ConnectionId) -> Result<(), DatabaseError> { let s = self.session(id)?; let mut c = lock(&s.client); s.end_tx(&mut c, false) }
}
