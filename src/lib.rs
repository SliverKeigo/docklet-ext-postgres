//! PostgreSQL driver for Docklet, backed by pure-Rust `postgres`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use docklet_driver_api::{
    statement::{classify, StatementKind},
    ColumnInfo, ConnectionConfig, ConnectionId, ConnectionSummary, ConstraintInfo, ConstraintKind,
    DatabaseDriver, DatabaseError, DatabaseKind, ExportedDdl, ForeignKeyTarget, IndexColumn,
    IndexInfo, ObjectKind, QueryColumn, QueryId, QueryRequest, QueryResult, QueryRow,
    ReferencingKey, SchemaInfo, SchemaObject, Secret, SslMode, TableDescription, TableDetails, TableInfo,
    TableStats, TriggerInfo, Value,
};
use native_tls::TlsConnector;
use postgres::{CancelToken, Client, Config, NoTls, SimpleQueryMessage};
use postgres_native_tls::MakeTlsConnector;

struct Session {
    client: Mutex<Client>,
    cancel_token: CancelToken,
    auto_commit: AtomicBool,
    in_tx: AtomicBool,
}

impl Session {
    fn open(
        host: &str,
        port: u16,
        database: &str,
        user: &str,
        password: Option<&str>,
        ssl_mode: SslMode,
    ) -> Result<Self, DatabaseError> {
        if host.trim().is_empty() {
            return Err(DatabaseError::InvalidConfig {
                message: "host is required".into(),
            });
        }
        if port == 0 {
            return Err(DatabaseError::InvalidConfig {
                message: "port is required".into(),
            });
        }
        if user.trim().is_empty() {
            return Err(DatabaseError::InvalidConfig {
                message: "user is required".into(),
            });
        }
        let mut cfg = Config::new();
        cfg.host(host.trim())
            .port(port)
            .user(user.trim())
            .dbname(if database.trim().is_empty() {
                "postgres"
            } else {
                database.trim()
            })
            .application_name("Docklet")
            .connect_timeout(Duration::from_secs(15));
        if let Some(pw) = password {
            cfg.password(pw);
        }
        let client = match ssl_mode {
            SslMode::Disable => {
                cfg.ssl_mode(postgres::config::SslMode::Disable);
                cfg.connect(NoTls).map_err(connect_error)?
            }
            SslMode::Prefer | SslMode::Require => {
                cfg.ssl_mode(if ssl_mode == SslMode::Require {
                    postgres::config::SslMode::Require
                } else {
                    postgres::config::SslMode::Prefer
                });
                let connector = TlsConnector::builder()
                    .danger_accept_invalid_certs(true)
                    .build()
                    .map_err(|e| DatabaseError::ConnectionFailed {
                        message: format!("TLS 初始化失败：{e}"),
                    })?;
                cfg.connect(MakeTlsConnector::new(connector))
                    .map_err(connect_error)?
            }
        };
        let cancel_token = client.cancel_token();
        Ok(Self {
            client: Mutex::new(client),
            cancel_token,
            auto_commit: AtomicBool::new(true),
            in_tx: AtomicBool::new(false),
        })
    }

    fn server_version(&self) -> Option<String> {
        let mut client = self.client.lock().ok()?;
        let row = client.query_one("SHOW server_version", &[]).ok()?;
        let ver: String = row.get(0);
        Some(format!("PostgreSQL {ver}"))
    }

    fn begin_if_needed(&self, client: &mut Client) -> Result<(), DatabaseError> {
        if !self.auto_commit.load(Ordering::SeqCst) && !self.in_tx.load(Ordering::SeqCst) {
            client.batch_execute("BEGIN").map_err(query_error)?;
            self.in_tx.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn end_tx(&self, client: &mut Client, commit: bool) -> Result<(), DatabaseError> {
        if !self.in_tx.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        let sql = if commit { "COMMIT" } else { "ROLLBACK" };
        client.batch_execute(sql).map_err(query_error)
    }
}

pub struct PostgresDriver {
    sessions: Mutex<HashMap<ConnectionId, Arc<Session>>>,
    running: Mutex<HashMap<QueryId, ConnectionId>>,
    next: AtomicU64,
}

impl Default for PostgresDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl PostgresDriver {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            running: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }

    fn session(&self, id: &ConnectionId) -> Result<Arc<Session>, DatabaseError> {
        self.sessions
            .lock()
            .expect("pg sessions lock")
            .get(id)
            .cloned()
            .ok_or_else(|| DatabaseError::UnknownConnection {
                connection: id.clone(),
            })
    }
}

fn connect_error(err: postgres::Error) -> DatabaseError {
    if let Some(db) = err.as_db_error() {
        let code = db.code().code();
        if code == "28P01" || code == "28000" {
            return DatabaseError::AuthenticationFailed;
        }
    }
    let msg = err.to_string();
    if msg.to_ascii_lowercase().contains("password authentication failed")
        || msg.to_ascii_lowercase().contains("no password")
    {
        return DatabaseError::AuthenticationFailed;
    }
    DatabaseError::ConnectionFailed { message: msg }
}

fn query_error(err: postgres::Error) -> DatabaseError {
    let sql_state = err.as_db_error().map(|db| db.code().code().to_owned());
    let message = err
        .as_db_error()
        .map(|db| {
            let mut m = db.message().to_owned();
            if let Some(detail) = db.detail() {
                m.push_str("\nDETAIL: ");
                m.push_str(detail);
            }
            m
        })
        .unwrap_or_else(|| err.to_string());
    DatabaseError::Query { message, sql_state }
}

fn map_cancel_or_query(err: postgres::Error, query_id: &QueryId) -> DatabaseError {
    if let Some(db) = err.as_db_error() {
        if db.code().code() == "57014" {
            return DatabaseError::Cancelled {
                query: query_id.clone(),
            };
        }
    }
    query_error(err)
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn strip_terminator(sql: &str) -> &str {
    sql.trim().trim_end_matches(';').trim()
}

fn transaction_control(sql: &str) -> Option<&'static str> {
    let first = sql
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    match first.as_str() {
        "COMMIT" | "END" => Some("commit"),
        "ROLLBACK" if !sql.to_ascii_uppercase().contains(" TO ") => Some("rollback"),
        _ => None,
    }
}

fn delete_action(code: i8) -> &'static str {
    match code as u8 as char {
        'c' => "CASCADE",
        'n' => "SET NULL",
        'd' => "SET DEFAULT",
        'r' => "RESTRICT",
        _ => "NO ACTION",
    }
}

fn decode_pg_text(raw: Option<&str>, type_name: &str) -> Value {
    let Some(s) = raw else {
        return Value::Null;
    };
    match type_name {
        "bool" => Value::Bool(s == "t" || s.eq_ignore_ascii_case("true")),
        "int2" | "int4" | "int8" | "oid" => s
            .parse::<i64>()
            .map(Value::Int)
            .unwrap_or_else(|_| Value::Text(s.to_owned())),
        "float4" | "float8" => s
            .parse::<f64>()
            .map(Value::Float)
            .unwrap_or_else(|_| Value::Text(s.to_owned())),
        "bytea" => {
            if let Some(hex) = s.strip_prefix("\\x") {
                let bytes: Option<Vec<u8>> = (0..hex.len())
                    .step_by(2)
                    .map(|i| hex.get(i..i + 2).and_then(|p| u8::from_str_radix(p, 16).ok()))
                    .collect();
                if let Some(b) = bytes {
                    return Value::Bytes(b);
                }
            }
            Value::Bytes(s.as_bytes().to_vec())
        }
        _ => Value::Text(s.to_owned()),
    }
}

fn read_columns(
    client: &mut Client,
    schema: &str,
    table: &str,
) -> Result<(Vec<ColumnInfo>, ObjectKind), DatabaseError> {
    let meta = client
        .query_opt(
            "SELECT c.oid, c.relkind::text
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = $2
               AND c.relkind IN ('r', 'p', 'f', 'v', 'm')",
            &[&schema, &table],
        )
        .map_err(query_error)?;
    let Some(meta_row) = meta else {
        return Err(DatabaseError::Query {
            message: format!("table or view {schema}.{table} not found"),
            sql_state: None,
        });
    };
    let oid: u32 = meta_row.get(0);
    let relkind: String = meta_row.get(1);
    let kind = if relkind == "v" || relkind == "m" {
        ObjectKind::View
    } else {
        ObjectKind::Table
    };

    let rows = client
        .query(
            "SELECT a.attname,
                    format_type(a.atttypid, a.atttypmod) AS data_type,
                    NOT a.attnotnull AS nullable,
                    pg_get_expr(d.adbin, d.adrelid) AS default_value,
                    col_description(a.attrelid, a.attnum) AS comment,
                    EXISTS (
                        SELECT 1 FROM pg_constraint con
                        WHERE con.conrelid = a.attrelid
                          AND con.contype = 'p'
                          AND a.attnum = ANY(con.conkey)
                    ) AS is_pk
             FROM pg_attribute a
             LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
             WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped
             ORDER BY a.attnum",
            &[&oid],
        )
        .map_err(query_error)?;
    let columns = rows
        .into_iter()
        .map(|r| ColumnInfo {
            name: r.get(0),
            data_type: r.get(1),
            nullable: r.get(2),
            default_value: r.get(3),
            comment: r.get(4),
            primary_key: r.get(5),
        })
        .collect();
    Ok((columns, kind))
}

#[async_trait]
impl DatabaseDriver for PostgresDriver {
    fn kind(&self) -> DatabaseKind {
        DatabaseKind::Postgres
    }

    async fn check(&self) -> Result<String, DatabaseError> {
        Ok("纯 Rust 实现（postgres），无需安装 libpq".into())
    }

    async fn connect(
        &self,
        config: ConnectionConfig,
        secret: Option<Secret>,
    ) -> Result<ConnectionSummary, DatabaseError> {
        let (host, port, database, user, ssl_mode) = match config {
            ConnectionConfig::Postgres {
                host,
                port,
                database,
                user,
                ssl_mode,
            } => (host, port, database, user, ssl_mode.unwrap_or_default()),
            other => {
                return Err(DatabaseError::InvalidConfig {
                    message: format!("expected a Postgres config, got {:?}", other.kind()),
                });
            }
        };
        let session = Arc::new(Session::open(
            &host,
            port,
            &database,
            &user,
            secret.as_ref().map(|s| s.expose()),
            ssl_mode,
        )?);
        let server_version = session.server_version();
        let id = ConnectionId(format!(
            "postgres-{}",
            self.next.fetch_add(1, Ordering::SeqCst)
        ));
        self.sessions
            .lock()
            .expect("pg sessions lock")
            .insert(id.clone(), session);
        Ok(ConnectionSummary {
            id,
            kind: DatabaseKind::Postgres,
            server_version,
        })
    }

    async fn test_connection(
        &self,
        config: ConnectionConfig,
        secret: Option<Secret>,
    ) -> Result<ConnectionSummary, DatabaseError> {
        let (host, port, database, user, ssl_mode) = match config {
            ConnectionConfig::Postgres {
                host,
                port,
                database,
                user,
                ssl_mode,
            } => (host, port, database, user, ssl_mode.unwrap_or_default()),
            other => {
                return Err(DatabaseError::InvalidConfig {
                    message: format!("expected a Postgres config, got {:?}", other.kind()),
                });
            }
        };
        let session = Session::open(
            &host,
            port,
            &database,
            &user,
            secret.as_ref().map(|s| s.expose()),
            ssl_mode,
        )?;
        Ok(ConnectionSummary {
            id: ConnectionId("test".into()),
            kind: DatabaseKind::Postgres,
            server_version: session.server_version(),
        })
    }

    async fn disconnect(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self
            .sessions
            .lock()
            .expect("pg sessions lock")
            .remove(connection)
            .ok_or_else(|| DatabaseError::UnknownConnection {
                connection: connection.clone(),
            })?;
        if let Ok(mut client) = session.client.lock() {
            let _ = session.end_tx(&mut client, false);
        }
        Ok(())
    }

    async fn list_schemas(
        &self,
        connection: &ConnectionId,
    ) -> Result<Vec<SchemaInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let rows = client
            .query(
                "SELECT nspname FROM pg_namespace
                 WHERE nspname NOT LIKE 'pg_%' AND nspname <> 'information_schema'
                 ORDER BY nspname",
                &[],
            )
            .map_err(query_error)?;
        Ok(rows
            .into_iter()
            .map(|r| SchemaInfo { name: r.get(0) })
            .collect())
    }

    async fn list_tables(
        &self,
        connection: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let rows = client
            .query(
                "SELECT c.relname
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'f')
                 ORDER BY c.relname",
                &[&schema],
            )
            .map_err(query_error)?;
        Ok(rows
            .into_iter()
            .map(|r| TableInfo {
                schema: schema.to_owned(),
                name: r.get(0),
                kind: ObjectKind::Table,
            })
            .collect())
    }

    async fn list_views(
        &self,
        connection: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let rows = client
            .query(
                "SELECT c.relname
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1 AND c.relkind IN ('v', 'm')
                 ORDER BY c.relname",
                &[&schema],
            )
            .map_err(query_error)?;
        Ok(rows
            .into_iter()
            .map(|r| TableInfo {
                schema: schema.to_owned(),
                name: r.get(0),
                kind: ObjectKind::View,
            })
            .collect())
    }

    async fn describe_table(
        &self,
        connection: &ConnectionId,
        schema: &str,
        table: &str,
    ) -> Result<TableDescription, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let (columns, kind) = read_columns(&mut client, schema, table)?;
        Ok(TableDescription {
            table: TableInfo {
                schema: schema.to_owned(),
                name: table.to_owned(),
                kind,
            },
            columns,
        })
    }

    async fn describe_details(
        &self,
        connection: &ConnectionId,
        schema: &str,
        table: &str,
    ) -> Result<TableDetails, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let meta = client
            .query_opt(
                "SELECT c.oid, c.relkind::text, obj_description(c.oid, 'pg_class'),
                        c.reltuples::bigint, pg_total_relation_size(c.oid)::bigint,
                        ts.spcname, c.relpersistence::text,
                        to_char(st.last_analyze, 'YYYY-MM-DD HH24:MI:SS')
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 LEFT JOIN pg_tablespace ts ON ts.oid = c.reltablespace
                 LEFT JOIN pg_stat_user_tables st ON st.relid = c.oid
                 WHERE n.nspname = $1 AND c.relname = $2
                   AND c.relkind IN ('r', 'p', 'f', 'v', 'm')",
                &[&schema, &table],
            )
            .map_err(query_error)?;
        let Some(meta_row) = meta else {
            return Err(DatabaseError::Query {
                message: format!("{schema}.{table} 不存在"),
                sql_state: None,
            });
        };
        let oid: u32 = meta_row.get(0);
        let relkind: String = meta_row.get(1);
        let mut details = TableDetails {
            comment: meta_row.get(2),
            stats: TableStats {
                num_rows: meta_row.get::<_, Option<i64>>(3).filter(|n| *n >= 0),
                size_bytes: meta_row.get(4),
                tablespace: meta_row.get(5),
                partitioned: relkind == "p",
                temporary: meta_row.get::<_, String>(6) == "t",
                created: None,
                last_ddl: None,
                last_analyzed: meta_row.get(7),
            },
            ..TableDetails::default()
        };

        if relkind == "v" || relkind == "m" {
            if let Ok(r) = client.query_one("SELECT pg_get_viewdef($1::oid, true)", &[&oid]) {
                details.view_query = r.get(0);
            }
        }

        // Indexes
        let idx_rows = client
            .query(
                "SELECT ic.relname, i.indisunique, am.amname, i.indisvalid,
                        con.conname,
                        ARRAY(
                            SELECT pg_get_indexdef(i.indexrelid, k, true)
                            FROM generate_subscripts(i.indkey, 1) AS k
                            WHERE k <= i.indnkeyatts
                            ORDER BY k
                        ) AS key_defs
                 FROM pg_index i
                 JOIN pg_class ic ON ic.oid = i.indexrelid
                 JOIN pg_am am ON am.oid = ic.relam
                 LEFT JOIN pg_constraint con ON con.conindid = i.indexrelid
                 WHERE i.indrelid = $1
                 ORDER BY ic.relname",
                &[&oid],
            )
            .map_err(query_error)?;
        for r in idx_rows {
            let key_defs: Vec<String> = r.get(5);
            let cols = key_defs
                .into_iter()
                .map(|def| {
                    let trimmed = def.trim();
                    let descending = trimmed.to_ascii_uppercase().ends_with(" DESC");
                    let name = trimmed
                        .trim_end_matches(" DESC")
                        .trim_end_matches(" desc")
                        .trim_matches('"')
                        .to_owned();
                    let expression = name.contains('(') || name.contains(' ');
                    IndexColumn {
                        name,
                        descending,
                        expression,
                    }
                })
                .collect();
            let valid: bool = r.get(3);
            details.indexes.push(IndexInfo {
                name: r.get(0),
                unique: r.get(1),
                index_type: r.get::<_, String>(2).to_ascii_uppercase(),
                status: if valid { "VALID" } else { "INVALID" }.into(),
                constraint: r.get(4),
                columns: cols,
            });
        }

        // Constraints
        let con_rows = client
            .query(
                "SELECT con.conname, con.contype::text, con.convalidated,
                        pg_get_constraintdef(con.oid, true),
                        ARRAY(
                            SELECT a.attname
                            FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                            ORDER BY u.ord
                        ) AS cols,
                        rn.nspname AS r_schema,
                        rc.relname AS r_table,
                        ARRAY(
                            SELECT a.attname
                            FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum
                            ORDER BY u.ord
                        ) AS r_cols,
                        con.confdeltype
                 FROM pg_constraint con
                 LEFT JOIN pg_class rc ON rc.oid = con.confrelid
                 LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace
                 WHERE con.conrelid = $1 AND con.contype IN ('p', 'u', 'c', 'f')
                 ORDER BY CASE con.contype WHEN 'p' THEN 1 WHEN 'u' THEN 2 WHEN 'f' THEN 3 ELSE 4 END, con.conname",
                &[&oid],
            )
            .map_err(query_error)?;
        for r in con_rows {
            let ct: String = r.get(1);
            let kind = match ct.as_str() {
                "p" => ConstraintKind::PrimaryKey,
                "u" => ConstraintKind::Unique,
                "f" => ConstraintKind::ForeignKey,
                _ => ConstraintKind::Check,
            };
            let def: String = r.get(3);
            let condition = if kind == ConstraintKind::Check {
                Some(
                    def.trim_start_matches("CHECK ")
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .to_owned(),
                )
            } else {
                None
            };
            let references = if kind == ConstraintKind::ForeignKey {
                let r_schema: Option<String> = r.get(5);
                let r_table: Option<String> = r.get(6);
                let r_cols: Vec<String> = r.get(7);
                let del: i8 = r.get(8);
                match (r_schema, r_table) {
                    (Some(s), Some(t)) => Some(ForeignKeyTarget {
                        schema: s,
                        table: t,
                        columns: r_cols,
                        on_delete: delete_action(del).to_owned(),
                    }),
                    _ => None,
                }
            } else {
                None
            };
            details.constraints.push(ConstraintInfo {
                name: r.get(0),
                kind,
                columns: r.get(4),
                enabled: true,
                validated: r.get(2),
                generated_name: false,
                condition,
                references,
            });
        }

        // Referenced by
        let ref_rows = client
            .query(
                "SELECT con.conname, fn.nspname, fc.relname,
                        ARRAY(
                            SELECT a.attname
                            FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                            ORDER BY u.ord
                        ) AS cols,
                        ARRAY(
                            SELECT a.attname
                            FROM unnest(con.confkey) WITH ORDINALITY AS u(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = u.attnum
                            ORDER BY u.ord
                        ) AS r_cols,
                        con.confdeltype
                 FROM pg_constraint con
                 JOIN pg_class fc ON fc.oid = con.conrelid
                 JOIN pg_namespace fn ON fn.oid = fc.relnamespace
                 WHERE con.confrelid = $1 AND con.contype = 'f'
                 ORDER BY fn.nspname, fc.relname, con.conname",
                &[&oid],
            )
            .map_err(query_error)?;
        for r in ref_rows {
            let del: i8 = r.get(5);
            details.referenced_by.push(ReferencingKey {
                name: r.get(0),
                schema: r.get(1),
                table: r.get(2),
                columns: r.get(3),
                referenced_columns: r.get(4),
                on_delete: delete_action(del).to_owned(),
                enabled: true,
            });
        }

        // Triggers
        let trg_rows = client
            .query(
                "SELECT t.tgname, t.tgenabled::text, pg_get_triggerdef(t.oid, true)
                 FROM pg_trigger t
                 WHERE t.tgrelid = $1 AND NOT t.tgisinternal
                 ORDER BY t.tgname",
                &[&oid],
            )
            .map_err(query_error)?;
        for r in trg_rows {
            let enabled: String = r.get(1);
            let source: String = r.get(2);
            let upper = source.to_ascii_uppercase();
            let timing = if upper.contains("INSTEAD OF") {
                "INSTEAD OF"
            } else if upper.contains("AFTER") {
                "AFTER"
            } else {
                "BEFORE"
            }
            .to_owned();
            let event = ["INSERT", "UPDATE", "DELETE", "TRUNCATE"]
                .into_iter()
                .filter(|kw| upper.contains(kw))
                .collect::<Vec<_>>()
                .join(" OR ");
            details.triggers.push(TriggerInfo {
                name: r.get(0),
                timing,
                event,
                enabled: enabled != "D",
                source,
            });
        }

        Ok(details)
    }

    async fn object_ddl(
        &self,
        connection: &ConnectionId,
        schema: &str,
        name: &str,
    ) -> Result<String, DatabaseError> {
        let exported = self.export_ddl(connection, schema, "TABLE", name).await?;
        let mut parts = vec![exported.ddl];
        if !exported.foreign_keys.is_empty() {
            parts.push(exported.foreign_keys);
        }
        Ok(parts.join("\n\n"))
    }

    async fn list_objects(
        &self,
        connection: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<SchemaObject>, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let rows = client
            .query(
                "SELECT CASE c.relkind
                            WHEN 'r' THEN 'TABLE'
                            WHEN 'p' THEN 'TABLE'
                            WHEN 'v' THEN 'VIEW'
                            WHEN 'm' THEN 'VIEW'
                            WHEN 'S' THEN 'SEQUENCE'
                        END AS kind,
                        c.relname,
                        COALESCE(ARRAY(
                            SELECT DISTINCT rc.relname
                            FROM pg_constraint con
                            JOIN pg_class rc ON rc.oid = con.confrelid
                            JOIN pg_namespace rn ON rn.oid = rc.relnamespace
                            WHERE con.conrelid = c.oid AND con.contype = 'f' AND rn.nspname = $1
                            ORDER BY rc.relname
                        ), ARRAY[]::text[]) AS refs
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
                 ORDER BY kind, c.relname",
                &[&schema],
            )
            .map_err(query_error)?;
        Ok(rows
            .into_iter()
            .map(|r| SchemaObject {
                kind: r.get(0),
                name: r.get(1),
                references: r.get(2),
            })
            .collect())
    }

    async fn export_ddl(
        &self,
        connection: &ConnectionId,
        schema: &str,
        kind: &str,
        name: &str,
    ) -> Result<ExportedDdl, DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        let qname = format!("{}.{}", quote_ident(schema), quote_ident(name));
        if kind.eq_ignore_ascii_case("VIEW") {
            let row = client
                .query_one(
                    "SELECT pg_get_viewdef(c.oid, true)
                     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = $1 AND c.relname = $2",
                    &[&schema, &name],
                )
                .map_err(query_error)?;
            let def: String = row.get(0);
            return Ok(ExportedDdl {
                ddl: format!("CREATE OR REPLACE VIEW {qname} AS\n{};", def.trim().trim_end_matches(';')),
                foreign_keys: String::new(),
            });
        }
        if kind.eq_ignore_ascii_case("SEQUENCE") {
            return Ok(ExportedDdl {
                ddl: format!("CREATE SEQUENCE {qname};"),
                foreign_keys: String::new(),
            });
        }
        let (cols, obj_kind) = read_columns(&mut client, schema, name)?;
        if obj_kind == ObjectKind::View {
            let row = client
                .query_one(
                    "SELECT pg_get_viewdef(c.oid, true)
                     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = $1 AND c.relname = $2",
                    &[&schema, &name],
                )
                .map_err(query_error)?;
            let def: String = row.get(0);
            return Ok(ExportedDdl {
                ddl: format!("CREATE OR REPLACE VIEW {qname} AS\n{};", def.trim().trim_end_matches(';')),
                foreign_keys: String::new(),
            });
        }
        let mut col_lines: Vec<String> = cols
            .iter()
            .map(|c| {
                let mut line = format!("  {} {}", quote_ident(&c.name), c.data_type);
                if let Some(d) = &c.default_value {
                    line.push_str(&format!(" DEFAULT {d}"));
                }
                if !c.nullable {
                    line.push_str(" NOT NULL");
                }
                line
            })
            .collect();
        let pk_cols: Vec<String> = cols
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| quote_ident(&c.name))
            .collect();
        if !pk_cols.is_empty() {
            col_lines.push(format!("  PRIMARY KEY ({})", pk_cols.join(", ")));
        }
        let mut parts = vec![format!("CREATE TABLE {qname} (\n{}\n);", col_lines.join(",\n"))];

        // Non-constraint indexes
        let idx_rows = client
            .query(
                "SELECT pg_get_indexdef(i.indexrelid)
                 FROM pg_index i
                 JOIN pg_class c ON c.oid = i.indrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 LEFT JOIN pg_constraint con ON con.conindid = i.indexrelid
                 WHERE n.nspname = $1 AND c.relname = $2 AND con.oid IS NULL",
                &[&schema, &name],
            )
            .map_err(query_error)?;
        for r in idx_rows {
            let def: String = r.get(0);
            parts.push(format!("{};", def.trim().trim_end_matches(';')));
        }

        // Foreign keys apart
        let fk_rows = client
            .query(
                "SELECT con.conname, pg_get_constraintdef(con.oid, true)
                 FROM pg_constraint con
                 JOIN pg_class c ON c.oid = con.conrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1 AND c.relname = $2 AND con.contype = 'f'
                 ORDER BY con.conname",
                &[&schema, &name],
            )
            .map_err(query_error)?;
        let fks: Vec<String> = fk_rows
            .into_iter()
            .map(|r| {
                let cname: String = r.get(0);
                let def: String = r.get(1);
                format!("ALTER TABLE {qname} ADD CONSTRAINT {} {def};", quote_ident(&cname))
            })
            .collect();

        Ok(ExportedDdl {
            ddl: parts.join("\n\n"),
            foreign_keys: fks.join("\n"),
        })
    }

    async fn execute_query(
        &self,
        connection: &ConnectionId,
        request: QueryRequest,
    ) -> Result<QueryResult, DatabaseError> {
        let sql = strip_terminator(&request.sql);
        let is_read = classify(sql) == StatementKind::Read;
        if !is_read && !request.allow_mutation && transaction_control(sql).is_none() {
            return Err(DatabaseError::MutationNotConfirmed);
        }
        let session = self.session(connection)?;
        self.running
            .lock()
            .expect("pg running lock")
            .insert(request.query_id.clone(), connection.clone());

        struct Guard<'a>(&'a PostgresDriver, QueryId);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0
                    .running
                    .lock()
                    .expect("pg running lock")
                    .remove(&self.1);
            }
        }
        let _guard = Guard(self, request.query_id.clone());

        let started = Instant::now();
        let mut client = session.client.lock().expect("pg client lock");

        if let Some(tx_cmd) = transaction_control(sql) {
            session.end_tx(&mut client, tx_cmd == "commit")?;
            return Ok(QueryResult {
                query_id: request.query_id,
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: None,
                truncated: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                in_transaction: session.in_tx.load(Ordering::SeqCst),
            });
        }

        if !is_read {
            session.begin_if_needed(&mut client)?;
        }

        // Best-effort prepare to know column data types; falls back to text if unprepared (e.g. SHOW/EXPLAIN).
        let col_types: Vec<QueryColumn> = client
            .prepare(sql)
            .ok()
            .map(|stmt| {
                stmt.columns()
                    .iter()
                    .map(|c| QueryColumn {
                        name: c.name().to_owned(),
                        data_type: c.type_().name().to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let messages = client
            .simple_query(sql)
            .map_err(|e| map_cancel_or_query(e, &request.query_id))?;

        let mut columns = col_types;
        let mut out_rows = Vec::new();
        let mut rows_affected = None;
        let mut truncated = false;

        for msg in messages {
            match msg {
                SimpleQueryMessage::Row(row) => {
                    if columns.is_empty() {
                        columns = row
                            .columns()
                            .iter()
                            .map(|c| QueryColumn {
                                name: c.name().to_owned(),
                                data_type: "text".into(),
                            })
                            .collect();
                    }
                    if out_rows.len() as u32 >= request.max_rows {
                        truncated = true;
                        continue;
                    }
                    let mut vals = Vec::with_capacity(columns.len());
                    for (i, col) in columns.iter().enumerate() {
                        let raw = row.get(i);
                        vals.push(decode_pg_text(raw, &col.data_type));
                    }
                    out_rows.push(QueryRow(vals));
                }
                SimpleQueryMessage::CommandComplete(n) => {
                    if columns.is_empty() {
                        rows_affected = Some(n);
                    }
                }
                _ => {}
            }
        }

        Ok(QueryResult {
            query_id: request.query_id,
            columns,
            rows: out_rows,
            rows_affected,
            truncated,
            elapsed_ms: started.elapsed().as_millis() as u64,
            in_transaction: session.in_tx.load(Ordering::SeqCst),
        })
    }

    async fn cancel_query(
        &self,
        connection: &ConnectionId,
        query: &QueryId,
    ) -> Result<(), DatabaseError> {
        let matches = self
            .running
            .lock()
            .expect("pg running lock")
            .get(query)
            .is_some_and(|c| c == connection);
        if !matches {
            return Err(DatabaseError::UnknownQuery {
                query: query.clone(),
            });
        }
        let session = self.session(connection)?;
        session.cancel_token.cancel_query(NoTls).map_err(query_error)
    }

    async fn set_auto_commit(
        &self,
        connection: &ConnectionId,
        on: bool,
    ) -> Result<(), DatabaseError> {
        let session = self.session(connection)?;
        if on {
            let mut client = session.client.lock().expect("pg client lock");
            session.end_tx(&mut client, true)?;
        }
        session.auto_commit.store(on, Ordering::SeqCst);
        Ok(())
    }

    async fn commit(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        session.end_tx(&mut client, true)
    }

    async fn rollback(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self.session(connection)?;
        let mut client = session.client.lock().expect("pg client lock");
        session.end_tx(&mut client, false)
    }
}
