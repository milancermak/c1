use rpi_foundation::{SqliteMigration, SqliteMigrationTx, apply_sqlite_migrations};
use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::errors::StorageError;
use crate::storage::sqlite::schema::SqliteSchema;

pub const CURRENT_SQLITE_SCHEMA_VERSION: u32 = 2;

/// Renders the exact v1 -> v2 schema migrations from `@earendil-works/pi-durable/storage/sqlite/migrations`.
pub fn create_sqlite_migrations(schema: &SqliteSchema) -> Vec<SqliteMigration> {
    let tables = &schema.tables;
    let indexes = &schema.indexes;

    let initial_schema = vec![
        format!(
            "CREATE TABLE {} (
			singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
			next_id TEXT NOT NULL,
			next_seq INTEGER NOT NULL
		) STRICT",
            tables.durable_metadata
        ),
        format!(
            "INSERT INTO {} (singleton, next_id, next_seq) VALUES (1, '2', 1)",
            tables.durable_metadata
        ),
        format!(
            "CREATE TABLE {} (
			id INTEGER PRIMARY KEY,
			record_type TEXT NOT NULL CHECK (record_type IN ('conversation', 'entry', 'task', 'submission', 'document'))
		) STRICT",
            tables.record_ids
        ),
        format!(
            "CREATE TABLE {} (
			id INTEGER PRIMARY KEY,
			owner_conversation_id INTEGER,
			owner_task_id INTEGER,
			record TEXT NOT NULL CHECK (json_valid(record))
		) STRICT",
            tables.conversations
        ),
        format!(
            "CREATE INDEX {} ON {} (owner_conversation_id, id)",
            indexes.conversations_by_owner_conversation, tables.conversations
        ),
        format!(
            "CREATE INDEX {} ON {} (owner_task_id, id)",
            indexes.conversations_by_owner_task, tables.conversations
        ),
        format!(
            "CREATE TABLE {} (
			id INTEGER PRIMARY KEY,
			conversation_id INTEGER NOT NULL,
			head INTEGER,
			commit_seq INTEGER NOT NULL,
			record TEXT NOT NULL CHECK (json_valid(record))
		) STRICT",
            tables.entries
        ),
        format!(
            "CREATE INDEX {} ON {} (conversation_id, id DESC)",
            indexes.entries_by_conversation, tables.entries
        ),
        format!(
            "CREATE INDEX {} ON {} (conversation_id, id DESC) WHERE head IS NOT NULL",
            indexes.entry_heads_by_conversation, tables.entries
        ),
        format!(
            "CREATE TABLE {} (
			id INTEGER PRIMARY KEY,
			conversation_id INTEGER NOT NULL,
			kind TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'waiting', 'completing', 'terminal')),
			abort_requested INTEGER NOT NULL CHECK (abort_requested IN (0, 1)),
			background INTEGER NOT NULL CHECK (background IN (0, 1)),
			record TEXT NOT NULL CHECK (json_valid(record))
		) STRICT",
            tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (status, id)",
            indexes.tasks_by_status, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (conversation_id, id)",
            indexes.tasks_by_conversation, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (kind, id)",
            indexes.tasks_by_kind, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (abort_requested, id)",
            indexes.tasks_by_abort_requested, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (background, id)",
            indexes.tasks_by_background, tables.tasks
        ),
        format!(
            "CREATE TABLE {} (
			id INTEGER PRIMARY KEY,
			conversation_id INTEGER NOT NULL,
			request_id TEXT,
			status TEXT NOT NULL CHECK (status IN ('queued', 'placed', 'done', 'unanswered')),
			record TEXT NOT NULL CHECK (json_valid(record))
		) STRICT",
            tables.submissions
        ),
        format!(
            "CREATE INDEX {} ON {} (conversation_id, request_id)",
            indexes.submissions_by_request, tables.submissions
        ),
        format!(
            "CREATE INDEX {} ON {} (conversation_id, id)",
            indexes.submissions_by_conversation, tables.submissions
        ),
        format!(
            "CREATE INDEX {} ON {} (status, id)",
            indexes.submissions_by_status, tables.submissions
        ),
        format!(
            "CREATE TABLE {} (
			id INTEGER PRIMARY KEY,
			kind TEXT NOT NULL,
			family INTEGER NOT NULL CHECK (family IN (0, 1)),
			key_value TEXT NOT NULL,
			scope_kind TEXT NOT NULL CHECK (scope_kind IN ('session', 'conversation', 'task')),
			owner_id INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			retired_at INTEGER,
			record TEXT NOT NULL CHECK (json_valid(record))
		) STRICT",
            tables.documents
        ),
        format!(
            "CREATE INDEX {}
			ON {} (kind, scope_kind, owner_id, family, key_value, created_at DESC, retired_at)",
            indexes.documents_by_address, tables.documents
        ),
        format!(
            "CREATE INDEX {} ON {} (scope_kind, owner_id, id)",
            indexes.documents_by_scope, tables.documents
        ),
        format!(
            "CREATE INDEX {} ON {} (scope_kind, owner_id, kind, id)",
            indexes.documents_by_scope_kind, tables.documents
        ),
        format!(
            "CREATE TABLE {} (
			document_id INTEGER NOT NULL,
			seq INTEGER NOT NULL,
			kind TEXT NOT NULL CHECK (kind IN ('base', 'delta')),
			version INTEGER NOT NULL,
			content TEXT NOT NULL CHECK (json_valid(content)),
			PRIMARY KEY (document_id, seq)
		) STRICT",
            tables.document_revisions
        ),
        format!(
            "CREATE INDEX {} ON {} (document_id, kind, seq DESC)",
            indexes.document_revisions_by_kind, tables.document_revisions
        ),
    ];

    let rebuilt_tasks = format!("{}_v2", tables.tasks);
    let sleeping_status = vec![
        format!(
            "CREATE TABLE {rebuilt_tasks} (
			id INTEGER PRIMARY KEY,
			conversation_id INTEGER NOT NULL,
			kind TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'waiting', 'sleeping', 'completing', 'terminal')),
			abort_requested INTEGER NOT NULL CHECK (abort_requested IN (0, 1)),
			background INTEGER NOT NULL CHECK (background IN (0, 1)),
			record TEXT NOT NULL CHECK (json_valid(record))
		) STRICT"
        ),
        format!(
            "INSERT INTO {rebuilt_tasks} (id, conversation_id, kind, status, abort_requested, background, record)
			SELECT id, conversation_id, kind, status, abort_requested, background, record FROM {}",
            tables.tasks
        ),
        format!("DROP TABLE {}", tables.tasks),
        format!("ALTER TABLE {rebuilt_tasks} RENAME TO {}", tables.tasks),
        format!(
            "CREATE INDEX {} ON {} (status, id)",
            indexes.tasks_by_status, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (conversation_id, id)",
            indexes.tasks_by_conversation, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (kind, id)",
            indexes.tasks_by_kind, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (abort_requested, id)",
            indexes.tasks_by_abort_requested, tables.tasks
        ),
        format!(
            "CREATE INDEX {} ON {} (background, id)",
            indexes.tasks_by_background, tables.tasks
        ),
    ];

    vec![
        SqliteMigration {
            version: 1,
            statements: initial_schema,
        },
        SqliteMigration {
            version: 2,
            statements: sleeping_status,
        },
    ]
}

struct RusqliteMigrationAdapter<'a, 'conn> {
    tx: &'a rusqlite::Transaction<'conn>,
}

impl SqliteMigrationTx for RusqliteMigrationAdapter<'_, '_> {
    fn exec_batch(&mut self, sql: &str) -> Result<(), String> {
        self.tx.execute_batch(sql).map_err(|e| e.to_string())
    }

    fn query_schema_version(&mut self, table: &str) -> Result<Option<i64>, String> {
        let sql = format!("SELECT version FROM {table} WHERE singleton = 1");
        self.tx
            .query_row(&sql, [], |row| row.get::<_, i64>(0))
            .optional()
            .map_err(|e| e.to_string())
    }

    fn update_schema_version(&mut self, table: &str, version: u32) -> Result<(), String> {
        let sql = format!("UPDATE {table} SET version = ?1 WHERE singleton = 1");
        self.tx
            .execute(&sql, [i64::from(version)])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Applies all pending migrations atomically inside `BEGIN IMMEDIATE ... COMMIT`.
pub fn apply_sqlite_migrations_for_schema(
    conn: &mut rusqlite::Connection,
    schema: &SqliteSchema,
) -> Result<(), StorageError> {
    let migrations = create_sqlite_migrations(schema);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let mut adapter = RusqliteMigrationAdapter { tx: &tx };
    apply_sqlite_migrations(&mut adapter, &migrations, &schema.tables.durable_schema)
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    tx.commit()
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    Ok(())
}

/// Validates schema version on a read-only SQLite connection without executing write DDL.
pub fn verify_readonly_sqlite_schema(
    conn: &rusqlite::Connection,
    schema: &SqliteSchema,
) -> Result<(), StorageError> {
    let sql = format!(
        "SELECT version FROM {} WHERE singleton = 1",
        schema.tables.durable_schema
    );
    let version: Option<i64> = conn
        .query_row(&sql, [], |row| row.get(0))
        .optional()
        .map_err(|e| StorageError::Backend(e.to_string()))?;
    let Some(v) = version else {
        return Err(StorageError::Backend(
            "SQLite schema metadata is missing".to_owned(),
        ));
    };
    if v > i64::from(CURRENT_SQLITE_SCHEMA_VERSION) {
        return Err(StorageError::Backend(format!(
            "SQLite schema version {v} is newer than supported version {CURRENT_SQLITE_SCHEMA_VERSION}"
        )));
    }
    Ok(())
}
