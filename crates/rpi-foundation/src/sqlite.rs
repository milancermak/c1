use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteMigration {
    pub version: u32,
    pub statements: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqliteMigrationError {
    InvalidPrefix(String),
    ReservedPrefix(String),
    NonContiguousVersions,
    MissingMetadata,
    UnsupportedFutureVersion { found: i64, supported: u32 },
    Backend(String),
}

impl fmt::Display for SqliteMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrefix(p) => write!(f, "Invalid SQLite schema prefix {p:?}"),
            Self::ReservedPrefix(p) => write!(f, "SQLite schema prefix {p:?} is reserved"),
            Self::NonContiguousVersions => {
                write!(
                    f,
                    "SQLite migrations must have contiguous versions starting at 1"
                )
            }
            Self::MissingMetadata => write!(f, "SQLite schema metadata is missing"),
            Self::UnsupportedFutureVersion { found, supported } => write!(
                f,
                "SQLite schema version {found} is newer than supported version {supported}"
            ),
            Self::Backend(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SqliteMigrationError {}

/// Validates an identifier or prefix before interpolating it into SQLite DDL (`@earendil-works/chord/sqlite`).
pub fn validate_sqlite_schema_prefix(prefix: &str) -> Result<(), SqliteMigrationError> {
    let mut chars = prefix.chars();
    let Some(first) = chars.next() else {
        return Err(SqliteMigrationError::InvalidPrefix(prefix.to_owned()));
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(SqliteMigrationError::InvalidPrefix(prefix.to_owned()));
    }
    if prefix.to_ascii_lowercase().starts_with("sqlite_") {
        return Err(SqliteMigrationError::ReservedPrefix(prefix.to_owned()));
    }
    Ok(())
}

/// Minimal synchronous/transactional SQLite migration target implemented by `rusqlite::Transaction` in `rpi-durable`.
pub trait SqliteMigrationTx {
    fn exec_batch(&mut self, sql: &str) -> Result<(), String>;
    fn query_schema_version(&mut self, table: &str) -> Result<Option<i64>, String>;
    fn update_schema_version(&mut self, table: &str, version: u32) -> Result<(), String>;
}

/// Applies all pending migrations inside an active SQLite transaction (`@earendil-works/chord/sqlite`).
pub fn apply_sqlite_migrations<T: SqliteMigrationTx>(
    tx: &mut T,
    migrations: &[SqliteMigration],
    table: &str,
) -> Result<(), SqliteMigrationError> {
    validate_sqlite_schema_prefix(table)?;
    for (idx, m) in migrations.iter().enumerate() {
        let expected = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if m.version != expected {
            return Err(SqliteMigrationError::NonContiguousVersions);
        }
    }

    tx.exec_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {table} (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            version INTEGER NOT NULL CHECK (version >= 0)
        ) STRICT;
        INSERT OR IGNORE INTO {table} (singleton, version) VALUES (1, 0);"
    ))
    .map_err(SqliteMigrationError::Backend)?;

    let Some(existing_version) = tx
        .query_schema_version(table)
        .map_err(SqliteMigrationError::Backend)?
    else {
        return Err(SqliteMigrationError::MissingMetadata);
    };

    let current_supported = migrations.last().map_or(0, |m| m.version);
    if existing_version > i64::from(current_supported) {
        return Err(SqliteMigrationError::UnsupportedFutureVersion {
            found: existing_version,
            supported: current_supported,
        });
    }

    for migration in migrations {
        if i64::from(migration.version) <= existing_version {
            continue;
        }
        for stmt in &migration.statements {
            tx.exec_batch(stmt).map_err(SqliteMigrationError::Backend)?;
        }
        tx.update_schema_version(table, migration.version)
            .map_err(SqliteMigrationError::Backend)?;
    }

    Ok(())
}
