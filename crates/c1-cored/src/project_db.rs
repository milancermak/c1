//! Shared per-project SQLite connection actor for C1-owned tables in `project.sqlite`.
//!
//! Architectural invariant: each active project slot opens **at most two** persistent SQLite
//! connections to `project.sqlite` — one owned by `rpi-durable` (`SqliteStorage`) and one owned
//! by `c1-cored` via [`ProjectDb`] (shared by `ProjectMemoryStore`, `ProjectRecordsStore`, and
//! `McpCatalogStore`). Enforced mechanically via `clippy.toml` `disallowed-methods`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use tokio::sync::{mpsc, oneshot};

const BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);

#[derive(Debug, Clone)]
enum ProjectDbTarget {
    InMemory,
    File { path: PathBuf, read_only: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectSchemaSlot {
    Memory,
    Records,
    McpCatalog,
}

/// Per-connection mutable state owned exclusively by the single `"c1-project-sqlite"` thread.
pub struct ProjectDbState {
    target: ProjectDbTarget,
    conn: Option<Connection>,
    memory_ready: bool,
    records_ready: bool,
    mcp_catalog_ready: bool,
}

impl ProjectDbState {
    fn new(target: ProjectDbTarget) -> Self {
        Self {
            target,
            conn: None,
            memory_ready: false,
            records_ready: false,
            mcp_catalog_ready: false,
        }
    }

    pub fn is_read_only(&self) -> bool {
        matches!(self.target, ProjectDbTarget::File { read_only: true, .. })
    }

    fn schema_flag(&self, slot: ProjectSchemaSlot) -> bool {
        match slot {
            ProjectSchemaSlot::Memory => self.memory_ready,
            ProjectSchemaSlot::Records => self.records_ready,
            ProjectSchemaSlot::McpCatalog => self.mcp_catalog_ready,
        }
    }

    fn set_schema_flag(&mut self, slot: ProjectSchemaSlot, ready: bool) {
        match slot {
            ProjectSchemaSlot::Memory => self.memory_ready = ready,
            ProjectSchemaSlot::Records => self.records_ready = ready,
            ProjectSchemaSlot::McpCatalog => self.mcp_catalog_ready = ready,
        }
    }

    fn ensure_conn(&mut self, create_if_missing: bool) -> Result<Option<&mut Connection>, String> {
        if self.conn.is_none() {
            self.conn = open_connection(&self.target, create_if_missing)?;
        }
        Ok(self.conn.as_mut())
    }

    /// Ensures the connection is open and writable, running `init` at most once for `slot`.
    pub fn ensure_writable(
        &mut self,
        slot: ProjectSchemaSlot,
        init: impl FnOnce(&Connection) -> Result<(), String>,
    ) -> Result<&mut Connection, String> {
        if self.is_read_only() {
            return Err("project database is read-only".to_owned());
        }
        let needs_init = !self.schema_flag(slot);
        let conn = self
            .ensure_conn(true)?
            .ok_or_else(|| "project sqlite connection unavailable".to_owned())?;
        if needs_init {
            init(conn)?;
            self.set_schema_flag(slot, true);
        }
        self.conn
            .as_mut()
            .ok_or_else(|| "project sqlite connection unavailable".to_owned())
    }

    /// Ensures the connection is open for reads. For read-only or lazy file handles where the DB
    /// file or `required_table` does not exist yet, returns `Ok(None)` without mutating disk.
    pub fn ensure_readable(
        &mut self,
        slot: ProjectSchemaSlot,
        required_table: &str,
        init: impl FnOnce(&Connection) -> Result<(), String>,
    ) -> Result<Option<&mut Connection>, String> {
        if !self.is_read_only() && !self.schema_flag(slot) {
            if matches!(self.target, ProjectDbTarget::InMemory) {
                return self.ensure_writable(slot, init).map(Some);
            }
            let Some(conn) = self.ensure_conn(false)? else {
                return Ok(None);
            };
            if !table_exists(conn, required_table)? {
                return Ok(None);
            }
            self.set_schema_flag(slot, true);
            return Ok(self.conn.as_mut());
        }

        let already_ready = self.schema_flag(slot);
        let Some(conn) = self.ensure_conn(false)? else {
            return Ok(None);
        };
        if !already_ready {
            if !table_exists(conn, required_table)? {
                return Ok(None);
            }
            self.set_schema_flag(slot, true);
        }
        Ok(self.conn.as_mut())
    }
}

pub fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1 LIMIT 1",
            [name],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("sqlite_master lookup failed: {e}"))?;
    Ok(found.is_some())
}

#[allow(clippy::disallowed_methods)]
fn open_connection(
    target: &ProjectDbTarget,
    create_if_missing: bool,
) -> Result<Option<Connection>, String> {
    match target {
        ProjectDbTarget::InMemory => {
            let conn = Connection::open_in_memory()
                .map_err(|e| format!("in-memory project sqlite open: {e}"))?;
            conn.busy_timeout(BUSY_TIMEOUT)
                .map_err(|e| format!("in-memory project sqlite busy_timeout: {e}"))?;
            Ok(Some(conn))
        }
        ProjectDbTarget::File { path, read_only } => {
            if (*read_only || !create_if_missing) && !path.exists() {
                return Ok(None);
            }
            let conn = if *read_only {
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|e| format!("read-only project sqlite open {}: {e}", path.display()))?
            } else {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!("create project sqlite parent dir {}: {e}", parent.display())
                    })?;
                }
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|e| format!("project sqlite open {}: {e}", path.display()))?
            };
            conn.busy_timeout(BUSY_TIMEOUT)
                .map_err(|e| format!("project sqlite busy_timeout: {e}"))?;
            if !*read_only {
                conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
                    .map_err(|e| format!("project sqlite WAL/FULL pragmas: {e}"))?;
            }
            Ok(Some(conn))
        }
    }
}

type SchemaInitFn = Box<dyn FnOnce(&Connection) -> Result<(), String> + Send + 'static>;

enum ProjectDbMsg {
    Run(Box<dyn FnOnce(&mut ProjectDbState) + Send + 'static>),
    Close(oneshot::Sender<Result<(), String>>),
}

/// Lock-free handle to a project's single C1-owned SQLite worker thread (`WAL` + `synchronous = FULL`).
#[derive(Clone)]
pub struct ProjectDb {
    tx: mpsc::UnboundedSender<ProjectDbMsg>,
}

impl std::fmt::Debug for ProjectDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectDb").finish_non_exhaustive()
    }
}

impl ProjectDb {
    /// Opens (eagerly) a writable `project.sqlite` file (or `:memory:`).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        if p == Path::new(":memory:") {
            return Self::open_in_memory();
        }
        Self::spawn(
            ProjectDbTarget::File {
                path: p.to_path_buf(),
                read_only: false,
            },
            true,
            None,
        )
    }

    /// Opens (eagerly) a writable `project.sqlite` file (or `:memory:`) and runs `init`
    /// synchronously for `slot` before returning.
    pub fn open_with_init(
        path: impl AsRef<Path>,
        slot: ProjectSchemaSlot,
        init: impl FnOnce(&Connection) -> Result<(), String> + Send + 'static,
    ) -> Result<Self, String> {
        let p = path.as_ref();
        let target = if p == Path::new(":memory:") {
            ProjectDbTarget::InMemory
        } else {
            ProjectDbTarget::File {
                path: p.to_path_buf(),
                read_only: false,
            }
        };
        Self::spawn(target, true, Some((slot, Box::new(init))))
    }

    /// Opens an isolated in-memory SQLite database.
    pub fn open_in_memory() -> Result<Self, String> {
        Self::spawn(ProjectDbTarget::InMemory, true, None)
    }

    /// Opens an isolated in-memory SQLite database and runs `init` synchronously for `slot`.
    pub fn open_in_memory_with_init(
        slot: ProjectSchemaSlot,
        init: impl FnOnce(&Connection) -> Result<(), String> + Send + 'static,
    ) -> Result<Self, String> {
        Self::spawn(ProjectDbTarget::InMemory, true, Some((slot, Box::new(init))))
    }

    /// Opens a lazy SQLite worker handle (defers opening `path` until the first operation).
    pub fn open_lazy(path: impl AsRef<Path>, read_only: bool) -> Result<Self, String> {
        Self::spawn(
            ProjectDbTarget::File {
                path: path.as_ref().to_path_buf(),
                read_only,
            },
            false,
            None,
        )
    }

    fn spawn(
        target: ProjectDbTarget,
        eager_open: bool,
        eager_schema: Option<(ProjectSchemaSlot, SchemaInitFn)>,
    ) -> Result<Self, String> {
        let (tx, mut rx) = mpsc::unbounded_channel::<ProjectDbMsg>();
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        std::thread::Builder::new()
            .name("c1-project-sqlite".to_owned())
            .spawn(move || {
                let mut state = ProjectDbState::new(target);
                if let Some((slot, init)) = eager_schema {
                    if let Err(err) = state.ensure_writable(slot, init) {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                } else if eager_open
                    && let Err(err) = state.ensure_conn(true)
                {
                    let _ = init_tx.send(Err(err));
                    return;
                }
                let _ = init_tx.send(Ok(()));

                while let Some(msg) = rx.blocking_recv() {
                    match msg {
                        ProjectDbMsg::Run(job) => job(&mut state),
                        ProjectDbMsg::Close(reply) => {
                            let res = match state.conn.take() {
                                Some(conn) => conn.close().map_err(|(_, e)| e.to_string()),
                                None => Ok(()),
                            };
                            let _ = reply.send(res);
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn ProjectDb worker thread: {e}"))?;

        init_rx
            .recv()
            .map_err(|_| "ProjectDb worker exited during startup".to_owned())??;
        Ok(Self { tx })
    }

    /// Executes `f` serially on the project's single SQLite worker thread.
    pub async fn run<R, F>(&self, f: F) -> Result<R, String>
    where
        R: Send + 'static,
        F: FnOnce(&mut ProjectDbState) -> Result<R, String> + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ProjectDbMsg::Run(Box::new(move |state| {
                let _ = reply_tx.send(f(state));
            })))
            .map_err(|_| "ProjectDb worker is closed".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "ProjectDb worker dropped reply".to_owned())?
    }

    /// Cleanly closes the underlying connection and stops the worker thread. Idempotent.
    pub async fn close(&self) -> Result<(), String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.tx.send(ProjectDbMsg::Close(reply_tx)).is_err() {
            return Ok(());
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn project_db_enforces_wal_and_synchronous_full_and_idempotent_close() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("project.sqlite");
        let db = ProjectDb::open(&db_path).expect("open ProjectDb");

        let (mode, sync_level) = db
            .run(|state| {
                let conn = state.ensure_writable(ProjectSchemaSlot::Records, |_| Ok(()))?;
                let mode: String = conn
                    .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
                    .map_err(|e| e.to_string())?;
                let sync_level: i64 = conn
                    .query_row("PRAGMA synchronous;", [], |r| r.get(0))
                    .map_err(|e| e.to_string())?;
                Ok((mode, sync_level))
            })
            .await
            .expect("query pragmas");

        assert_eq!(mode.to_ascii_lowercase(), "wal");
        // SQLite PRAGMA synchronous: 0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA
        assert_eq!(sync_level, 2, "ProjectDb must enforce PRAGMA synchronous = FULL");

        db.close().await.expect("first close");
        db.close().await.expect("second close must be idempotent");
    }

    #[tokio::test]
    async fn project_db_read_only_does_not_create_missing_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("missing.sqlite");
        let db = ProjectDb::open_lazy(&db_path, true).expect("open lazy ro");

        let found = db
            .run(|state| {
                let conn = state.ensure_readable(ProjectSchemaSlot::Records, "c1_records", |_| Ok(()))?;
                Ok(conn.is_some())
            })
            .await
            .expect("ro read");
        assert!(!found);
        assert!(!db_path.exists());

        let write_err = db
            .run(|state| {
                let _ = state.ensure_writable(ProjectSchemaSlot::Records, |_| Ok(()))?;
                Ok(())
            })
            .await
            .expect_err("ro write must fail");
        assert!(write_err.contains("read-only"));
    }
}
