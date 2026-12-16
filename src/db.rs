//! SQLite storage. Every query is parameterised.

use rusqlite::{Connection, OptionalExtension, Result, Row, params};
use std::{path::Path, time::Duration};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS admin (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret BLOB,
    totp_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    scans INTEGER NOT NULL DEFAULT 0
);";

pub struct Admin {
    pub username: String,
    pub password_hash: String,
    pub totp_secret: Option<Vec<u8>>,
}

pub struct Link {
    pub id: i64,
    pub code: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub scans: i64,
}

fn link(r: &Row) -> Result<Link> {
    Ok(Link {
        id: r.get(0)?,
        code: r.get(1)?,
        name: r.get(2)?,
        url: r.get(3)?,
        enabled: r.get(4)?,
        scans: r.get(5)?,
    })
}

pub struct Db(Connection);

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        // Holds the password hash and TOTP secret: owner access only.
        #[cfg(unix)]
        if path.is_file() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.busy_timeout(Duration::from_secs(5))?;
        // No temporary files: the container filesystem is read-only.
        conn.execute_batch("PRAGMA temp_store = MEMORY;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self(conn))
    }

    pub fn admin(&self) -> Result<Option<Admin>> {
        self.0
            .query_row(
                "SELECT username, password_hash, totp_secret FROM admin WHERE id = 1",
                [],
                |r| {
                    Ok(Admin {
                        username: r.get(0)?,
                        password_hash: r.get(1)?,
                        totp_secret: r.get(2)?,
                    })
                },
            )
            .optional()
    }

    /// Creates the admin only if there is none, in one statement.
    pub fn create_admin(&self, username: &str, password_hash: &str) -> Result<bool> {
        let n = self.0.execute(
            "INSERT OR IGNORE INTO admin (id, username, password_hash) VALUES (1, ?1, ?2)",
            [username, password_hash],
        )?;
        Ok(n == 1)
    }

    /// Creates or replaces the single admin. MFA is kept, sessions are closed.
    pub fn set_admin(&self, username: &str, password_hash: &str) -> Result<()> {
        self.0.execute(
            "INSERT INTO admin (id, username, password_hash) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE SET username = ?1, password_hash = ?2",
            params![username, password_hash],
        )?;
        self.0.execute("DELETE FROM sessions", [])?;
        Ok(())
    }

    pub fn set_totp(&self, secret: Option<&[u8]>, step: u64) -> Result<()> {
        self.0.execute(
            "UPDATE admin SET totp_secret = ?1, totp_step = ?2 WHERE id = 1",
            params![secret, step as i64],
        )?;
        self.0.execute("DELETE FROM sessions", [])?;
        Ok(())
    }

    /// Marks a TOTP time step as used. False if it was already used.
    pub fn use_totp_step(&self, step: u64) -> Result<bool> {
        let n = self.0.execute(
            "UPDATE admin SET totp_step = ?1 WHERE id = 1 AND totp_step < ?1",
            [step as i64],
        )?;
        Ok(n == 1)
    }

    pub fn add_session(&self, hash: &[u8], now: i64, expires_at: i64) -> Result<()> {
        self.0
            .execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
        self.0.execute(
            "INSERT INTO sessions (token_hash, expires_at) VALUES (?1, ?2)",
            params![hash, expires_at],
        )?;
        Ok(())
    }

    pub fn session_valid(&self, hash: &[u8], now: i64) -> Result<bool> {
        self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM sessions WHERE token_hash = ?1 AND expires_at > ?2)",
            params![hash, now],
            |r| r.get(0),
        )
    }

    pub fn delete_session(&self, hash: &[u8]) -> Result<()> {
        self.0
            .execute("DELETE FROM sessions WHERE token_hash = ?1", [hash])?;
        Ok(())
    }

    pub fn links(&self) -> Result<Vec<Link>> {
        let mut stmt = self
            .0
            .prepare("SELECT id, code, name, url, enabled, scans FROM links ORDER BY id DESC")?;
        stmt.query_map([], link)?.collect()
    }

    pub fn link(&self, id: i64) -> Result<Option<Link>> {
        self.0
            .query_row(
                "SELECT id, code, name, url, enabled, scans FROM links WHERE id = ?1",
                [id],
                link,
            )
            .optional()
    }

    pub fn add_link(&self, code: &str, name: &str, url: &str) -> Result<()> {
        self.0.execute(
            "INSERT INTO links (code, name, url) VALUES (?1, ?2, ?3)",
            [code, name, url],
        )?;
        Ok(())
    }

    pub fn update_link(&self, id: i64, name: &str, url: &str, enabled: bool) -> Result<bool> {
        let n = self.0.execute(
            "UPDATE links SET name = ?2, url = ?3, enabled = ?4 WHERE id = ?1",
            params![id, name, url, enabled],
        )?;
        Ok(n == 1)
    }

    pub fn delete_link(&self, id: i64) -> Result<bool> {
        Ok(self.0.execute("DELETE FROM links WHERE id = ?1", [id])? == 1)
    }

    /// Target of an enabled link, counting one scan if `count` is set.
    pub fn resolve(&self, code: &str, count: bool) -> Result<Option<String>> {
        let sql = if count {
            "UPDATE links SET scans = scans + 1 WHERE code = ?1 AND enabled = 1 RETURNING url"
        } else {
            "SELECT url FROM links WHERE code = ?1 AND enabled = 1"
        };
        self.0.query_row(sql, [code], |r| r.get(0)).optional()
    }
}
