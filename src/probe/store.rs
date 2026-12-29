//! SQLite in the data folder: raw samples, 1-minute summaries, events and a little state.

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::config::Retention;
use super::events::Event;

pub const FILE_NAME: &str = "probe.db";

pub struct Store {
    db: Connection,
    /// Invites that ran out since the last `take_expired`, for their events.
    expired: std::cell::RefCell<Vec<Invite>>,
}

/// One minute of one target's measurements.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Summary {
    /// Unix seconds at the start of the minute.
    pub minute: i64,
    pub kind: String,
    pub target: String,
    pub sent: u32,
    pub lost: u32,
    /// Round-trip times in milliseconds, over the answers. None when nothing answered.
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// The mean difference between consecutive round-trip times.
    pub jitter_ms: Option<f64>,
}

impl Summary {
    pub fn loss(&self) -> f64 {
        if self.sent == 0 { 0.0 } else { f64::from(self.lost) / f64::from(self.sent) }
    }

    /// Summarises one minute's samples, in the order they were taken.
    pub fn from_samples(minute: i64, kind: &str, target: &str, rtts: &[Option<f64>]) -> Summary {
        let ok: Vec<f64> = rtts.iter().flatten().copied().collect();
        let jitter = if ok.len() < 2 {
            None
        } else {
            Some(ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (ok.len() - 1) as f64)
        };
        Summary {
            minute,
            kind: kind.into(),
            target: target.into(),
            sent: rtts.len() as u32,
            lost: (rtts.len() - ok.len()) as u32,
            min_ms: ok.iter().copied().reduce(f64::min),
            avg_ms: if ok.is_empty() { None } else { Some(ok.iter().sum::<f64>() / ok.len() as f64) },
            max_ms: ok.iter().copied().reduce(f64::max),
            jitter_ms: jitter,
        }
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let db = Connection::open(path).with_context(|| format!("Couldn't open {}", path.display()))?;
        // The history holds addresses and host names: only the probe's user reads it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Store::init(db)
    }

    #[cfg(test)]
    pub fn memory() -> Store {
        Store::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn init(db: Connection) -> Result<Store> {
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS samples (
               at INTEGER NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, rtt_ms REAL);
             CREATE INDEX IF NOT EXISTS samples_at ON samples (at);
             CREATE TABLE IF NOT EXISTS summaries (
               minute INTEGER NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
               sent INTEGER NOT NULL, lost INTEGER NOT NULL,
               min_ms REAL, avg_ms REAL, max_ms REAL, jitter_ms REAL,
               PRIMARY KEY (kind, target, minute));
             CREATE INDEX IF NOT EXISTS summaries_minute ON summaries (minute);
             CREATE TABLE IF NOT EXISTS events (
               id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
               target TEXT NOT NULL, message TEXT NOT NULL, data TEXT);
             CREATE INDEX IF NOT EXISTS events_at ON events (at);
             CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS resource_minutes (
               minute INTEGER NOT NULL, host TEXT NOT NULL, cpu REAL NOT NULL, memory REAL NOT NULL,
               rx REAL NOT NULL, tx REAL NOT NULL, disk REAL, temperature REAL,
               PRIMARY KEY (host, minute));
             CREATE INDEX IF NOT EXISTS resource_minutes_minute ON resource_minutes (minute);
             CREATE TABLE IF NOT EXISTS pairing_codes (
               code_hash TEXT PRIMARY KEY, role TEXT NOT NULL, expires_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS devices (
               id INTEGER PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
               token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_seen_at INTEGER);
             CREATE TABLE IF NOT EXISTS invites (
               id INTEGER PRIMARY KEY, secret_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
               role TEXT NOT NULL, invited_by TEXT NOT NULL, created_at INTEGER NOT NULL,
               expires_at INTEGER NOT NULL, device_name TEXT, token_hash TEXT UNIQUE,
               accepted_at INTEGER, network TEXT, words TEXT);
             CREATE TABLE IF NOT EXISTS lan_devices (
               mac TEXT PRIMARY KEY, ip TEXT NOT NULL, name TEXT, vendor TEXT, private_mac INTEGER NOT NULL,
               first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);",
        )?;
        // Probe 0.14: a browser signed in is a device too, until it expires.
        let columns: Vec<String> = db
            .prepare("SELECT name FROM pragma_table_info('devices')")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for (column, kind) in
            [("kind", "TEXT NOT NULL DEFAULT 'app'"), ("expires_at", "INTEGER"), ("approved_by", "TEXT")]
        {
            if !columns.iter().any(|c| c == column) {
                db.execute_batch(&format!("ALTER TABLE devices ADD COLUMN {column} {kind}"))?;
            }
        }
        // Probe 0.33.2: which paired device let a browser in. Earlier sign-ins only have its
        // name, which counts when a single device has it.
        if !columns.iter().any(|c| c == "owner") {
            db.execute_batch(
                "ALTER TABLE devices ADD COLUMN owner INTEGER;
                 UPDATE devices SET owner = (
                   SELECT CASE WHEN count(*) = 1 THEN min(a.id) END FROM devices a
                   WHERE a.kind = 'app' AND a.created_at <= devices.created_at
                     AND devices.approved_by IN
                       ('approved on ' || a.name, 'approved on ' || a.name || ', on the same device'))
                 WHERE kind = 'browser';",
            )?;
        }
        Ok(Store { db, expired: Default::default() })
    }

    /// One measurement. `rtt_ms` is None when nothing answered.
    pub fn sample(&self, at: i64, kind: &str, target: &str, rtt_ms: Option<f64>) -> Result<()> {
        self.db.execute(
            "INSERT INTO samples (at, kind, target, rtt_ms) VALUES (?1, ?2, ?3, ?4)",
            params![at, kind, target, rtt_ms],
        )?;
        Ok(())
    }

    /// Summarises every whole minute before `until` that isn't summarised yet, and returns them.
    pub fn roll_up(&self, until: i64) -> Result<Vec<Summary>> {
        let until = until - until.rem_euclid(60);
        let from: i64 = self.state("rolled_up_to")?.and_then(|v| v.parse().ok()).unwrap_or(0);
        let mut stmt = self.db.prepare(
            "SELECT at, kind, target, rtt_ms FROM samples WHERE at >= ?1 AND at < ?2 ORDER BY kind, target, at",
        )?;
        let rows = stmt.query_map(params![from, until], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<f64>>(3)?,
            ))
        })?;
        let mut out: Vec<Summary> = Vec::new();
        let mut group: Option<(i64, String, String)> = None;
        let mut rtts: Vec<Option<f64>> = Vec::new();
        for row in rows {
            let (at, kind, target, rtt) = row?;
            let key = (at - at.rem_euclid(60), kind, target);
            if group.as_ref() != Some(&key) {
                if let Some((m, k, t)) = group.take() {
                    out.push(Summary::from_samples(m, &k, &t, &rtts));
                }
                rtts.clear();
                group = Some(key);
            }
            rtts.push(rtt);
        }
        if let Some((m, k, t)) = group {
            out.push(Summary::from_samples(m, &k, &t, &rtts));
        }
        drop(stmt);
        let tx = self.db.unchecked_transaction()?;
        for s in &out {
            tx.execute(
                "INSERT OR REPLACE INTO summaries
                 (minute, kind, target, sent, lost, min_ms, avg_ms, max_ms, jitter_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    s.minute,
                    s.kind,
                    s.target,
                    s.sent,
                    s.lost,
                    s.min_ms,
                    s.avg_ms,
                    s.max_ms,
                    s.jitter_ms
                ],
            )?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO state (key, value) VALUES ('rolled_up_to', ?1)",
            [until.to_string()],
        )?;
        tx.commit()?;
        out.sort_by_key(|s| s.minute);
        Ok(out)
    }

    /// A target's summaries since `since`, oldest first.
    pub fn summaries(&self, kind: &str, target: &str, since: i64) -> Result<Vec<Summary>> {
        let mut stmt = self.db.prepare(
            "SELECT minute, kind, target, sent, lost, min_ms, avg_ms, max_ms, jitter_ms FROM summaries
             WHERE kind = ?1 AND target = ?2 AND minute >= ?3 ORDER BY minute",
        )?;
        let rows = stmt.query_map(params![kind, target, since], summary_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// A summary of a target's samples since `since`, without storing it. For `--once`.
    pub fn recent(&self, kind: &str, target: &str, since: i64) -> Result<Option<Summary>> {
        let mut stmt = self
            .db
            .prepare("SELECT rtt_ms FROM samples WHERE kind = ?1 AND target = ?2 AND at >= ?3 ORDER BY at")?;
        let rtts: Vec<Option<f64>> =
            stmt.query_map(params![kind, target, since], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok((!rtts.is_empty())
            .then(|| Summary::from_samples(since - since.rem_euclid(60), kind, target, &rtts)))
    }

    /// The median of a target's per-minute averages since `since`, and how many minutes it's from.
    pub fn median_avg(&self, kind: &str, target: &str, since: i64) -> Result<Option<(f64, usize)>> {
        let mut stmt = self.db.prepare(
            "SELECT avg_ms FROM summaries WHERE kind = ?1 AND target = ?2 AND minute >= ?3 AND avg_ms IS NOT NULL
             ORDER BY avg_ms",
        )?;
        let v: Vec<f64> =
            stmt.query_map(params![kind, target, since], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(median(&v).map(|m| (m, v.len())))
    }

    pub fn add_event(&self, e: &mut Event) -> Result<i64> {
        let data = if e.data.is_null() { None } else { Some(e.data.to_string()) };
        self.db.execute(
            "INSERT INTO events (at, kind, target, message, data) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![e.at, e.kind, e.target, e.message, data],
        )?;
        let id = self.db.last_insert_rowid();
        e.id = Some(id);
        Ok(id)
    }

    /// The newest events first.
    pub fn events(&self, limit: u32, since: i64) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.db.prepare(
            "SELECT id, at, kind, target, message, data FROM events WHERE at >= ?1 ORDER BY at DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since, limit], event_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// When the last event of a kind happened.
    pub fn last_event_at(&self, kind: &str) -> Result<Option<i64>> {
        Ok(self.db.query_row("SELECT MAX(at) FROM events WHERE kind = ?1", [kind], |r| r.get(0))?)
    }

    /// Records a device seen on the LAN. True when its MAC address is new.
    pub fn lan_upsert(&self, d: &super::live::LanDevice, at: i64) -> Result<bool> {
        let known: Option<i64> = self
            .db
            .query_row("SELECT first_seen FROM lan_devices WHERE mac = ?1", [&d.mac], |r| r.get(0))
            .optional()?;
        self.db.execute(
            "INSERT INTO lan_devices (mac, ip, name, vendor, private_mac, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT (mac) DO UPDATE SET ip = ?2, name = COALESCE(?3, name),
               vendor = COALESCE(?4, vendor), last_seen = ?6",
            params![d.mac, d.ip, d.name, d.vendor, d.private_mac, at],
        )?;
        Ok(known.is_none())
    }

    /// Devices seen since `since`, by address.
    pub fn lan_devices(&self, since: i64) -> Result<Vec<super::live::LanDevice>> {
        let mut stmt = self.db.prepare(
            "SELECT ip, mac, name, vendor, private_mac, first_seen, last_seen FROM lan_devices WHERE last_seen >= ?1",
        )?;
        let mut rows: Vec<super::live::LanDevice> = stmt
            .query_map([since], |r| {
                Ok(super::live::LanDevice {
                    ip: r.get(0)?,
                    mac: r.get(1)?,
                    name: r.get(2)?,
                    vendor: r.get(3)?,
                    private_mac: r.get(4)?,
                    first_seen: r.get(5)?,
                    last_seen: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        rows.sort_by_key(|d| d.ip.parse::<std::net::Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX));
        Ok(rows)
    }

    /// Keeps one machine's minute.
    pub fn add_resource_minute(&self, host: &str, m: &super::resources::Minute) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO resource_minutes (minute, host, cpu, memory, rx, tx, disk, temperature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                m.minute,
                host,
                m.cpu,
                m.memory,
                m.rx_per_sec,
                m.tx_per_sec,
                m.disk,
                m.temperature
            ],
        )?;
        Ok(())
    }

    /// One machine's minutes since `since`, oldest first.
    pub fn resource_minutes(&self, host: &str, since: i64) -> Result<Vec<super::resources::Minute>> {
        let mut q = self.db.prepare(
            "SELECT minute, cpu, memory, rx, tx, disk, temperature FROM resource_minutes
             WHERE host = ?1 AND minute >= ?2 ORDER BY minute",
        )?;
        let rows = q.query_map(rusqlite::params![host, since], |r| {
            Ok(super::resources::Minute {
                minute: r.get(0)?,
                readings: 0,
                cpu: r.get(1)?,
                memory: r.get(2)?,
                rx_per_sec: r.get(3)?,
                tx_per_sec: r.get(4)?,
                disk: r.get(5)?,
                temperature: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn state(&self, key: &str) -> Result<Option<String>> {
        Ok(self.db.query_row("SELECT value FROM state WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_state(&self, key: &str, value: &str) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO state (key, value) VALUES (?1, ?2)", [key, value])?;
        Ok(())
    }

    /// Drops what's older than the retention settings.
    pub fn delete_state(&self, key: &str) -> Result<()> {
        self.db.execute("DELETE FROM state WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn prune(&self, r: &Retention, now: i64) -> Result<()> {
        self.db.execute("DELETE FROM samples WHERE at < ?1", [now - i64::from(r.samples_hours) * 3600])?;
        self.db.execute(
            "DELETE FROM summaries WHERE minute < ?1",
            [now - i64::from(r.summaries_days) * 86_400],
        )?;
        self.db.execute("DELETE FROM events WHERE at < ?1", [now - i64::from(r.events_days) * 86_400])?;
        self.db.execute(
            "DELETE FROM resource_minutes WHERE minute < ?1",
            [now - i64::from(r.summaries_days) * 86_400],
        )?;
        // A device away for as long as events are kept is new again when it comes back.
        self.db.execute(
            "DELETE FROM lan_devices WHERE last_seen < ?1",
            [now - i64::from(r.events_days) * 86_400],
        )?;
        Ok(())
    }

    /// Every row of one table, for `dotquad probe export`.
    pub fn export(&self, table: Table) -> Result<Vec<serde_json::Value>> {
        let out = match table {
            Table::Events => {
                let mut stmt = self
                    .db
                    .prepare("SELECT id, at, kind, target, message, data FROM events ORDER BY at, id")?;
                stmt.query_map([], event_row)?.collect::<Result<_, _>>()?
            }
            Table::Summaries => {
                let mut stmt = self.db.prepare(
                    "SELECT minute, kind, target, sent, lost, min_ms, avg_ms, max_ms, jitter_ms FROM summaries
                     ORDER BY minute, kind, target",
                )?;
                stmt.query_map([], summary_row)?
                    .map(|s| s.map(|s| serde_json::to_value(s).unwrap_or_default()))
                    .collect::<Result<_, _>>()?
            }
            Table::Samples => {
                let mut stmt = self
                    .db
                    .prepare("SELECT at, kind, target, rtt_ms FROM samples ORDER BY at, kind, target")?;
                stmt.query_map([], |r| {
                    Ok(serde_json::json!({
                        "at": r.get::<_, i64>(0)?,
                        "kind": r.get::<_, String>(1)?,
                        "target": r.get::<_, String>(2)?,
                        "rtt_ms": r.get::<_, Option<f64>>(3)?,
                    }))
                })?
                .collect::<Result<_, _>>()?
            }
        };
        Ok(out)
    }
}

impl Store {
    /// The first code's expiry: none. It lasts until it's used or any device is paired.
    pub const UNTIL_PAIRED: i64 = i64::MAX;

    /// Stores a pairing code's hash, good until `expires_at` or its first use.
    pub fn add_code(&self, code_hash: &str, role: Role, expires_at: i64) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO pairing_codes (code_hash, role, expires_at) VALUES (?1, ?2, ?3)",
            params![code_hash, role.as_str(), expires_at],
        )?;
        Ok(())
    }

    /// Uses up a pairing code: its role, when it's open and unexpired.
    pub fn take_code(&self, code_hash: &str, now: i64) -> Result<Option<Role>> {
        self.db.execute("DELETE FROM pairing_codes WHERE expires_at <= ?1", [now])?;
        let role: Option<String> = self
            .db
            .query_row("DELETE FROM pairing_codes WHERE code_hash = ?1 RETURNING role", [code_hash], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(role.map(|r| Role::parse(&r)))
    }

    /// Stops the first code, the one that lasts until something is paired.
    pub fn clear_first_code(&self) -> Result<()> {
        self.db.execute("DELETE FROM pairing_codes WHERE expires_at = ?1", [Self::UNTIL_PAIRED])?;
        Ok(())
    }

    /// Stops every open pairing code.
    pub fn clear_codes(&self) -> Result<()> {
        self.db.execute("DELETE FROM pairing_codes", [])?;
        Ok(())
    }

    pub fn add_device(&self, name: &str, role: Role, token_hash: &str, now: i64) -> Result<i64> {
        // Something is paired now, so the first code, in the log, stops working.
        self.clear_first_code()?;
        self.db.execute(
            "INSERT INTO devices (name, role, token_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, role.as_str(), token_hash, now],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// A browser signed in, until `expires_at`. `approved_by` names the device that let it in,
    /// or how it signed in; `owner` is that device's ID.
    pub fn add_browser(
        &self,
        name: &str,
        role: Role,
        token_hash: &str,
        now: i64,
        expires_at: i64,
        (approved_by, owner): (&str, Option<i64>),
    ) -> Result<i64> {
        self.clear_first_code()?;
        self.db.execute(
            "INSERT INTO devices (name, role, token_hash, created_at, last_seen_at, kind, expires_at, approved_by, owner)
             VALUES (?1, ?2, ?3, ?4, ?4, 'browser', ?5, ?6, (SELECT id FROM devices WHERE id = ?7))",
            params![name, role.as_str(), token_hash, now, expires_at, approved_by, owner],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// An AI app's key. The first pairing code stays: this pairs no device.
    pub fn add_ai(&self, name: &str, token_hash: &str, now: i64) -> Result<i64> {
        self.db.execute(
            "INSERT INTO devices (name, role, token_hash, created_at, kind) VALUES (?1, 'read', ?2, ?3, 'ai')",
            params![name, token_hash, now],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// The device a token belongs to, noting that it was seen. An expired browser is signed
    /// out here.
    pub fn device_for(&self, token_hash: &str, now: i64) -> Result<Option<Device>> {
        self.expire(now)?;
        let device = self
            .db
            .query_row(
                &format!("UPDATE devices SET last_seen_at = ?2 WHERE token_hash = ?1 RETURNING {DEVICE}"),
                params![token_hash, now],
                device_row,
            )
            .optional()?;
        Ok(device)
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        self.expire(super::now())?;
        let mut stmt = self.db.prepare(&format!("SELECT {DEVICE} FROM devices ORDER BY id"))?;
        let rows = stmt.query_map([], device_row)?.collect::<Result<_, _>>()?;
        Ok(rows)
    }

    fn expire(&self, now: i64) -> Result<()> {
        self.db.execute("DELETE FROM devices WHERE expires_at IS NOT NULL AND expires_at <= ?1", [now])?;
        Ok(())
    }

    /// Whether a device was removed.
    /// Changes a paired device's access, for `dotquad probe devices --admin` and `--read`.
    pub fn set_role(&self, id: i64, role: Role) -> Result<bool> {
        Ok(self.db.execute(
            "UPDATE devices SET role = ?2 WHERE id = ?1 AND kind != 'ai'",
            params![id, role.as_str()],
        )? > 0)
    }

    pub fn revoke(&self, id: i64) -> Result<bool> {
        // The browsers it let in go with it.
        self.db.execute("DELETE FROM devices WHERE owner = ?1", [id])?;
        Ok(self.db.execute("DELETE FROM devices WHERE id = ?1", [id])? > 0)
    }

    // ------------------------------------------------------------ invites

    pub fn add_invite(
        &self,
        secret_hash: &str,
        name: &str,
        role: Role,
        invited_by: &str,
        now: i64,
        expires_at: i64,
    ) -> Result<i64> {
        self.db.execute(
            "INSERT INTO invites (secret_hash, name, role, invited_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![secret_hash, name, role.as_str(), invited_by, now, expires_at],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// Open and waiting invites, oldest first. Expired ones go here.
    pub fn invites(&self, now: i64) -> Result<Vec<Invite>> {
        self.expire_invites(now)?;
        let mut stmt = self.db.prepare(&format!("SELECT {INVITE} FROM invites ORDER BY id"))?;
        let rows = stmt.query_map([], invite_row)?.collect::<Result<_, _>>()?;
        Ok(rows)
    }

    pub fn invite(&self, id: i64, now: i64) -> Result<Option<Invite>> {
        self.expire_invites(now)?;
        Ok(self
            .db
            .query_row(&format!("SELECT {INVITE} FROM invites WHERE id = ?1"), [id], invite_row)
            .optional()?)
    }

    pub fn invite_by_secret(&self, secret_hash: &str, now: i64) -> Result<Option<Invite>> {
        self.expire_invites(now)?;
        Ok(self
            .db
            .query_row(
                &format!("SELECT {INVITE} FROM invites WHERE secret_hash = ?1"),
                [secret_hash],
                invite_row,
            )
            .optional()?)
    }

    pub fn invite_by_token(&self, token_hash: &str, now: i64) -> Result<Option<Invite>> {
        self.expire_invites(now)?;
        Ok(self
            .db
            .query_row(
                &format!("SELECT {INVITE} FROM invites WHERE token_hash = ?1"),
                [token_hash],
                invite_row,
            )
            .optional()?)
    }

    /// A person's device took the invite: it waits, with its token, for an admin.
    pub fn accept_invite(
        &self,
        id: i64,
        device_name: &str,
        token_hash: &str,
        now: i64,
        network: &str,
        words: &str,
    ) -> Result<()> {
        let changed = self.db.execute(
            "UPDATE invites SET device_name = ?2, token_hash = ?3, accepted_at = ?4, network = ?5, words = ?6
             WHERE id = ?1 AND accepted_at IS NULL",
            params![id, device_name, token_hash, now, network, words],
        )?;
        if changed == 0 {
            anyhow::bail!("the invite was already used");
        }
        Ok(())
    }

    /// An admin approved: the waiting device becomes a paired one, and the invite goes.
    pub fn join(
        &self,
        invite: &Invite,
        token_hash: &str,
        device_name: &str,
        approved_by: &str,
        now: i64,
    ) -> Result<i64> {
        self.clear_first_code()?;
        let tx = self.db.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices (name, role, token_hash, created_at, approved_by) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![device_name, invite.role.as_str(), token_hash, now, approved_by],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute("DELETE FROM invites WHERE id = ?1", [invite.id])?;
        tx.commit()?;
        Ok(id)
    }

    pub fn remove_invite(&self, id: i64) -> Result<bool> {
        Ok(self.db.execute("DELETE FROM invites WHERE id = ?1", [id])? > 0)
    }

    fn expire_invites(&self, now: i64) -> Result<()> {
        let mut stmt = self.db.prepare(&format!("SELECT {INVITE} FROM invites WHERE expires_at <= ?1"))?;
        let gone: Vec<Invite> = stmt.query_map([now], invite_row)?.collect::<Result<_, _>>()?;
        if !gone.is_empty() {
            self.db.execute("DELETE FROM invites WHERE expires_at <= ?1", [now])?;
            self.expired.borrow_mut().extend(gone);
        }
        Ok(())
    }

    /// The invites that ran out, once each: checks for more first.
    pub fn take_expired(&self, now: i64) -> Vec<Invite> {
        let _ = self.expire_invites(now);
        std::mem::take(&mut *self.expired.borrow_mut())
    }

    #[cfg(test)]
    pub fn expire_invites_for_test(&self) {
        self.db.execute("UPDATE invites SET expires_at = 1", []).unwrap();
    }
}

/// An invite for a person, open or waiting for an admin. Without its secret.
#[derive(Debug, Clone, PartialEq)]
pub struct Invite {
    pub id: i64,
    pub name: String,
    pub role: Role,
    pub invited_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub device_name: Option<String>,
    pub token_hash: Option<String>,
    pub accepted_at: Option<i64>,
    pub network: Option<String>,
    pub words: Option<String>,
}

const INVITE: &str = "id, name, role, invited_by, created_at, expires_at, device_name, token_hash, accepted_at, network, words";

fn invite_row(r: &rusqlite::Row) -> rusqlite::Result<Invite> {
    Ok(Invite {
        id: r.get(0)?,
        name: r.get(1)?,
        role: Role::parse(&r.get::<_, String>(2)?),
        invited_by: r.get(3)?,
        created_at: r.get(4)?,
        expires_at: r.get(5)?,
        device_name: r.get(6)?,
        token_hash: r.get(7)?,
        accepted_at: r.get(8)?,
        network: r.get(9)?,
        words: r.get(10)?,
    })
}

/// What a paired device may do. Admin can pause a DNS filter and change the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Read,
    Admin,
    /// A machine that joined only to send its readings: it can't read the probe.
    Report,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Read => "read",
            Role::Admin => "admin",
            Role::Report => "report",
        }
    }

    fn parse(s: &str) -> Role {
        match s {
            "admin" => Role::Admin,
            "report" => Role::Report,
            _ => Role::Read,
        }
    }
}

/// A paired device, without its token.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Device {
    pub id: i64,
    pub name: String,
    pub role: Role,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    /// "app" for Dotquad Net or a script, "browser" for a browser signed in to the page, "ai" for
    /// an AI app's key.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// The paired device that let this browser in, while it's still paired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<i64>,
}

impl Device {
    pub fn is_browser(&self) -> bool {
        self.kind == "browser"
    }

    /// An AI app's key: it reads through `/mcp` and nothing else.
    pub fn is_ai(&self) -> bool {
        self.kind == "ai"
    }
}

const DEVICE: &str = "id, name, role, created_at, last_seen_at, kind, expires_at, approved_by, owner";

fn device_row(r: &rusqlite::Row) -> rusqlite::Result<Device> {
    Ok(Device {
        id: r.get(0)?,
        name: r.get(1)?,
        role: Role::parse(&r.get::<_, String>(2)?),
        created_at: r.get(3)?,
        last_seen_at: r.get(4)?,
        kind: r.get(5)?,
        expires_at: r.get(6)?,
        approved_by: r.get(7)?,
        owner: r.get(8)?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Table {
    Events,
    Summaries,
    Samples,
}

fn summary_row(r: &rusqlite::Row) -> rusqlite::Result<Summary> {
    Ok(Summary {
        minute: r.get(0)?,
        kind: r.get(1)?,
        target: r.get(2)?,
        sent: r.get(3)?,
        lost: r.get(4)?,
        min_ms: r.get(5)?,
        avg_ms: r.get(6)?,
        max_ms: r.get(7)?,
        jitter_ms: r.get(8)?,
    })
}

fn event_row(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
    let data: Option<String> = r.get(5)?;
    Ok(serde_json::json!({
        "id": r.get::<_, i64>(0)?,
        "at": r.get::<_, i64>(1)?,
        "kind": r.get::<_, String>(2)?,
        "target": r.get::<_, String>(3)?,
        "message": r.get::<_, String>(4)?,
        "data": data.and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok()),
    }))
}

/// The median of sorted values.
pub fn median(sorted: &[f64]) -> Option<f64> {
    let n = sorted.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(sorted[n / 2]),
        _ => Some((sorted[n / 2 - 1] + sorted[n / 2]) / 2.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarises_a_minute() {
        let s = Summary::from_samples(60, "latency", "1.1.1.1", &[Some(10.0), None, Some(14.0), Some(12.0)]);
        assert_eq!((s.sent, s.lost), (4, 1));
        assert_eq!(s.min_ms, Some(10.0));
        assert_eq!(s.max_ms, Some(14.0));
        assert_eq!(s.avg_ms, Some(12.0));
        assert_eq!(s.jitter_ms, Some(3.0));
        assert!((s.loss() - 0.25).abs() < 1e-9);
        let lost = Summary::from_samples(60, "latency", "x", &[None, None]);
        assert_eq!((lost.avg_ms, lost.jitter_ms, lost.loss()), (None, None, 1.0));
    }

    #[test]
    fn rolls_up_whole_minutes_once() {
        let st = Store::memory();
        for (at, rtt) in [(120, Some(10.0)), (130, Some(20.0)), (150, None), (185, Some(5.0))] {
            st.sample(at, "latency", "1.1.1.1", rtt).unwrap();
        }
        st.sample(125, "latency", "8.8.8.8", Some(30.0)).unwrap();
        let first = st.roll_up(190).unwrap();
        assert_eq!(first.len(), 2);
        let one = first.iter().find(|s| s.target == "1.1.1.1").unwrap();
        assert_eq!((one.minute, one.sent, one.lost, one.avg_ms), (120, 3, 1, Some(15.0)));
        // The minute starting at 180 isn't over yet, and 120 isn't summarised twice.
        assert!(st.roll_up(199).unwrap().is_empty());
        let next = st.roll_up(240).unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].minute, 180);
        assert_eq!(st.summaries("latency", "1.1.1.1", 0).unwrap().len(), 2);
    }

    #[test]
    fn medians() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[1.0, 2.0, 9.0]), Some(2.0));
        assert_eq!(median(&[1.0, 2.0, 4.0, 9.0]), Some(3.0));
    }

    #[test]
    fn keeps_events_and_prunes() {
        let st = Store::memory();
        let mut e = Event::new("service_down", "NAS", "NAS isn't answering.");
        e.at = 1_000;
        st.add_event(&mut e).unwrap();
        assert_eq!(e.id, Some(1));
        let all = st.events(10, 0).unwrap();
        assert_eq!(all[0]["kind"], "service_down");
        st.prune(&Retention { samples_hours: 1, summaries_days: 1, events_days: 1 }, 1_000 + 86_401).unwrap();
        assert!(st.events(10, 0).unwrap().is_empty());
    }

    #[test]
    fn pairs_devices_once_per_code() {
        let s = Store::memory();
        s.add_code("c1", Role::Read, 100).unwrap();
        s.add_code("old", Role::Admin, 10).unwrap();
        assert_eq!(s.take_code("old", 50).unwrap(), None);
        assert_eq!(s.take_code("c1", 50).unwrap(), Some(Role::Read));
        assert_eq!(s.take_code("c1", 50).unwrap(), None);

        let id = s.add_device("Mac", Role::Read, "t1", 50).unwrap();
        assert_eq!(s.device_for("nope", 60).unwrap(), None);
        let d = s.device_for("t1", 60).unwrap().unwrap();
        assert_eq!((d.id, d.name.as_str(), d.last_seen_at), (id, "Mac", Some(60)));
        assert_eq!(s.devices().unwrap().len(), 1);
        assert!(s.revoke(id).unwrap());
        assert!(!s.revoke(id).unwrap());
        assert_eq!(s.device_for("t1", 70).unwrap(), None);
    }

    #[test]
    fn a_browser_belongs_to_the_device_that_let_it_in() {
        let s = Store::memory();
        let phone = s.add_device("iPhone", Role::Admin, "t1", 10).unwrap();
        let other = s.add_device("iPhone", Role::Read, "t2", 10).unwrap();
        s.add_browser("Safari on Mac", Role::Admin, "b1", 20, i64::MAX, ("approved on iPhone", Some(other)))
            .unwrap();
        s.add_browser("Safari on Mac", Role::Admin, "b2", 20, i64::MAX, ("with the probe's token", None))
            .unwrap();
        let owners = |s: &Store| {
            let all = s.devices().unwrap();
            all.iter().filter(|d| d.is_browser()).map(|d| d.owner).collect::<Vec<_>>()
        };
        assert_eq!(owners(&s), [Some(other), None]);
        // Unpairing signs out the browsers that device let in, and no others.
        assert!(s.revoke(phone).unwrap());
        assert_eq!(owners(&s), [Some(other), None]);
        assert!(s.revoke(other).unwrap());
        assert_eq!(owners(&s), [None]);
        assert_eq!(s.device_for("b1", 30).unwrap(), None);
    }

    #[test]
    fn earlier_sign_ins_find_their_device_by_a_name_only_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe.db");
        let s = Store::open(&path).unwrap();
        let jordan = s.add_device("Jordan's iPhone", Role::Admin, "t1", 10).unwrap();
        s.add_device("iPhone", Role::Admin, "t2", 10).unwrap();
        s.add_device("iPhone", Role::Admin, "t3", 10).unwrap();
        s.add_device("New Mac", Role::Admin, "t4", 90).unwrap();
        for (n, by) in [
            "approved on Jordan's iPhone",
            "approved on Jordan's iPhone, on the same device",
            "approved on iPhone",
            "approved on New Mac",
            "with the probe's token",
        ]
        .iter()
        .enumerate()
        {
            s.add_browser("Safari", Role::Read, &format!("b{n}"), 20, i64::MAX, (by, None)).unwrap();
        }
        s.db.execute_batch("ALTER TABLE devices DROP COLUMN owner").unwrap();
        drop(s);
        let s = Store::open(&path).unwrap();
        let owners: Vec<_> =
            s.devices().unwrap().iter().filter(|d| d.is_browser()).map(|d| d.owner).collect();
        assert_eq!(owners, [Some(jordan), Some(jordan), None, None, None]);
    }

    #[test]
    fn the_first_code_lasts_until_something_is_paired() {
        let s = Store::memory();
        s.add_code("first", Role::Admin, Store::UNTIL_PAIRED).unwrap();
        s.add_code("hour", Role::Read, 2_000_000).unwrap();
        // Long after an hour, it still works; a new start replaces it.
        s.clear_first_code().unwrap();
        s.add_code("first2", Role::Admin, Store::UNTIL_PAIRED).unwrap();
        assert_eq!(s.take_code("first", 1_000_000).unwrap(), None);
        // A browser signing in stops it, and so does a device; an hour's code isn't touched.
        s.add_browser("Safari on Mac", Role::Admin, "b1", 10, 1000, ("with the probe's token", None))
            .unwrap();
        assert_eq!(s.take_code("first2", 20).unwrap(), None);
        s.add_code("first3", Role::Admin, Store::UNTIL_PAIRED).unwrap();
        assert_eq!(s.take_code("first3", 1_000_000).unwrap(), Some(Role::Admin));
        s.add_code("first4", Role::Admin, Store::UNTIL_PAIRED).unwrap();
        s.add_device("iPhone", Role::Admin, "t1", 30).unwrap();
        assert_eq!(s.take_code("first4", 40).unwrap(), None);
        assert_eq!(s.take_code("hour", 40).unwrap(), Some(Role::Read));
    }
}
