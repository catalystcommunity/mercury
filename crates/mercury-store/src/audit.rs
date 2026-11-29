//! The event audit log: JSON Lines, one file per UTC day
//! (`<dir>/YYYY-MM-DD.jsonl`), kept for [`RETENTION_DAYS`] days.
//!
//! The log records each inbound event, each routing result, and each send
//! result. It can hold private repository content, so files are mode 0600
//! and the HTTP API serves them to admins only.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};

pub const RETENTION_DAYS: i64 = 14;

const DAY_FORMAT: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditRecord {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// `received`, `rejected`, `duplicate`, `routed`, `skipped`,
    /// `delivered`, `failed`.
    pub stage: String,
    pub source: String,
    pub event_id: Option<String>,
    pub event_kind: Option<String>,
    pub scope: Option<String>,
    /// Stage-specific detail (the normalized event, the delivery, the error).
    pub detail: serde_json::Value,
}

pub struct AuditLog {
    dir: PathBuf,
    write: Mutex<()>,
}

impl AuditLog {
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            write: Mutex::new(()),
        })
    }

    fn file_for(&self, day: Date) -> PathBuf {
        self.dir.join(format!(
            "{}.jsonl",
            day.format(DAY_FORMAT).expect("date formatting")
        ))
    }

    pub fn append(&self, rec: &AuditRecord) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(rec).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let _guard = self.write.lock().unwrap_or_else(|p| p.into_inner());
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(self.file_for(rec.at.date()))?;
        // One write call per record, so a reader never sees half a line
        // from this process.
        f.write_all(&line)
    }

    /// Days with a log file, newest first.
    pub fn days(&self) -> std::io::Result<Vec<Date>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".jsonl")) else {
                continue;
            };
            if let Ok(d) = Date::parse(stem, DAY_FORMAT) {
                out.push(d);
            }
        }
        out.sort_unstable_by(|a, b| b.cmp(a));
        Ok(out)
    }

    pub fn parse_day(s: &str) -> Option<Date> {
        Date::parse(s, DAY_FORMAT).ok()
    }

    pub fn format_day(d: Date) -> String {
        d.format(DAY_FORMAT).expect("date formatting")
    }

    /// Records of one day, newest first, after the filter. A line that does
    /// not parse is skipped (a crash can leave a partial last line).
    pub fn read_day(
        &self,
        day: Date,
        filter: impl Fn(&AuditRecord) -> bool,
        limit: usize,
    ) -> std::io::Result<Vec<AuditRecord>> {
        let path = self.file_for(day);
        let f = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut all: Vec<AuditRecord> = BufReader::new(f)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str(&l).ok())
            .filter(|r| filter(r))
            .collect();
        all.reverse();
        all.truncate(limit);
        Ok(all)
    }

    /// Delete files older than the retention window. Today counts as day
    /// one, so 14 files remain at most.
    pub fn prune(&self, now: OffsetDateTime) -> std::io::Result<usize> {
        let oldest_kept = now.date() - time::Duration::days(RETENTION_DAYS - 1);
        let mut removed = 0;
        for d in self.days()? {
            if d < oldest_kept {
                fs::remove_file(self.file_for(d))?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn rec(at: OffsetDateTime, stage: &str) -> AuditRecord {
        AuditRecord {
            at,
            stage: stage.into(),
            source: "github".into(),
            event_id: Some("e".into()),
            event_kind: Some("push".into()),
            scope: None,
            detail: serde_json::json!({"n": 1}),
        }
    }

    #[test]
    fn append_read_prune() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path()).unwrap();
        let now = datetime!(2026-11-29 12:00 UTC);
        for days_ago in 0..20 {
            log.append(&rec(now - time::Duration::days(days_ago), "received"))
                .unwrap();
        }
        log.append(&rec(now, "delivered")).unwrap();
        assert_eq!(log.days().unwrap().len(), 20);

        let today = log.read_day(now.date(), |_| true, 10).unwrap();
        assert_eq!(today.len(), 2);
        assert_eq!(today[0].stage, "delivered", "newest first");
        let only = log
            .read_day(now.date(), |r| r.stage == "received", 10)
            .unwrap();
        assert_eq!(only.len(), 1);

        assert_eq!(log.prune(now).unwrap(), 6);
        let days = log.days().unwrap();
        assert_eq!(days.len(), 14);
        assert_eq!(
            days.last().copied(),
            Some(now.date() - time::Duration::days(13))
        );

        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(log.file_for(now.date()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
