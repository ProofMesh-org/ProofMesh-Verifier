use crate::{Error, State};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Mutex};
pub struct CompletionJournal {
    db: Mutex<Connection>,
}
impl CompletionJournal {
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err(Error::Journal);
        }
        let db = Connection::open(path).map_err(|_| Error::Journal)?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| Error::Journal)?;
        db.execute_batch("PRAGMA synchronous=EXTRA; CREATE TABLE IF NOT EXISTS completions(job TEXT NOT NULL, epoch INTEGER NOT NULL, report TEXT NOT NULL, confirmed INTEGER NOT NULL, PRIMARY KEY(job,epoch));").map_err(|_|Error::Journal)?;
        Ok(Self { db: Mutex::new(db) })
    }
    pub fn reserve(&self, job: &str, epoch: i32, report: &str) -> Result<State, Error> {
        let hash = hex::encode(Sha256::digest(report.as_bytes()));
        let db = self.db.lock().map_err(|_| Error::Journal)?;
        let found: Option<bool> = db
            .query_row(
                "SELECT confirmed FROM completions WHERE job=?1 AND epoch=?2",
                params![job, epoch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Journal)?;
        if let Some(done) = found {
            return Ok(if done {
                State::Confirmed
            } else {
                State::Unconfirmed
            });
        }
        db.execute(
            "INSERT INTO completions(job,epoch,report,confirmed) VALUES(?1,?2,?3,0)",
            params![job, epoch, hash],
        )
        .map_err(|_| Error::Journal)?;
        Ok(State::Unconfirmed)
    }
    pub fn confirm(&self, job: &str, epoch: i32) -> Result<(), Error> {
        let db = self.db.lock().map_err(|_| Error::Journal)?;
        db.execute(
            "UPDATE completions SET confirmed=1 WHERE job=?1 AND epoch=?2",
            params![job, epoch],
        )
        .map_err(|_| Error::Journal)?;
        Ok(())
    }
}
