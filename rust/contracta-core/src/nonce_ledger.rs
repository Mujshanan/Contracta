//! Durable, atomic one-time consumption of source-attestation nonces.
//!
//! The ledger stores a domain-separated hash of each nonce, not the nonce itself.
//! A UNIQUE(source_id, nonce_hash) constraint is the cross-process replay barrier.
//! The database and its parent directory must be protected by the deployment OS.
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

const NONCE_DOMAIN: &[u8] = b"contracta.v2.nonce-ledger.v1:";
const SCHEMA_VERSION: i64 = 1;
const CHALLENGE_DOMAIN: &[u8] = b"contracta.v2.challenge.v1:";

#[derive(Debug, Clone)]
pub struct NonceUse {
    pub source_id: String,
    pub nonce: String,
    pub run_id: String,
    pub contract_digest: String,
    pub attestation_digest: String,
    pub consumed_at_unix: i64,
}

#[derive(Debug, Clone)]
pub struct NonceLedger {
    path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceLedgerError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for NonceLedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for NonceLedgerError {}

fn error(code: &'static str, message: impl Into<String>) -> NonceLedgerError {
    NonceLedgerError { code, message: message.into() }
}

fn nonce_hash(nonce: &str) -> String {
    format!("{:x}", Sha256::digest([NONCE_DOMAIN, nonce.as_bytes()].concat()))
}

impl NonceLedger {
    /// Open or initialize a persistent SQLite ledger.
    /// A path on a local filesystem with reliable SQLite locking is required.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, NonceLedgerError> {
        let ledger = Self { path: path.as_ref().to_path_buf() };
        let mut conn = ledger.connect()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS consumed_nonces (
                source_id TEXT NOT NULL,
                nonce_hash TEXT NOT NULL,
                run_id TEXT NOT NULL,
                contract_digest TEXT NOT NULL,
                attestation_digest TEXT NOT NULL,
                consumed_at_unix INTEGER NOT NULL,
                PRIMARY KEY (source_id, nonce_hash)
             ) WITHOUT ROWID;"
        ).map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS issued_challenges (
                source_id TEXT NOT NULL,
                nonce_hash TEXT NOT NULL,
                expires_at_unix INTEGER NOT NULL,
                issued_at_unix INTEGER NOT NULL,
                consumed_at_unix INTEGER,
                PRIMARY KEY (source_id, nonce_hash)
             ) WITHOUT ROWID;"
        ).map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        if version > SCHEMA_VERSION {
            return Err(error("NONCE_LEDGER_SCHEMA", "ledger schema is newer than this verifier"));
        }
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        Ok(ledger)
    }

    fn connect(&self) -> Result<Connection, NonceLedgerError> {
        let conn = Connection::open(&self.path)
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        conn.busy_timeout(Duration::from_secs(10))
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        Ok(conn)
    }

    /// Issue a cryptographically random, one-time challenge for a trusted source.
    /// Only the nonce hash is persisted; the returned plaintext is shown once.
    pub fn issue_challenge(
        &self,
        source_id: &str,
        now_unix: i64,
        ttl_seconds: i64,
    ) -> Result<String, NonceLedgerError> {
        if source_id.is_empty() || now_unix < 0 || !(1..=3600).contains(&ttl_seconds) {
            return Err(error("CHALLENGE_INPUT", "source_id, issue time, or TTL is invalid"));
        }
        let expires = now_unix.checked_add(ttl_seconds)
            .ok_or_else(|| error("CHALLENGE_INPUT", "challenge expiry overflows"))?;
        let mut bytes = [0u8; 32];
        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut bytes))
                .map_err(|e| error("CHALLENGE_RANDOM", e.to_string()))?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(error("CHALLENGE_RANDOM", "secure challenge generation is currently supported only on Linux"));
        }
        let nonce = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let digest = format!("{:x}", Sha256::digest([CHALLENGE_DOMAIN, nonce.as_bytes()].concat()));
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        tx.execute(
            "DELETE FROM issued_challenges
             WHERE source_id = ?1 AND consumed_at_unix IS NULL AND expires_at_unix < ?2",
            params![source_id, now_unix],
        ).map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        let pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM issued_challenges
             WHERE source_id = ?1 AND consumed_at_unix IS NULL AND expires_at_unix >= ?2",
            params![source_id, now_unix],
            |row| row.get(0),
        ).map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        if pending >= 32 {
            return Err(error("CHALLENGE_LIMIT", "source has reached the 32 outstanding challenge limit"));
        }
        tx.execute(
            "INSERT INTO issued_challenges (source_id, nonce_hash, expires_at_unix, issued_at_unix, consumed_at_unix)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![source_id, digest, expires, now_unix],
        ).map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        tx.commit().map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        Ok(nonce)
    }

    /// Compatibility ledger API for existing conformance fixtures. Production
    /// verifier paths must use consume_issued_batch.
    pub fn consume_batch(&self, uses: &[NonceUse]) -> Result<(), NonceLedgerError> {
        self.consume_batch_inner(uses, false)
    }

    /// Production API: every nonce must correspond to an unexpired, issued challenge.
    pub fn consume_issued_batch(&self, uses: &[NonceUse]) -> Result<(), NonceLedgerError> {
        self.consume_batch_inner(uses, true)
    }

    fn consume_batch_inner(&self, uses: &[NonceUse], require_issued: bool) -> Result<(), NonceLedgerError> {
        if uses.is_empty() {
            return Err(error("NONCE_LEDGER_INPUT", "cannot consume an empty nonce batch"));
        }
        let mut local = std::collections::BTreeSet::new();
        for item in uses {
            if item.source_id.is_empty() || item.nonce.is_empty() || item.run_id.is_empty()
                || item.contract_digest.is_empty() || item.attestation_digest.is_empty()
                || item.consumed_at_unix < 0 {
                return Err(error("NONCE_LEDGER_INPUT", "nonce-use fields must be nonempty and timestamp nonnegative"));
            }
            let key = (item.source_id.clone(), nonce_hash(&item.nonce));
            if !local.insert(key) {
                return Err(error("SOURCE_REPLAY", "duplicate source nonce inside atomic batch"));
            }
        }

        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        for item in uses {
            let challenge_hash = format!("{:x}", Sha256::digest([CHALLENGE_DOMAIN, item.nonce.as_bytes()].concat()));
            if require_issued {
                let challenge: Option<(i64, i64)> = tx.query_row(
                    "SELECT issued_at_unix, expires_at_unix FROM issued_challenges
                     WHERE source_id = ?1 AND nonce_hash = ?2 AND consumed_at_unix IS NULL",
                    params![item.source_id, challenge_hash],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                ).optional().map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
                match challenge {
                    Some((issued, expiry)) if item.consumed_at_unix >= issued && item.consumed_at_unix <= expiry => {},
                    Some((issued, _)) if item.consumed_at_unix < issued => return Err(error("TRUSTED_TIME", "clock precedes challenge issuance time")),
                    Some(_) => return Err(error("CHALLENGE_EXPIRED", "issued challenge has expired")),
                    None => return Err(error("CHALLENGE_UNKNOWN", "nonce was not issued or was already consumed")),
                }
            }
            let result = tx.execute(
                "INSERT INTO consumed_nonces
                 (source_id, nonce_hash, run_id, contract_digest, attestation_digest, consumed_at_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![item.source_id, nonce_hash(&item.nonce), item.run_id,
                    item.contract_digest, item.attestation_digest, item.consumed_at_unix],
            );
            if let Err(e) = result {
                if matches!(e, rusqlite::Error::SqliteFailure(ref info, _)
                    if info.code == rusqlite::ErrorCode::ConstraintViolation) {
                    return Err(error("SOURCE_REPLAY", "source nonce has already been consumed"));
                }
                return Err(error("NONCE_LEDGER_UNAVAILABLE", e.to_string()));
            }
            if require_issued {
                tx.execute(
                    "UPDATE issued_challenges SET consumed_at_unix = ?3
                     WHERE source_id = ?1 AND nonce_hash = ?2 AND consumed_at_unix IS NULL",
                    params![item.source_id, challenge_hash, item.consumed_at_unix],
                ).map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))
    }

    /// Read-only audit count; does not expose nonce values.
    pub fn consumed_count(&self) -> Result<u64, NonceLedgerError> {
        let conn = self.connect()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM consumed_nonces", [], |row| row.get(0))
            .map_err(|e| error("NONCE_LEDGER_UNAVAILABLE", e.to_string()))?;
        Ok(count as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path(label: &str) -> PathBuf {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("contracta-{label}-{}-{n}.sqlite", std::process::id()))
    }
    fn item(nonce: &str, source: &str) -> NonceUse {
        NonceUse { source_id: source.into(), nonce: nonce.into(), run_id: "run-1".into(),
            contract_digest: "sha256:contract".into(), attestation_digest: "sha256:attestation".into(),
            consumed_at_unix: 1_800_000_000 }
    }

    #[test]
    fn persists_consumption_across_reopen_and_rejects_replay() {
        let p = path("persist");
        let ledger = NonceLedger::open(&p).unwrap();
        ledger.consume_batch(&[item("challenge-1", "sensor-A")]).unwrap();
        drop(ledger);
        let reopened = NonceLedger::open(&p).unwrap();
        assert_eq!(reopened.consumed_count().unwrap(), 1);
        assert_eq!(reopened.consume_batch(&[item("challenge-1", "sensor-A")]).unwrap_err().code, "SOURCE_REPLAY");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn nonce_scope_is_source_specific() {
        let p = path("scope");
        let ledger = NonceLedger::open(&p).unwrap();
        ledger.consume_batch(&[item("challenge-1", "sensor-A")]).unwrap();
        assert!(ledger.consume_batch(&[item("challenge-1", "sensor-B")]).is_ok());
        assert_eq!(ledger.consumed_count().unwrap(), 2);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn batch_failure_rolls_back_every_insert() {
        let p = path("atomic");
        let ledger = NonceLedger::open(&p).unwrap();
        ledger.consume_batch(&[item("already-used", "sensor-A")]).unwrap();
        let e = ledger.consume_batch(&[item("new-one", "sensor-A"), item("already-used", "sensor-A")]).unwrap_err();
        assert_eq!(e.code, "SOURCE_REPLAY");
        assert_eq!(ledger.consumed_count().unwrap(), 1);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn concurrent_consumers_have_exactly_one_winner() {
        let p = path("race");
        let _init = NonceLedger::open(&p).unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let mut joins = Vec::new();
        for _ in 0..8 {
            let p = p.clone();
            let b = barrier.clone();
            joins.push(thread::spawn(move || {
                let ledger = NonceLedger::open(p).unwrap();
                b.wait();
                ledger.consume_batch(&[item("one-shot", "sensor-A")]).is_ok()
            }));
        }
        let winners = joins.into_iter().map(|j| j.join().unwrap()).filter(|won| *won).count();
        assert_eq!(winners, 1);
        let ledger = NonceLedger::open(&p).unwrap();
        assert_eq!(ledger.consumed_count().unwrap(), 1);
        let _ = std::fs::remove_file(p);
    }
    #[test]
    fn issued_challenge_is_random_source_bound_and_one_time() {
        let p = path("challenge-once");
        let ledger = NonceLedger::open(&p).unwrap();
        let nonce = ledger.issue_challenge("sensor-A", 1_800_000_000, 300).unwrap();
        assert_eq!(nonce.len(), 64);
        assert!(nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let mut use_a = item(&nonce, "sensor-A");
        use_a.consumed_at_unix = 1_800_000_100;
        ledger.consume_issued_batch(&[use_a.clone()]).unwrap();
        assert_eq!(ledger.consume_issued_batch(&[use_a]).unwrap_err().code, "CHALLENGE_UNKNOWN");
        let mut wrong_source = item(&nonce, "sensor-B");
        wrong_source.consumed_at_unix = 1_800_000_100;
        assert_eq!(ledger.consume_issued_batch(&[wrong_source]).unwrap_err().code, "CHALLENGE_UNKNOWN");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn rejects_unissued_expired_and_not_yet_valid_challenges() {
        let p = path("challenge-bounds");
        let ledger = NonceLedger::open(&p).unwrap();
        assert_eq!(ledger.consume_issued_batch(&[item("not-issued", "sensor-A")]).unwrap_err().code, "CHALLENGE_UNKNOWN");
        let expired = ledger.issue_challenge("sensor-A", 1000, 10).unwrap();
        let mut expired_use = item(&expired, "sensor-A");
        expired_use.consumed_at_unix = 1011;
        assert_eq!(ledger.consume_issued_batch(&[expired_use]).unwrap_err().code, "CHALLENGE_EXPIRED");
        let future = ledger.issue_challenge("sensor-A", 2000, 10).unwrap();
        let mut future_use = item(&future, "sensor-A");
        future_use.consumed_at_unix = 1999;
        assert_eq!(ledger.consume_issued_batch(&[future_use]).unwrap_err().code, "TRUSTED_TIME");
        assert_eq!(ledger.consumed_count().unwrap(), 0);
        let _ = std::fs::remove_file(p);
    }

}
