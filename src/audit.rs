//! Append-only JSONL audit records linked by SHA-256 hashes.
//!
//! This detects edits, reordering, and removal from the middle of a chain.
//! A separately retained checkpoint also detects truncation before its recorded
//! chain head. Callers must serialize writers; this module is single-writer.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;

use crate::{redaction, sha256};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    sequence: u64,
    timestamp: u64,
    event: String,
    details: String,
    previous_hash: String,
    hash: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    version: u32,
    records: u64,
    final_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub records: u64,
    pub final_hash: String,
}

#[derive(Debug)]
pub enum AuditError {
    Io(std::io::Error),
    InvalidLog { line: usize, reason: String },
    Clock,
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "audit log I/O error: {error}"),
            Self::InvalidLog { line, reason } => {
                write!(f, "audit log verification failed at line {line}: {reason}")
            }
            Self::Clock => write!(f, "system clock is before the Unix epoch"),
        }
    }
}

impl std::error::Error for AuditError {}

impl From<std::io::Error> for AuditError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

pub struct AuditLog;

impl AuditLog {
    /// Record an event when auditing is configured. A configured log is fail-closed:
    /// any append or verification error is returned to the caller.
    pub fn record(path: Option<&Path>, event: &str, details: &str) -> Result<(), AuditError> {
        if let Some(path) = path {
            Self::append(path, event, details)?;
        }
        Ok(())
    }

    /// Append one record after verifying the existing chain.
    /// The caller is responsible for ensuring only one writer appends at a time.
    pub fn append(path: &Path, event: &str, details: &str) -> Result<Verification, AuditError> {
        if event.trim().is_empty() {
            return Err(AuditError::InvalidLog {
                line: 0,
                reason: "event name must not be empty".to_owned(),
            });
        }

        let previous = if path.exists() {
            Self::verify(path)?
        } else {
            Verification {
                records: 0,
                final_hash: GENESIS_HASH.to_owned(),
            }
        };

        let safe_event = redaction::redact(event);
        let safe_details = redaction::redact(details);

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuditError::Clock)?
            .as_secs();
        let sequence = previous.records + 1;
        let previous_hash = previous.final_hash;
        let hash = record_hash(
            sequence,
            timestamp,
            &safe_event,
            &safe_details,
            &previous_hash,
        );
        let line = format!(
            "{{\"sequence\":{},\"timestamp\":{},\"event\":{},\"details\":{},\"previous_hash\":{},\"hash\":{}}}\n",
            sequence,
            timestamp,
            json_string(&safe_event),
            json_string(&safe_details),
            json_string(&previous_hash),
            json_string(&hash)
        );

        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;

        Ok(Verification {
            records: sequence,
            final_hash: hash,
        })
    }

    /// Verify record sequence, previous-hash links, and each SHA-256 digest.
    pub fn verify(path: &Path) -> Result<Verification, AuditError> {
        Self::verify_inner(path, None)
    }

    fn verify_inner(
        path: &Path,
        checkpoint: Option<&Checkpoint>,
    ) -> Result<Verification, AuditError> {
        let bytes = fs::read(path)?;
        if bytes.is_empty() {
            if let Some(checkpoint) = checkpoint {
                if checkpoint.records != 0 || checkpoint.final_hash != GENESIS_HASH {
                    return Err(AuditError::InvalidLog {
                        line: 0,
                        reason: "checkpoint does not match the empty audit log".to_owned(),
                    });
                }
            }
            return Ok(Verification {
                records: 0,
                final_hash: GENESIS_HASH.to_owned(),
            });
        }
        if !bytes.ends_with(b"\n") {
            return Err(AuditError::InvalidLog {
                line: bytes.iter().filter(|byte| **byte == b'\n').count() + 1,
                reason: "incomplete final record (missing newline)".to_owned(),
            });
        }
        let source = std::str::from_utf8(&bytes).map_err(|error| AuditError::InvalidLog {
            line: 1,
            reason: format!("log is not valid UTF-8: {error}"),
        })?;

        let mut expected_sequence = 1u64;
        let mut previous_hash = GENESIS_HASH.to_owned();
        for (index, line) in source.lines().enumerate() {
            let record: Record =
                serde_yaml_ng::from_str(line).map_err(|error| AuditError::InvalidLog {
                    line: index + 1,
                    reason: format!("invalid JSON record: {error}"),
                })?;
            if record.sequence != expected_sequence {
                return Err(AuditError::InvalidLog {
                    line: index + 1,
                    reason: format!(
                        "expected sequence {expected_sequence}, found {}",
                        record.sequence
                    ),
                });
            }
            if record.previous_hash != previous_hash {
                return Err(AuditError::InvalidLog {
                    line: index + 1,
                    reason: "previous_hash does not match the preceding record".to_owned(),
                });
            }
            let calculated = record_hash(
                record.sequence,
                record.timestamp,
                &record.event,
                &record.details,
                &record.previous_hash,
            );
            if record.hash != calculated {
                return Err(AuditError::InvalidLog {
                    line: index + 1,
                    reason: "record hash does not match its contents".to_owned(),
                });
            }
            if let Some(checkpoint) = checkpoint {
                if record.sequence == checkpoint.records && record.hash != checkpoint.final_hash {
                    return Err(AuditError::InvalidLog {
                        line: index + 1,
                        reason: "record at the retained checkpoint does not match its digest"
                            .to_owned(),
                    });
                }
            }
            previous_hash = record.hash;
            expected_sequence += 1;
        }

        let records = expected_sequence - 1;
        if let Some(checkpoint) = checkpoint {
            if checkpoint.records > records {
                return Err(AuditError::InvalidLog {
                    line: 0,
                    reason: format!(
                        "audit log ends at record {records}, before checkpoint record {}",
                        checkpoint.records
                    ),
                });
            }
            if checkpoint.records == 0 && checkpoint.final_hash != GENESIS_HASH {
                return Err(AuditError::InvalidLog {
                    line: 0,
                    reason: "checkpoint genesis digest does not match".to_owned(),
                });
            }
        }
        Ok(Verification {
            records,
            final_hash: previous_hash,
        })
    }

    /// Create a checkpoint using create_new so an existing checkpoint is never
    /// silently overwritten. Store this file independently from the audit log.
    pub fn create_checkpoint(log: &Path, output: &Path) -> Result<Verification, AuditError> {
        if log == output {
            return Err(AuditError::InvalidLog {
                line: 0,
                reason: "checkpoint must not overwrite the audit log".to_owned(),
            });
        }
        let verified = Self::verify(log)?;
        let contents = format!(
            "{{\"version\":1,\"records\":{},\"final_hash\":\"{}\"}}\n",
            verified.records, verified.final_hash
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        Ok(verified)
    }

    /// Verify the chain contains the retained checkpoint at its recorded sequence.
    /// Later valid records are accepted; truncation before the checkpoint is rejected.
    pub fn verify_checkpoint(
        log: &Path,
        checkpoint_path: &Path,
    ) -> Result<Verification, AuditError> {
        let source = fs::read_to_string(checkpoint_path)?;
        let checkpoint: Checkpoint =
            serde_yaml_ng::from_str(&source).map_err(|error| AuditError::InvalidLog {
                line: 0,
                reason: format!("invalid checkpoint: {error}"),
            })?;
        if checkpoint.version != 1 {
            return Err(AuditError::InvalidLog {
                line: 0,
                reason: format!("unsupported checkpoint version {}", checkpoint.version),
            });
        }
        if checkpoint.final_hash.len() != 64
            || !checkpoint
                .final_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(AuditError::InvalidLog {
                line: 0,
                reason: "checkpoint final_hash must be a 64-character hexadecimal digest"
                    .to_owned(),
            });
        }
        Self::verify_inner(log, Some(&checkpoint))
    }
}

fn record_hash(
    sequence: u64,
    timestamp: u64,
    event: &str,
    details: &str,
    previous_hash: &str,
) -> String {
    let canonical = format!(
        "{{\"sequence\":{},\"timestamp\":{},\"event\":{},\"details\":{},\"previous_hash\":{}}}",
        sequence,
        timestamp,
        json_string(event),
        json_string(details),
        json_string(previous_hash)
    );
    sha256::hex(&sha256::digest(canonical.as_bytes()))
}

fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character <= '\u{1f}' => {
                output.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_file() -> std::path::PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let unique_id = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "haris-audit-{}-{timestamp}-{unique_id}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn appends_and_verifies_a_chain() {
        let path = temp_file();
        AuditLog::append(&path, "file_read", "src/main.rs").unwrap();
        AuditLog::append(&path, "command", "git status").unwrap();
        let verified = AuditLog::verify(&path).unwrap();
        assert_eq!(verified.records, 2);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn detects_modified_record_contents() {
        let path = temp_file();
        AuditLog::append(&path, "file_read", "src/main.rs").unwrap();
        let source = fs::read_to_string(&path).unwrap();
        fs::write(&path, source.replace("src/main.rs", "src/secret.rs")).unwrap();
        assert!(AuditLog::verify(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn detects_removed_middle_record() {
        let path = temp_file();
        AuditLog::append(&path, "one", "first").unwrap();
        AuditLog::append(&path, "two", "second").unwrap();
        AuditLog::append(&path, "three", "third").unwrap();
        let source = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<_> = source.lines().collect();
        lines.remove(1);
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        assert!(AuditLog::verify(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn detects_truncated_final_line() {
        let path = temp_file();
        AuditLog::append(&path, "event", "details").unwrap();
        let mut source = fs::read(&path).unwrap();
        source.pop();
        fs::write(&path, source).unwrap();
        assert!(AuditLog::verify(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn escapes_json_control_characters() {
        let path = temp_file();
        AuditLog::append(&path, "event", "quote: \" newline:\n tab:\t").unwrap();
        assert_eq!(AuditLog::verify(&path).unwrap().records, 1);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn redacts_secret_values_before_persisting_audit_records() {
        let path = temp_file();
        AuditLog::append(&path, "event", "API_TOKEN=abc123").unwrap();
        let stored = fs::read_to_string(&path).unwrap();
        assert!(!stored.contains("abc123"));
        assert!(stored.contains("[REDACTED]"));
        assert!(AuditLog::verify(&path).is_ok());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn checkpoint_detects_valid_suffix_truncation() {
        let path = temp_file();
        let checkpoint = path.with_extension("checkpoint.json");
        AuditLog::append(&path, "one", "first").unwrap();
        AuditLog::append(&path, "two", "second").unwrap();
        AuditLog::append(&path, "three", "third").unwrap();
        AuditLog::create_checkpoint(&path, &checkpoint).unwrap();
        AuditLog::append(&path, "four", "fourth").unwrap();

        let full = AuditLog::verify_checkpoint(&path, &checkpoint).unwrap();
        assert_eq!(full.records, 4);

        let source = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<_> = source.lines().collect();
        lines.truncate(2);
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        assert!(AuditLog::verify(&path).is_ok());
        assert!(AuditLog::verify_checkpoint(&path, &checkpoint).is_err());

        fs::remove_file(path).unwrap();
        fs::remove_file(checkpoint).unwrap();
    }

    #[test]
    fn checkpoint_creation_never_overwrites_existing_file() {
        let path = temp_file();
        let checkpoint = path.with_extension("checkpoint.json");
        AuditLog::append(&path, "one", "first").unwrap();
        AuditLog::create_checkpoint(&path, &checkpoint).unwrap();
        assert!(AuditLog::create_checkpoint(&path, &checkpoint).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_file(checkpoint).unwrap();
    }

    #[test]
    fn rejects_empty_event_name() {
        let path = temp_file();
        assert!(AuditLog::append(&path, "  ", "details").is_err());
        assert!(!path.exists());
    }

    #[test]
    fn configured_recording_fails_closed_when_log_cannot_be_written() {
        let missing_parent = temp_file().with_extension("missing").join("audit.jsonl");
        assert!(
            AuditLog::record(Some(&missing_parent), "operation.started", "safe").is_err()
        );
        assert!(AuditLog::record(None, "operation.started", "safe").is_ok());
    }

}
