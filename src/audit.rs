//! Append-only JSONL audit records linked by SHA-256 hashes.
//!
//! This detects edits, reordering, and removal from the middle of a chain.
//! Without an externally retained checkpoint, truncation of a valid tail cannot
//! be detected. Callers must serialize writers; this module is single-writer.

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
        let bytes = fs::read(path)?;
        if bytes.is_empty() {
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
            previous_hash = record.hash;
            expected_sequence += 1;
        }

        Ok(Verification {
            records: expected_sequence - 1,
            final_hash: previous_hash,
        })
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
    fn rejects_empty_event_name() {
        let path = temp_file();
        assert!(AuditLog::append(&path, "  ", "details").is_err());
        assert!(!path.exists());
    }
}
