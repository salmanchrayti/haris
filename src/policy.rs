//! Strict, fail-closed policy parsing and exact-match decision evaluation.

use std::{collections::HashSet, fs, path::Path};

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    FileRead,
    FileWrite,
    SnapshotCreate,
    SnapshotRollback,
    Command,
    Network,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub operation: Operation,
    pub resource: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    pub decision: Decision,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub rules: Vec<Rule>,
}

impl Policy {
    pub fn from_path(path: &Path) -> Result<Self, PolicyError> {
        let source = fs::read_to_string(path).map_err(PolicyError::Io)?;
        Self::parse(&source)
    }

    pub fn parse(source: &str) -> Result<Self, PolicyError> {
        let policy: Self = serde_yaml_ng::from_str(source)
            .map_err(|error| PolicyError::InvalidYaml(error.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != 1 {
            return Err(PolicyError::UnsupportedVersion(self.version));
        }
        let mut names = HashSet::new();
        let mut targets = HashSet::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let label = format!("rules[{index}]");
            if rule.name.trim().is_empty() {
                return Err(PolicyError::EmptyField {
                    rule: label.clone(),
                    field: "name",
                });
            }
            if rule.resource.trim().is_empty() {
                return Err(PolicyError::EmptyField {
                    rule: label,
                    field: "resource",
                });
            }
            if !names.insert(rule.name.as_str()) {
                return Err(PolicyError::DuplicateName(rule.name.clone()));
            }
            if !targets.insert((
                rule.operation,
                rule.resource.as_str(),
                rule.arguments.as_slice(),
            )) {
                return Err(PolicyError::DuplicateTarget {
                    operation: rule.operation,
                    resource: rule.resource.clone(),
                });
            }
        }
        Ok(())
    }

    /// Match a command against its executable and complete argument vector.
    /// An omitted YAML `arguments` field matches only a zero-argument invocation.
    pub fn decide_command(&self, program: &str, arguments: &[String]) -> Decision {
        self.rules
            .iter()
            .find(|rule| {
                rule.operation == Operation::Command
                    && rule.resource == program
                    && rule.arguments.as_slice() == arguments
            })
            .map(|rule| rule.decision)
            .unwrap_or(Decision::Deny)
    }

    pub fn decide(&self, operation: Operation, resource: &str) -> Decision {
        self.rules
            .iter()
            .find(|rule| rule.operation == operation && rule.resource == resource)
            .map(|rule| rule.decision)
            .unwrap_or(Decision::Deny)
    }
}

#[derive(Debug)]
pub enum PolicyError {
    Io(std::io::Error),
    InvalidYaml(String),
    UnsupportedVersion(u32),
    EmptyField {
        rule: String,
        field: &'static str,
    },
    DuplicateName(String),
    DuplicateTarget {
        operation: Operation,
        resource: String,
    },
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "could not read policy: {error}"),
            Self::InvalidYaml(error) => write!(f, "invalid policy YAML: {error}"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported policy version {version}; expected 1")
            }
            Self::EmptyField { rule, field } => write!(f, "{rule} has an empty {field}"),
            Self::DuplicateName(name) => write!(f, "duplicate rule name {name:?}"),
            Self::DuplicateTarget {
                operation,
                resource,
            } => write!(
                f,
                "duplicate rule target ({operation:?}, {resource:?}); overlapping rules are not allowed"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
version: 1
rules:
  - name: read-source
    operation: file_read
    resource: src/main.rs
    decision: allow
  - name: edit-config
    operation: file_write
    resource: config/settings.toml
    decision: ask
  - name: block-shell
    operation: command
    resource: "sh -c"
    decision: deny
"#;

    #[test]
    fn parses_and_evaluates_all_decisions() {
        let policy = Policy::parse(VALID).unwrap();
        assert_eq!(policy.rules.len(), 3);
        assert_eq!(
            policy.decide(Operation::FileRead, "src/main.rs"),
            Decision::Allow
        );
        assert_eq!(
            policy.decide(Operation::FileWrite, "config/settings.toml"),
            Decision::Ask
        );
        assert_eq!(policy.decide(Operation::Command, "sh -c"), Decision::Deny);
    }

    #[test]
    fn unmatched_resource_defaults_to_deny() {
        let policy = Policy::parse(VALID).unwrap();
        assert_eq!(
            policy.decide(Operation::FileRead, "src/secret.rs"),
            Decision::Deny
        );
    }

    #[test]
    fn rejects_malformed_yaml_and_unknown_fields() {
        assert!(Policy::parse("version: [").is_err());
        assert!(Policy::parse("version: 1\nrules: []\npermissive: true\n").is_err());
    }

    #[test]
    fn rejects_unknown_operation_and_decision() {
        let operation = "version: 1\nrules:\n  - name: x\n    operation: execute_everything\n    resource: x\n    decision: allow\n";
        let decision = "version: 1\nrules:\n  - name: x\n    operation: command\n    resource: x\n    decision: maybe\n";
        assert!(Policy::parse(operation).is_err());
        assert!(Policy::parse(decision).is_err());
    }

    #[test]
    fn rejects_unsupported_version_and_missing_fields() {
        assert!(matches!(
            Policy::parse("version: 2\nrules: []"),
            Err(PolicyError::UnsupportedVersion(2))
        ));
        assert!(Policy::parse("version: 1\nrules:\n  - name: incomplete").is_err());
    }

    #[test]
    fn rejects_duplicate_names_and_duplicate_targets() {
        let duplicate_name = "version: 1\nrules:\n  - name: same\n    operation: command\n    resource: ls\n    decision: allow\n  - name: same\n    operation: file_read\n    resource: a\n    decision: deny\n";
        let duplicate_target = "version: 1\nrules:\n  - name: one\n    operation: command\n    resource: ls\n    decision: allow\n  - name: two\n    operation: command\n    resource: ls\n    decision: deny\n";
        assert!(matches!(
            Policy::parse(duplicate_name),
            Err(PolicyError::DuplicateName(_))
        ));
        assert!(matches!(
            Policy::parse(duplicate_target),
            Err(PolicyError::DuplicateTarget { .. })
        ));
    }

    #[test]
    fn command_rules_match_the_entire_argument_vector() {
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: git-status\n    operation: command\n    resource: git\n    arguments: [status, --short]\n    decision: allow\n  - name: git-reset\n    operation: command\n    resource: git\n    arguments: [reset, --hard]\n    decision: deny\n",
        )
        .unwrap();
        let allowed = vec!["status".to_owned(), "--short".to_owned()];
        let altered = vec!["status".to_owned()];
        let destructive = vec!["reset".to_owned(), "--hard".to_owned()];
        assert_eq!(policy.decide_command("git", &allowed), Decision::Allow);
        assert_eq!(policy.decide_command("git", &altered), Decision::Deny);
        assert_eq!(policy.decide_command("git", &destructive), Decision::Deny);
        assert_eq!(policy.decide_command("cargo", &allowed), Decision::Deny);
    }

    #[test]
    fn rejects_duplicate_command_argument_targets() {
        let duplicate = "version: 1\nrules:\n  - name: first\n    operation: command\n    resource: git\n    arguments: [status]\n    decision: allow\n  - name: second\n    operation: command\n    resource: git\n    arguments: [status]\n    decision: deny\n";
        assert!(matches!(
            Policy::parse(duplicate),
            Err(PolicyError::DuplicateTarget { .. })
        ));
    }

    #[test]
    fn snapshot_operations_are_explicit_exact_match_policy_targets() {
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: create-checkpoint\n    operation: snapshot_create\n    resource: workspace\n    decision: ask\n  - name: restore-checkpoint\n    operation: snapshot_rollback\n    resource: session-42\n    decision: deny\n",
        )
        .unwrap();

        assert_eq!(
            policy.decide(Operation::SnapshotCreate, "workspace"),
            Decision::Ask
        );
        assert_eq!(
            policy.decide(Operation::SnapshotRollback, "session-42"),
            Decision::Deny
        );
        assert_eq!(
            policy.decide(Operation::SnapshotRollback, "session-43"),
            Decision::Deny
        );
        assert_eq!(
            policy.decide(Operation::SnapshotCreate, "another-workspace"),
            Decision::Deny
        );
    }

    #[test]
    fn rejects_blank_names_and_resources() {
        let empty_name = "version: 1\nrules:\n  - name: ' '\n    operation: command\n    resource: ls\n    decision: allow\n";
        let empty_resource = "version: 1\nrules:\n  - name: rule\n    operation: command\n    resource: ''\n    decision: allow\n";
        assert!(Policy::parse(empty_name).is_err());
        assert!(Policy::parse(empty_resource).is_err());
    }
}
