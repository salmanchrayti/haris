# Automatic Audit Integration (Phase 11)

Haris can record guarded activity automatically when an audit-log path is supplied with the global `--audit-log` option.

## Enable automatic auditing

Use a log path outside the workspace so workspace operations cannot casually overwrite their own audit trail:

```sh
haris --audit-log ../haris-audit.jsonl file read --policy ./haris.yml --workspace ./project src/main.rs
haris --audit-log ../haris-audit.jsonl file write --policy ./haris.yml --workspace ./project notes.txt "reviewed"
haris --audit-log ../haris-audit.jsonl run --policy ./haris.yml --workspace ./project -- git status
haris --audit-log ../haris-audit.jsonl mcp --policy ./haris.yml --workspace ./project
```

The option is optional for backward compatibility. If it is omitted, automatic operation events are not persisted; the existing explicit `log append`, `log verify`, and `log checkpoint` commands remain available.

## Recorded events

When automatic auditing is enabled, Haris records:

- Policy decisions and authorization outcomes, including human approval results when a rule is marked `ask`, for guarded file operations and commands.
- File read/write start, success, and failure outcomes in the CLI.
- Command start, launch failure, and exit status, including whether the process exited successfully.
- MCP tool-call start and success/failure, plus the policy decision and approval outcome for each guarded tool.

Event details intentionally omit file contents, command arguments, and command output. Command records identify the executable, not its argument vector. The existing redaction filter is applied before records are persisted.

## Failure behavior and limits

- **Before execution:** if the configured log cannot be opened, verified, or appended to, Haris denies the guarded operation rather than proceeding without its initial audit record.
- **After execution:** if persisting the outcome fails, the operation may already have completed. Haris reports the audit error; callers must not interpret that error as proof that the operation did not happen.
- **Single writer:** the hash-chain implementation still requires writers to be serialized. Do not point multiple Haris processes at the same log concurrently. This phase does not add a cross-process lock.
- **Optional logging:** automatic integration is opt-in. Omitting `--audit-log` preserves existing command behavior but does not produce automatic records.
- **Redaction:** redaction is best-effort, not a complete secret-detection system. Treat audit details as potentially sensitive and protect the log accordingly.
- **Scope:** this phase covers guarded file operations, command execution, and MCP tool calls. Snapshot and rollback operations, policy-file loading, and protocol notifications are not automatically recorded by this integration.

The log remains a tamper-evident hash chain, not a signed log. Retain checkpoints independently when protection against valid suffix truncation is required.
