//! Model Context Protocol server over newline-delimited JSON-RPC on stdio.
//!
//! Standard output is reserved exclusively for MCP messages. Human approval
//! prompts use the controlling terminal and fail closed when no terminal exists.

use std::{
    error::Error,
    fs::OpenOptions,
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::Path,
};

use serde_yaml_ng::Value;

use crate::{
    approval::{authorize_command_with_io, authorize_with_io, command_resource, ApprovalSession},
    audit::AuditLog,
    policy::{Decision, Operation, Policy},
    workspace::Workspace,
};

const PROTOCOL_VERSION: &str = "2024-11-05";

pub fn run_server(
    policy_path: &Path,
    workspace_path: &Path,
    sandboxed: bool,
    audit_log: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let policy = Policy::from_path(policy_path)?;
    let workspace = Workspace::open(workspace_path)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let input = stdin.lock();
    let mut output = stdout.lock();
    let mut approvals = ApprovalSession::default();

    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_message(
            &line,
            &policy,
            &workspace,
            &mut approvals,
            sandboxed,
            audit_log,
        ) {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
    }
    Ok(())
}

fn handle_message(
    source: &str,
    policy: &Policy,
    workspace: &Workspace,
    approvals: &mut ApprovalSession,
    sandboxed: bool,
    audit_log: Option<&Path>,
) -> Option<String> {
    let message: Value = match serde_yaml_ng::from_str(source) {
        Ok(value) => value,
        Err(error) => {
            return Some(json_error("null", -32700, &format!("Parse error: {error}")));
        }
    };
    let id = mapping_get(&message, "id");
    let method = mapping_get(&message, "method").and_then(Value::as_str);
    let Some(method) = method else {
        return id.map(|value| json_error(&to_json(value), -32600, "Invalid Request"));
    };

    if method.starts_with("notifications/") {
        return None;
    }
    let id_json = id.map(to_json).unwrap_or_else(|| "null".to_owned());

    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"protocolVersion\":\"{PROTOCOL_VERSION}\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"haris\",\"version\":\"0.1.0\"}}}}}}"
        )),
        "ping" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{}}}}"
        )),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"tools\":[\
             {{\"name\":\"read_file\",\"description\":\"Read a workspace-relative file after Haris policy authorization; returned text is best-effort redacted.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\",\"description\":\"Workspace-relative file path\"}}}},\"required\":[\"path\"],\"additionalProperties\":false}}}},\
             {{\"name\":\"write_file\",\"description\":\"Write UTF-8 text to a workspace-relative file after Haris policy authorization.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}},\"contents\":{{\"type\":\"string\"}}}},\"required\":[\"path\",\"contents\"],\"additionalProperties\":false}}}},\
             {{\"name\":\"run_command\",\"description\":\"Run an executable without shell parsing after Haris policy authorization. Output is best-effort redacted.\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"program\":{{\"type\":\"string\"}},\"args\":{{\"type\":\"array\",\"items\":{{\"type\":\"string\"}}}}}},\"required\":[\"program\",\"args\"],\"additionalProperties\":false}}}}\
             ]}}}}"
        )),
        "tools/call" => {
            let params = mapping_get(&message, "params");
            let name = params
                .and_then(|value| mapping_get(value, "name"))
                .and_then(Value::as_str);
            let arguments = params
                .and_then(|value| mapping_get(value, "arguments"))
                .unwrap_or(&Value::Null);
            let tool_name = name.unwrap_or("<missing>");
            let started = AuditLog::record(
                audit_log,
                "mcp.tool_call.started",
                &format!("tool={tool_name:?}"),
            )
            .map_err(|error| error.to_string());
            let result = match started {
                Err(error) => Err(format!("audit log unavailable; tool call denied: {error}")),
                Ok(()) => match name {
                    Some("read_file") => {
                        call_read(arguments, policy, workspace, approvals, audit_log)
                    }
                    Some("write_file") => {
                        call_write(arguments, policy, workspace, approvals, audit_log)
                    }
                    Some("run_command") => call_command(
                        arguments,
                        policy,
                        workspace,
                        approvals,
                        sandboxed,
                        audit_log,
                    ),
                    Some(other) => Err(format!("Unknown Haris tool: {other}")),
                    None => Err("tools/call requires params.name".to_owned()),
                },
            };
            let outcome = if result.is_ok() {
                "mcp.tool_call.succeeded"
            } else {
                "mcp.tool_call.failed"
            };
            let audit_result = AuditLog::record(
                audit_log,
                outcome,
                &format!("tool={tool_name:?}"),
            );
            let result = match audit_result {
                Ok(()) => result,
                Err(error) => Err(format!("tool result could not be audited: {error}")),
            };
            Some(tool_response(&id_json, result))
        }
        _ => Some(json_error(&id_json, -32601, "Method not found")),
    }
}

fn call_read(
    arguments: &Value,
    policy: &Policy,
    workspace: &Workspace,
    approvals: &mut ApprovalSession,
    audit_log: Option<&Path>,
) -> Result<String, String> {
    let path = required_string(arguments, "path")?;
    authorize_tool(
        policy,
        Operation::FileRead,
        &path,
        None,
        approvals,
        audit_log,
    )?;
    workspace
        .read_file(Path::new(&path))
        .map_err(|error| error.to_string())
}

fn call_write(
    arguments: &Value,
    policy: &Policy,
    workspace: &Workspace,
    approvals: &mut ApprovalSession,
    audit_log: Option<&Path>,
) -> Result<String, String> {
    let path = required_string(arguments, "path")?;
    let contents = required_string(arguments, "contents")?;
    authorize_tool(
        policy,
        Operation::FileWrite,
        &path,
        None,
        approvals,
        audit_log,
    )?;
    workspace
        .write_file(Path::new(&path), &contents)
        .map_err(|error| error.to_string())?;
    Ok(format!("Wrote {path}"))
}

fn call_command(
    arguments: &Value,
    policy: &Policy,
    workspace: &Workspace,
    approvals: &mut ApprovalSession,
    sandboxed: bool,
    audit_log: Option<&Path>,
) -> Result<String, String> {
    let program = required_string(arguments, "program")?;
    let args_value = mapping_get(arguments, "args")
        .and_then(Value::as_sequence)
        .ok_or_else(|| "argument args must be an array of strings".to_owned())?;
    let args = args_value
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "argument args must contain only strings".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;

    authorize_tool(
        policy,
        Operation::Command,
        &program,
        Some((&program, &args)),
        approvals,
        audit_log,
    )?;
    AuditLog::record(
        audit_log,
        "command.started",
        &format!("program={program:?} sandboxed={sandboxed}"),
    )
    .map_err(|error| format!("audit log unavailable; command not launched: {error}"))?;
    let output = if sandboxed {
        workspace.run_command_captured_sandboxed(&program, &args)
    } else {
        workspace.run_command_captured(&program, &args)
    };
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            AuditLog::record(
                audit_log,
                "command.failed",
                &format!("program={program:?} error={error}"),
            )
            .map_err(|audit_error| {
                format!("command failed and audit logging failed: {audit_error}")
            })?;
            return Err(error.to_string());
        }
    };
    let code = output.status.code().unwrap_or(-1);
    AuditLog::record(
        audit_log,
        "command.exited",
        &format!(
            "program={program:?} exit_code={code} success={}",
            output.status.success()
        ),
    )
    .map_err(|error| format!("command completed but audit logging failed: {error}"))?;
    Ok(format!(
        "exit_code: {code}\nstdout:\n{}\nstderr:\n{}",
        output.stdout, output.stderr
    ))
}

fn authorize_tool(
    policy: &Policy,
    operation: Operation,
    resource: &str,
    command: Option<(&str, &[String])>,
    approvals: &mut ApprovalSession,
    audit_log: Option<&Path>,
) -> Result<(), String> {
    let audit_resource = command
        .map(|(program, args)| command_resource(program, args))
        .unwrap_or_else(|| resource.to_owned());
    let decision = command
        .map(|(program, args)| policy.decide_command(program, args))
        .unwrap_or_else(|| policy.decide(operation, resource));
    AuditLog::record(
        audit_log,
        "policy.decision",
        &format!("operation={operation:?} resource={audit_resource:?} decision={decision:?}"),
    )
    .map_err(|error| format!("audit log unavailable; operation denied: {error}"))?;
    let result = if decision == Decision::Ask
        && !approvals.is_remembered(operation, &audit_resource)
    {
        let (input, output) = open_terminal().map_err(|error| {
            format!("approval required but no controlling terminal is available; denied: {error}")
        })?;
        let mut input = BufReader::new(input);
        let mut output = BufWriter::new(output);
        match command {
            Some((program, args)) => {
                authorize_command_with_io(policy, program, args, approvals, &mut input, &mut output)
            }
            None => authorize_with_io(
                policy,
                operation,
                resource,
                approvals,
                &mut input,
                &mut output,
            ),
        }
    } else {
        let mut input = io::Cursor::new(&b""[..]);
        let mut output = io::sink();
        match command {
            Some((program, args)) => {
                authorize_command_with_io(policy, program, args, approvals, &mut input, &mut output)
            }
            None => authorize_with_io(
                policy,
                operation,
                resource,
                approvals,
                &mut input,
                &mut output,
            ),
        }
    };
    result.map_err(|error| {
        let event = if decision == Decision::Ask {
            "approval.denied"
        } else {
            "authorization.denied"
        };
        let _ = AuditLog::record(
            audit_log,
            event,
            &format!("operation={operation:?} resource={audit_resource:?}"),
        );
        error.to_string()
    })?;
    let event = if decision == Decision::Ask {
        "approval.granted"
    } else {
        "authorization.granted"
    };
    AuditLog::record(
        audit_log,
        event,
        &format!("operation={operation:?} resource={audit_resource:?}"),
    )
    .map_err(|error| format!("audit log unavailable after authorization: {error}"))
}

#[cfg(unix)]
fn open_terminal() -> io::Result<(std::fs::File, std::fs::File)> {
    let input = OpenOptions::new().read(true).open("/dev/tty")?;
    let output = OpenOptions::new().write(true).open("/dev/tty")?;
    Ok((input, output))
}

#[cfg(windows)]
fn open_terminal() -> io::Result<(std::fs::File, std::fs::File)> {
    let input = OpenOptions::new().read(true).open("CONIN$")?;
    let output = OpenOptions::new().write(true).open("CONOUT$")?;
    Ok((input, output))
}

#[cfg(not(any(unix, windows)))]
fn open_terminal() -> io::Result<(std::fs::File, std::fs::File)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interactive approval is unsupported on this platform",
    ))
}

fn required_string(arguments: &Value, key: &str) -> Result<String, String> {
    mapping_get(arguments, key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing or invalid string argument {key}"))
}

fn mapping_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_mapping()
        .and_then(|mapping| mapping.get(Value::String(key.to_owned())))
}

fn tool_response(id: &str, result: Result<String, String>) -> String {
    match result {
        Ok(text) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
            json_string(&text)
        ),
        Err(error) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":true}}}}",
            json_string(&error)
        ),
    }
}

fn json_error(id: &str, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        json_string(message)
    )
}

fn json_string(value: &str) -> String {
    let mut output = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if ch <= '\u{1f}' => output.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => output.push(ch),
        }
    }
    output.push('"');
    output
}

fn to_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => json_string(value),
        Value::Sequence(values) => format!(
            "[{}]",
            values.iter().map(to_json).collect::<Vec<_>>().join(",")
        ),
        Value::Mapping(mapping) => {
            let fields = mapping
                .iter()
                .filter_map(|(key, value)| {
                    key.as_str()
                        .map(|key| format!("{}:{}", json_string(key), to_json(value)))
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{fields}}}")
        }
        Value::Tagged(tagged) => to_json(&tagged.value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_string_escapes_protocol_control_characters() {
        assert_eq!(
            json_string("quote: \" slash: \\ line:\n"),
            "\"quote: \\\" slash: \\\\ line:\\n\""
        );
    }

    #[test]
    fn parses_json_rpc_and_lists_only_guarded_tools() {
        let policy = Policy::parse("version: 1\nrules: []").unwrap();
        let workspace = Workspace::open(std::env::current_dir().unwrap().as_path()).unwrap();
        let mut approvals = ApprovalSession::default();
        let response = handle_message(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#,
            &policy,
            &workspace,
            &mut approvals,
            false,
            None,
        )
        .unwrap();
        assert!(response.contains("\"read_file\""));
        assert!(response.contains("\"write_file\""));
        assert!(response.contains("\"run_command\""));
        assert!(!response.contains("\"delete_file\""));
    }

    #[test]
    fn ignores_notifications_without_writing_a_response() {
        let policy = Policy::parse("version: 1\nrules: []").unwrap();
        let workspace = Workspace::open(std::env::current_dir().unwrap().as_path()).unwrap();
        let mut approvals = ApprovalSession::default();
        assert!(handle_message(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &policy,
            &workspace,
            &mut approvals,
            false,
            None,
        )
        .is_none());
    }

    #[test]
    fn rejects_unknown_tools_as_tool_errors() {
        let policy = Policy::parse("version: 1\nrules: []").unwrap();
        let workspace = Workspace::open(std::env::current_dir().unwrap().as_path()).unwrap();
        let mut approvals = ApprovalSession::default();
        let response = handle_message(
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"unknown","arguments":{}}}"#,
            &policy,
            &workspace,
            &mut approvals,
            false,
            None,
        )
        .unwrap();
        assert!(response.contains("\"isError\":true"));
        assert!(response.contains("Unknown Haris tool"));
    }

    #[test]
    fn records_mcp_policy_denials_and_tool_failures() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let log = std::env::temp_dir().join(format!("haris-mcp-audit-{nonce}.jsonl"));
        let policy = Policy::parse("version: 1\nrules: []").unwrap();
        let workspace = Workspace::open(std::env::current_dir().unwrap().as_path()).unwrap();
        let mut approvals = ApprovalSession::default();
        let response = handle_message(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"secret.txt"}}}"#,
            &policy,
            &workspace,
            &mut approvals,
            false,
            Some(&log),
        )
        .unwrap();
        assert!(response.contains("\"isError\":true"));
        let verified = AuditLog::verify(&log).unwrap();
        assert_eq!(verified.records, 4);
        let stored = fs::read_to_string(&log).unwrap();
        assert!(stored.contains("policy.decision"));
        assert!(stored.contains("authorization.denied"));
        assert!(stored.contains("mcp.tool_call.failed"));
        fs::remove_file(log).unwrap();
    }
}
