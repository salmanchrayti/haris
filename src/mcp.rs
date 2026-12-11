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
    approval::{authorize_with_io, ApprovalSession},
    policy::{Decision, Operation, Policy},
    workspace::Workspace,
};

const PROTOCOL_VERSION: &str = "2024-11-05";

pub fn run_server(
    policy_path: &Path,
    workspace_path: &Path,
    sandboxed: bool,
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
        if let Some(response) =
            handle_message(&line, &policy, &workspace, &mut approvals, sandboxed)
        {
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
            let result = match name {
                Some("read_file") => call_read(arguments, policy, workspace, approvals),
                Some("write_file") => call_write(arguments, policy, workspace, approvals),
                Some("run_command") => {
                    call_command(arguments, policy, workspace, approvals, sandboxed)
                }
                Some(other) => Err(format!("Unknown Haris tool: {other}")),
                None => Err("tools/call requires params.name".to_owned()),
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
) -> Result<String, String> {
    let path = required_string(arguments, "path")?;
    authorize_tool(policy, Operation::FileRead, &path, approvals)?;
    workspace
        .read_file(Path::new(&path))
        .map_err(|error| error.to_string())
}

fn call_write(
    arguments: &Value,
    policy: &Policy,
    workspace: &Workspace,
    approvals: &mut ApprovalSession,
) -> Result<String, String> {
    let path = required_string(arguments, "path")?;
    let contents = required_string(arguments, "contents")?;
    authorize_tool(policy, Operation::FileWrite, &path, approvals)?;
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

    authorize_tool(policy, Operation::Command, &program, approvals)?;
    let output = if sandboxed {
        workspace.run_command_captured_sandboxed(&program, &args)
    } else {
        workspace.run_command_captured(&program, &args)
    }
    .map_err(|error| error.to_string())?;
    let code = output.status.code().unwrap_or(-1);
    Ok(format!(
        "exit_code: {code}\nstdout:\n{}\nstderr:\n{}",
        output.stdout, output.stderr
    ))
}

fn authorize_tool(
    policy: &Policy,
    operation: Operation,
    resource: &str,
    approvals: &mut ApprovalSession,
) -> Result<(), String> {
    if policy.decide(operation, resource) == Decision::Ask
        && !approvals.is_remembered(operation, resource)
    {
        let (input, output) = open_terminal().map_err(|error| {
            format!("approval required but no controlling terminal is available; denied: {error}")
        })?;
        let mut input = BufReader::new(input);
        let mut output = BufWriter::new(output);
        authorize_with_io(
            policy,
            operation,
            resource,
            approvals,
            &mut input,
            &mut output,
        )
        .map_err(|error| error.to_string())
    } else {
        let mut no_input = io::Cursor::new(&b""[..]);
        let mut no_output = io::sink();
        authorize_with_io(
            policy,
            operation,
            resource,
            approvals,
            &mut no_input,
            &mut no_output,
        )
        .map_err(|error| error.to_string())
    }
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
        )
        .unwrap();
        assert!(response.contains("\"isError\":true"));
        assert!(response.contains("Unknown Haris tool"));
    }
}
