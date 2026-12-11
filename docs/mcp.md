# MCP proxy

Phase 7 adds a Model Context Protocol server over newline-delimited JSON-RPC on
standard input and standard output.

## Start the server

Build Haris, then configure an MCP client to launch:

\`\`\`sh
haris mcp --policy ./haris.yml --workspace ./project
\`\`\`

The policy and workspace are selected when the server starts and remain fixed
for that process. Restart the server to load changed policy contents or use a
different workspace. Standard output is reserved for MCP protocol messages;
diagnostics are written to standard error.

## Exposed tools

| Tool | Arguments | Policy operation | Behavior |
| --- | --- | --- | --- |
| \`read_file\` | \`path\` | \`file_read\` | Reads a workspace-relative file; returned text is best-effort redacted. |
| \`write_file\` | \`path\`, \`contents\` | \`file_write\` | Writes UTF-8 text to a workspace-relative file. |
| \`run_command\` | \`program\`, \`args\` | \`command\` | Runs the executable directly, without shell parsing; output is best-effort redacted. |

The policy resource is the exact relative path for file tools and the exact
executable string for command tools. Unmatched requests are denied. Absolute
paths, parent traversal, and symlink components remain rejected by the
workspace layer. Command arguments are passed as an array and are never
interpreted by a shell.

For example:

\`\`\`yaml
version: 1
rules:
  - name: read-source
    operation: file_read
    resource: src/main.rs
    decision: allow
  - name: edit-notes
    operation: file_write
    resource: notes.txt
    decision: ask
  - name: allow-git-status
    operation: command
    resource: git
    arguments: [status]
    decision: allow
\`\`\`

## Human approval

Rules marked \`ask\` use the existing approval choices: allow once, remember the
exact operation/resource pair for this server process, or deny. The approval
prompt is sent to the controlling terminal (\`/dev/tty\` on Unix-like systems or
\`CONIN$\`/\`CONOUT$\` on Windows), never to MCP stdin/stdout. If no controlling
terminal is available, the request is denied. Remembered approvals remain
process-local and do not override an explicit deny rule.

## Client configuration example

See [Claude Desktop example configuration](../examples/mcp/claude_desktop_config.json).
Replace the executable, policy, and workspace paths with absolute paths on the
machine running Haris. The example uses Windows path syntax; adapt the paths
for macOS or Linux.

## Security boundaries and limitations

- This is a local stdio MCP server, not a network listener.
- The server exposes only the three listed tools; it does not expose arbitrary
  filesystem roots or a shell command string.
- The YAML policy is loaded once at startup. There is no live policy reload.
- File path validation is defense in depth and remains susceptible to
  time-of-check/time-of-use races if another process can concurrently mutate
  the workspace.
- Child processes still run with the Haris process's operating-system
  privileges. The workspace working directory is not process isolation.
- Command stdin is disconnected in MCP mode so a child cannot consume MCP
  protocol messages. Interactive commands are therefore not supported.
- Secret redaction is heuristic and best-effort, not comprehensive DLP.
- Network policy rules are not enforced by this phase.

Do not treat MCP mode as an operating-system sandbox or rely on it alone to
protect sensitive systems. Phase 8 addresses optional platform-specific
sandboxing and will document its guarantees and limitations separately.
