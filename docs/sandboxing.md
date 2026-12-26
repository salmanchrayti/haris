# Optional OS-level sandboxing (Phase 8)

Haris can optionally place command execution inside an operating-system
sandbox. The existing policy decision and human approval happen first; the
sandbox is an additional restriction, not a replacement for policy.

## Linux: Bubblewrap

Install Bubblewrap (bwrap) using your distribution's package manager, then
opt in per invocation:

~~~sh
haris run --sandbox --policy ./haris.yml --workspace ./project -- git status
haris mcp --sandbox --policy ./haris.yml --workspace ./project
~~~

The Linux adapter uses Bubblewrap to create new namespaces, including a
network namespace, and exposes only a limited runtime:
- /usr is mounted read-only.
- The selected workspace is mounted at /workspace and is writable.
- /dev, /proc, and a temporary /tmp are provided inside the sandbox.
- The environment is cleared and replaced with a small fixed set of variables.
- The executable must resolve inside the workspace or /usr.
- The process starts in /workspace; other host paths are not mounted.

The adapter does not silently fall back. If Bubblewrap is missing, user
namespaces are unavailable, the executable cannot be resolved safely, or
sandbox setup fails, the command fails instead of running without isolation.

## Platform support

- Linux: Bubblewrap adapter implemented; requires a working bwrap installation
  and kernel/user-namespace configuration that permits it.
- macOS: no adapter in this phase. --sandbox fails closed.
- Windows: no adapter in this phase. --sandbox fails closed.

## Important limits

This is defense in depth, not a security guarantee against kernel exploits,
host administrators, unsafe kernel configuration, or vulnerabilities in
Bubblewrap. The workspace is intentionally writable, so a process can alter
its contents. The process can still consume host resources unless separately
limited. This adapter does not provide CPU, memory, process-count, or disk
quotas.

The sandbox applies to command execution, including MCP run_command, only
when --sandbox is explicitly supplied. File tools continue to use Haris's
existing workspace path checks. Those checks still have the documented
time-of-check/time-of-use limitations.

Never infer that a command was sandboxed merely because Haris ran it. Use
--sandbox explicitly and verify Bubblewrap is installed and functioning on
the host.
