# Security Policy

## Supported Versions

This repository (`mcp-run-python-hardened`) is a hardened community fork of the archived `pydantic/mcp-run-python` package.

| Version | Supported |
| ------- | --------- |
| `>= 0.1.0` | Yes |
| `<= 0.0.22` (archived upstream) | No — vulnerable to CVE-2026-25904, CVE-2026-25905, and outdated MCP SDK CVEs |

## Vulnerabilities Addressed in This Fork

- **CVE-2026-25904** (SSRF / Localhost & Internal Network Access): Outbound networking is disabled by default (`--deny-net`). When explicitly enabled, loopback, RFC 1918, link-local, and cloud metadata ranges remain blocked via Deno `--deny-net`, and an explicit `--allowed-hosts` allowlist is supported.
- **CVE-2026-25905** (Sandbox Escape & MCP Server Takeover): Untrusted Python/Pyodide code runs in disposable, single-use Deno subprocesses isolated from the MCP server's OS process and V8 isolate, with least-privilege permissions (`--deny-write`, `--deny-env`, `--deny-run`, `--deny-ffi`, `--deny-sys`, `--deny-net` by default).
- **MCP SDK Dependency CVEs**: Upgraded `@modelcontextprotocol/sdk` to `1.32.x` and Python `mcp` to `1.30.x`.
- **Additional Hardening**: HTTP `127.0.0.1` default binding, `Host`/`Origin` DNS rebinding protection, HTTP body size cap (`2 MiB`), safe JSON error handling, per-session stateful `McpServer` isolation with session cap and idle TTL, execution wall-clock timeouts, stdout/stderr byte caps, cross-platform worker memory caps (V8 `--max-old-space-size` + `--wasm-max-mem-pages` covering Python/WASM linear memory), PEP 508 dependency validation, sanitized subprocess environments, and XML wrapper tag escaping.

## Reporting a Vulnerability

If you discover a security vulnerability in `mcp-run-python-hardened`, please **do not** open a public issue.

Instead, report it privately via one of the following:
- **GitHub Security Advisories:** [Report a vulnerability](https://github.com/EvickaStudio/mcp-run-python/security/advisories/new)
- **Email:** `me@evicka.de`

Please include:
- Affected version (`mcp-run-python-hardened --version`) and Deno version (`deno --version`)
- A clear description of the vulnerability and its impact
- Steps or minimal configuration needed to reproduce the issue

## Security Scope & Deployment Advice

`mcp-run-python-hardened` relies on OS process isolation + Deno's permission sandbox + WebAssembly (Pyodide). While this isolates the MCP server from untrusted code and blocks the disclosed CVEs, it is still a software-level sandbox:

- Keep networking disabled (`allow_networking=False`, the default) whenever possible.
- If you must enable outbound networking, prefer an explicit `allowed_hosts` allowlist rather than unrestricted internet access (arbitrary external domains can still perform DNS rebinding).
- For hostile multi-tenant workloads, run `mcp-run-python-hardened` inside an OS container (`--network=none`, `--read-only`, cgroup memory/CPU limits) or a microVM.
