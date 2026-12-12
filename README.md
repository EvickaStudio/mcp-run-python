<div align="center">
  <h1>MCP Run Python Hardened (<code>mcp-run-python-hardened</code>)</h1>
</div>
<div align="center">
  Hardened community fork of <a href="https://github.com/pydantic/mcp-run-python"><code>pydantic/mcp-run-python</code></a> with fixes for publicly disclosed CVEs and additional sandbox/HTTP security hardening.
</div>
<br/>

---

## About This Hardened Fork

The upstream [`pydantic/mcp-run-python`](https://github.com/pydantic/mcp-run-python) repository was archived on January 30, 2026, leaving publicly disclosed security vulnerabilities unpatched in versions `<= 0.0.22`.

This fork (`mcp-run-python-hardened`, starting at `v0.1.0`) exists for developers and projects that still depend on `mcp-run-python` and want a drop-in, hardened replacement without the currently disclosed CVEs. See [SECURITY.md](SECURITY.md) for the security policy and vulnerability reporting details.

### What Was Fixed & Hardened

- **CVE-2026-25905 (Sandbox Escape / MCP Server Takeover / Tool Shadowing):** Pyodide execution was moved out of the MCP server process into **fresh, disposable Deno subprocesses** (one OS process & V8 isolate per execution, with an optional single pre-warmed unused worker for low latency). Untrusted Python/JS code can no longer reach the `McpServer`, shadow tools, or poison state across runs.
- **CVE-2026-25904 (SSRF / Localhost & Internal Network Access):** Outbound networking is now **disabled by default** (`--deny-net`, `allow_networking=False`). When explicitly opted in (`--allow-networking` / `allow_networking=True`), loopback, RFC 1918 private networks, link-local, and cloud metadata ranges (`localhost`, `*.localhost`, `*.local`, `*.internal`, `metadata.google.internal`, `127.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `[::1]`, `[::]`) remain blocked via Deno `--deny-net`, and an explicit `--allowed-hosts` / `allowed_hosts` allowlist is supported.
- **Dependency CVE Upgrades:** Updated `@modelcontextprotocol/sdk` (`1.17.5` → `1.32.2`, addressing CVE-2025-66414, CVE-2026-0621, CVE-2026-111767–111771) and Python `mcp` (`1.13.1` → `1.30.0`, addressing CVE-2026-59951, CVE-2026-115563, CVE-2026-116685), along with transitive dependencies.
- **Offline PyPI Dependency Caching:** Pure-Python PyPI packages (such as `email-validator`) installed during environment setup are bundled into read-only local cache so they run completely offline with `--deny-net` and `--deny-write`.
- **Resource & DoS Protections:** Enforces per-execution wall-clock timeouts (`--timeout`, default `30s`), stdout/stderr byte caps (`--max-output-bytes`, default `1 MiB`), and cross-platform worker memory caps (`--memory-limit-mb`, default `512 MB`, enforcing both V8 `--max-old-space-size` and `--wasm-max-mem-pages` for Python/WASM linear memory), automatically killing and reaping workers on timeout or limit breach.
- **HTTP Transport Hardening:** Binds to `127.0.0.1` by default (`--host`), validates `Host` and `Origin` headers against DNS rebinding and cross-origin attacks, caps HTTP request body size (`2 MiB`), handles malformed JSON safely, isolates stateful HTTP sessions with per-session `McpServer` instances in a `Map` (avoiding prototype key collisions), and enforces session limits & idle TTL eviction.
- **Input, Environment & Output Hardening:** Validates PEP 508 dependency specifiers (blocking untrusted wheel URLs and flag injection by default), strips host secrets from subprocess environments, escapes all MCP XML wrapper tags (including multiline variants), and cleans up temporary root directories completely.

### Security Scope & Upstream Context

> [!IMPORTANT]
> While this fork fixes the known CVEs and isolates the MCP server from untrusted Python execution via disposable Deno subprocesses, **Pyodide + Deno is still a software-level sandbox** (not a hardware hypervisor).
>
> - For single-user / trusted-host AI workflows with networking disabled (the default), this provides strong isolation against accidental or malicious code execution.
> - For hostile multi-tenant workloads, run the service inside an OS container (`--network=none`, `--read-only`, cgroup memory/CPU limits) or a microVM, or evaluate upstream's successor project [Monty](https://github.com/pydantic/monty).
> - If you enable `allow_networking=True` without an explicit `allowed_hosts` allowlist, note that DNS rebinding against arbitrary external domains can still bypass hostname/IP-based `--deny-net` rules; prefer keeping networking disabled or specifying `allowed_hosts`.

---

## Installation

You need both Python (`>=3.10`) and [Deno](https://deno.com/) (`>=2.x`) installed.

```bash
pip install mcp-run-python-hardened
# or with uv
uv add mcp-run-python-hardened
```

Or run directly without installing via `uvx`:

```bash
uvx mcp-run-python-hardened stdio
```

> [!NOTE]
> `mcp-run-python-hardened` provides the drop-in `mcp_run_python` Python package and both `mcp-run-python-hardened` and `mcp-run-python` CLI commands. Uninstall the archived upstream `mcp-run-python` package before installing this fork so they do not conflict in the same environment.

## Features

- **Process-Isolated Execution**: Runs each Python snippet in a fresh, disposable Pyodide + Deno subprocess with least-privilege permissions (`--deny-net`, `--deny-write`, `--deny-env`, `--deny-run`, `--deny-ffi`, `--deny-sys`)
- **Offline Package Management**: Installs dependencies in a separate preparation phase and caches both built-in Pyodide wheels and pure-Python PyPI packages for read-only, offline execution
- **Complete Results**: Captures standard output, standard error, and return values
- **Asynchronous Support**: Runs async code properly
- **Bounded Execution**: Built-in timeouts, output limits, and worker memory limits

_(Originally created by Samuel Colvin / Pydantic as part of [Pydantic AI](https://github.com/pydantic/pydantic-ai).)_

## Usage

### CLI Usage (Secure by Default)

Networking is **disabled by default**, and HTTP modes bind to **`127.0.0.1`** by default:

```bash
mcp-run-python-hardened [-h] [--version] [--host HOST] [--port PORT] [--deps DEPS] \
  [--allow-networking] [--allowed-hosts HOSTS] \
  [--timeout SECONDS] [--max-output-bytes BYTES] [--memory-limit-mb MB] \
  {stdio,streamable-http,streamable-http-stateless,example}
```

Modes:

- `stdio` runs the server with the
  [Stdio MCP transport](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#stdio) — suitable for
  running the process as a subprocess locally
- `streamable-http` runs the server with the
  [Streamable HTTP MCP transport](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http)
  on `127.0.0.1:3001` by default (use `--host` / `--port` to override)
- `streamable-http-stateless` runs the server with Streamable HTTP transport in stateless mode (no server-to-client notifications)
- `example` runs a minimal Python script using `numpy`: `mcp-run-python-hardened --deps numpy example`

If you explicitly need outbound HTTP access inside sandboxed code, restrict it to an allowlist:

```bash
mcp-run-python-hardened --deps httpx --allow-networking --allowed-hosts api.example.com stdio
```

## Usage with Pydantic AI

```python
import asyncio
from fastmcp.client.transports.stdio import StdioTransport
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPToolset
from mcp_run_python import async_prepare_deno_env


async def main():
    # Networking is disabled by default; each execution runs in a disposable Deno subprocess.
    async with async_prepare_deno_env('stdio', timeout_seconds=15) as deno_env:
        server = MCPToolset(
            StdioTransport(
                'deno',
                args=deno_env.args,
                cwd=str(deno_env.cwd),
                env=deno_env.env,
            ),
            init_timeout=20,
        )
        agent = Agent('claude-3-5-haiku-latest', toolsets=[server])
        async with agent:
            result = await agent.run('How many days between 2000-01-01 and 2025-03-18?')
        print(result.output)


if __name__ == '__main__':
    asyncio.run(main())
```

## Usage in Code with `code_sandbox`

`mcp-run-python-hardened` includes the `code_sandbox` helper backed by the same isolated stdio MCP server:

```python
import asyncio
from mcp_run_python import code_sandbox

code = """
import numpy
a = numpy.array([1, 2, 3])
print(a)
a
"""


async def main():
    # Secure defaults: allow_networking=False, timeout_seconds=30.0,
    # max_output_bytes=1_048_576, memory_limit_mb=512
    async with code_sandbox(dependencies=['numpy'], timeout_seconds=10) as sandbox:
        result = await sandbox.eval(code)
        print(result)


if __name__ == '__main__':
    asyncio.run(main())
```

To allow outbound requests to specific external hosts only:

```python
async with code_sandbox(
    dependencies=['httpx'],
    allow_networking=True,
    allowed_hosts=['api.github.com'],
) as sandbox:
    result = await sandbox.eval('import httpx; ...')
```

## Logging

MCP Run Python supports emitting stdout and stderr from Python execution as [MCP logging messages](https://modelcontextprotocol.io/specification/2025-06-18/basic/utilities/logging).

For logs to be emitted you must set the logging level when connecting to the server. By default, the log level is set to the highest level, `emergency`.

## Dependencies

`mcp_run_python` uses a two-step process to install dependencies while preventing sandboxed code from modifying the filesystem or reaching the network:

1. During preparation (`noop`), `deno` runs once with `--allow-net` and `--allow-write=./node_modules` to download Pyodide wheels and bundle newly installed pure-Python PyPI packages into `./node_modules`. Dependency specifiers are validated against PEP 508 (blocking arbitrary wheel URLs by default).
2. During execution, the MCP server spawns a fresh, disposable `deno` worker subprocess per tool call with `--cached-only`, read-only `--allow-read=./node_modules,./src`, `--deny-write`, `--deny-env`, `--deny-run`, `--deny-ffi`, `--deny-sys`, and `--deny-net` (unless networking is explicitly enabled).

---

## AI Development Disclaimer

The security fixes, process-isolation changes, and CVE regression tests in this fork were primarily developed with **Gemini 4 Neon**, with all changes and security behaviors verified against the test suite.
