import asyncio
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import AsyncGenerator, Callable, Generator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Literal, ParamSpec, TypeVar, cast

__all__ = 'DenoEnv', 'async_prepare_deno_env', 'prepare_deno_env', 'run_mcp_server'

logger = logging.getLogger(__name__)
LoggingLevel = Literal['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency']
Mode = Literal['stdio', 'streamable_http', 'streamable_http_stateless', 'example']
LogHandler = Callable[[LoggingLevel, str], None]

DEFAULT_HTTP_HOST = '127.0.0.1'
DEFAULT_HTTP_PORT = 3001
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_OUTPUT_BYTES = 1_048_576
DEFAULT_MEMORY_LIMIT_MB = 512

# Strict PEP 508 package specifier without direct URLs (`@ https://...`) or CLI flags.
_SAFE_DEP_RE = re.compile(
    r'^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
    r'(?:\[[A-Za-z0-9._,-]+\])?'
    r'(?:\s*(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*_+!-]+'
    r'(?:\s*,\s*(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*_+!-]+)*)?$'
)
_SAFE_HOST_RE = re.compile(r'^[A-Za-z0-9.*_:\[\]-]+$')

_SAFE_RUNTIME_ENV_KEYS = (
    'PATH',
    'DENO_DIR',
    'HOME',
    'XDG_CACHE_HOME',
    'LOCALAPPDATA',
    'USERPROFILE',
    'TMPDIR',
    'TMP',
    'TEMP',
    'SYSTEMROOT',
)
_SAFE_INSTALL_ENV_KEYS = (
    *_SAFE_RUNTIME_ENV_KEYS,
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'NO_PROXY',
    'http_proxy',
    'https_proxy',
    'no_proxy',
    'SSL_CERT_FILE',
    'SSL_CERT_DIR',
    'DENO_CERT',
)
_DENO_HOST_ENV_ALLOW = 'DENO_DIR,HOME,XDG_CACHE_HOME,LOCALAPPDATA,USERPROFILE,TMPDIR,TMP,TEMP'


def _sanitized_env(*, include_proxy: bool = False) -> dict[str, str]:
    """Return a minimal environment without host secrets (API keys, tokens, credentials)."""
    keys = _SAFE_INSTALL_ENV_KEYS if include_proxy else _SAFE_RUNTIME_ENV_KEYS
    return {k: v for k in keys if (v := os.environ.get(k)) is not None}


def _validate_dependencies(
    dependencies: list[str] | None,
    *,
    allow_untrusted_dep_urls: bool = False,
) -> list[str] | None:
    if dependencies is None:
        return None
    validated: list[str] = []
    for raw in dependencies:
        dep = raw.strip()
        if not dep:
            continue
        if ',' in dep or dep.startswith('-') or any(ord(c) < 32 for c in dep):
            raise ValueError(f'Invalid dependency specifier: {raw!r}')
        if not allow_untrusted_dep_urls:
            lower = dep.lower()
            if '://' in lower or '@' in dep or lower.startswith(('git+', 'file:', 'http:', 'https:')):
                raise ValueError(
                    f'URL-based dependency {raw!r} is blocked by default; '
                    'set allow_untrusted_dep_urls=True to explicitly allow wheel URLs.'
                )
            if not _SAFE_DEP_RE.match(dep):
                raise ValueError(f'Invalid dependency specifier: {raw!r}')
        validated.append(dep)
    return validated


def _validate_hosts(hosts: list[str] | None) -> list[str]:
    if not hosts:
        return []
    validated: list[str] = []
    for raw in hosts:
        host = raw.strip()
        if not host or host.startswith('-') or ',' in host or not _SAFE_HOST_RE.match(host):
            raise ValueError(f'Invalid host specification: {raw!r}')
        validated.append(host)
    return validated


def _format_host_port_allow(host: str, port: int) -> str:
    if host == 'localhost':
        return f'localhost:{port},127.0.0.1:{port},[::1]:{port}'
    if ':' in host and not host.startswith('['):
        return f'[{host}]:{port}'
    return f'{host}:{port}'


def _deno_executable_allowlist() -> str:
    if deno_path := shutil.which('deno'):
        real_path = os.path.realpath(deno_path)
        return ','.join(dict.fromkeys([real_path, deno_path, 'deno']))
    return 'deno'


def run_mcp_server(
    mode: Mode,
    *,
    http_host: str = DEFAULT_HTTP_HOST,
    http_port: int | None = None,
    dependencies: list[str] | None = None,
    return_mode: Literal['json', 'xml'] = 'xml',
    deps_log_handler: LogHandler | None = None,
    allow_networking: bool = False,
    allowed_hosts: list[str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    prewarm: bool = True,
    allow_untrusted_dep_urls: bool = False,
    verbose: bool = False,
) -> int:
    """Install dependencies then run the mcp-run-python server.

    Args:
        mode: The mode to run the server in.
        http_host: The host interface to bind if mode is `streamable_http*` (default `127.0.0.1`).
        http_port: The port to run the server on if mode is `streamable_http*`.
        dependencies: The dependencies to install.
        return_mode: The mode to return tool results in.
        deps_log_handler: Optional function to receive logs emitted while installing dependencies.
        allow_networking: Whether to allow outbound public networking when running Python code (default `False`).
        allowed_hosts: Optional allowlist of external hostnames/ports when `allow_networking=True`.
        timeout_seconds: Per-execution timeout in seconds.
        max_output_bytes: Maximum stdout/stderr bytes captured per execution.
        memory_limit_mb: V8 memory limit in MB per disposable worker subprocess (`0` disables the V8 cap).
        prewarm: Whether to keep one fresh unused worker subprocess pre-warmed for lower latency.
        allow_untrusted_dep_urls: Whether to permit URL-based wheel specifiers during dependency installation.
        verbose: Log deno outputs to CLI.
    """
    stdout, stderr = (sys.stdout, sys.stderr) if verbose else (None, None)

    with prepare_deno_env(
        mode,
        dependencies=dependencies,
        http_host=http_host,
        http_port=http_port,
        return_mode=return_mode,
        deps_log_handler=deps_log_handler,
        allow_networking=allow_networking,
        allowed_hosts=allowed_hosts,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        memory_limit_mb=memory_limit_mb,
        prewarm=prewarm,
        allow_untrusted_dep_urls=allow_untrusted_dep_urls,
    ) as env:
        if mode in ('streamable_http', 'streamable_http_stateless'):
            effective_port = http_port if http_port is not None else DEFAULT_HTTP_PORT
            logger.info('Running mcp-run-python via %s on %s:%d...', mode, http_host, effective_port)
        else:
            logger.info('Running mcp-run-python via %s...', mode)

        try:
            p = subprocess.run(('deno', *env.args), cwd=env.cwd, env=env.env, stdout=stdout, stderr=stderr, check=False)
        except KeyboardInterrupt:  # pragma: no cover
            logger.warning('Server stopped.')
            return 0
        else:
            return p.returncode


@dataclass
class DenoEnv:
    cwd: Path
    args: list[str]
    env: dict[str, str] = field(default_factory=_sanitized_env)


@contextmanager
def prepare_deno_env(
    mode: Mode,
    *,
    http_host: str = DEFAULT_HTTP_HOST,
    http_port: int | None = None,
    dependencies: list[str] | None = None,
    return_mode: Literal['json', 'xml'] = 'xml',
    deps_log_handler: LogHandler | None = None,
    allow_networking: bool = False,
    allowed_hosts: list[str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    prewarm: bool = True,
    allow_untrusted_dep_urls: bool = False,
) -> Generator[DenoEnv, None, None]:
    """Prepare the deno environment for running the mcp-run-python server with Deno.

    Copies deno files to a new directory and installs dependencies.

    Exiting the context manager will remove the temporary directory used for the deno environment.
    """
    validated_deps = _validate_dependencies(dependencies, allow_untrusted_dep_urls=allow_untrusted_dep_urls)
    validated_hosts = _validate_hosts(allowed_hosts)
    if validated_hosts and not allow_networking:
        raise ValueError('allowed_hosts can only be specified when allow_networking=True')
    if not http_host or http_host.startswith('-') or ',' in http_host or not _SAFE_HOST_RE.match(http_host):
        raise ValueError(f'Invalid http_host: {http_host!r}')
    if http_port is not None and not (1 <= http_port <= 65535):
        raise ValueError(f'Invalid http_port: {http_port}')
    if timeout_seconds <= 0:
        raise ValueError(f'timeout_seconds must be positive, got {timeout_seconds}')
    if max_output_bytes <= 0:
        raise ValueError(f'max_output_bytes must be positive, got {max_output_bytes}')
    if memory_limit_mb < 0:
        raise ValueError(f'memory_limit_mb must be non-negative, got {memory_limit_mb}')

    if allow_networking and not validated_hosts:
        logger.warning(
            'Outbound networking is enabled for sandboxed Python code without an allowed_hosts allowlist. '
            'Loopback, private, and cloud metadata ranges are blocked via Deno --deny-net, '
            'but DNS rebinding remains possible against arbitrary external domains; '
            'consider passing allowed_hosts or keeping allow_networking=False.'
        )
    if mode in ('streamable_http', 'streamable_http_stateless') and http_host in ('0.0.0.0', '::'):
        logger.warning(
            'Binding unauthenticated MCP HTTP server to %s exposes code execution on all network interfaces.',
            http_host,
        )

    temp_root = Path(tempfile.mkdtemp(prefix='mcp-run-python-'))
    cwd = temp_root / 'mcp-run-python'
    try:
        src = Path(__file__).parent / 'deno'
        logger.debug('Copying from %s to %s...', src, cwd)
        shutil.copytree(src, cwd, ignore=shutil.ignore_patterns('node_modules'))
        logger.info('Installing dependencies %s...', validated_deps)

        args = 'deno', *_deno_install_args(validated_deps)
        p = subprocess.Popen(
            args,
            cwd=cwd,
            env=_sanitized_env(include_proxy=True),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        stdout: list[str] = []
        if p.stdout is not None:
            for line in p.stdout:
                line = line.strip()
                if deps_log_handler:
                    parts = line.split('|', 1)
                    level, msg = parts if len(parts) == 2 else ('info', line)
                    deps_log_handler(cast(LoggingLevel, level), msg)
                stdout.append(line)
        p.wait()
        if p.returncode != 0:
            raise RuntimeError(f'`deno run ...` returned a non-zero exit code {p.returncode}: {"".join(stdout)}')

        run_args = _deno_run_args(
            mode,
            http_host=http_host,
            http_port=http_port,
            dependencies=validated_deps,
            return_mode=return_mode,
            allow_networking=allow_networking,
            allowed_hosts=validated_hosts,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            memory_limit_mb=memory_limit_mb,
            prewarm=prewarm,
        )
        yield DenoEnv(cwd, run_args, _sanitized_env(include_proxy=False))

    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


@asynccontextmanager
async def async_prepare_deno_env(
    mode: Mode,
    *,
    http_host: str = DEFAULT_HTTP_HOST,
    http_port: int | None = None,
    dependencies: list[str] | None = None,
    return_mode: Literal['json', 'xml'] = 'xml',
    deps_log_handler: LogHandler | None = None,
    allow_networking: bool = False,
    allowed_hosts: list[str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    prewarm: bool = True,
    allow_untrusted_dep_urls: bool = False,
) -> AsyncGenerator[DenoEnv, None]:
    """Async variant of `prepare_deno_env`."""
    ct = await _asyncify(
        prepare_deno_env,
        mode,
        http_host=http_host,
        http_port=http_port,
        dependencies=dependencies,
        return_mode=return_mode,
        deps_log_handler=deps_log_handler,
        allow_networking=allow_networking,
        allowed_hosts=allowed_hosts,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        memory_limit_mb=memory_limit_mb,
        prewarm=prewarm,
        allow_untrusted_dep_urls=allow_untrusted_dep_urls,
    )
    try:
        yield await _asyncify(ct.__enter__)
    finally:
        await _asyncify(ct.__exit__, None, None, None)


def _deno_install_args(dependencies: list[str] | None = None) -> list[str]:
    args = [
        'run',
        '--no-prompt',
        '--allow-net',
        '--allow-read=./node_modules,./src',
        '--allow-write=./node_modules',
        '--deny-env',
        '--deny-run',
        '--deny-ffi',
        '--deny-sys',
        '--node-modules-dir=auto',
        'src/main.ts',
        'noop',
    ]
    if dependencies:
        args.append(f'--deps={",".join(dependencies)}')
    return args


def _deno_run_args(
    mode: Mode,
    *,
    http_host: str = DEFAULT_HTTP_HOST,
    http_port: int | None = None,
    dependencies: list[str] | None = None,
    return_mode: Literal['json', 'xml'] = 'xml',
    allow_networking: bool = False,
    allowed_hosts: list[str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    prewarm: bool = True,
) -> list[str]:
    is_http = mode in ('streamable_http', 'streamable_http_stateless')
    if http_port is not None and not is_http:
        raise ValueError('Port is only supported for `streamable_http` modes')

    args = [
        'run',
        '--no-prompt',
        '--cached-only',
        '--node-modules-dir=auto',
        '--allow-read=./node_modules,./src',
        f'--allow-env={_DENO_HOST_ENV_ALLOW}',
        f'--allow-run={_deno_executable_allowlist()}',
        '--deny-write',
        '--deny-ffi',
        '--deny-sys',
    ]

    if is_http:
        effective_port = http_port if http_port is not None else DEFAULT_HTTP_PORT
        args.append(f'--allow-net={_format_host_port_allow(http_host, effective_port)}')
    else:
        args.append('--deny-net')

    args += [
        'src/main.ts',
        mode,
        f'--return-mode={return_mode}',
        f'--timeout-ms={int(timeout_seconds * 1000)}',
        f'--max-output-bytes={max_output_bytes}',
        f'--memory-limit-mb={memory_limit_mb}',
    ]
    if not prewarm:
        args.append('--no-prewarm')
    if allow_networking:
        args.append('--allow-networking')
        if allowed_hosts:
            args.append(f'--allowed-hosts={",".join(allowed_hosts)}')
    if dependencies:
        args.append(f'--deps={",".join(dependencies)}')
    if is_http:
        args.append(f'--host={http_host}')
        if http_port is not None:
            args.append(f'--port={http_port}')
    return args


P = ParamSpec('P')
T = TypeVar('T')


async def _asyncify(func: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    return await asyncio.get_event_loop().run_in_executor(None, partial(func, *args, **kwargs))
