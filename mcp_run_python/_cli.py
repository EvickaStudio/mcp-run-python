from __future__ import annotations as _annotations

import argparse
import logging
import sys
from collections.abc import Sequence

from . import __version__
from .main import (
    DEFAULT_HTTP_HOST,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MEMORY_LIMIT_MB,
    DEFAULT_TIMEOUT_SECONDS,
    LoggingLevel,
    run_mcp_server,
)


def cli():
    sys.exit(cli_logic())


def cli_logic(args_list: Sequence[str] | None = None) -> int:
    """Run the CLI."""
    parser = argparse.ArgumentParser(
        prog='mcp-run-python-hardened',
        description=f'mcp-run-python-hardened CLI v{__version__}\n\nHardened MCP server for running untrusted Python code.\n',
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        '--host',
        default=DEFAULT_HTTP_HOST,
        help=f'Host interface to bind HTTP server on, default {DEFAULT_HTTP_HOST}.',
    )
    parser.add_argument('--port', type=int, help='Port to run the server on, default 3001.')
    parser.add_argument('--deps', '--dependencies', help='Comma separated list of dependencies to install')
    parser.add_argument(
        '--allow-networking',
        action='store_true',
        help='Allow outbound public networking during execution of python code (private/loopback ranges remain blocked)',
    )
    parser.add_argument(
        '--allowed-hosts',
        help='Comma separated allowlist of external hosts when --allow-networking is enabled',
    )
    parser.add_argument(
        '--disable-networking',
        action='store_true',
        help='Disable networking during execution of python code (now the default; overrides --allow-networking)',
    )
    parser.add_argument(
        '--timeout',
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f'Per-execution timeout in seconds, default {DEFAULT_TIMEOUT_SECONDS}.',
    )
    parser.add_argument(
        '--max-output-bytes',
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f'Maximum stdout/stderr bytes per execution, default {DEFAULT_MAX_OUTPUT_BYTES}.',
    )
    parser.add_argument(
        '--memory-limit-mb',
        type=int,
        default=DEFAULT_MEMORY_LIMIT_MB,
        help=f'V8 memory limit in MB per worker subprocess (0 disables), default {DEFAULT_MEMORY_LIMIT_MB}.',
    )
    parser.add_argument('--verbose', action='store_true', help='Enable verbose logging')
    parser.add_argument('--version', action='store_true', help='Show version and exit')
    parser.add_argument(
        'mode',
        choices=['stdio', 'streamable-http', 'streamable-http-stateless', 'example'],
        nargs='?',
        help='Mode to run the server in.',
    )

    args = parser.parse_args(args_list)
    if args.version:
        print(f'mcp-run-python-hardened {__version__}')
        return 0
    elif args.mode:
        logging.basicConfig(
            level=logging.DEBUG if args.verbose else logging.INFO,
            stream=sys.stderr,
            format='%(message)s',
        )

        deps: list[str] = [d.strip() for d in args.deps.split(',') if d.strip()] if args.deps else []
        allowed_hosts: list[str] | None = (
            [h.strip() for h in args.allowed_hosts.split(',') if h.strip()] if args.allowed_hosts else None
        )
        allow_networking = bool(args.allow_networking and not args.disable_networking)
        return run_mcp_server(
            args.mode.replace('-', '_'),
            http_host=args.host,
            http_port=args.port,
            dependencies=deps,
            allow_networking=allow_networking,
            allowed_hosts=allowed_hosts,
            timeout_seconds=args.timeout,
            max_output_bytes=args.max_output_bytes,
            memory_limit_mb=args.memory_limit_mb,
            deps_log_handler=deps_log_handler,
            verbose=bool(args.verbose),
        )
    else:
        parser.error('Mode is required')


logger = logging.getLogger('mcp-run-python-install')


def deps_log_handler(level: LoggingLevel, msg: str):
    if level == 'debug':
        logger.debug('install: %s', msg)
    elif level == 'info':
        logger.info('install: %s', msg)
    else:
        logger.warning('install: %s', msg)
