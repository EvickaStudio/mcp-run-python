import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Literal, TypeAlias, TypedDict

from mcp import ClientSession, StdioServerParameters, types as mcp_types
from mcp.client.session import LoggingFnT
from mcp.client.stdio import stdio_client

from .main import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MEMORY_LIMIT_MB,
    DEFAULT_TIMEOUT_SECONDS,
    LogHandler,
    async_prepare_deno_env,
)

JsonData: TypeAlias = 'str | bool | int | float | None | list[JsonData] | dict[str, JsonData]'


class RunSuccess(TypedDict):
    status: Literal['success']
    output: list[str]
    return_value: JsonData


class RunError(TypedDict):
    status: Literal['install-error', 'run-error']
    output: list[str]
    error: str


@dataclass
class CodeSandbox:
    _session: ClientSession

    async def eval(
        self,
        code: str,
        globals: dict[str, Any] | None = None,
    ) -> RunSuccess | RunError:
        """Run code in the sandbox.

        Args:
            code: Python code to run.
            globals: Dictionary of global variables in context when the code is executed
        """
        args: dict[str, Any] = {'python_code': code}
        if globals is not None:
            args['global_variables'] = globals
        result = await self._session.call_tool('run_python_code', args)
        content_block = result.content[0]
        if content_block.type == 'text':
            return json.loads(content_block.text)
        else:
            raise ValueError(f'Unexpected content type: {content_block.type}')


@asynccontextmanager
async def code_sandbox(
    *,
    dependencies: list[str] | None = None,
    log_handler: LogHandler | None = None,
    allow_networking: bool = False,
    allowed_hosts: list[str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    prewarm: bool = True,
    allow_untrusted_dep_urls: bool = False,
) -> AsyncGenerator['CodeSandbox', None]:
    """Create a hardened sandbox backed by disposable Deno subprocesses.

    Args:
        dependencies: A list of dependencies to be installed.
        log_handler: A callback function to handle print statements and install logs.
        allow_networking: Whether to allow outbound public networking while executing code (default `False`).
        allowed_hosts: Optional allowlist of external hosts when `allow_networking=True`.
        timeout_seconds: Per-execution wall-clock timeout in seconds.
        max_output_bytes: Maximum stdout/stderr bytes captured per execution.
        memory_limit_mb: V8 memory cap in MB per disposable worker subprocess (`0` disables the V8 cap).
        prewarm: Whether to keep one fresh unused worker subprocess pre-warmed.
        allow_untrusted_dep_urls: Whether to permit URL-based wheel specifiers during dependency installation.
    """
    async with async_prepare_deno_env(
        'stdio',
        dependencies=dependencies,
        deps_log_handler=log_handler,
        return_mode='json',
        allow_networking=allow_networking,
        allowed_hosts=allowed_hosts,
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        memory_limit_mb=memory_limit_mb,
        prewarm=prewarm,
        allow_untrusted_dep_urls=allow_untrusted_dep_urls,
    ) as deno_env:
        server_params = StdioServerParameters(
            command='deno',
            args=deno_env.args,
            cwd=deno_env.cwd,
            env=deno_env.env,
        )

        logging_callback: LoggingFnT | None = None

        if log_handler:

            async def logging_callback_(params: mcp_types.LoggingMessageNotificationParams) -> None:
                log_handler(params.level, params.data)

            logging_callback = logging_callback_

        async with (
            stdio_client(server_params) as (read, write),
            ClientSession(read, write, logging_callback=logging_callback) as session,
        ):
            await session.initialize()
            if log_handler:
                await session.set_logging_level('debug')
            yield CodeSandbox(session)
