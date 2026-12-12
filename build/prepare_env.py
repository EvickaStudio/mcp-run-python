"""Logic for installing dependencies in Pyodide.

Mostly taken from https://github.com/pydantic/pydantic.run/blob/main/src/frontend/src/prepare_env.py
"""

from __future__ import annotations as _annotations

import importlib
import io
import logging
import sys
import sysconfig
import traceback
import zipfile
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

import micropip

__all__ = (
    'dump_json',
    'export_new_site_packages',
    'prepare_env',
    'restore_site_packages',
    'snapshot_site_packages',
)


@dataclass
class Success:
    dependencies: list[str] | None
    kind: Literal['success'] = 'success'


@dataclass
class Error:
    message: str
    kind: Literal['error'] = 'error'


async def prepare_env(dependencies: list[str] | None) -> Success | Error:
    sys.setrecursionlimit(400)

    if dependencies:
        dependencies = _add_extra_dependencies(dependencies)

        with _micropip_logging() as logs_filename:
            try:
                await micropip.install(dependencies, keep_going=True)
                importlib.invalidate_caches()
            except Exception:
                logs = Path(logs_filename).read_text()
                return Error(message=f'{logs} {traceback.format_exc()}')

    return Success(dependencies=dependencies)


def _site_packages_dir() -> Path:
    return Path(sysconfig.get_paths()['purelib'])


def snapshot_site_packages() -> list[str]:
    """Return relative file paths currently present in site-packages."""
    root = _site_packages_dir()
    if not root.exists():
        return []
    return [str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()]


def export_new_site_packages(before: list[str]) -> bytes:
    """Bundle newly installed pure-Python site-packages files into an in-memory zip."""
    root = _site_packages_dir()
    if not root.exists():
        return b''
    before_set = set(before)
    buf = io.BytesIO()
    count = 0
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for path in root.rglob('*'):
            if not path.is_file() or path.suffix == '.so':
                continue
            rel = str(path.relative_to(root))
            if rel not in before_set:
                zf.write(path, arcname=rel)
                count += 1
    return buf.getvalue() if count > 0 else b''


def restore_site_packages(zip_data: Any) -> None:
    """Restore bundled pure-Python site-packages into MEMFS without network access."""
    sys.setrecursionlimit(400)
    raw = bytes(zip_data)
    if not raw:
        return
    root = _site_packages_dir().resolve()
    root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(raw), 'r') as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = (root / info.filename).resolve()
            if root != target and root not in target.parents:
                raise ValueError(f'Unsafe archive entry: {info.filename!r}')
            if target.exists():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, 'r') as src, open(target, 'wb') as dst:
                dst.write(src.read())
    importlib.invalidate_caches()


def dump_json(value: Any, always_return_json: bool) -> str | None:
    from pydantic_core import to_json

    if value is None:
        return None
    if isinstance(value, str) and not always_return_json:
        return value
    else:
        return to_json(value, indent=2, fallback=_json_fallback).decode()


def _json_fallback(value: Any) -> Any:
    tp = cast(type[Any], type(value))
    match tp.__module__:
        case 'numpy':
            return value.tolist() if tp.__name__ in {'ndarray', 'matrix'} else value.item()
        case 'pyodide.ffi':
            return value.to_py()
        case _:
            return repr(value)


def _add_extra_dependencies(dependencies: list[str]) -> list[str]:
    """Add extra dependencies we know some packages need.

    Workaround for micropip not installing some required transitive dependencies.
    See https://github.com/pyodide/micropip/issues/204

    pygments seems to be required to get rich to work properly, ssl is required for FastAPI and HTTPX,
    pydantic_ai requires newest typing_extensions.
    """
    extras: list[str] = []
    for d in dependencies:
        if d.startswith(('logfire', 'rich')):
            extras.append('pygments')
        elif d.startswith(('fastapi', 'httpx', 'pydantic_ai')):
            extras.append('ssl')

        if d.startswith('pydantic_ai'):
            extras.append('typing_extensions>=4.12')

        if len(extras) == 3:
            break

    return dependencies + extras


@contextmanager
def _micropip_logging() -> Generator[str, None, None]:
    from micropip import logging as micropip_logging

    micropip_logging.setup_logging()
    logger = logging.getLogger('micropip')
    logger.handlers.clear()
    logger.setLevel(logging.INFO)

    file_name = 'micropip.log'
    handler = logging.FileHandler(file_name)
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter('%(message)s'))
    logger.addHandler(handler)
    try:
        yield file_name
    finally:
        logger.removeHandler(handler)
