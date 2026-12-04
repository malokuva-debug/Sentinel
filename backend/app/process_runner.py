"""Shell-free subprocess execution with bounded output and process-group cleanup."""
from __future__ import annotations
import asyncio
import os
import shutil
import signal
import resource
from dataclasses import dataclass


class CommandExecutionError(RuntimeError):
    pass


class CommandTimeout(CommandExecutionError):
    pass


class CommandOutputLimit(CommandExecutionError):
    pass


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    output: str
    output_bytes: int


async def _stop_process_group(proc: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=1.0)
    except asyncio.TimeoutError:
        pass
    # Kill the group even if its leader exited: grandchildren may have survived SIGTERM.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if proc.returncode is None:
        await proc.wait()


async def run_bounded(argv: list[str] | tuple[str, ...], timeout: float = 180.0, max_output_bytes: int = 2 * 1024 * 1024) -> CommandResult:
    if not isinstance(argv, (list, tuple)) or not argv or len(argv) > 128:
        raise ValueError('Command must be a non-empty argument array with at most 128 arguments.')
    args = [str(x) for x in argv]
    if any(not x or '\x00' in x or len(x) > 8192 for x in args):
        raise ValueError('Command arguments must be non-empty, NUL-free and no longer than 8192 characters.')
    if timeout <= 0 or timeout > 300:
        raise ValueError('Command timeout must be between 0 and 300 seconds.')
    if max_output_bytes < 1024 or max_output_bytes > 16 * 1024 * 1024:
        raise ValueError('Output limit must be between 1 KiB and 16 MiB.')
    executable = shutil.which(args[0])
    if not executable:
        raise FileNotFoundError(f'Executable not found in PATH: {args[0]}')
    args[0] = executable
    def apply_limits() -> None:
        # Linux kernel-enforced per-process limits; the process group is still
        # bounded separately by timeout and output caps.
        cpu=max(2,int(timeout)+2)
        resource.setrlimit(resource.RLIMIT_CPU,(cpu,cpu+1))
        resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024))
        resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
        memory=4*1024*1024*1024
        if hasattr(resource,'RLIMIT_AS'): resource.setrlimit(resource.RLIMIT_AS,(memory,memory))
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        start_new_session=True,
        preexec_fn=apply_limits if os.name=='posix' else None,
        close_fds=True,
        env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', **{k:os.environ[k] for k in ('HOME','LANG','LC_ALL','TMPDIR') if k in os.environ}},
    )
    chunks: list[bytes] = []
    total = 0
    async def collect() -> None:
        nonlocal total
        assert proc.stdout is not None
        while True:
            chunk = await proc.stdout.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_output_bytes:
                raise CommandOutputLimit(f'Command output exceeded {max_output_bytes} bytes; process group terminated.')
            chunks.append(chunk)
        await proc.wait()
    try:
        await asyncio.wait_for(collect(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        await _stop_process_group(proc)
        raise CommandTimeout(f'Command timed out after {timeout:g} seconds: {args[0]}') from exc
    except asyncio.CancelledError:
        await _stop_process_group(proc)
        raise
    except BaseException:
        await _stop_process_group(proc)
        raise
    output = b''.join(chunks).decode('utf-8', errors='replace')
    if proc.returncode not in (0, 1):
        raise CommandExecutionError(f'{args[0]} exited with status {proc.returncode}: {output[-1500:]}')
    return CommandResult(tuple(args), int(proc.returncode or 0), output, total)
