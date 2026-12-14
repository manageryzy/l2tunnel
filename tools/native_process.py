"""Bounded Linux process observations shared by native tunnel labs."""
from __future__ import annotations

import os
from pathlib import Path


class ObservationError(RuntimeError):
    """A tool/format cannot establish the requested observation."""


PROC_BYTES = 16_384


def bounded_proc_text(path: Path) -> str:
    with path.open('rb') as stream:
        value = stream.read(PROC_BYTES + 1)
    if len(value) > PROC_BYTES:
        raise ObservationError('owned process observation exceeds fixed byte limit')
    return value.decode('utf-8', errors='strict')


def task_stat(raw: str, pid: int, *, scheduler: bool = False) -> dict:
    # comm may contain spaces and closing parentheses. Linux's remaining stat
    # fields are whitespace-separated; the final ") " terminates that name.
    if len(raw.encode('utf-8')) > PROC_BYTES or type(pid) is not int or pid <= 0:
        raise ObservationError('invalid owned process stat extent/identity')
    prefix, separator, remainder = raw.rpartition(') ')
    fields = remainder.split()
    if not separator or not prefix.startswith(str(pid) + ' (') or len(fields) < 22:
        raise ObservationError('malformed or different owned process stat')
    if fields[0] not in ('R', 'S', 'D', 'T', 't', 'I', 'P'):
        raise ObservationError('owned daemon no longer has a live process state')
    try:
        values = [int(fields[index]) for index in (11, 12, 19, 20, 21)]
    except ValueError as error:
        raise ObservationError('nonnumeric owned process CPU/memory fields') from error
    if any(value < 0 or value > (1 << 64) - 1 for value in values) or values[2] == 0:
        raise ObservationError('invalid owned process CPU/memory counters')
    result = dict(zip(('user_ticks', 'system_ticks', 'starttime_ticks', 'virtual_bytes', 'resident_pages'), values))
    result.update(pid=pid, state=fields[0])
    if scheduler:
        if len(fields) <= 36 or len(fields[36]) > 10 or not fields[36].isascii() or not fields[36].isdigit():
            raise ObservationError('missing or invalid processor number')
        result['cpu'] = int(fields[36])
    return result


def daemon_stat(raw: str, pid: int) -> dict:
    """Keep the secure UDP resource receipt's original keys."""
    stat = task_stat(raw, pid)
    del stat['state'], stat['pid']
    return stat


def resource_units() -> tuple[int, int]:
    ticks, page_bytes = os.sysconf('SC_CLK_TCK'), os.sysconf('SC_PAGE_SIZE')
    if type(ticks) is not int or not 1 <= ticks <= 1_000_000 or type(page_bytes) is not int or page_bytes <= 0:
        raise ObservationError('unsupported process CPU tick/page units')
    return ticks, page_bytes
