"""Waiting for descriptors, whatever their number.

select() only takes numbers below 1024, and a service that watches a whole machine goes above that. poll() has no such bound; here
it answers what select() did: what can be read or written without waiting, end of file and errors included."""
from __future__ import annotations

import errno
import math
import os
import select

_READ = select.POLLIN | select.POLLHUP | select.POLLERR
_WRITE = select.POLLOUT | select.POLLHUP | select.POLLERR


def _number(f) -> int:
    n = f if isinstance(f, int) else f.fileno()
    if n < 0:
        raise ValueError("a closed descriptor cannot be waited for")
    return n


def wait(reads, writes=(), timeout: float | None = None) -> tuple[list, list]:
    """The ones of `reads` and of `writes` that are ready, in their order; ([], []) if none is within `timeout` seconds. None waits
    for as long as it takes. A number that is not an open descriptor raises OSError, as in select()."""
    r, w = [(f, _number(f)) for f in reads], [(f, _number(f)) for f in writes]
    asked: dict[int, int] = {}
    for _f, n in r:
        asked[n] = asked.get(n, 0) | select.POLLIN
    for _f, n in w:
        asked[n] = asked.get(n, 0) | select.POLLOUT
    poll = select.poll()
    for n, mask in asked.items():
        poll.register(n, mask)
    got = dict(poll.poll(None if timeout is None else math.ceil(max(0.0, timeout) * 1000)))
    if any(mask & select.POLLNVAL for mask in got.values()):
        raise OSError(errno.EBADF, os.strerror(errno.EBADF))
    return [f for f, n in r if got.get(n, 0) & _READ], [f for f, n in w if got.get(n, 0) & _WRITE]


def readable(fd, timeout: float | None = 0.0) -> bool:
    """Whether `fd` can be read without waiting, now or within `timeout` seconds."""
    return bool(wait([fd], (), timeout)[0])
