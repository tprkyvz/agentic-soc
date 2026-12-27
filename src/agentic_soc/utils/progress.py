"""
utils/progress.py – Lets the agents report what they are doing while they work.

Agents call `emit`; whoever wants to follow a run wraps it in `listener`. Without a
listener nothing happens, so the agents need not know if anybody is watching.
"""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_listener: ContextVar[Callable[[str, str], None] | None] = ContextVar("progress_listener", default=None)


def emit(agent: str, text: str) -> None:
    callback = _listener.get()
    if callback:
        callback(agent, text)


@contextmanager
def listener(callback: Callable[[str, str], None]) -> Iterator[None]:
    """Send every `emit` of this run to `callback(agent, text)`. Other threads are not affected."""
    token = _listener.set(callback)
    try:
        yield
    finally:
        _listener.reset(token)
