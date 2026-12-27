"""
agents/log_tools.py – Read-only log access for the Investigator.

Tool output is bounded so it fits the context of a small local model. Every
line shown is remembered, so a report can only cite lines the model has read.
"""

from collections import Counter

from ..engine.models import Event

_MAX_LINES = 16
_MAX_LINE_LENGTH = 300


class LogTools:
    """Search tools over the parsed events of one log."""

    def __init__(self, events: list[Event]):
        self._events = events
        self.seen: dict[int, Event] = {}

    def _show(self, events: list[Event]) -> str:
        for e in events:
            self.seen[e.line_no] = e
        return "\n".join(f"{e.line_no}: {e.raw[:_MAX_LINE_LENGTH]}" for e in events)

    def ip_timeline(self, ip: str) -> str:
        """Activity of one source IP: counts per kind of event and the key lines."""
        return self._timeline([e for e in self._events if e.source_ip == ip.strip()], f"source IP {ip!r}")

    def user_timeline(self, username: str) -> str:
        """The same for one local account, including logins with that name."""
        return self._timeline([e for e in self._events if e.username == username.strip()], f"username {username!r}")

    def _timeline(self, events: list[Event], suspect: str) -> str:
        if not events:
            return f"No lines for {suspect}."

        kinds = [self._kind(e) for e in events]
        counts = ", ".join(f"{kind}={n}" for kind, n in Counter(kinds).items())
        header = f"{len(events)} lines ({counts})"
        if len(events) <= _MAX_LINES:
            return f"{header}\n{self._show(events)}"

        # A long timeline is shortened, but a rare event in the middle (one accepted
        # login among many failures) must not disappear: keep the first of each kind.
        # There can be more kinds than lines to show; the budget is then used up.
        first_of_kind = {kinds.index(kind) for kind in list(dict.fromkeys(kinds))[:_MAX_LINES]}
        budget = _MAX_LINES - len(first_of_kind)
        head, tail = budget // 2, budget - budget // 2
        keep = first_of_kind | set(range(head)) | set(range(len(events) - tail, len(events)))
        shown = [events[i] for i in sorted(keep)]
        return f"{header}, showing {len(shown)} of them\n{self._show(shown)}"

    def search_logs(self, text: str) -> str:
        """Case-insensitive plain-text search over all lines."""
        # Plain text rather than regex: the model reads attacker-controlled lines,
        # so its patterns are untrusted and could be made catastrophically slow.
        needle = text.strip().lower()
        if not needle:
            return "Empty search text."
        hits = [e for e in self._events if needle in e.raw.lower()]
        header = f"{len(hits)} matching lines"
        if len(hits) > _MAX_LINES:
            header += f", showing the first {_MAX_LINES}"
        return f"{header}\n{self._show(hits[:_MAX_LINES])}".strip()

    @staticmethod
    def _kind(event: Event) -> str:
        status = event.details.get("status_code")
        if status:
            return f"{event.action}/{status}"
        if event.log_type == "sudo" and event.signatures:
            return f"{event.action}/{event.signatures[0]}"
        return event.action
