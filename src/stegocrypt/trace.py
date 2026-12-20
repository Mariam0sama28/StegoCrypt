
"""Collect optional execution events for StegoCrypt visualization.

The collector records execution metadata only.
Never pass passwords, secret keys, or plaintext messages to it.
"""

import json
import time
from copy import deepcopy
from typing import Any


class TraceCollector:
    """Store a chronological trace of a StegoCrypt execution."""

    def __init__(self):
        self._start_time = time.perf_counter_ns()
        self._events: list[dict[str, Any]] = []

    def record(
        self,
        stage: str,
        event: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Record one event with JSON-compatible, non-secret details."""

        if not stage or not event:
            raise ValueError("Stage and event names cannot be empty.")

        safe_details = json.loads(
            json.dumps(details or {}, allow_nan=False)
        )

        entry = {
            "sequence": len(self._events) + 1,
            "stage": stage,
            "event": event,
            "elapsed_ns": time.perf_counter_ns() - self._start_time,
            "details": safe_details,
        }

        self._events.append(entry)

    @property
    def events(self) -> list[dict[str, Any]]:
        """Return a copy of the recorded events."""
        return deepcopy(self._events)

    def to_dict(self) -> dict[str, Any]:
        """Return the complete trace as a dictionary."""
        return {
            "schema_version": 1,
            "event_count": len(self._events),
            "events": self.events,
        }

    def to_json(self, indent: int = 2) -> str:
        """Export the trace as JSON."""
        return json.dumps(self.to_dict(), indent=indent)
