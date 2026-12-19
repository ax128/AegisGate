"""Small, protocol-neutral state machine for buffered response streams.

The protocol adapters still own event decoding and rendering. This module only
owns the shared safety state: bounded scan window, content-chunk accounting,
and frames held until the next response-pipeline probe. Keeping those rules in
one object is the first streaming extraction spike; callers can roll it back
without changing any public route or wire format.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class StreamProbeState:
    """Track bounded stream text and the frames waiting for a safety probe."""

    max_window_chars: int
    window: str = ""
    chunk_count: int = 0
    last_probed_chunk: int = 0
    pending_frames: list[bytes] = field(default_factory=list)

    def append_content(self, text: str) -> str:
        """Record one content chunk and return the bounded scan window."""
        if not text:
            return self.window
        self.window = (self.window + text)[-self.max_window_chars :]
        self.chunk_count += 1
        return self.window

    def hold(self, frame: bytes) -> None:
        """Hold a frame until the caller has completed the next probe."""
        self.pending_frames.append(frame)

    def mark_probed(self) -> None:
        self.last_probed_chunk = self.chunk_count

    def needs_probe(self) -> bool:
        return self.chunk_count > self.last_probed_chunk

    def release_ready(self, holdback: int) -> list[bytes]:
        """Release frames beyond *holdback*, preserving wire order."""
        released: list[bytes] = []
        while len(self.pending_frames) > holdback:
            released.append(self.pending_frames.pop(0))
        return released

    def drain(self) -> list[bytes]:
        """Release all held frames at a terminal boundary."""
        released = self.pending_frames
        self.pending_frames = []
        return released
