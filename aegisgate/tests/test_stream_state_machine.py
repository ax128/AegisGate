"""Protocol-neutral stream buffering state tests."""

from __future__ import annotations

from aegisgate.adapters.openai_compat.stream_state_machine import StreamProbeState


def test_stream_probe_state_bounds_window_and_counts_content() -> None:
    state = StreamProbeState(max_window_chars=5)

    assert state.append_content("abc") == "abc"
    assert state.append_content("def") == "bcdef"
    assert state.chunk_count == 2
    assert state.needs_probe() is True

    state.mark_probed()
    assert state.last_probed_chunk == 2
    assert state.needs_probe() is False


def test_stream_probe_state_releases_holdback_in_wire_order() -> None:
    state = StreamProbeState(max_window_chars=100)
    state.hold(b"one")
    state.hold(b"two")
    state.hold(b"three")

    assert state.release_ready(1) == [b"one", b"two"]
    assert state.drain() == [b"three"]
    assert state.drain() == []
