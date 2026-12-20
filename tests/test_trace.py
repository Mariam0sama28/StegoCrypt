
import json

from stegocrypt.trace import TraceCollector


def test_trace_records_events_in_order():
    trace = TraceCollector()

    trace.record("encryption", "started")
    trace.record(
        "encryption",
        "completed",
        {"input_bytes": 100, "output_bytes": 144},
    )

    result = trace.to_dict()

    assert result["schema_version"] == 1
    assert result["event_count"] == 2

    assert result["events"][0]["sequence"] == 1
    assert result["events"][0]["event"] == "started"

    assert result["events"][1]["sequence"] == 2
    assert result["events"][1]["details"]["input_bytes"] == 100


def test_trace_can_be_exported_as_json():
    trace = TraceCollector()
    trace.record("steganography", "started")

    result = json.loads(trace.to_json())

    assert result["event_count"] == 1


def test_trace_rejects_empty_names():
    trace = TraceCollector()

    try:
        trace.record("", "started")
        assert False, "Expected ValueError"
    except ValueError:
        pass
