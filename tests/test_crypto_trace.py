
from stegocrypt import crypto
from stegocrypt.trace import TraceCollector


def test_real_encryption_records_trace_without_changing_result():
    message = "StegoCrypt visualization test"
    password = "test-password"

    trace = TraceCollector()

    encrypted = crypto.encrypt(
        message,
        password,
        trace=trace,
    )

    recovered = crypto.decrypt(encrypted, password)

    assert recovered == message

    events = trace.events

    assert events[0]["stage"] == "message_encryption"
    assert events[0]["event"] == "started"

    assert events[-1]["stage"] == "message_encryption"
    assert events[-1]["event"] == "completed"

    stages = [event["stage"] for event in events]

    assert "key_derivation" in stages
    assert "aes_gcm" in stages

    assert events[-1]["details"]["output_bytes"] == len(encrypted)
