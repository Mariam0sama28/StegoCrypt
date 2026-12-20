
import numpy as np
from PIL import Image

from stegocrypt.trace import TraceCollector
from web import service


def test_stealth_pipeline_records_real_execution(tmp_path):
    cover = tmp_path / "cover.png"
    output = tmp_path / "stego.png"

    image = np.full((64, 64, 3), 128, dtype=np.uint8)
    Image.fromarray(image).save(cover)

    trace = TraceCollector()

    original_message = "StegoCrypt full pipeline test"

    service.protect(
        str(cover),
        original_message,
        "message-password",
        "stego-key",
        str(output),
        trace=trace,
    )

    recovered = service.recover(
        str(output),
        "message-password",
        "stego-key",
    )

    assert recovered == original_message
    assert output.exists()

    events = trace.events
    stages = [event["stage"] for event in events]

    assert "message_encryption" in stages
    assert "key_derivation" in stages
    assert "aes_gcm" in stages
    assert "steganography" in stages
    assert events[-1]["event"] == "completed"

from stegocrypt.trace import TraceCollector


def test_maximum_protection_pipeline_records_image_encryption(tmp_path):
    cover = tmp_path / "cover.png"
    output = tmp_path / "protected.enc"

    image = np.full((64, 64, 3), 128, dtype=np.uint8)
    Image.fromarray(image).save(cover)

    trace = TraceCollector()
    original_message = "Maximum Protection test"

    service.protect(
        str(cover),
        original_message,
        "message-password",
        "stego-key",
        str(output),
        image_password="image-password",
        trace=trace,
    )

    recovered = service.recover(
        str(output),
        "message-password",
        "stego-key",
        image_password="image-password",
    )

    assert recovered == original_message
    assert output.exists()

    events = trace.events

    image_events = [
        event for event in events
        if event["stage"] == "image_encryption"
    ]

    assert len(image_events) == 2
    assert image_events[0]["event"] == "started"
    assert image_events[1]["event"] == "completed"

    assert events[-1]["event"] == "completed"

