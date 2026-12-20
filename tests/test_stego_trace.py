
import numpy as np
from PIL import Image

from stegocrypt import stego
from stegocrypt.trace import TraceCollector


def test_embed_records_real_pixel_positions(tmp_path):
    cover = tmp_path / "cover.png"
    output = tmp_path / "stego.png"

    image = np.full((32, 32, 3), 128, dtype=np.uint8)
    Image.fromarray(image).save(cover)

    blob = b"test encrypted payload"
    key = "test-stego-key"

    trace = TraceCollector()

    stego.embed(
        str(cover),
        blob,
        str(output),
        key,
        trace=trace,
    )

    events = trace.events

    assert events[0]["stage"] == "steganography"
    assert events[0]["event"] == "started"

    completed = events[-1]
    assert completed["event"] == "completed"

    details = completed["details"]

    assert details["embedded_bits"] == (len(blob) + 4) * 8
    assert details["sample_count"] == min(
        100, details["embedded_bits"]
    )

    for sample in details["samples"]:
        assert 0 <= sample["x"] < 32
        assert 0 <= sample["y"] < 32
        assert sample["channel"] in ("R", "G", "B")
        assert sample["modified_value"] & 1 == sample["bit_value"]

    recovered = stego.extract(str(output), key)
    assert recovered == blob

def test_extract_records_real_pixel_positions(tmp_path):
    cover = tmp_path / "cover.png"
    output = tmp_path / "stego.png"

    image = np.full((32, 32, 3), 128, dtype=np.uint8)
    Image.fromarray(image).save(cover)

    blob = b"real extraction trace test"
    key = "test-stego-key"

    stego.embed(str(cover), blob, str(output), key)

    trace = TraceCollector()

    recovered = stego.extract(
        str(output),
        key,
        trace=trace,
    )

    assert recovered == blob

    events = trace.events

    assert events[0]["event"] == "started"
    assert events[1]["event"] == "header_read"
    assert events[-1]["event"] == "completed"

    details = events[-1]["details"]

    assert details["recovered_bytes"] == len(blob)

    for sample in details["samples"]:
        assert 0 <= sample["x"] < 32
        assert 0 <= sample["y"] < 32
        assert sample["channel"] in ("R", "G", "B")
