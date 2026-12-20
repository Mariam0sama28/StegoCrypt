"""Reproducible RS analysis of the example cover and a synthetic LSB payload."""
import argparse
import hashlib
import json
import random
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from stegocrypt import stego  # noqa: E402
from stegocrypt.crypto import kdf  # noqa: E402

MASK = np.array([0, 1, 1, 0], dtype=np.int16)


def classify(groups, mask):
    """Count changes in adjacent absolute differences after applying a mask."""
    flipped = groups.copy()
    for i, direction in enumerate(mask):
        if direction == 1:
            flipped[:, i] ^= 1
        elif direction == -1:
            flipped[:, i] += np.where(groups[:, i] % 2 == 0, -1, 1)
    before = np.abs(np.diff(groups, axis=1)).sum(axis=1)
    after = np.abs(np.diff(flipped, axis=1)).sum(axis=1)
    return {"regular": int(np.sum(after > before)),
            "singular": int(np.sum(after < before)),
            "unchanged": int(np.sum(after == before))}


def estimate(counts):
    """Solve the RS quadratic, reporting no estimate when it is ill-conditioned."""
    def difference(name):
        return counts[name]["regular"] - counts[name]["singular"]

    d0, dm0, d1, dm1 = map(difference, ("positive", "negative", "flipped_positive", "flipped_negative"))
    a, b, c = 2 * (d1 + d0), dm0 - dm1 - d1 - 3 * d0, d0 - dm0
    if a == 0:
        roots = [-c / b] if b else []
    else:
        discriminant = b * b - 4 * a * c
        roots = [(-b + sign * discriminant ** 0.5) / (2 * a) for sign in (-1, 1)] if discriminant >= 0 else []
    if not roots:
        return None
    root = min(roots, key=abs)
    if abs(root - 0.5) < 1e-12:
        return None
    rate = abs(root / (root - 0.5))
    return rate if 0 <= rate <= 1 else None


def analyze(rgb):
    # Each row and channel is partitioned into non-overlapping groups of four.
    height, width, channels = rgb.shape
    groups = rgb[:, :width // 4 * 4, :].astype(np.int16).reshape(height, width // 4, 4, channels)
    groups = groups.transpose(0, 1, 3, 2).reshape(-1, 4)
    flipped = groups ^ 1
    counts = {
        "positive": classify(groups, MASK),
        "negative": classify(groups, -MASK),
        "flipped_positive": classify(flipped, MASK),
        "flipped_negative": classify(flipped, -MASK),
    }
    return {"groups": len(groups), "counts": counts, "estimated_embedding_rate": estimate(counts)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    cover = ROOT / "examples" / "cover.png"
    original = cover.read_bytes()
    rng = random.Random(2026)
    payload = bytes(rng.randrange(256) for _ in range(300))
    with tempfile.TemporaryDirectory() as tmp, patch.object(kdf, "ITERATIONS", 1000):
        out = Path(tmp) / "stego.png"
        stego.embed(cover, payload, out, "analysis-key")
        with Image.open(cover) as im:
            a = np.array(im.convert("RGB"))
        with Image.open(out) as im:
            b = np.array(im.convert("RGB"))
    assert cover.read_bytes() == original
    result = {
        "cover_sha256": hashlib.sha256(original).hexdigest(),
        "settings": {"mask": MASK.tolist(), "group_size": 4, "payload_bytes": len(payload),
                     "kdf_iterations": 1000, "grouping": "non-overlapping horizontal RGB channels"},
        "cover": analyze(a), "stego": analyze(b),
    }
    (args.output / "rs_analysis.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.5), sharey=True)
    for ax, name in zip(axes, ("cover", "stego")):
        counts = result[name]["counts"]
        labels = list(counts)
        x = np.arange(len(labels))
        for i, category in enumerate(("regular", "singular", "unchanged")):
            ax.bar(x + (i - 1) * 0.25, [counts[k][category] for k in labels], 0.25, label=category)
        ax.set_xticks(x, ["+M", "−M", "flip +M", "flip −M"], rotation=20)
        ax.set_title(name)
    axes[0].set_ylabel("Groups")
    axes[1].legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(args.output / "rs_groups.png", dpi=130)
    plt.close(fig)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
