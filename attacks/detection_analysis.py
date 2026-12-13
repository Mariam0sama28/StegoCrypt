"""Steganalysis: PSNR, changed-LSB ratio, histogram plot, chi-square (pairs of values)."""
import os
import tempfile

import numpy as np
from PIL import Image
from _common import COVER, RESULTS, build

try:
    from scipy.stats import chi2
except ImportError:  # scipy optional
    chi2 = None


def chi_square_pov(arr):
    """Westfeld-Pfitzmann test on whole image: p close to 1 => likely LSB embedding."""
    h = np.bincount(arr.flatten(), minlength=256).astype(float)
    even, odd = h[0::2], h[1::2]
    expected = (even + odd) / 2
    m = expected > 4
    stat = (((even - expected) ** 2)[m] / expected[m]).sum()
    dof = int(m.sum()) - 1
    return stat, dof, (1 - chi2.cdf(stat, dof)) if chi2 else float("nan")


with tempfile.TemporaryDirectory() as t:
    png, _ = build(t, message="A" * 300)
    a = np.array(Image.open(COVER).convert("RGB"))
    b = np.array(Image.open(png).convert("RGB"))

    mse = np.mean((a.astype(float) - b.astype(float)) ** 2)
    psnr = float("inf") if mse == 0 else 10 * np.log10(255**2 / mse)
    print(f"MSE={mse:.6f}  PSNR={psnr:.2f} dB")
    print(f"values changed: {np.mean(a != b) * 100:.3f}%")
    for name, arr in (("cover", a), ("stego", b)):
        s, d, p = chi_square_pov(arr)
        print(f"chi-square {name}: stat={s:.1f} dof={d} p={p:.4f}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(1, 2, figsize=(10, 3), sharey=True)
        for axis, arr, title in zip(ax, (a, b), ("cover", "stego")):
            axis.hist(arr.flatten(), bins=256, range=(0, 255))
            axis.set_title(f"histogram: {title}")
        os.makedirs(RESULTS, exist_ok=True)
        fig.savefig(os.path.join(RESULTS, "histograms.png"), dpi=120, bbox_inches="tight")
        print("saved results/histograms.png")
    except ImportError:
        print("matplotlib not installed: skipping histogram plot")
