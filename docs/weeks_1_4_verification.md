# Weeks 1–4 verification

This extension leaves the existing implementation, formats, APIs, and tests in place. The baseline suite passed 31 tests. The final run is recorded in [pytest_final.txt](../results/pytest_final.txt). Existing attack and analysis script output is in [existing_script_runs.txt](../results/existing_script_runs.txt). The original histogram was preserved by redirecting the existing analysis script's output directory to a temporary directory.

## Requirement map

The status describes the coverage before this extension. Added evidence is listed alongside it.

| Week | Requirement | Baseline status | Added verification |
|---|---|---|---|
| 1 | SHA-256 known answers and multiple blocks | Tested | Existing abc and two-block vectors retained; hashlib comparisons include empty input, 55/56/64 bytes, neighboring and multiple-block lengths, streaming and copy. |
| 1 | HMAC-SHA256 | Tested for RFC 4231 case 1 | Python hmac comparisons cover empty and normal messages and keys below, at and above 64 bytes. |
| 1 | PBKDF2-HMAC-SHA256 | Tested for one known answer | hashlib comparisons cover multiple iterations, lengths including multiple output blocks, and different passwords and salts. Invalid zero iterations and zero length are documented expected failures. |
| 1 | Key separation | Partially implemented | Position generation uses the fixed salt `stegocrypt/positions`. Message and container encryption both use the same PBKDF2 function with independently random salts. Equal passwords and salts yield equal keys across purposes. No explicit message/container domain separation exists. |
| 2 | AES-128/256 and expansion | Tested for block vectors | FIPS 197 key schedule, first and final round calculations, S-box, ShiftRows and MixColumns checks; Node.js crypto block comparisons for 128/192/256 bits. Round calculations use the exposed tables because individual production round functions are not exposed. |
| 2 | GCM | AES-128 vector only | AES-256 zero-key vectors, GHASH table multiplication against a bitwise reference, empty/partial/multiple blocks, reference AES-GCM with AAD and separate ciphertext, tag, key and AAD rejection tests. Only 96-bit nonces are supported. |
| 3 | LSB recovery and capacity | Basic roundtrip, overflow and wrong key tested | Exact capacity and overflow across five dimensions, empty payload, invalid length header, truncated authenticated payload, and unchanged upper seven bits. Tiny images are an expected failure for clean rejection. |
| 3 | Container | Roundtrip and tampering tested | Exact original PNG bytes, wrong password, modified ciphertext, truncated and short inputs, no corrupted plaintext. The format has no version or magic header to validate. |
| 3 | Full pipeline | Arabic roundtrip tested | Existing integration test retained, with additional Arabic and UTF-8 cases and byte equality for the restored PNG. |
| 4 | Attack simulation | Wrong secrets, tampering and JPEG at two qualities covered by existing scripts | Structured matrix adds truncation, invalid length, resize and JPEG quality 40, records extraction and authentication separately, and checks the cover bytes. |
| 4 | Steganalysis | MSE, PSNR, changed-value ratio, histogram and chi-square implemented | Existing script run recorded. Added RS counts, estimated rate, plot and independent classification tests. |

## Evidence and reproduction

Run from the repository root with the project dependencies installed.

```text
python -m pytest -v -rx
python attacks/reference_evidence.py
python attacks/verification_matrix.py
python attacks/rs_analysis.py
python attacks/wrong_key.py
python attacks/tamper.py
python attacks/jpeg_compression.py
```

The reference script writes [primitive_comparisons.json](../results/primitive_comparisons.json). SHA, HMAC and PBKDF2 use Python standard-library references. AES and GCM use Node.js's crypto module when available. The GCM tests also support Python's optional cryptography package. Missing Node.js is reported by the script, and reference tests skip when no supported reference is available.

The matrix writes [attack_matrix.json](../results/attack_matrix.json). Encryption uses random salts and nonces, so ciphertext changes between runs. The scripts temporarily use 1,000 PBKDF2 iterations for speed and restore the setting afterwards. The normal implementation default is 5,000. All generated or damaged images and containers are temporary. An extracted byte string is considered recovered only after message authentication and equality with the original message.

The RS script writes [rs_analysis.json](../results/rs_analysis.json) and [rs_groups.png](../results/rs_groups.png). It uses the example cover, a fixed 300-byte synthetic payload, a fixed position key and identical settings for both images.

## Known-answer references

- SHA-256 abc and two-block examples follow FIPS 180-4.
- HMAC uses RFC 4231 case 1. PBKDF2 uses RFC 7914's SHA-256 password/salt example with one iteration and 32 output bytes.
- AES block and intermediate values follow [FIPS 197](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf).
- GCM zero-key examples exercise the 96-bit IV and 128-bit tag construction described in [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final). Independent Node.js comparisons also exercise nonempty AAD.

## RS analysis and interpretation

RS analysis groups adjacent channel values and measures smoothness using the sum of absolute differences between neighbors. A group is regular when applying a mask increases this measure, singular when it decreases it, and unchanged when it stays equal. The script uses non-overlapping horizontal groups of four per RGB channel, mask [0, 1, 1, 0], and its negative. Positive flipping toggles the LSB. Negative flipping maps even values to one less and odd values to one more in signed arithmetic, including at the endpoints. Counts are also collected after toggling every LSB.

The rate estimate uses the quadratic described by [Fridrich and colleagues](https://ws.binghamton.edu/fridrich/Research/steganalysis01.pdf). For each mask, let d be regular count minus singular count, with d0 and d−0 from the original groups and d1 and d−1 from fully flipped groups. The script solves 2(d1+d0)z² + (d−0−d−1−d1−3d0)z + d0−d−0 = 0 and uses the root of smallest magnitude to estimate |z/(z−0.5)|. It reports no estimate for a degenerate equation or an out-of-range result.

The example cover estimated approximately 12.1% and the stego image approximately 13.9%. These are model estimates, with substantial cover bias relative to the actual small payload. Natural image correlations, grouping, channel pooling, payload distribution and prior image processing affect the estimate. The estimate is not proof of hidden data. The existing chi-square script also reports very small p-values for both images. Its implementation uses one member of each value pair in the statistic and therefore should be interpreted cautiously as a heuristic. MSE, PSNR and changed-value ratio describe distortion and require the cover for comparison. Histogram similarity and any individual statistical test cannot establish the presence or absence of a payload.

## Limitations and reproducible failures

- PBKDF2 accepts zero iterations as one effective iteration and returns empty output for zero derived length. The two strict expected-failure tests show the missing validation.
- Extraction from an image with fewer than 32 channel values attempts to read the header and can raise an unexpected exception. The tiny-image expected-failure test records this. For ordinary images the declared length is checked against available capacity before payload extraction.
- Container decryption opens the destination before checking authentication. A failed attempt can truncate an existing destination to zero bytes. The strict expected-failure test demonstrates this with temporary files. No unauthenticated plaintext is written.
- The stego layer has no authentication of its own. A wrong key can produce a length error or arbitrary bytes. Message authentication is required before accepting any recovered message.
- The container is salt, nonce, ciphertext and tag with no version field. GCM accepts only 12-byte nonces. There is no production interface for individual AES rounds.
- The handwritten cryptography is educational and has not been independently audited. The default PBKDF2 cost is low for production use. The original implementation was deliberately left unchanged.
