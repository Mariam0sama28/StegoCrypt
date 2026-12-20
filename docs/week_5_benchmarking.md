# Week 5 · Task 1 — Performance benchmarking

## Run

From the repository root, with the project dependencies installed:

```text
python -m benchmarks.benchmark
python -m pytest -q
```

The default run uses the application's PBKDF2 iteration count, 3 warm-ups and 30 measured repetitions per stage and configuration. The handwritten cryptography makes this a long-running benchmark. Outputs are written incrementally after each configuration. Use `--output PATH` to choose another directory. An optional `--kdf-iterations N` changes the count only within the benchmark process, is recorded in metadata, and produces results that are not directly comparable to the application default. It does not change application files or settings.

The supplied results use the default 5,000 iterations. The three 256 × 256 configurations ran serially. The remaining configurations ran in separate processes with up to four workers using `python -m benchmarks.parallel --resume --workers 4`. To run all configurations concurrently into a fresh directory, use `python -m benchmarks.parallel --output PATH --workers 4`. The raw CSV's `execution_mode` and metadata's `configuration_execution` identify the mode. Concurrent workers may compete for CPU, memory and disk, so comparisons across modes need care. Use the default serial command for a consistent serial experiment.

## Configurations

Payload sizes refer to plaintext bytes. The embedded encrypted blob adds 44 bytes for salt, nonce and authentication tag. The steganographic length header consumes another 32 channel values.

| Image label | Dimensions | Payload label | Plaintext bytes |
|---|---|---|---:|
| Small | 256 × 256 | Small | 100 |
| Small | 256 × 256 | Medium | 1,024 |
| Small | 256 × 256 | Large | 10,240 |
| Medium | 512 × 512 | Small | 100 |
| Medium | 512 × 512 | Medium | 1,024 |
| Medium | 512 × 512 | Large | 10,240 |
| Large | 1024 × 1024 | Small | 100 |
| Large | 1024 × 1024 | Medium | 1,024 |
| Large | 1024 × 1024 | Large | 10,240 |

Capacity is checked before setup using the RGB channel count and encrypted blob size. Invalid configurations are recorded with a reason. Images and payloads are deterministic, while cryptographic salts and nonces use OS randomness. All generated files live in a temporary directory.

## Measured operations

| Stage | Existing API | Included in timing |
|---|---|---|
| `pbkdf2` | `crypto.kdf.derive_key` | Password encoding and full PBKDF2-HMAC-SHA256 derivation of 32 bytes. |
| `gcm_encrypt` | `crypto.gcm.seal` | AES key expansion, CTR encryption, GHASH and tag generation with a pre-derived key. |
| `gcm_decrypt` | `crypto.gcm.open_` | Key expansion, tag verification and decryption of valid ciphertext. |
| `lsb_embed` | `stego.embed` | PNG reading and decoding, RGB conversion, position KDF and shuffle, embedding, PNG encoding and writing. |
| `lsb_extract` | `stego.extract` | PNG reading and decoding, position KDF and shuffle, header checking and payload extraction. |
| `container_encrypt` | `image_crypto.encrypt_file` | File read, salt and nonce generation, PBKDF2, AES-GCM encryption and output write. |
| `container_decrypt` | `image_crypto.decrypt_file` | Container read, PBKDF2, authentication, decryption and output write. |

GCM operates on in-memory plaintext bytes with a pre-derived key. A fresh random nonce is prepared outside each encryption timing, with duplicate nonces rejected for that key. The higher-level message API combines KDF, randomness and GCM, so its combined cost is not presented as GCM-only time. The file and stego APIs combine I/O and processing. Their constituent costs cannot be isolated through those APIs.

Input generation, stage preparation, correctness checks and cleanup occur outside the timed interval. Every operation is validated after execution. Container encryption is checked by authenticated decryption and byte-for-byte comparison, and embedding is checked by exact extraction.

## Timing and memory

Each stage runs three unrecorded warm-ups followed by 30 individually timed operations using `time.perf_counter_ns()`. Validation failures and exceptions are recorded as failed runs and excluded from summaries. Warm-up errors are recorded in metadata.

Memory is sampled from the current process's resident working set every 2 ms using Windows process memory counters or Linux procfs. The raw peak and current RSS values are included alongside the pre-operation baseline. `peak_memory_bytes` and `current_memory_bytes` are nonnegative increases over that baseline. They are not Python allocation totals. This method includes resident native allocations, can miss short-lived peaks, and is affected by allocator reuse and other process activity. Unsupported platforms record empty memory fields. Sampling itself can affect timing.

Median uses NumPy's median. P95 uses `numpy.percentile(..., 95, method="linear")`, which linearly interpolates between ordered observations. Only successful measured repetitions contribute to these statistics. Missing memory values are excluded from memory percentiles.

## Results

- [Raw CSV](../results/benchmark_raw.csv) contains one row per measured repetition. Skipped configurations or setup failures have a status and reason without fabricated measurements.
- [Summary CSV](../results/benchmark_summary.csv) groups by dimensions, plaintext size and stage. Times are in milliseconds and memory values in bytes.
- [Metadata JSON](../results/benchmark_metadata.json) records the environment, settings, timestamps, status and any issues.

Compare like stages and configurations on the same machine. CPU scheduling, power settings, disk caching, PNG compression, Python version and memory reuse can affect results. The deterministic cover has a compressible spatial pattern, so container times also depend on its encoded PNG size. Results describe this fixture and implementation, with no claim of production cryptographic performance.
