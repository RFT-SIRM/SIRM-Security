# Stream Benchmarking Plan

No throughput or latency claim is made until measurements have been collected on named hardware and software configurations.

## Running the benchmark

The repository includes a reproducible end-to-end file benchmark. After installing the package and its test dependencies, run:

    python benchmarks/benchmark_stream.py --size-mib 1024 --chunk-kib 256 --repeats 3

The benchmark creates a deterministic source file outside the timed section, generates one recipient/signing key pair, then measures complete file encryption and decryption, including KEM encapsulation, ML-DSA signatures, hashing, AEAD, framing, filesystem I/O, fsync, and atomic publication. It verifies the decrypted SHA-256 digest on every repetition. The maximum accepted input is 32 GiB, matching the container format limit. Run it on the target hardware and storage system; do not compare measurements from materially different backends as if they were equivalent.

## Automated benchmark workflow

The GitHub Actions workflow `Stream performance benchmark` runs three chunk-size configurations (64, 256 and 1024 KiB) sequentially on the same runner instance. It runs when benchmark implementation or its smoke tests change, and can be started manually with a selected plaintext size (1–2048 MiB on hosted runners) and repetition count (1–10). The default is 64 MiB and three repetitions. Each run preserves three JSON reports and text logs in one 30-day Actions artifact. The report records the runner OS/architecture, CPU count, Python and cryptography versions, exact parameters, per-run encryption/decryption times, medians, throughput and the verified plaintext SHA-256 digest.

Sequential measurements share one runner instance, although repeated reads may be served from the operating-system page cache; the benchmark does not flush disk caches or claim cold-storage throughput. Hosted-runner measurements are useful for comparing configurations under one environment. They are not a performance guarantee and must not be substituted for measurements on the deployment hardware, storage and cryptographic backend.

## Measurements

1. ML-KEM-1024 encapsulation and decapsulation latency.
2. ML-DSA-87 session-header and final-manifest signing/verification latency.
3. AES-256-GCM throughput for representative record sizes.
4. End-to-end stream throughput including source reads, hashing, framing, encryption, writes, parsing, decryption and output writes.
5. Peak resident memory and allocation behavior.
6. Concurrent-stream throughput, fairness and backpressure.
7. Failure recovery after interrupted source/destination I/O.

## Test matrix

- Record sizes: 4 KiB, 16 KiB, 64 KiB, 256 KiB and 1 MiB.
- Input sizes: 1 MiB, 64 MiB, 1 GiB, and 8 GiB where storage capacity permits.
- Concurrency: 1, 2, 4, 8 and 16 streams or the machine's documented practical limit.
- Read/write behavior: regular files, buffered files, short reads, partial writes, slow sinks and interrupted streams.
- Platforms: each platform/backend combination claimed as supported, not merely the CI runner.

## Reporting

Report hardware model, CPU, memory, OS/kernel, Python, cryptography and backend versions, build type, chunk size, input size, number of repetitions, warm-up policy, throughput, CPU utilization, p50/p95/p99 per-record latency, peak RSS and errors. Do not extrapolate a single machine's results to all hardware.

## Native implementation gate

A Rust/C extension is justified only when repeatable profiles show that Python-side framing, copying or scheduling—not the cryptographic backend or storage/network I/O—is a material bottleneck. Any optimized implementation must preserve the byte format and pass the same known-answer, mutation, fuzz and interoperability suites as the reference implementation.
The benchmark is intentionally not a CI performance gate: GitHub-hosted runners are shared and unsuitable for stable throughput claims. CI checks correctness, not a promised speed.
