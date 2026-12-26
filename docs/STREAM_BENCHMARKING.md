# Stream Benchmarking Plan

No throughput or latency claim is made until measurements have been collected on named hardware and software configurations.

## Running the benchmark

The repository includes a reproducible end-to-end file benchmark. After installing the package and its test dependencies, run:

    python benchmarks/benchmark_stream.py --size-mib 1024 --chunk-kib 256 --repeats 3

The benchmark creates a deterministic source file outside the timed section, generates one recipient/signing key pair, then measures complete file encryption and decryption, including KEM encapsulation, ML-DSA signatures, hashing, AEAD, framing, filesystem I/O, fsync, and atomic publication. It verifies the decrypted SHA-256 digest on every repetition. The maximum accepted input is 32 GiB, matching the container format limit. Run it on the target hardware and storage system; do not compare measurements from materially different backends as if they were equivalent.

## Automated benchmark workflow

The GitHub Actions workflow `Stream performance benchmark` runs three chunk-size configurations (64, 256 and 1024 KiB) sequentially on the same runner instance. It runs when benchmark implementation or its smoke tests change, and can be started manually with a selected plaintext size (1–2048 MiB on hosted runners) and repetition count (1–10). The default is 64 MiB and three repetitions. Each run preserves three JSON reports and text logs in one 30-day Actions artifact. The report records the runner OS/architecture, CPU count, Python and cryptography versions, exact parameters, per-run encryption/decryption times, medians, throughput and the verified plaintext SHA-256 digest.

Sequential measurements share one runner instance, although repeated reads may be served from the operating-system page cache; the benchmark does not flush disk caches or claim cold-storage throughput. Hosted-runner measurements are useful for comparing configurations under one environment. They are not a performance guarantee and must not be substituted for measurements on the deployment hardware, storage and cryptographic backend.

## Hosted-runner baseline

The final release-candidate benchmark was collected on 26 December 2026 in one sequential GitHub Actions job on a single `ubuntu-latest` runner instance: Linux `7.0.0-1024-azure`, x86_64, 4 reported CPUs, Python 3.13.18 and cryptography 51.0.1. The input was 64 MiB; each chunk-size configuration ran three complete encrypt/decrypt repetitions, and every plaintext SHA-256 digest verified.

| Chunk size | Encryption median | Decryption median |
|---:|---:|---:|
| 64 KiB | 498.97 MiB/s | 485.28 MiB/s |
| 256 KiB | 582.55 MiB/s | 503.23 MiB/s |
| 1024 KiB | 593.07 MiB/s | 417.01 MiB/s |

For this session, 1024 KiB improved median encryption throughput by only about 1.8% relative to 256 KiB, while its decryption median was about 17% lower. The 256-KiB default therefore remains the balanced choice; this is not a universal optimum. A separate earlier hosted-runner invocation with the same reported OS/Python/backend signature produced materially lower throughput, which demonstrates that the hosted environment and its workload vary between sessions. The benchmark does not flush the OS page cache, and repeated reads may be cache-served. These figures are an engineering smoke baseline, not a performance guarantee. Re-run the comparison on the deployment server and storage before making a production performance claim or changing defaults.

The final run and its retained JSON/log artifact are available in [GitHub Actions run 51895175071](https://github.com/RFT-SIRM/SIRM-Security/actions/runs/51895175071). An earlier sequential sample is preserved in [run 51893725686](https://github.com/RFT-SIRM/SIRM-Security/actions/runs/51893725686).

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
