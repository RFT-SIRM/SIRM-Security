# Stream Benchmarking Plan

No throughput or latency claim is made until measurements have been collected on named hardware and software configurations.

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