# Stream Parser Fuzzing

## Purpose

The stream parser accepts attacker-controlled container bytes. Unit and property-based tests cover the documented framing rules; Atheris adds coverage-guided mutation of the record section.

The fuzz target creates a fresh recipient key, sender key, valid signed header and valid encrypted record sequence for each process. It then holds that signed header fixed and mutates only the record section. This avoids spending the entire fuzzing run on mutations that invalidate the header signature before the record parser is reached.

Malformed containers, failed AEAD tags and authentication failures are expected outcomes. Unexpected exceptions are not caught and therefore fail the fuzz run.

## Local run

Use Linux with Python 3.11–3.14. The maintained workflow currently runs Python 3.13.

    python -m pip install -e ".[fuzz]"
    mkdir -p fuzz/corpus fuzz/artifacts
    python fuzz/fuzz_stream_records.py \
      -max_total_time=240 \
      -max_len=1048576 \
      -timeout=5 \
      -rss_limit_mb=2048 \
      -artifact_prefix=fuzz/artifacts/ \
      fuzz/corpus

Atheris is built on libFuzzer and provides coverage-guided mutations. The supplied seed is regenerated for every process because the signed header and KEM-derived key are ephemeral. Retaining prior corpus entries is still useful for parser-structure mutations, but only the freshly generated seed is initially authenticated for the current key pair.

## Automated run

The `Stream parser fuzzing` workflow runs weekly and can also be started manually. It runs for four minutes per invocation and retains the corpus and crash artifacts for 14 days. A clean run means only that no unexpected exception was found during that run; it is not a proof of parser safety or a substitute for longer continuous fuzzing.

## Complementary test layers

- Hypothesis properties exercise round trips, arbitrary short headers, random truncation points and byte mutations during ordinary CI.
- Atheris explores record framing and parser state transitions with coverage-guided mutations.
- CodeQL performs static analysis; it does not fuzz cryptographic behavior.
- A protocol-level independent implementation and cross-implementation test vectors remain outstanding release gates.
