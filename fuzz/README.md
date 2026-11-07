# Parser fuzzing

These libFuzzer targets exercise Linux parsing only. They never launch a helper, access the TPM, create keys, or load an identity from the machine. `fuzz/Cargo.toml` applies the same `[patch.crates-io]` overrides as the root workspace.

| Target | Coverage |
| --- | --- |
| `formats` | Classical and native PQ recipient/identity decoding, canonical round trips, fingerprints, dedicated key names, and rejection across parser namespaces |
| `helper_frame` | Frame lengths/status/operations 1–10, fragmented reads, classical/PQ request decoding, canonical round trips, and trailing-byte rejection |
| `stanza` | Classical version/fingerprint/body checks and PQ canonical routing tag, encapsulation (including ephemeral P-256 point), argument count, and exact body length |
| `custody_record` | Canonical PQ identity/name, bounded `ATWPQC01` record, retained expected identity, canonical round trips, and substitution/trailing rejection |

Install the tooling and seed the corpus from `fixtures/`:

```sh
cargo install cargo-fuzz --locked
rustup toolchain install nightly --profile minimal
python3 fuzz/seed-corpus.py
```

Run bounded sanitizer-enabled sessions from the repository root:

```sh
cargo +nightly fuzz run formats -- -max_total_time=60 -max_len=4096
cargo +nightly fuzz run helper_frame -- -max_total_time=60 -max_len=8300
cargo +nightly fuzz run stanza -- -max_total_time=60 -max_len=4096
cargo +nightly fuzz run custody_record --sanitizer address -- -max_total_time=60 -runs=500000 -max_len=8192
```

Build output, corpus mutations, and crash artifacts are ignored. Seed data is synthetic public material, never an enrolled identity or real ciphertext.
