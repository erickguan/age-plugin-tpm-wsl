# Local dependency patches

This directory holds reviewed local copies of registry crates selected through `[patch.crates-io]` in [Cargo.toml](../Cargo.toml) and [fuzz/Cargo.toml](../fuzz/Cargo.toml). All upstream licenses and notices are preserved.

- `aws-lc-rs` (`1.18.2`): adds the opt-in `experimental-kem-seed` feature (`DecapsulationKey::from_seed`) needed by Windows TPM custody and error-path wiping guards in `src/kem.rs`. Only `Cargo.toml` and `src/kem.rs` differ from the upstream crate; `aws-lc-sys` remains an unmodified registry dependency. `experimental-kem-seed` is enabled only by the Windows helper and makes no FIPS approval claim.
- `age-core` (`0.12.0`) and `age-plugin` (`0.7.0`): adds zeroizing protocol buffers (`WipingReader` and buffer clearing on terminal errors) and stops wrapping when a client refuses required nonempty recipient labels.
- `crypto-memory/` (`hkdf 0.12.4`, `hkdf 0.13.0`, `hmac 0.12.1`, `hmac 0.13.0`): adds `Zeroize` wiping guards on internal byte-array buffers used in key derivation and authentication.

Do not edit the Cargo registry cache to apply patches; maintain any local changes here.
