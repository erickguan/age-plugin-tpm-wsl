# Local dependency patches

This directory holds the two minimal local crate overrides selected through `[patch.crates-io]` in [Cargo.toml](../Cargo.toml) and [fuzz/Cargo.toml](../fuzz/Cargo.toml). Upstream licenses and notices are preserved.

- `aws-lc-rs` (`1.18.2`): adds the opt-in `experimental-kem-seed` feature (`DecapsulationKey::from_seed`) required by Windows TPM custody and KEM error-path wiping guards in `src/kem.rs`. Only `Cargo.toml` and `src/kem.rs` differ from upstream; `aws-lc-sys` stays an unmodified registry dependency. `experimental-kem-seed` is enabled only by the Windows helper and makes no FIPS approval claim.
- `age-plugin` (`0.7.0`): stops wrapping when a client refuses required nonempty recipient labels (`src/recipient.rs`).

Do not edit the Cargo registry cache to apply patches; maintain local changes here.
