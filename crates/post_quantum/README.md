# age-tpm-wsl-post-quantum

Canonical MLKEM768-P256 hybrid wrapping, hybrid identity encoding, and bounded `ATWPQC01` TPM-custody records shared between the Linux plugin and Windows helper.

Public wrapping and validation are offline and require no filesystem access or TPM enrollment. The optional `seed-restoration` feature enables `aws-lc-rs/experimental-kem-seed` and is selected only by the Windows helper so private seed restoration and authenticated opening remain inside Windows.

Unit tests load public RFC/IETF/Go test vectors from `fixtures/` at the workspace root.
