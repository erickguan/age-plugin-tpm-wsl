// Copyright 2026 Erick Guan
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Application format identifiers shared by the plugin and Windows helper.
//! These values are wire contracts; changing one requires a new format.

/// P-256 recipient format version followed by the plugin's big-endian suite ID.
/// The suite selects the complete fixed construction; it is not an RFC KDF ID.
pub const P256_RECIPIENT_PREFIX: [u8; 3] = [2, 0, 1];
/// Suite selector used by the helper's create-scheme operation.
pub const P256_SUITE_ID: [u8; 2] = [P256_RECIPIENT_PREFIX[1], P256_RECIPIENT_PREFIX[2]];
pub const HPKE_RECIPIENT_LEN: usize = P256_RECIPIENT_PREFIX.len() + 65;
pub const HPKE_TAG: &str = "tpm-wsl-hpke";
pub const HPKE_STANZA_VERSION: &str = "2";
/// The terminating NUL separates this domain from the canonical recipient.
pub const HPKE_INFO_PREFIX: &[u8] = b"age-plugin-tpm-wsl/HPKE-v2\0";

/// Complete fixed MLKEM768-P256 suite selected by post-quantum enrollment operation 8.
pub const POST_QUANTUM_SUITE_ID: [u8; 2] = [0, 2];
