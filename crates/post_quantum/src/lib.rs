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

//! Canonical age MLKEM768-P256 wrapping and TPM-custody records.
//!
//! Public wrapping is offline. A receiver supplies an already restored ML-KEM
//! key and an opaque agreement callback; Windows custody owns authorization,
//! actual PCP identity checks, storage and key lifecycle. This module performs
//! no filesystem access, key enrollment or provider fallback.
#![forbid(unsafe_code)]

mod crypto;
mod identity;

pub use crypto::{
    ENC_LEN, INFO, PUBLIC_LEN, Wrapped, routing_tag, validate_encapsulation, validate_public, wrap,
};
#[cfg(feature = "seed-restoration")]
pub use crypto::{OpenFailure, open, open_classified};
pub use identity::{
    IDENTITY_LEN, Identity, MAX_RECORD, NAME_LEN, RECIPIENT_LEN, Record, validate_name,
};
