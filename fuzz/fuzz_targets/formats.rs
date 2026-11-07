#![no_main]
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

use age_plugin_tpm_wsl::{Identity, Recipient, post_quantum, validate_name};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(recipient) = Recipient::parse(data) {
        assert_eq!(recipient.bytes(), data);
        let parsed = Recipient::parse(&recipient.bytes()).unwrap();
        assert_eq!(parsed.fingerprint(), recipient.fingerprint());
    }
    if let Ok(identity) = Identity::parse(data) {
        assert_eq!(identity.bytes(), data);
        validate_name(&identity.name).unwrap();
        let parsed = Identity::parse(&identity.bytes()).unwrap();
        assert_eq!(parsed.name, identity.name);
        assert_eq!(
            parsed.recipient.fingerprint(),
            identity.recipient.fingerprint()
        );
    }
    if let Ok(recipient) = post_quantum::Recipient::parse(data) {
        assert_eq!(recipient.bytes(), data);
        assert!(post_quantum::Recipient::parse(recipient.bytes()).unwrap() == recipient);
        // Native tagged recipients cannot enter the classical parser.
        assert!(Recipient::parse(data).is_err());
    }
    if let Ok(identity) = post_quantum::parse_identity(data) {
        assert_eq!(identity.bytes(), data);
        post_quantum::valid_name(identity.name()).unwrap();
        assert!(post_quantum::parse_identity(&identity.bytes()).unwrap() == identity);
        assert!(Identity::parse(data).is_err());
    }
    if let Ok(name) = std::str::from_utf8(data) {
        let _ = validate_name(name);
        let _ = post_quantum::valid_name(name);
    }
});
