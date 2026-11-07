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

//! post-quantum recipient/identity ingestion, labels and offline wrapping through the
//! plugin state machine. No helper process is involved; unwrap routing is
//! covered by the native campaign.
use age_core::{
    format::{FileKey, Stanza},
    plugin::Result as PluginResult,
    secrecy::SecretString,
};
use age_plugin::identity::IdentityPluginV1;
use age_plugin::recipient::RecipientPluginV1;
use age_plugin::{Callbacks, identity, recipient};
use age_plugin_tpm_wsl::plugin::{Identities, Recipients};
use age_plugin_tpm_wsl::post_quantum;
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};

struct Silent;
impl Callbacks<recipient::Error> for Silent {
    fn message(&mut self, _: &str) -> PluginResult<()> {
        Ok(Ok(()))
    }
    fn confirm(&mut self, _: &str, _: &str, _: Option<&str>) -> PluginResult<bool> {
        Ok(Ok(true))
    }
    fn request_public(&mut self, _: &str) -> PluginResult<String> {
        Err(std::io::Error::other("unused"))
    }
    fn request_secret(&mut self, _: &str) -> PluginResult<SecretString> {
        Err(std::io::Error::other("unused"))
    }
    fn error(&mut self, _: recipient::Error) -> PluginResult<()> {
        Ok(Ok(()))
    }
}

/// `recipient::Error` implements neither `Debug` nor `Display`; pull the
/// human-readable message out of its variants.
fn describe(error: &recipient::Error) -> String {
    match error {
        recipient::Error::Recipient { message, .. }
        | recipient::Error::Identity { message, .. }
        | recipient::Error::Internal { message } => message.clone(),
    }
}

/// `recipient::Error` is not `Debug`, so failures are reported by message.
fn ingested(result: Result<(), recipient::Error>) {
    if let Err(error) = result {
        panic!("unexpected ingestion failure: {}", describe(&error));
    }
}

fn wrapped(recipients: &mut Recipients) -> Vec<Vec<Stanza>> {
    let key = FileKey::try_init_with_mut(|out| -> std::io::Result<()> {
        out.fill(0x5c);
        Ok(())
    })
    .unwrap();
    match recipients.wrap_file_keys(vec![key], Silent) {
        Ok(Ok(files)) => files,
        Ok(Err(errors)) => panic!(
            "wrap failed: {}",
            errors.iter().map(describe).collect::<Vec<_>>().join(", ")
        ),
        Err(error) => panic!("wrap transport failed: {error}"),
    }
}

fn native_public() -> Vec<u8> {
    use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
    use hpke::{Kem, Serializable, kem::DhP256HkdfSha256};
    let key = DecapsulationKey::generate(&ML_KEM_768).unwrap();
    let mut public = key
        .encapsulation_key()
        .unwrap()
        .key_bytes()
        .unwrap()
        .as_ref()
        .to_vec();
    let (_, point) = DhP256HkdfSha256::gen_keypair();
    public.extend(point.to_bytes().as_slice());
    public
}

fn classical_recipient_bytes() -> Vec<u8> {
    use hpke::{Kem, Serializable, kem::DhP256HkdfSha256};
    let (_, public) = DhP256HkdfSha256::gen_keypair();
    let mut bytes = vec![2, 0, 1];
    bytes.extend(public.to_bytes().as_slice());
    bytes
}

fn post_quantum_identity_bytes(public: &[u8]) -> Vec<u8> {
    age_tpm_wsl_post_quantum::Identity::new(
        public,
        "age-tpm-wsl-pq-0123456789abcdef0123456789abcdef",
    )
    .unwrap()
    .bytes()
    .to_vec()
}

#[test]
fn namespaces_are_strict_and_mixtures_are_rejected_at_ingestion() {
    let post_quantum_public = native_public();
    let mut recipients = Recipients::default();
    ingested(recipients.add_recipient(0, post_quantum::PLUGIN_NAME, &post_quantum_public));
    // Classical material cannot join a post-quantum batch, in either direction and
    // through either channel (recipient or identity).
    assert!(
        recipients
            .add_recipient(1, "tpm-wsl", &classical_recipient_bytes())
            .is_err()
    );
    ingested(recipients.add_identity(
        2,
        "tpm-wsl",
        &post_quantum_identity_bytes(&post_quantum_public),
    ));
    let mut classical_only = Recipients::default();
    ingested(classical_only.add_recipient(0, "tpm-wsl", &classical_recipient_bytes()));
    assert!(
        classical_only
            .add_recipient(1, post_quantum::PLUGIN_NAME, &post_quantum_public)
            .is_err()
    );
    // The native post-quantum format is only accepted under the tagpq namespace, and the
    // classical namespace rejects it by length.
    assert!(
        Recipients::default()
            .add_recipient(0, "tpm-wsl", &post_quantum_public)
            .is_err()
    );
    assert!(
        Recipients::default()
            .add_recipient(0, post_quantum::PLUGIN_NAME, &classical_recipient_bytes())
            .is_err()
    );
}

#[test]
fn labels_are_required_exactly_for_batches_with_post_quantum_material() {
    let mut recipients = Recipients::default();
    assert!(recipients.labels().is_empty());
    ingested(recipients.add_recipient(0, post_quantum::PLUGIN_NAME, &native_public()));
    let labels = recipients.labels();
    assert_eq!(
        labels,
        std::collections::HashSet::from([post_quantum::LABEL.into()])
    );
}

#[test]
fn post_quantum_recipients_wrap_offline_into_canonical_stanzas() {
    let mut recipients = Recipients::default();
    ingested(recipients.add_recipient(0, post_quantum::PLUGIN_NAME, &native_public()));
    let files = wrapped(&mut recipients);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].len(), 1);
    let stanza = &files[0][0];
    assert_eq!(stanza.tag, post_quantum::TAG);
    let parsed = post_quantum::Encapsulation::parse(stanza).unwrap();
    assert_eq!(parsed.body.len(), 32);
    // Malformed variations never parse.
    let mut args = stanza.args.clone();
    args[1].pop();
    let broken = Stanza {
        tag: stanza.tag.clone(),
        args,
        body: stanza.body.clone(),
    };
    assert!(post_quantum::Encapsulation::parse(&broken).is_err());
}

#[test]
fn version_three_identities_join_post_quantum_batches_and_route_by_tag() {
    let public = native_public();
    let identity_bytes = post_quantum_identity_bytes(&public);
    let mut recipients = Recipients::default();
    ingested(recipients.add_identity(0, "tpm-wsl", &identity_bytes));
    assert_eq!(recipients.labels().len(), 1);
    let files = wrapped(&mut recipients);
    let stanza = &files[0][0];
    let parsed = post_quantum::Encapsulation::parse(stanza).unwrap();
    let identity = post_quantum::parse_identity(&identity_bytes).unwrap();
    assert!(parsed.routes_to(&identity).unwrap());
    // A different post-quantum identity must not route to this stanza.
    let other =
        post_quantum::parse_identity(&post_quantum_identity_bytes(&native_public())).unwrap();
    assert!(!parsed.routes_to(&other).unwrap());
}

struct SilentIdentity;
impl Callbacks<identity::Error> for SilentIdentity {
    fn message(&mut self, _: &str) -> PluginResult<()> {
        Ok(Ok(()))
    }
    fn confirm(&mut self, _: &str, _: &str, _: Option<&str>) -> PluginResult<bool> {
        Ok(Ok(true))
    }
    fn request_public(&mut self, _: &str) -> PluginResult<String> {
        Err(std::io::Error::other("unused"))
    }
    fn request_secret(&mut self, _: &str) -> PluginResult<SecretString> {
        Err(std::io::Error::other("unused"))
    }
    fn error(&mut self, _: identity::Error) -> PluginResult<()> {
        Ok(Ok(()))
    }
}

fn classical_identity_bytes() -> Vec<u8> {
    let mut bytes = classical_recipient_bytes();
    let name = b"age-tpm-wsl-0123456789abcdef0123456789abcdef";
    bytes.push(name.len() as u8);
    bytes.extend_from_slice(name);
    bytes
}

#[test]
fn invalid_ephemeral_point_is_rejected_as_stanza_error_without_aborting_unwrap() {
    let public = native_public();
    let mut bad_enc = vec![0u8; age_tpm_wsl_post_quantum::ENC_LEN];
    bad_enc[1088] = 4; // all-zero coordinates are off-curve
    let make_malformed = || Stanza {
        tag: post_quantum::TAG.into(),
        args: vec![
            BASE64_STANDARD_NO_PAD.encode([0u8; 4]),
            BASE64_STANDARD_NO_PAD.encode(&bad_enc),
        ],
        body: vec![0u8; 32],
    };
    assert!(post_quantum::Encapsulation::parse(&make_malformed()).is_err());

    // Both post-quantum-only and classical-only identity sets must report a
    // stanza error rather than aborting unwrap_file_keys or silently ignoring it.
    let mut pq_only = Identities::default();
    assert!(
        pq_only
            .add_identity(0, "tpm-wsl", &post_quantum_identity_bytes(&public))
            .is_ok()
    );
    let mut classical_only = Identities::default();
    assert!(
        classical_only
            .add_identity(0, "tpm-wsl", &classical_identity_bytes())
            .is_ok()
    );
    for mut identities in [pq_only, classical_only] {
        let results = identities
            .unwrap_file_keys(vec![vec![make_malformed()]], SilentIdentity)
            .expect("malformed stanza must not abort unwrap_file_keys");
        let errors = match results.get(&0) {
            Some(Err(errors)) => errors,
            _ => panic!("expected stanza error for malformed PQ encapsulation"),
        };
        assert_eq!(errors.len(), 1);
        assert!(matches!(
            errors[0],
            identity::Error::Stanza {
                file_index: 0,
                stanza_index: 0,
                ..
            }
        ));
    }
}

#[test]
fn decryption_identities_accept_both_classical_and_post_quantum_keys() {
    let mut identities = Identities::default();
    assert!(
        identities
            .add_identity(0, "tpm-wsl", &classical_identity_bytes())
            .is_ok()
    );
    assert!(
        identities
            .add_identity(1, "tpm-wsl", &post_quantum_identity_bytes(&native_public()))
            .is_ok()
    );
}
