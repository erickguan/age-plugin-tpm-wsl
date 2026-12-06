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

//! Post-quantum custody lifecycle over per-user Windows storage and PCP keys.
use super::{
    fs::{Enrollment, Root, Slot},
    *,
};
use crate::cng::{ExistingP256, OwnedP256, pq_delete_matching};

fn receipt(enrollment: &Enrollment<'_>, expected: &Identity) -> Outcome<()> {
    if enrollment.read(Slot::Receipt)? != expected.bytes() {
        return Err("receipt differs from expected post-quantum identity".into());
    }
    Ok(())
}
fn record(bytes: &[u8], expected: &Identity) -> Outcome<Record> {
    Record::parse(bytes, expected).map_err(|_| "invalid expected custody record".into())
}

pub(super) struct Store {
    root: Root,
}
impl Store {
    pub(super) fn create_root() -> Outcome<Self> {
        Ok(Self {
            root: Root::open(true)?,
        })
    }
    pub(super) fn existing() -> Outcome<Self> {
        Ok(Self {
            root: Root::open(false)?,
        })
    }
    pub(super) fn create(&self, name: &str) -> Outcome<Identity> {
        age_tpm_wsl_post_quantum::validate_name(name)
            .map_err(|_| "invalid dedicated post-quantum name")?;
        let mut original = Some(self.root.create(name)?);
        let mut owned = None;
        let mut written = Vec::new();
        let operation = (|| -> Outcome<Identity> {
            owned = Some(OwnedP256::create(name)?);
            let enrollment = original
                .as_ref()
                .ok_or("missing original enrollment handle")?;
            let key = owned.as_ref().ok_or("missing creator handle")?;
            let seed = random::<64>()?;
            let private = restore(&seed)?;
            let identity = Identity::new(&public(&private, key.point())?, name)
                .map_err(|_| "invalid created post-quantum identity")?;
            // Known slots remain owned even when write/flush fails after creation.
            written.push(Slot::Receipt);
            enrollment.write_new(Slot::Receipt, &identity.bytes())?;
            let bytes = seal(&seed, &identity)?.encode();
            drop(private);
            drop(seed);
            written.push(Slot::Pending);
            enrollment.write_new(Slot::Pending, &bytes)?;
            let pending = enrollment.read(Slot::Pending)?;
            verify(&record(&pending, &identity)?)?;
            // Rename may succeed before its reopen check fails.
            written.push(Slot::Final);
            let committed = enrollment.commit_pending(&pending)?;
            written.retain(|slot| !matches!(slot, Slot::Pending));
            record(&committed, &identity)?;
            receipt(enrollment, &identity)?;
            verify(&record(&enrollment.read(Slot::Final)?, &identity)?)?;
            Ok(identity)
        })();
        match operation {
            Ok(identity) => {
                owned.take().ok_or("missing creator handle")?.retain();
                Ok(identity)
            }
            Err(operation) => {
                let failure = operation.rollback(|| {
                    if let Some(key) = owned.take() {
                        key.cleanup()?;
                    }
                    if let Some(enrollment) = original.take() {
                        for slot in written {
                            enrollment.remove_if_present(slot)?;
                        }
                        enrollment.remove_empty()?;
                        self.root.verify_absent(name)?;
                    }
                    Ok(())
                });
                Err(failure)
            }
        }
    }
    pub(super) fn unwrap(
        &self,
        expected: &Identity,
        enc: &[u8],
        body: &[u8],
    ) -> Outcome<Zeroizing<Vec<u8>>> {
        let enrollment = self.root.open_enrollment(expected.name())?;
        receipt(&enrollment, expected)?;
        // Decryption reads final state only; it cannot commit or repair pending.
        open(
            &record(&enrollment.read(Slot::Final)?, expected)?,
            enc,
            body,
        )
    }
    pub(super) fn recover(&self, name: &str) -> Outcome<Identity> {
        age_tpm_wsl_post_quantum::validate_name(name)
            .map_err(|_| "invalid dedicated post-quantum name")?;
        let enrollment = self.root.open_enrollment(name)?;
        let identity = Identity::parse(&enrollment.read(Slot::Receipt)?)
            .map_err(|_| "invalid stored post-quantum receipt")?;
        if identity.name() != name {
            return Err("stored post-quantum receipt name mismatch".into());
        }
        let (bytes, pending) = match enrollment.read_optional(Slot::Final)? {
            Some(bytes) => (bytes, false),
            None => (enrollment.read(Slot::Pending)?, true),
        };
        verify(&record(&bytes, &identity)?)?;
        if pending {
            let committed = enrollment.commit_pending(&bytes)?;
            verify(&record(&committed, &identity)?)?;
        }
        receipt(&enrollment, &identity)?;
        Ok(identity)
    }
    pub(super) fn inspect(&self, expected: &Identity) -> Outcome<Vec<u8>> {
        let enrollment = self.root.open_enrollment(expected.name())?;
        receipt(&enrollment, expected)?;
        record(&enrollment.read(Slot::Final)?, expected)?;
        let _key = ExistingP256::open(expected.name(), point(expected))?;
        serde_json::to_vec(&serde_json::json!({
            "provider": "Microsoft Platform Crypto Provider", "hardware": true,
            "name": expected.name(), "scheme": "mlkem768-p256", "export_policy": 0,
            "attestation": false, "seed_relation_checked": false,
            "custody": "canonical final record and actual PCP point match the expected identity",
            "limits": "hardware flags and zero export policy are not individual-key attestation or enforced export/usage assurance"
        }))
        .map_err(|_| "post-quantum inspection encoding failed".into())
    }
    pub(super) fn delete(&self, expected: &Identity) -> Outcome<()> {
        let deletion = self.root.open_enrollment(expected.name())?;
        receipt(&deletion, expected)?;
        pq_delete_matching(expected.name(), point(expected))?;
        // After authorized deletion begins, any failure is a cleanup failure.
        let cleanup = (|| -> Outcome<()> {
            for slot in [Slot::Pending, Slot::Final, Slot::Receipt] {
                deletion.remove_if_present(slot)?;
            }
            deletion.remove_empty()?;
            self.root.verify_absent(expected.name())?;
            Ok(())
        })();
        Failure::complete(Ok(()), cleanup.map_err(|failure| failure.message))
    }
}
