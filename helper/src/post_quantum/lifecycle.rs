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

//! Preserve cleanup failure as a safety fact across ordinary operation errors.
use super::Result;

pub(crate) type Outcome<T> = std::result::Result<T, Failure>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub message: String,
    pub cleanup_failed: bool,
}
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            cleanup_failed: false,
        }
    }
}
impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}
impl Failure {
    /// Resource release preserves every failure, even if the operation failed first.
    pub fn complete<T>(operation: Outcome<T>, release: Result<()>) -> Outcome<T> {
        match release {
            Ok(()) => operation,
            Err(cleanup) => Err(Self {
                message: match operation {
                    Ok(_) => format!("cleanup {cleanup}"),
                    Err(operation) => format!("operation {}; cleanup {cleanup}", operation.message),
                },
                cleanup_failed: true,
            }),
        }
    }
    /// Authorized deletion and its independent absence check are both cleanup.
    /// A failed delete stops before verification; neither failure permits retry.
    #[cfg(any(windows, test))]
    pub fn delete_and_verify(
        delete: impl FnOnce() -> Result<()>,
        verify_absence: impl FnOnce() -> Result<()>,
    ) -> Outcome<()> {
        Self::complete(Ok(()), delete())?;
        Self::complete(Ok(()), verify_absence())
    }
    /// Never start another destructive cleanup after an earlier cleanup failure.
    #[cfg(any(windows, test))]
    pub fn rollback(self, cleanup: impl FnOnce() -> Outcome<()>) -> Self {
        if self.cleanup_failed {
            return self;
        }
        match Self::complete::<()>(Err(self), cleanup().map_err(|failure| failure.message)) {
            Err(failure) => failure,
            Ok(()) => unreachable!("the original operation failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn earlier_cleanup_failure_blocks_destructive_rollback() {
        let failure =
            Failure::complete::<()>(Err("operation error".into()), Err("flush error".into()))
                .unwrap_err();
        let failure = Failure::complete::<()>(Err(failure), Ok(())).unwrap_err();
        let failure = failure.rollback(|| panic!("must not delete PCP key or filesystem"));
        assert!(failure.cleanup_failed);
        assert!(failure.message.contains("operation error"));
        assert!(failure.message.contains("flush error"));
    }
    #[test]
    fn ordinary_failure_rolls_back_once_and_retains_cleanup_error() {
        let mut actions = Vec::new();
        let failure = Failure::from("write error").rollback(|| {
            actions.push("delete owned key");
            Err("absence error".into())
        });
        let failure = failure.rollback(|| {
            actions.push("delete files");
            Ok(())
        });
        assert_eq!(actions, ["delete owned key"]);
        assert!(failure.cleanup_failed);
        let mut attempts = 0;
        let failure = Failure::from("operation error").rollback(|| {
            attempts += 1;
            Ok(())
        });
        assert_eq!(attempts, 1);
        assert!(!failure.cleanup_failed);
        assert_eq!(failure.message, "operation error");
    }
    #[test]
    fn delete_and_verify_stops_on_delete_failure_and_preserves_absence_failure() {
        let failure = Failure::delete_and_verify(
            || Err("delete failed".into()),
            || panic!("no absence check after failed delete"),
        )
        .unwrap_err();
        assert!(failure.cleanup_failed);
        let failure =
            Failure::delete_and_verify(|| Ok(()), || Err("query failed".into())).unwrap_err();
        assert!(failure.cleanup_failed);
        assert!(Failure::delete_and_verify(|| Ok(()), || Ok(())).is_ok());
    }
}
