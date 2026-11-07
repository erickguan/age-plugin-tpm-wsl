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

use crate::{
    invalid,
    wire::{Frame, MAX_PAYLOAD, UNWRAP, UNWRAP_POST_QUANTUM, UNWRAP_SCHEME},
};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_STDERR: u64 = 4096;

/// Wait for `child` to exit without relying on `SIGCHLD` delivery, so blocked
/// or ignored signal masks inherited from callers cannot cause false timeouts.
fn wait_for_exit(child: &mut Child, deadline: Instant) -> io::Result<Option<ExitStatus>> {
    let mut delay = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        thread::sleep(delay.min(remaining));
        delay = (delay * 2).min(Duration::from_millis(10));
    }
}

fn forward_stderr(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    if text.ends_with('\n') {
        eprint!("{text}");
    } else {
        eprintln!("{text}");
    }
}

#[derive(Debug)]
pub struct HelperFailure(pub u32);

impl std::fmt::Display for HelperFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "helper failed: 0x{:08X}", self.0)
    }
}
impl std::error::Error for HelperFailure {}

pub struct Helper {
    path: PathBuf,
    timeout: Duration,
}

impl Helper {
    pub fn configured() -> io::Result<Self> {
        let path = std::env::var_os("AGE_TPM_WSL_HELPER")
            .ok_or_else(|| invalid("set AGE_TPM_WSL_HELPER to an absolute helper path"))?;
        let seconds = match std::env::var("AGE_TPM_WSL_TIMEOUT") {
            Ok(value) => value
                .parse::<u64>()
                .map_err(|_| invalid("invalid helper timeout"))?,
            Err(std::env::VarError::NotPresent) => 10,
            Err(_) => return Err(invalid("invalid helper timeout")),
        };
        if !(1..=120).contains(&seconds) {
            return Err(invalid("helper timeout must be 1–120 seconds"));
        }
        Self::new(Path::new(&path), Duration::from_secs(seconds))
    }

    pub fn new(path: &Path, timeout: Duration) -> io::Result<Self> {
        if !path.is_absolute() || timeout.is_zero() {
            return Err(invalid(
                "helper requires an absolute path and positive timeout",
            ));
        }
        Ok(Self {
            path: path.into(),
            timeout,
        })
    }

    pub fn call(&self, request: Frame) -> io::Result<Frame> {
        if request.status != 0 {
            return Err(invalid("request status must be zero"));
        }
        // Serialize before launching so an invalid request cannot leave a helper behind.
        let mut encoded = Zeroizing::new(Vec::new());
        request.write(&mut *encoded)?;
        let deadline = Instant::now() + self.timeout;
        let mut child = Command::new(&self.path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let (write_tx, write_rx) = mpsc::channel();
        thread::spawn(move || {
            use std::io::Write;
            let mut input = input;
            let result = input.write_all(&encoded);
            drop(input);
            let _ = write_tx.send(result);
        });
        let (read_tx, read_rx) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            let result = output
                .take((MAX_PAYLOAD + 14) as u64)
                .read_to_end(&mut bytes)
                .and_then(|_| Frame::read(bytes.as_slice()));
            let _ = read_tx.send(result);
        });
        let (err_tx, err_rx) = mpsc::channel();
        thread::spawn(move || {
            let mut stderr = stderr;
            let mut bytes = Vec::new();
            let _ = (&mut stderr).take(MAX_STDERR).read_to_end(&mut bytes);
            // Drain excess diagnostic bytes without allocating so a verbose helper
            // cannot hit EPIPE or stall on a full pipe before exiting or timing out.
            let mut discard = [0u8; 1024];
            while matches!(stderr.read(&mut discard), Ok(n) if n > 0) {}
            let _ = err_tx.send(bytes);
        });
        let mut exited = false;
        let result = (|| {
            let remaining = || deadline.saturating_duration_since(Instant::now());
            let read_result = match read_rx.recv_timeout(remaining()) {
                Ok(result) => result,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "helper deadline exceeded",
                    ));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(invalid("helper output interrupted"));
                }
            };
            let status = wait_for_exit(&mut child, deadline)?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "helper deadline exceeded")
            })?;
            exited = true;
            if !status.success() {
                return Err(invalid("helper exited unsuccessfully"));
            }
            write_rx
                .recv_timeout(remaining())
                .map_err(|_| invalid("helper input interrupted"))??;
            let response = read_result?;
            if response.operation != request.operation {
                return Err(invalid("helper operation mismatch"));
            }
            if response.status != 0 {
                return Err(io::Error::other(HelperFailure(response.status)));
            }
            if matches!(
                request.operation,
                UNWRAP | UNWRAP_SCHEME | UNWRAP_POST_QUANTUM
            ) && response.payload.len() != 16
            {
                return Err(invalid("helper returned invalid file key length"));
            }
            Ok(response)
        })();
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Ok(stderr_bytes) = err_rx.recv_timeout(Duration::from_millis(50)) {
            forward_stderr(&stderr_bytes);
        }
        result
    }
}
