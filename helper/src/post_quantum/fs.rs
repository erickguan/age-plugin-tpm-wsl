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

//! Protected per-user Windows custody storage under `%LOCALAPPDATA%\age-plugin-tpm-wsl\custody\v1`.
use super::Result;
use std::{
    ffi::{OsString, c_void},
    fs::File,
    io::{Read, Write},
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{
        Com::CoTaskMemFree,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
    UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath},
};

pub(super) const MAX_FILE: usize = 4096;

#[derive(Clone, Copy)]
pub(super) enum Slot {
    Receipt,
    Pending,
    Final,
}
impl Slot {
    fn name(self) -> &'static str {
        match self {
            Self::Receipt => "receipt.bin",
            Self::Pending => "pending.bin",
            Self::Final => "custody.bin",
        }
    }
}

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: exclusively owns a LocalAlloc-family allocation from Windows security APIs.
        unsafe {
            LocalFree(self.0);
        }
    }
}
struct TaskString(*mut u16);
impl Drop for TaskString {
    fn drop(&mut self) {
        // SAFETY: SHGetKnownFolderPath allocates this buffer with CoTaskMemAlloc.
        unsafe {
            CoTaskMemFree(self.0.cast());
        }
    }
}

fn wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}
fn win_err(context: &str) -> String {
    // SAFETY: reads the calling thread's last Win32 error immediately after a failed call.
    format!("{context} (Windows error {})", unsafe { GetLastError() })
}
fn checked(value: i32, context: &str) -> Result<()> {
    if value == 0 {
        Err(win_err(context))
    } else {
        Ok(())
    }
}

fn local_app_data() -> Result<PathBuf> {
    let mut raw = null_mut();
    // SAFETY: valid known-folder GUID and writable output pointer.
    let status = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut raw) };
    if status < 0 || raw.is_null() {
        return Err(format!(
            "SHGetKnownFolderPath failed 0x{:08x}",
            status as u32
        ));
    }
    let _alloc = TaskString(raw);
    let mut len = 0;
    // SAFETY: Windows returns a NUL-terminated wide path; cap scan at Windows' path limit.
    while len < 32768 && unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    if len == 32768 {
        return Err("oversized local application data path".into());
    }
    // SAFETY: `len` stops before the NUL terminator inside this live allocation.
    Ok(PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(raw, len)
    })))
}

fn current_user_sid() -> Result<String> {
    let mut raw = null_mut();
    // SAFETY: live current process handle and writable token output.
    checked(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) },
        "OpenProcessToken",
    )?;
    // SAFETY: successful OpenProcessToken transfers ownership of `raw`.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut buffer = [0usize; 256];
    let mut returned = 0;
    // SAFETY: aligned writable buffer and owned token handle.
    checked(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                &mut returned,
            )
        },
        "GetTokenInformation",
    )?;
    if (returned as usize) < size_of::<TOKEN_USER>() || returned as usize > size_of_val(&buffer) {
        return Err("invalid token user response".into());
    }
    // SAFETY: validated aligned TOKEN_USER buffer remains live.
    let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut text = null_mut();
    // SAFETY: valid SID inside live token buffer.
    checked(
        unsafe { ConvertSidToStringSidW(sid, &mut text) },
        "ConvertSidToStringSidW",
    )?;
    let _alloc = Local(text.cast());
    let mut len = 0;
    // SAFETY: bounded scan of NUL-terminated SID string.
    while len < 256 && unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    if len == 256 {
        return Err("oversized user SID".into());
    }
    // SAFETY: `len` is within the terminated allocation.
    String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) })
        .map_err(|_| "invalid user SID".into())
}

struct Policy {
    user: Local,
    system: Local,
    directory: Local,
    file: Local,
}
impl Policy {
    fn new() -> Result<Self> {
        let user = current_user_sid()?;
        let to_sid = |value: &str| -> Result<Local> {
            let mut out = null_mut();
            // SAFETY: NUL-terminated SID string; output allocation is owned on success.
            checked(
                unsafe { ConvertStringSidToSidW(wide_str(value).as_ptr(), &mut out) },
                "ConvertStringSidToSidW",
            )?;
            Ok(Local(out))
        };
        let to_sd = |sddl: &str| -> Result<Local> {
            let mut out = null_mut();
            // SAFETY: NUL-terminated SDDL string; output descriptor is owned on success.
            checked(
                unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        wide_str(sddl).as_ptr(),
                        1,
                        &mut out,
                        null_mut(),
                    )
                },
                "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            )?;
            Ok(Local(out))
        };
        Ok(Self {
            user: to_sid(&user)?,
            system: to_sid("S-1-5-18")?,
            directory: to_sd(&format!("O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})"))?,
            file: to_sd(&format!("O:{user}D:P(A;;FA;;;SY)(A;;FA;;;{user})"))?,
        })
    }

    fn security_attributes(&self, directory: bool) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if directory {
                self.directory.0
            } else {
                self.file.0
            },
            bInheritHandle: 0,
        }
    }

    fn verify(&self, handle: HANDLE, directory: bool) -> Result<()> {
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut sd = null_mut();
        // SAFETY: live handle; returned `sd` owns the interior `owner` and `acl` pointers.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd,
            )
        };
        if status != 0 {
            return Err(format!("GetSecurityInfo failed ({status})"));
        }
        let sd = Local(sd);
        // SAFETY: Windows security APIs validate `sd`, `owner`, and `acl`.
        if owner.is_null()
            || acl.is_null()
            || unsafe { IsValidSecurityDescriptor(sd.0) } == 0
            || unsafe { IsValidAcl(acl) } == 0
            || unsafe { EqualSid(owner, self.user.0) } == 0
            || unsafe { (*acl).AceCount } != 2
        {
            return Err("unexpected storage owner or ACL".into());
        }
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: validated security descriptor and fixed writable outputs.
        checked(
            unsafe { GetSecurityDescriptorControl(sd.0, &mut control, &mut revision) },
            "GetSecurityDescriptorControl",
        )?;
        if control & SE_DACL_PROTECTED == 0 {
            return Err("unprotected storage DACL".into());
        }
        let mut seen = [false; 2];
        for index in 0..2 {
            let mut ace = null_mut();
            // SAFETY: validated two-entry ACL.
            checked(unsafe { GetAce(acl, index, &mut ace) }, "GetAce")?;
            // SAFETY: GetAce returned a valid ACE within `acl`.
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            if header.AceType != 0
                || header.AceFlags != if directory { 3 } else { 0 }
                || header.AceSize < 20
            {
                return Err("unexpected storage ACE".into());
            }
            // SAFETY: checked ACCESS_ALLOWED_ACE header and minimum size.
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            if allowed.Mask != FILE_ALL_ACCESS {
                return Err("unexpected storage access mask".into());
            }
            let sid = (&allowed.SidStart as *const u32).cast_mut().cast();
            // SAFETY: validated SID-bearing ACE and live expected SIDs.
            let slot = if unsafe { EqualSid(sid, self.system.0) } != 0 {
                0
            } else if unsafe { EqualSid(sid, self.user.0) } != 0 {
                1
            } else {
                return Err("unexpected storage principal".into());
            };
            if seen[slot] {
                return Err("duplicate storage principal".into());
            }
            seen[slot] = true;
        }
        Ok(())
    }
}

fn verify_object(handle: HANDLE, policy: &Policy, directory: bool, bounded: bool) -> Result<()> {
    // SAFETY: live handle.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err("non-disk storage rejected".into());
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: live handle and writable info struct.
    checked(
        unsafe { GetFileInformationByHandle(handle, &mut info) },
        "GetFileInformationByHandle",
    )?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    {
        return Err("reparse or wrong storage object type".into());
    }
    if !directory {
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if info.nNumberOfLinks != 1 || (bounded && size > MAX_FILE as u64) {
            return Err("linked or oversized custody file".into());
        }
    }
    policy.verify(handle, directory)
}

fn open_handle(
    path: &Path,
    access: u32,
    share: u32,
    disposition: u32,
    flags: u32,
    sa: Option<&SECURITY_ATTRIBUTES>,
) -> std::result::Result<OwnedHandle, u32> {
    let wide = wide_path(path);
    // SAFETY: terminated wide path and optional live security attributes.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            sa.map_or(null(), |s| s as *const SECURITY_ATTRIBUTES),
            disposition,
            flags | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        // SAFETY: reads error immediately after failed CreateFileW.
        Err(unsafe { GetLastError() })
    } else {
        // SAFETY: successful CreateFileW transfers ownership of `raw`.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

fn open_verified_dir(path: &Path, policy: &Policy) -> std::result::Result<OwnedHandle, String> {
    let handle = open_handle(
        path,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    .map_err(|code| format!("open custody directory failed ({code})"))?;
    verify_object(handle.as_raw_handle(), policy, true, true)?;
    Ok(handle)
}

fn is_missing(code: u32) -> bool {
    code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND
}

pub(super) struct Root {
    path: PathBuf,
    policy: Policy,
}
impl Root {
    pub(super) fn open(create_missing: bool) -> Result<Self> {
        let policy = Policy::new()?;
        let mut path = local_app_data()?;
        for part in ["age-plugin-tpm-wsl", "custody", "v1"] {
            path.push(part);
            if create_missing {
                let sa = policy.security_attributes(true);
                // SAFETY: terminated path and live security attributes.
                if unsafe { CreateDirectoryW(wide_path(&path).as_ptr(), &sa) } == 0 {
                    // SAFETY: reads error immediately after failed CreateDirectoryW.
                    let code = unsafe { GetLastError() };
                    if code != ERROR_ALREADY_EXISTS {
                        return Err(format!("create custody directory failed ({code})"));
                    }
                }
            }
            let _dir = open_verified_dir(&path, &policy)?;
        }
        Ok(Self { path, policy })
    }

    fn enrollment_path(&self, name: &str) -> Result<PathBuf> {
        age_tpm_wsl_post_quantum::validate_name(name)
            .map_err(|_| "invalid dedicated post-quantum name")?;
        Ok(self.path.join(name))
    }

    /// Exclusive directory creation; never adopts an existing enrollment.
    pub(super) fn create(&self, name: &str) -> Result<Enrollment<'_>> {
        let path = self.enrollment_path(name)?;
        let sa = self.policy.security_attributes(true);
        // SAFETY: terminated path and live security attributes.
        checked(
            unsafe { CreateDirectoryW(wide_path(&path).as_ptr(), &sa) },
            "CreateDirectoryW",
        )?;
        let dir = open_verified_dir(&path, &self.policy);
        if let Err(err) = dir {
            let _ = unsafe { RemoveDirectoryW(wide_path(&path).as_ptr()) };
            return Err(err);
        }
        Ok(Enrollment {
            path,
            policy: &self.policy,
        })
    }

    pub(super) fn open_enrollment(&self, name: &str) -> Result<Enrollment<'_>> {
        let path = self.enrollment_path(name)?;
        let _dir = open_verified_dir(&path, &self.policy)?;
        Ok(Enrollment {
            path,
            policy: &self.policy,
        })
    }

    pub(super) fn verify_absent(&self, name: &str) -> Result<()> {
        let path = self.enrollment_path(name)?;
        // SAFETY: terminated wide path.
        if unsafe { GetFileAttributesW(wide_path(&path).as_ptr()) } == INVALID_FILE_ATTRIBUTES {
            // SAFETY: reads error immediately after INVALID_FILE_ATTRIBUTES.
            let code = unsafe { GetLastError() };
            if is_missing(code) {
                return Ok(());
            }
            return Err(format!("enrollment absence check failed ({code})"));
        }
        Err("enrollment directory still exists".into())
    }
}

pub(super) struct Enrollment<'a> {
    path: PathBuf,
    policy: &'a Policy,
}
impl Enrollment<'_> {
    fn slot_path(&self, slot: Slot) -> PathBuf {
        self.path.join(slot.name())
    }

    pub(super) fn read(&self, slot: Slot) -> Result<Vec<u8>> {
        self.read_optional(slot)?
            .ok_or_else(|| format!("missing custody file {}", slot.name()))
    }

    pub(super) fn read_optional(&self, slot: Slot) -> Result<Option<Vec<u8>>> {
        let handle = match open_handle(
            &self.slot_path(slot),
            FILE_GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            Ok(h) => h,
            Err(code) if is_missing(code) => return Ok(None),
            Err(code) => return Err(format!("open {} failed ({code})", slot.name())),
        };
        verify_object(handle.as_raw_handle(), self.policy, false, true)?;
        let file = File::from(handle);
        let mut bytes = Vec::new();
        file.take((MAX_FILE + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "custody read failed")?;
        if bytes.len() > MAX_FILE {
            return Err("oversized custody read".into());
        }
        Ok(Some(bytes))
    }

    /// Exclusive creation with protected ACL and write-through flush.
    pub(super) fn write_new(&self, slot: Slot, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_FILE {
            return Err("oversized custody write".into());
        }
        let sa = self.policy.security_attributes(false);
        let handle = open_handle(
            &self.slot_path(slot),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | READ_CONTROL,
            0,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            Some(&sa),
        )
        .map_err(|code| format!("create {} failed ({code})", slot.name()))?;
        verify_object(handle.as_raw_handle(), self.policy, false, true)?;
        let mut file = File::from(handle);
        file.write_all(bytes).map_err(|_| "custody write failed")?;
        file.sync_all().map_err(|_| "custody flush failed")?;
        verify_object(file.as_raw_handle(), self.policy, false, true)
    }

    /// Publish pending record without replacement, then reopen and verify equality.
    pub(super) fn commit_pending(&self, validated: &[u8]) -> Result<Vec<u8>> {
        if self.read(Slot::Pending)? != validated {
            return Err("pending record changed after validation".into());
        }
        let src = wide_path(&self.slot_path(Slot::Pending));
        let dst = wide_path(&self.slot_path(Slot::Final));
        // SAFETY: terminated wide paths; omitting MOVEFILE_REPLACE_EXISTING forbids overwrite.
        checked(
            unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), MOVEFILE_WRITE_THROUGH) },
            "MoveFileExW",
        )?;
        let actual = self.read(Slot::Final)?;
        if actual != validated {
            return Err("committed custody record changed on reopen".into());
        }
        Ok(actual)
    }

    pub(super) fn remove_if_present(&self, slot: Slot) -> Result<()> {
        let path = self.slot_path(slot);
        let handle = match open_handle(
            &path,
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            0,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            Ok(h) => h,
            Err(code) if is_missing(code) => return Ok(()),
            Err(code) => return Err(format!("open {} for delete failed ({code})", slot.name())),
        };
        // Unbounded check allows removing a corrupt oversized owned file while preserving ACL/type checks.
        verify_object(handle.as_raw_handle(), self.policy, false, false)?;
        drop(handle);
        // SAFETY: terminated wide path to verified owned file.
        checked(
            unsafe { DeleteFileW(wide_path(&path).as_ptr()) },
            "DeleteFileW",
        )
    }

    pub(super) fn remove_empty(self) -> Result<()> {
        // SAFETY: RemoveDirectoryW never recurses; fails if unknown files remain.
        checked(
            unsafe { RemoveDirectoryW(wide_path(&self.path).as_ptr()) },
            "RemoveDirectoryW",
        )
    }
}
