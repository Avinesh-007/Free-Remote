//! Shared OS-level file ACL, reparse-point verification, and Windows DPAPI helpers.

use std::env;
use std::path::{Path, PathBuf};

/// Resolves the canonical FreeRemote host state directory: `%LOCALAPPDATA%\FreeRemote`
pub fn get_app_data_dir() -> PathBuf {
    let base = if let Ok(local_app_data) = env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data)
    } else if let Ok(user_profile) = env::var("USERPROFILE") {
        PathBuf::from(user_profile).join("AppData").join("Local")
    } else {
        env::temp_dir()
    };
    base.join("FreeRemote")
}

/// Overwrites sensitive memory in place so key bytes do not linger after drop.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "advapi32")]
    #[link(name = "kernel32")]
    #[link(name = "crypt32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn EqualSid(p_sid1: *mut c_void, p_sid2: *mut c_void) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;

        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    struct TokenSidBuffers {
        sid_string: String,
        user_buf: Vec<u8>,
        owner_buf: Vec<u8>,
    }

    impl TokenSidBuffers {
        fn user_sid_ptr(&self) -> *mut c_void {
            unsafe { *(self.user_buf.as_ptr() as *const *mut c_void) }
        }
        fn owner_sid_ptr(&self) -> *mut c_void {
            unsafe { *(self.owner_buf.as_ptr() as *const *mut c_void) }
        }
    }

    fn query_token_info(token_handle: *mut c_void, info_class: u32) -> Result<Vec<u8>, String> {
        unsafe {
            let mut return_len: u32 = 0;
            let _ = GetTokenInformation(
                token_handle,
                info_class,
                std::ptr::null_mut(),
                0,
                &mut return_len,
            );
            if return_len == 0 {
                return Err(format!(
                    "GetTokenInformation({info_class}) size query failed: {}",
                    GetLastError()
                ));
            }

            let mut buffer = vec![0u8; return_len as usize];
            if GetTokenInformation(
                token_handle,
                info_class,
                buffer.as_mut_ptr() as *mut c_void,
                return_len,
                &mut return_len,
            ) == 0
            {
                return Err(format!(
                    "GetTokenInformation({info_class}) failed: {}",
                    GetLastError()
                ));
            }

            let sid_ptr = *(buffer.as_ptr() as *const *mut c_void);
            if sid_ptr.is_null() {
                return Err(format!("Token info({info_class}) SID pointer is null"));
            }

            Ok(buffer)
        }
    }

    fn get_current_user_and_owner_sids() -> Result<TokenSidBuffers, String> {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER: u32 = 1;
        const TOKEN_OWNER: u32 = 4;

        unsafe {
            let mut token_handle: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) == 0 {
                return Err(format!("OpenProcessToken failed: {}", GetLastError()));
            }

            let user_res = query_token_info(token_handle, TOKEN_USER);
            let owner_res = query_token_info(token_handle, TOKEN_OWNER);
            CloseHandle(token_handle);

            let user_buf = user_res?;
            let owner_buf = owner_res?;
            let user_sid_ptr = *(user_buf.as_ptr() as *const *mut c_void);

            let mut string_sid_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user_sid_ptr, &mut string_sid_ptr) == 0 {
                return Err(format!("ConvertSidToStringSidW failed: {}", GetLastError()));
            }

            let mut len = 0;
            while *string_sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(string_sid_ptr, len);
            let sid_string = String::from_utf16_lossy(slice);
            LocalFree(string_sid_ptr as *mut c_void);

            Ok(TokenSidBuffers {
                sid_string,
                user_buf,
                owner_buf,
            })
        }
    }

    pub fn verify_safe_existing_file(
        path: &Path,
        token_sids: &TokenSidBuffers,
    ) -> Result<bool, String> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(format!(
                    "Failed to query file metadata {}: {e}",
                    path.display()
                ))
            }
        };

        if !meta.is_file() {
            return Err(format!(
                "Existing path {} is not a regular file",
                path.display()
            ));
        }
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Existing path {} is a symbolic link",
                path.display()
            ));
        }
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x00000400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "Existing path {} is a reparse point",
                path.display()
            ));
        }

        const SE_FILE_OBJECT: u32 = 1;
        const OWNER_SECURITY_INFORMATION: u32 = 0x00000001;

        let wide_path = to_wide_null(path.as_os_str());
        unsafe {
            let mut owner_sid: *mut c_void = std::ptr::null_mut();
            let mut sec_desc: *mut c_void = std::ptr::null_mut();

            let status = GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sec_desc,
            );

            if status != 0 {
                return Err(format!(
                    "GetNamedSecurityInfoW failed for {}: {}",
                    path.display(),
                    status
                ));
            }

            let is_user_owner = EqualSid(owner_sid, token_sids.user_sid_ptr()) != 0;
            let is_token_default_owner = EqualSid(owner_sid, token_sids.owner_sid_ptr()) != 0;
            LocalFree(sec_desc);

            if !is_user_owner && !is_token_default_owner {
                return Err(format!(
                    "Existing file {} is not owned by current user or process token owner",
                    path.display()
                ));
            }
        }

        Ok(true)
    }

    fn ensure_protected_parent_dir(path: &Path) -> Result<TokenSidBuffers, String> {
        let parent = path
            .parent()
            .ok_or_else(|| format!("Path {} has no parent directory", path.display()))?;
        if let Ok(pre_meta) = std::fs::symlink_metadata(parent) {
            if pre_meta.file_type().is_symlink() || (pre_meta.file_attributes() & 0x00000400) != 0 {
                return Err(format!(
                    "Parent directory {} is a symbolic link or reparse point",
                    parent.display()
                ));
            }
        } else {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
        }

        let parent_meta = std::fs::symlink_metadata(parent).map_err(|e| {
            format!(
                "Failed to inspect parent directory {}: {e}",
                parent.display()
            )
        })?;
        if parent_meta.file_type().is_symlink() || (parent_meta.file_attributes() & 0x00000400) != 0
        {
            return Err(format!(
                "Parent directory {} is a symbolic link or reparse point",
                parent.display()
            ));
        }

        let token_sids = get_current_user_and_owner_sids()?;

        let dir_sddl = to_wide_null(std::ffi::OsStr::new(&format!(
            "D:P(A;OICI;GA;;;{})",
            token_sids.sid_string
        )));
        unsafe {
            let mut dir_sd: *mut c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                dir_sddl.as_ptr(),
                1,
                &mut dir_sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed for directory: {}",
                    GetLastError()
                ));
            }

            let mut dacl_present: i32 = 0;
            let mut dacl_ptr: *mut c_void = std::ptr::null_mut();
            let mut dacl_defaulted: i32 = 0;
            if GetSecurityDescriptorDacl(
                dir_sd,
                &mut dacl_present,
                &mut dacl_ptr,
                &mut dacl_defaulted,
            ) != 0
                && dacl_present != 0
            {
                let wide_parent = to_wide_null(parent.as_os_str());
                const SE_FILE_OBJECT: u32 = 1;
                const DACL_SECURITY_INFORMATION: u32 = 0x00000004;
                const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x80000000;
                let status = SetNamedSecurityInfoW(
                    wide_parent.as_ptr() as *mut u16,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl_ptr,
                    std::ptr::null_mut(),
                );
                if status != 0 {
                    LocalFree(dir_sd);
                    return Err(format!(
                        "SetNamedSecurityInfoW failed on {}: {}",
                        parent.display(),
                        status
                    ));
                }
            }
            LocalFree(dir_sd);
        }

        Ok(token_sids)
    }

    /// Writes `data` to `path` under a current-user-only protected DACL without following reparse points.
    pub fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
        let token_sids = ensure_protected_parent_dir(path)?;

        if verify_safe_existing_file(path, &token_sids)? {
            std::fs::remove_file(path)
                .map_err(|e| format!("Failed to replace existing file {}: {e}", path.display()))?;
        }

        let file_sddl = to_wide_null(std::ffi::OsStr::new(&format!(
            "O:{}D:P(A;;GA;;;{})",
            token_sids.sid_string, token_sids.sid_string
        )));
        unsafe {
            let mut file_sd: *mut c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                file_sddl.as_ptr(),
                1,
                &mut file_sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    GetLastError()
                ));
            }

            let mut sa = SecurityAttributes {
                n_length: std::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: file_sd,
                b_inherit_handle: 0,
            };

            let wide_file_path = to_wide_null(path.as_os_str());
            const GENERIC_READ: u32 = 0x80000000;
            const GENERIC_WRITE: u32 = 0x40000000;
            const CREATE_NEW: u32 = 1;
            const FILE_ATTRIBUTE_NORMAL: u32 = 0x00000080;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
            const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

            let handle = CreateFileW(
                wide_file_path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &mut sa as *mut _ as *mut c_void,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            );

            LocalFree(file_sd);

            if handle == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "CreateFileW failed for {}: {}",
                    path.display(),
                    GetLastError()
                ));
            }

            let mut written: u32 = 0;
            let write_ok = if data.is_empty() {
                1
            } else {
                WriteFile(
                    handle,
                    data.as_ptr(),
                    data.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };

            if write_ok == 0 || written != data.len() as u32 {
                let err = GetLastError();
                CloseHandle(handle);
                let _ = std::fs::remove_file(path);
                return Err(format!("WriteFile failed for {}: {}", path.display(), err));
            }

            FlushFileBuffers(handle);
            CloseHandle(handle);
        }

        Ok(())
    }

    /// Reads `path` only after verifying it is a regular non-reparse file owned by the current user.
    pub fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
        let parent = path
            .parent()
            .ok_or_else(|| format!("Path {} has no parent directory", path.display()))?;
        if let Ok(parent_meta) = std::fs::symlink_metadata(parent) {
            if parent_meta.file_type().is_symlink()
                || (parent_meta.file_attributes() & 0x00000400) != 0
            {
                return Err(format!(
                    "Parent directory {} is a symbolic link or reparse point",
                    parent.display()
                ));
            }
        }

        let token_sids = get_current_user_and_owner_sids()?;

        if !verify_safe_existing_file(path, &token_sids)? {
            return Ok(None);
        }

        let bytes =
            std::fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        Ok(Some(bytes))
    }

    /// Seals plaintext with user-scoped Windows DPAPI (`CryptProtectData`).
    pub fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
        const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
        let data_in = DataBlob {
            cb_data: plaintext.len() as u32,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &data_in,
                std::ptr::null(),
                if entropy.is_empty() {
                    std::ptr::null()
                } else {
                    &entropy_blob
                },
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 {
            return Err(format!("CryptProtectData failed: {}", unsafe {
                GetLastError()
            }));
        }

        let protected = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let out = slice.to_vec();
            LocalFree(data_out.pb_data as *mut c_void);
            out
        };
        Ok(protected)
    }

    /// Unseals ciphertext with user-scoped Windows DPAPI (`CryptUnprotectData`).
    pub fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
        const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
        let data_in = DataBlob {
            cb_data: ciphertext.len() as u32,
            pb_data: ciphertext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: entropy.len() as u32,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                std::ptr::null_mut(),
                if entropy.is_empty() {
                    std::ptr::null()
                } else {
                    &entropy_blob
                },
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 {
            return Err(format!("CryptUnprotectData failed: {}", unsafe {
                GetLastError()
            }));
        }

        let plaintext = unsafe {
            let slice = std::slice::from_raw_parts_mut(data_out.pb_data, data_out.cb_data as usize);
            let out = slice.to_vec();
            zeroize_bytes(slice);
            LocalFree(data_out.pb_data as *mut c_void);
            out
        };
        Ok(plaintext)
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    pub fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
        let parent = path
            .parent()
            .ok_or_else(|| format!("Path {} has no parent directory", path.display()))?;
        if !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create parent dir: {e}"))?;
        }
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));

        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Existing path is a symlink or not a regular file".to_string());
            }
            std::fs::remove_file(path)
                .map_err(|e| format!("Failed to remove existing file: {e}"))?;
        }

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed to create private file: {e}"))?;

        file.write_all(data)
            .map_err(|e| format!("Failed to write private file: {e}"))?;
        file.flush()
            .map_err(|e| format!("Failed to flush private file: {e}"))?;
        Ok(())
    }

    pub fn read_private_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err("Target path is a symlink or not a regular file".to_string());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Failed to stat {}: {e}", path.display())),
        }
        let bytes =
            std::fs::read(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
        Ok(Some(bytes))
    }

    pub fn dpapi_protect(plaintext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
        Ok(plaintext.to_vec())
    }

    pub fn dpapi_unprotect(ciphertext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
        Ok(ciphertext.to_vec())
    }
}

#[cfg(windows)]
pub use win_impl::{dpapi_protect, dpapi_unprotect, read_private_file, write_private_file};

#[cfg(not(windows))]
pub use unix_impl::{dpapi_protect, dpapi_unprotect, read_private_file, write_private_file};
