use serde::{Deserialize, Serialize};
use std::{io, os::windows::ffi::OsStrExt};
use windows::{
    Win32::{Foundation::*, System::Registry::*},
    core::{GUID, PCWSTR, PWSTR},
};

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

pub fn guid(s: &str) -> Result<GUID, String> {
    let bare = s.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
    GUID::try_from(bare.unwrap_or(s)).map_err(|_| format!("invalid CLSID: {s}"))
}

pub fn clsid(g: GUID) -> String {
    format!("{{{:?}}}", g)
}

fn check(e: WIN32_ERROR) -> io::Result<()> {
    match e {
        ERROR_SUCCESS => Ok(()),
        _ => Err(io::Error::from_raw_os_error(e.0 as i32)),
    }
}

pub struct Key(HKEY);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Raw {
    pub kind: u32,
    pub bytes: Vec<u8>,
}

impl Raw {
    pub fn text(&self) -> Option<String> {
        if !matches!(REG_VALUE_TYPE(self.kind), REG_SZ | REG_EXPAND_SZ) {
            return None;
        }
        let units: Vec<_> = self
            .bytes
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .take_while(|&x| x != 0)
            .collect();
        String::from_utf16(&units).ok().filter(|s| !s.is_empty())
    }
    pub fn dword(&self) -> Option<u32> {
        if self.kind != REG_DWORD.0 {
            return None;
        }
        Some(u32::from_le_bytes(self.bytes.as_slice().try_into().ok()?))
    }
}

impl Key {
    pub fn open(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> io::Result<Self> {
        let mut h = HKEY::default();
        check(unsafe { RegOpenKeyExW(root, PCWSTR(wide(path).as_ptr()), None, access, &mut h) })?;
        Ok(Self(h))
    }
    pub fn create(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> io::Result<Self> {
        let mut h = HKEY::default();
        check(unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(wide(path).as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                access,
                None,
                &mut h,
                None,
            )
        })?;
        Ok(Self(h))
    }
    pub fn classes(path: &str) -> io::Result<Self> {
        Self::open(HKEY_CLASSES_ROOT, path, KEY_READ)
    }
    pub fn sub(&self, name: &str) -> io::Result<Self> {
        Self::open(self.0, name, KEY_READ)
    }
    pub fn handle(&self) -> HKEY {
        self.0
    }
    pub fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        let mut buf = [0u16; 256];
        loop {
            let mut len = buf.len() as u32;
            let e = unsafe {
                RegEnumKeyExW(
                    self.0,
                    names.len() as u32,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if e == ERROR_NO_MORE_ITEMS {
                return Ok(names);
            }
            check(e)?;
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }
    pub fn raw(&self, name: &str) -> io::Result<Option<Raw>> {
        let name = wide(name);
        let mut buf = vec![0u8; 256];
        loop {
            let mut n = buf.len() as u32;
            let mut kind = REG_NONE;
            let e = unsafe {
                RegQueryValueExW(
                    self.0,
                    PCWSTR(name.as_ptr()),
                    None,
                    Some(&mut kind),
                    Some(buf.as_mut_ptr()),
                    Some(&mut n),
                )
            };
            match e {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => buf.resize((n as usize).max(buf.len() * 2), 0),
                _ => {
                    check(e)?;
                    buf.truncate(n as usize);
                    return Ok(Some(Raw {
                        kind: kind.0,
                        bytes: buf,
                    }));
                }
            }
        }
    }
    pub fn text(&self, name: &str) -> Option<String> {
        self.raw(name).ok().flatten()?.text()
    }
    pub fn write(&self, name: &str, value: Option<&Raw>) -> io::Result<()> {
        let name = wide(name);
        let w = PCWSTR(name.as_ptr());
        let status = unsafe {
            match value {
                Some(v) => RegSetValueExW(self.0, w, None, REG_VALUE_TYPE(v.kind), Some(&v.bytes)),
                None => match RegDeleteValueW(self.0, w) {
                    ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
                    status => status,
                },
            }
        };
        check(status)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}
