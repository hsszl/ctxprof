use crate::{
    Result,
    registry::{Key, Raw, clsid, guid},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows::Win32::System::Registry::*;

pub const BLOCKED: &str = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";
const ACCESS: REG_SAM_FLAGS = REG_SAM_FLAGS(KEY_QUERY_VALUE.0 | KEY_SET_VALUE.0);

#[derive(Debug, Serialize, Deserialize)]
struct Value {
    raw: Option<Raw>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    before: Option<Raw>,
    after: Option<Raw>,
    pending_from: Option<Value>,
}

struct Store {
    base: PathBuf,
    entries: BTreeMap<String, Entry>,
    _lock: File,
}

impl Store {
    fn open(base: PathBuf) -> Result<Self> {
        fs::create_dir_all(&base)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(base.join("blocked.lock"))?;
        let entries = match fs::read(base.join("blocked.json")) {
            Ok(bytes) => serde_json::from_slice::<BTreeMap<String, Entry>>(&bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        if entries.keys().any(|s| guid(s).map(clsid).as_ref() != Ok(s)) {
            return Err("invalid CLSID in blocked.json".into());
        }
        Ok(Self {
            base,
            entries,
            _lock: lock,
        })
    }

    fn save(&self) -> Result<()> {
        let tmp = self.base.join("blocked.json.new");
        let mut f = File::create(&tmp)?;
        serde_json::to_writer_pretty(&mut f, &self.entries)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, self.base.join("blocked.json"))?;
        Ok(())
    }

    fn edit(&mut self, key: &Key, id: &str, block: bool) -> Result<bool> {
        let current = key.raw(id)?;
        if let Some(entry) = self.entries.get(id) {
            entry.check(id, &current)?;
        }
        if block == current.is_some() {
            return Ok(false);
        }
        let desired = block.then(|| Raw {
            kind: REG_SZ.0,
            bytes: vec![0, 0],
        });
        let entry = self.entries.entry(id.into()).or_insert_with(|| Entry {
            before: current.clone(),
            after: None,
            pending_from: None,
        });
        entry.after = desired.clone();
        entry.pending_from = Some(Value { raw: current });
        self.save()?;
        key.write(id, desired.as_ref())?;
        let entry = self.entries.get_mut(id).expect("entry was journaled");
        if entry.before == entry.after {
            self.entries.remove(id);
        } else {
            entry.pending_from = None;
        }
        self.save()?;
        Ok(true)
    }

    fn undo(&mut self, key: &Key, id: &str) -> Result<bool> {
        let Some(entry) = self.entries.get(id) else {
            return Ok(false);
        };
        let current = key.raw(id)?;
        entry.check(id, &current)?;
        if current != entry.before {
            key.write(id, entry.before.as_ref())?;
        }
        self.entries.remove(id);
        self.save()?;
        Ok(true)
    }
}

impl Entry {
    fn check(&self, id: &str, current: &Option<Raw>) -> Result<()> {
        if *current != self.before
            && *current != self.after
            && !self
                .pending_from
                .as_ref()
                .is_some_and(|p| p.raw == *current)
        {
            return Err(format!("{id}: value changed outside ctxprof; skipped").into());
        }
        Ok(())
    }
}

fn store_path() -> Result<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unset")?;
    let p = Path::new(&local);
    if !p.is_absolute() {
        return Err("LOCALAPPDATA is not absolute".into());
    }
    Ok(p.join("ctxprof"))
}

pub fn edit(id: &str, block: bool) -> Result<bool> {
    let id = clsid(guid(id)?);
    let mut store = Store::open(store_path()?)?;
    let key = match Key::open(HKEY_CURRENT_USER, BLOCKED, ACCESS) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !block {
                println!("{id}: already unblocked");
                return Ok(false);
            }
            Key::create(HKEY_CURRENT_USER, BLOCKED, ACCESS)?
        }
        result => result?,
    };
    let changed = store.edit(&key, &id, block)?;
    println!(
        "{id}: {}{}",
        if changed { "" } else { "already " },
        if block { "blocked" } else { "unblocked" }
    );
    Ok(changed)
}

pub fn rollback(id: Option<&str>) -> Result<()> {
    let id = id.map(|s| guid(s).map(clsid)).transpose()?;
    let mut store = Store::open(store_path()?)?;
    let ids: Vec<_> = store
        .entries
        .keys()
        .filter(|key| id.as_ref().is_none_or(|id| id == *key))
        .cloned()
        .collect();
    if ids.is_empty() {
        println!("no recorded changes");
        return Ok(());
    }
    let key = Key::create(HKEY_CURRENT_USER, BLOCKED, ACCESS)?;
    let mut errors = 0;
    for id in ids {
        match store.undo(&key, &id) {
            Ok(_) => println!("{id}: restored"),
            Err(e) => {
                eprintln!("{e}");
                errors += 1;
            }
        }
    }
    if errors != 0 {
        return Err(format!(
            "{errors} rollback(s) failed; records retained on disk until committed"
        )
        .into());
    }
    Ok(())
}

pub fn blocked(id: &str) -> bool {
    Key::open(HKEY_CURRENT_USER, BLOCKED, KEY_QUERY_VALUE)
        .ok()
        .and_then(|k| k.raw(id).ok().flatten())
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback_restores_exact_registry_type_and_data() {
        let token = format!("ctxprof-test-{}", std::process::id());
        let dir = std::env::temp_dir().join(&token);
        let path = format!(r"Software\{token}");
        let key = Key::create(HKEY_CURRENT_USER, &path, KEY_QUERY_VALUE | KEY_SET_VALUE).unwrap();
        let id = "{12345678-1234-4321-3456-123456789ABC}";
        let value = Raw {
            kind: REG_BINARY.0,
            bytes: vec![1, 2, 3],
        };
        key.write(id, Some(&value)).unwrap();
        let mut store = Store::open(dir.clone()).unwrap();
        assert!(store.edit(&key, id, false).unwrap());
        assert_eq!(key.raw(id).unwrap(), None);
        drop(store);
        let mut store = Store::open(dir.clone()).unwrap();
        assert!(store.undo(&key, id).unwrap());
        assert_eq!(key.raw(id).unwrap(), Some(value));
        drop((store, key));
        let _ = unsafe {
            RegDeleteKeyW(
                HKEY_CURRENT_USER,
                windows::core::PCWSTR(crate::registry::wide(&path).as_ptr()),
            )
        };
        fs::remove_dir_all(dir).unwrap();
    }
}
