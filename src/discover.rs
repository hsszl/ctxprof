use crate::{
    Result,
    registry::{Key, clsid, guid, wide},
};
use roxmltree::Document;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs, io,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};
use windows::{
    Management::Deployment::PackageManager,
    Win32::{
        System::{Environment::ExpandEnvironmentStringsW, WinRT::*},
        UI::Shell::SHLoadIndirectString,
    },
    core::{HSTRING, PCWSTR},
};

pub const BACKGROUND: &str = r"Directory\Background";
pub const DESKTOP_BACKGROUND: &str = "DesktopBackground";
const SCOPES: [&str; 4] = ["*", "Directory", BACKGROUND, "AllFilesystemObjects"];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kind {
    Classic,
    Modern,
}
impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Modern => "modern",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "classic" => Some(Self::Classic),
            "modern" => Some(Self::Modern),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Extension {
    pub kind: Kind,
    pub id: String,
    pub name: String,
    pub path: String,
    pub package: String,
    pub scopes: BTreeSet<String>,
}

fn expand(s: &str) -> String {
    let src = wide(s);
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(src.as_ptr()), None) };
    if !(1..=32768).contains(&n) {
        return s.into();
    }
    let mut out = vec![0; n as usize];
    let used = unsafe { ExpandEnvironmentStringsW(PCWSTR(src.as_ptr()), Some(&mut out)) };
    if used == 0 || used > n {
        s.into()
    } else {
        String::from_utf16_lossy(&out[..used as usize - 1])
    }
}

fn display(s: String) -> String {
    if !s.starts_with('@') {
        return s;
    }
    let src = wide(&s);
    let mut out = [0u16; 1024];
    if unsafe { SHLoadIndirectString(PCWSTR(src.as_ptr()), &mut out, None) }.is_ok() {
        String::from_utf16_lossy(&out[..out.iter().position(|&v| v == 0).unwrap_or(out.len())])
    } else {
        s
    }
}

fn dll_path(s: &str) -> String {
    let p = expand(s.trim().trim_matches('"'));
    let path = Path::new(&p);
    if path.is_absolute() {
        return p;
    }
    // For bare filenames show the system-directory candidate only if it exists.
    if path.components().count() == 1
        && let Some(root) = std::env::var_os("SystemRoot")
    {
        let system = PathBuf::from(root).join("System32").join(path);
        if system.is_file() {
            return system.to_string_lossy().into_owned();
        }
    }
    p
}

fn classic(warnings: &mut Vec<String>) -> Vec<Extension> {
    let mut rows = BTreeMap::<String, Extension>::new();
    for scope in SCOPES {
        let key_path = format!(r"{scope}\shellex\ContextMenuHandlers");
        let loaded = Key::classes(&key_path).and_then(|key| Ok((key.names()?, key)));
        let (names, key) = match loaded {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                warnings.push(format!(r"HKCR\{key_path}: {e}"));
                continue;
            }
        };
        for alias in names {
            let val = key.sub(&alias).ok().and_then(|k| k.text(""));
            let Some(g) = val
                .as_deref()
                .and_then(|s| guid(s.trim()).ok())
                .or_else(|| guid(&alias).ok())
            else {
                continue;
            };
            let id = clsid(g);
            rows.entry(id.clone())
                .or_insert_with(|| {
                    let k = Key::classes(&format!(r"CLSID\{id}")).ok();
                    let name = k
                        .as_ref()
                        .and_then(|k| k.text("LocalizedString").or_else(|| k.text("")))
                        .map(display)
                        .unwrap_or(alias);
                    let path = k
                        .as_ref()
                        .and_then(|k| k.sub("InprocServer32").ok())
                        .and_then(|k| k.text(""))
                        .map(|s| dll_path(&s))
                        .unwrap_or_default();
                    Extension {
                        kind: Kind::Classic,
                        id,
                        name,
                        path,
                        package: String::new(),
                        scopes: BTreeSet::new(),
                    }
                })
                .scopes
                .insert(scope.into());
        }
    }
    rows.into_values().collect()
}

struct Runtime;
impl Runtime {
    fn enter() -> windows::core::Result<Self> {
        unsafe {
            RoInitialize(RO_INIT_MULTITHREADED)?;
        }
        Ok(Self)
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        unsafe { RoUninitialize() };
    }
}

const DESKTOP: &str = "http://schemas.microsoft.com/appx/manifest/desktop/windows10/";
const COM: &str = "http://schemas.microsoft.com/appx/manifest/com/windows10";

fn tags<'a, 'b>(
    doc: &'a Document<'b>,
    local: &'static str,
    ns_prefix: &'static str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'b>> {
    doc.descendants().filter(move |n| {
        n.has_tag_name(local)
            && n.tag_name()
                .namespace()
                .is_some_and(|ns| ns.starts_with(ns_prefix))
    })
}

struct Verb<'a> {
    id: String,
    scope: &'a str,
    name: &'a str,
}

fn verbs<'a, 'b>(doc: &'a Document<'b>) -> impl Iterator<Item = Verb<'a>> {
    tags(doc, "FileExplorerContextMenus", DESKTOP)
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("ItemType"))
        .flat_map(|n| {
            let scope = n.attribute("Type").unwrap_or_default();
            n.children()
                .filter(|c| c.has_tag_name("Verb"))
                .filter_map(move |v| {
                    Some(Verb {
                        id: clsid(guid(v.attribute("Clsid")?).ok()?),
                        scope,
                        name: v.attribute("Id").unwrap_or_default(),
                    })
                })
                .filter(|v| !v.scope.is_empty())
        })
}

fn manifest_text(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    if let Some(order) = bytes
        .get(..2)
        .filter(|b| *b == [0xff, 0xfe] || *b == [0xfe, 0xff])
    {
        let chunks = bytes[2..].chunks_exact(2);
        if !chunks.remainder().is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let decode = if order[0] == 0xff {
            u16::from_le_bytes
        } else {
            u16::from_be_bytes
        };
        let units: Vec<_> = chunks.map(|p| decode([p[0], p[1]])).collect();
        return String::from_utf16(&units)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }
    String::from_utf8(bytes)
        .map(|s| s.trim_start_matches('\u{feff}').into())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn component_base(installed: &Path, external: Option<&Path>, component: &str) -> String {
    let expanded = expand(component);
    let path = Path::new(&expanded);
    if path.is_absolute() {
        return expanded;
    }
    let installed = installed.join(path);
    let Some(external) = external else {
        return installed.to_string_lossy().into_owned();
    };
    let external = external.join(path);
    if installed.is_file() && !external.is_file() {
        installed
    } else {
        external
    }
    .to_string_lossy()
    .into_owned()
}

fn packaged_class(full: &str, id: &str) -> (Option<String>, Option<String>) {
    let base = format!(r"PackagedCom\Package\{full}");
    let Ok(class) = Key::classes(&format!(r"{base}\Class\{id}")) else {
        return (None, None);
    };
    let server = class
        .raw("ServerId")
        .ok()
        .flatten()
        .and_then(|v| v.dword())
        .and_then(|sid| Key::classes(&format!(r"{base}\Server\{sid}")).ok());
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let component = class
        .text("DllPath")
        .or_else(|| class.text(&format!("InprocServerDllPath_{arch}")))
        .or_else(|| class.text("InprocServerDllPath"))
        .or_else(|| server.as_ref()?.text("Executable"));
    let name = server
        .and_then(|s| s.text("ApplicationDisplayName"))
        .map(display);
    (component, name)
}

fn modern(warnings: &mut Vec<String>) -> Result<Vec<Extension>> {
    let _runtime = Runtime::enter()?;
    let manager = PackageManager::new()?;
    let packages = manager.FindPackagesByUserSecurityId(&HSTRING::new())?;
    let mut rows = Vec::new();
    let mut failures = Vec::new();
    let mut names = BTreeSet::new();
    for pkg in packages {
        let Ok(full) = pkg.Id().and_then(|id| id.FullName()) else {
            continue;
        };
        let full = full.to_string_lossy();
        if !names.insert(full.clone()) {
            continue;
        }
        if pkg.IsResourcePackage().unwrap_or(false)
            || pkg.IsFramework().unwrap_or(false)
            || pkg.IsBundle().unwrap_or(false)
        {
            continue;
        }
        let Ok(location) = pkg.InstalledPath() else {
            failures.push(full);
            continue;
        };
        let installed = PathBuf::from(OsString::from_wide(&location));
        let manifest =
            manifest_text(&installed.join("AppxManifest.xml")).map_err(|e| e.to_string());
        let doc = manifest
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|s| Document::parse(s).map_err(|e| e.to_string()));
        let doc = match doc {
            Ok(doc) => doc,
            Err(e) => {
                failures.push(format!("{full}: {e}"));
                continue;
            }
        };
        let mut matches = BTreeMap::<String, (BTreeSet<String>, &str)>::new();
        for v in verbs(&doc) {
            matches
                .entry(v.id)
                .or_insert_with(|| (BTreeSet::new(), v.name))
                .0
                .insert(v.scope.into());
        }
        if matches.is_empty() {
            continue;
        }
        let external = pkg
            .EffectiveExternalPath()
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| PathBuf::from(OsString::from_wide(&s)));
        let app_name = pkg
            .DisplayName()
            .ok()
            .map(|s| s.to_string_lossy())
            .filter(|s| !s.is_empty());
        let class_paths: BTreeMap<_, _> = tags(&doc, "Class", COM)
            .filter_map(|node| {
                let id = clsid(guid(node.attribute("Id")?).ok()?);
                let path = node
                    .attribute("Path")
                    .or_else(|| node.parent_element()?.attribute("Executable"))?;
                Some((id, path))
            })
            .collect();
        for (id, (scopes, verb)) in matches {
            let (component, registered_name) = packaged_class(&full, &id);
            let path = component
                .as_deref()
                .or_else(|| class_paths.get(&id).copied())
                .map(|c| component_base(&installed, external.as_deref(), c))
                .unwrap_or_default();
            let name = app_name.clone().or(registered_name).unwrap_or_else(|| {
                if verb.is_empty() {
                    full.clone()
                } else {
                    verb.into()
                }
            });
            rows.push(Extension {
                kind: Kind::Modern,
                id,
                name,
                path,
                package: full.clone(),
                scopes,
            });
        }
    }
    if !failures.is_empty() {
        warnings.push(format!(
            "could not read {} installed package manifest(s); first: {}",
            failures.len(),
            failures[0]
        ));
    }
    Ok(rows)
}

pub fn all() -> (Vec<Extension>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut rows = classic(&mut warnings);
    match modern(&mut warnings) {
        Ok(mut modern) => rows.append(&mut modern),
        Err(e) => warnings.push(format!("packaged menu discovery failed: {e}")),
    }
    rows.sort_by(|a, b| (a.kind, &a.id, &a.package).cmp(&(b.kind, &b.id, &b.package)));
    (rows, warnings)
}

// One probe per CLSID and component: activation can't distinguish package aliases.
pub fn combine_aliases(exts: Vec<Extension>) -> Vec<Extension> {
    let mut grouped = BTreeMap::<_, Extension>::new();
    for e in exts {
        let component = if e.kind == Kind::Modern && !e.path.is_empty() {
            e.path.replace('/', "\\").to_lowercase()
        } else {
            e.package.clone()
        };
        use std::collections::btree_map::Entry::*;
        match grouped.entry((e.kind, e.id.clone(), component)) {
            Occupied(mut slot) => {
                let group = slot.get_mut();
                group.scopes.extend(e.scopes);
                group.package.push_str(" + ");
                group.package.push_str(&e.package);
            }
            Vacant(slot) => {
                slot.insert(e);
            }
        }
    }
    grouped.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovers_desktop4_and_5_verbs_only_under_menus() {
        let doc = Document::parse(r#"<Package xmlns:d="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4" xmlns:e="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"><d:FileExplorerContextMenus><d:ItemType Type="*"><d:Verb Clsid="12345678-1234-4321-3456-123456789abc"/></d:ItemType><e:ItemType Type="Directory\Background"><e:Verb Id="Here" Clsid="12345678-1234-4321-3456-123456789abc"/></e:ItemType></d:FileExplorerContextMenus><e:ItemType Type="ignored"><e:Verb Clsid="12345678-1234-4321-3456-123456789abc"/></e:ItemType></Package>"#).unwrap();
        let found: Vec<_> = verbs(&doc).collect();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, "{12345678-1234-4321-3456-123456789ABC}");
        assert_eq!((found[1].scope, found[1].name), (BACKGROUND, "Here"));
    }
}
