use crate::{
    Result,
    discover::{BACKGROUND, DESKTOP_BACKGROUND, Kind},
    registry::{Key, guid, wide},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::null_mut,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use windows::{
    Win32::{
        Foundation::*,
        System::{Com::*, Diagnostics::Debug::*, Registry::HKEY, Threading::*},
        UI::{
            Shell::{Common::ITEMIDLIST, *},
            WindowsAndMessaging::*,
        },
    },
    core::{BOOL, HRESULT, Interface, PCWSTR, PWSTR},
};

const LIMIT_MS: u32 = 2500;
const E_PENDING: HRESULT = HRESULT(0x8000_000A_u32 as i32);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Phase {
    Setup,
    Create,
    Initialize,
    Interface,
    Query,
    Fast,
    Slow,
    Title,
    Cleanup,
}
impl Phase {
    pub const TIMED: [Self; 7] = [
        Self::Create,
        Self::Initialize,
        Self::Interface,
        Self::Query,
        Self::Fast,
        Self::Slow,
        Self::Title,
    ];

    fn name(self, raw: bool) -> &'static str {
        let (short, caption) = match self {
            Self::Setup => ("Setup", "准备探测"),
            Self::Create => ("Create", "启动扩展"),
            Self::Initialize => ("Init", "初始化"),
            Self::Interface => ("QI", "获取菜单接口"),
            Self::Query => ("Query", "生成菜单"),
            Self::Fast => ("State0", "菜单状态检查"),
            Self::Slow => ("State1", "延后检查"),
            Self::Title => ("Title", "读取菜单标题"),
            Self::Cleanup => ("Cleanup", "释放扩展"),
        };
        if raw { short } else { caption }
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum Event {
    Begin(Phase),
    End { phase: Phase, ms: f64, hr: i32 },
    Done,
}

pub struct Report {
    events: Vec<Event>,
    pub wall: f64,
    status: String,
}
impl Report {
    pub fn timed_out(&self) -> bool {
        self.status == "TIMEOUT"
    }
    pub fn pending(&self) -> bool {
        self.events
            .iter()
            .any(|e| matches!(e, Event::End { phase: Phase::Fast, hr, .. } if *hr == E_PENDING.0))
    }
    pub fn measured(&self) -> Option<f64> {
        if self.timed_out() {
            return None;
        }
        let mut times = Phase::TIMED
            .into_iter()
            .filter_map(|p| self.duration(p))
            .peekable();
        times.peek()?;
        Some(times.sum())
    }

    pub fn duration(&self, p: Phase) -> Option<f64> {
        self.events.iter().find_map(|e| match e {
            Event::End { phase, ms, .. } if *phase == p => Some(*ms),
            _ => None,
        })
    }
    pub fn status(&self, raw: bool) -> String {
        if self.status != "OK" {
            let msg = if raw {
                self.status.as_str()
            } else if self.timed_out() {
                "超时没测完"
            } else if self.status.starts_with("EXIT:") {
                "探针异常退出"
            } else if self.status.starts_with("ERROR:") {
                "探针未能启动或完成"
            } else {
                "探针没交回结果"
            };
            return match self.events.last() {
                Some(Event::Begin(p)) if raw => format!("{msg}@{}", p.name(true)),
                Some(Event::Begin(p)) => format!("{msg}（{}）", p.name(false)),
                _ => msg.into(),
            };
        }
        let mut failures = Vec::new();
        for e in &self.events {
            let Event::End { phase, hr, .. } = *e else {
                continue;
            };
            if hr >= 0 || (phase == Phase::Fast && hr == E_PENDING.0) {
                continue;
            }
            let name = phase.name(raw);
            let code = hr as u32;
            failures.push(if raw {
                format!("{name}:{code:08X}")
            } else {
                match code {
                    0x80004001 => format!("{name}未实现"),
                    0x80004005 => format!("{name}失败（未说明原因）"),
                    0x80070057 => format!("{name}失败（参数不被接受）"),
                    0x80070005 => format!("{name}失败（访问被拒绝）"),
                    0x80040154 => format!("{name}失败（当前环境找不到注册的组件）"),
                    0x80004002 => format!("{name}失败（扩展不提供所需接口）"),
                    _ => format!("{name}失败（0x{code:08X}）"),
                }
            });
        }
        if raw && failures.is_empty() {
            "OK".into()
        } else {
            failures.join(if raw { "/" } else { "；" })
        }
    }
    pub fn error(e: impl std::fmt::Display) -> Self {
        Self {
            events: vec![],
            wall: 0.0,
            status: format!("ERROR: {e}"),
        }
    }
}

pub struct TempDir(PathBuf);
impl TempDir {
    pub fn new() -> io::Result<Self> {
        let base = std::env::temp_dir();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for i in 0..32 {
            let p = base.join(format!("ctxprof-{}-{nonce}-{i}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot allocate ctxprof scratch directory",
        ))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn run(kind: Kind, id: &str, path: &Path, scope: &str, out: &Path) -> Result<Report> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--probe", kind.as_str(), id])
        .arg(path)
        .arg(scope)
        .arg(out);
    supervise(command, out)
}

fn supervise(mut command: Command, out: &Path) -> Result<Report> {
    let start = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()?;
    let elapsed_ms = start.elapsed().as_nanos().div_ceil(1_000_000);
    let remain = (LIMIT_MS as u128).saturating_sub(elapsed_ms) as u32;
    let waited = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle()), remain) };
    let wall = start.elapsed().as_secs_f64() * 1000.;
    let status = match waited {
        WAIT_OBJECT_0 => match child.wait()?.code() {
            Some(0) => "OK".into(),
            code => format!("EXIT:{:08X}", code.unwrap_or(-1) as u32),
        },
        WAIT_TIMEOUT => {
            // Do not block on a dying process with outstanding kernel I/O.
            if let Err(e) = child.kill()
                && child.try_wait()?.is_none()
            {
                return Err(e.into());
            }
            "TIMEOUT".into()
        }
        _ => {
            let e = io::Error::last_os_error();
            let _ = child.kill();
            return Err(e.into());
        }
    };
    let events: Vec<_> = fs::read(out)
        .unwrap_or_default()
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<Event>(line).ok())
        .collect();
    let status = if status == "OK" && !matches!(events.last(), Some(Event::Done)) {
        "NO-RESULT".into()
    } else {
        status
    };
    Ok(Report {
        events,
        wall,
        status,
    })
}

struct Journal(File);
impl Journal {
    fn event(&mut self, e: Event) -> Result<()> {
        let mut bytes = serde_json::to_vec(&e)?;
        bytes.push(b'\n');
        self.0.write_all(&bytes)?;
        Ok(())
    }
    fn call<T>(&mut self, phase: Phase, f: impl FnOnce() -> (HRESULT, T)) -> Result<(HRESULT, T)> {
        self.event(Event::Begin(phase))?;
        let start = Instant::now();
        let ret = f();
        let ms = start.elapsed().as_secs_f64() * 1000.;
        self.event(Event::End {
            phase,
            ms,
            hr: ret.0.0,
        })?;
        Ok(ret)
    }
    fn hr(&mut self, phase: Phase, f: impl FnOnce() -> HRESULT) -> Result<HRESULT> {
        Ok(self.call(phase, || (f(), ()))?.0)
    }
    fn win<T>(
        &mut self,
        phase: Phase,
        f: impl FnOnce() -> windows::core::Result<T>,
    ) -> Result<Option<T>> {
        Ok(self
            .call(phase, || match f() {
                Ok(x) => (S_OK, Some(x)),
                Err(e) => (e.code(), None),
            })?
            .1)
    }
}

struct Sta;
impl Sta {
    fn enter() -> windows::core::Result<Self> {
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
        }
        Ok(Self)
    }
}
impl Drop for Sta {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

struct Pidl(*mut ITEMIDLIST);
impl Pidl {
    fn parse(path: &Path) -> windows::core::Result<Self> {
        let mut p = null_mut();
        unsafe {
            SHParseDisplayName(
                PCWSTR(wide(path).as_ptr()),
                None::<&IBindCtx>,
                &mut p,
                0,
                None,
            )?;
        }
        if p.is_null() {
            return Err(E_UNEXPECTED.into());
        }
        Ok(Self(p))
    }
}
impl Drop for Pidl {
    fn drop(&mut self) {
        unsafe { CoTaskMemFree(Some(self.0.cast())) };
    }
}
struct Menu(HMENU);
impl Drop for Menu {
    fn drop(&mut self) {
        let _ = unsafe { DestroyMenu(self.0) };
    }
}

struct ClassicInput {
    data: Option<IDataObject>,
    _selection: Option<Pidl>,
    folder: Pidl,
    key: Option<Key>,
    menu: Menu,
}
impl ClassicInput {
    fn new(path: &Path, scope: &str) -> windows::core::Result<Self> {
        let (selection, folder, data) = if scope.eq_ignore_ascii_case(BACKGROUND) {
            (None, Pidl::parse(path)?, None)
        } else {
            let selection = Pidl::parse(path)?;
            let mut last = null_mut();
            let parent: IShellFolder = unsafe { SHBindToParent(selection.0, Some(&mut last))? };
            if last.is_null() {
                return Err(E_INVALIDARG.into());
            }
            // Preserve Shell namespace ancestry, which may differ from the filesystem path.
            let ptr = unsafe { ILClone(selection.0) };
            if ptr.is_null() {
                return Err(E_OUTOFMEMORY.into());
            }
            let parent_pidl = Pidl(ptr);
            if !unsafe { ILRemoveLastID(Some(ptr)) }.as_bool() {
                return Err(E_INVALIDARG.into());
            }
            let children = [last.cast_const()];
            let data = unsafe {
                SHCreateDataObject(Some(parent_pidl.0), Some(&children), None::<&IDataObject>)
            }
            .or_else(|_| unsafe { parent.GetUIObjectOf(HWND::default(), &children, None) })?;
            (Some(selection), parent_pidl, Some(data))
        };
        // Keep the registration's class key alive across Initialize and Query.
        let key = Key::classes(scope).ok();
        let menu = Menu(unsafe { CreatePopupMenu()? });
        Ok(Self {
            _selection: selection,
            folder,
            data,
            key,
            menu,
        })
    }
}

fn classic(id: &windows::core::GUID, path: &Path, scope: &str, j: &mut Journal) -> Result<()> {
    let Some(input) = j.win(Phase::Setup, || ClassicInput::new(path, scope))? else {
        return Ok(());
    };
    let Some(init) = j.win(Phase::Create, || unsafe {
        CoCreateInstance::<_, IShellExtInit>(
            id,
            None::<&windows::core::IUnknown>,
            CLSCTX_INPROC_SERVER,
        )
    })?
    else {
        return Ok(());
    };
    let hr = j.hr(Phase::Initialize, || unsafe {
        (init.vtable().Initialize)(
            init.as_raw(),
            input.folder.0,
            input.data.as_ref().map_or(null_mut(), Interface::as_raw),
            input.key.as_ref().map_or(HKEY::default(), Key::handle),
        )
    })?;
    let menu = if hr.is_ok() {
        j.win(Phase::Interface, || init.cast::<IContextMenu>())?
    } else {
        None
    };
    if let Some(menu) = &menu {
        let _ = j.hr(Phase::Query, || unsafe {
            menu.QueryContextMenu(input.menu.0, 0, 1, 0x7fff, CMF_NORMAL)
        })?;
    }
    j.event(Event::Begin(Phase::Cleanup))?;
    drop((menu, init, input));
    Ok(())
}

fn modern(id: &windows::core::GUID, path: &Path, scope: &str, j: &mut Journal) -> Result<()> {
    let Some(items) = j.win(Phase::Setup, || {
        let item = if scope.eq_ignore_ascii_case(DESKTOP_BACKGROUND) {
            let p = unsafe { SHGetSpecialFolderLocation(None, CSIDL_DESKTOP as i32)? };
            if p.is_null() {
                return Err(E_UNEXPECTED.into());
            }
            Pidl(p)
        } else {
            Pidl::parse(path)?
        };
        unsafe { SHCreateShellItemArrayFromIDLists(&[item.0.cast_const()]) }
    })?
    else {
        return Ok(());
    };
    let Some(cmd) = j.win(Phase::Create, || unsafe {
        CoCreateInstance::<_, IExplorerCommand>(
            id,
            None::<&windows::core::IUnknown>,
            CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
        )
    })?
    else {
        return Ok(());
    };
    let state = |slow| unsafe {
        (cmd.vtable().GetState)(cmd.as_raw(), items.as_raw(), BOOL::from(slow), &mut 0)
    };
    if j.hr(Phase::Fast, || state(false))? == E_PENDING {
        let _ = j.hr(Phase::Slow, || state(true))?;
    }
    let (_, title) = j.call(Phase::Title, || {
        let mut title = PWSTR::null();
        let hr = unsafe { (cmd.vtable().GetTitle)(cmd.as_raw(), items.as_raw(), &mut title) };
        (hr, title)
    })?;
    j.event(Event::Begin(Phase::Cleanup))?;
    unsafe { CoTaskMemFree(Some(title.0.cast())) };
    drop((cmd, items));
    Ok(())
}

pub fn worker(kind: Kind, id: &str, path: &Path, scope: &str, out: &Path) -> Result<()> {
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
    let mut j = Journal(OpenOptions::new().write(true).create_new(true).open(out)?);
    let id = guid(id)?;
    let Some(sta) = j.win(Phase::Setup, Sta::enter)? else {
        j.event(Event::Done)?;
        return Ok(());
    };
    match kind {
        Kind::Classic => classic(&id, path, scope, &mut j)?,
        Kind::Modern => modern(&id, path, scope, &mut j)?,
    }
    j.event(Event::Begin(Phase::Cleanup))?;
    drop(sta);
    j.event(Event::Done)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_lists_every_row_and_explains_the_error() {
        let extensions: Vec<_> = (1..=8)
            .map(|n| crate::Extension {
                kind: Kind::Classic,
                id: String::new(),
                name: format!("Extension #{n}"),
                path: String::new(),
                package: String::new(),
                scopes: Default::default(),
            })
            .collect();
        let rows: Vec<_> = extensions
            .iter()
            .enumerate()
            .map(|(i, ext)| crate::Row {
                ext,
                case: ".toml".into(),
                report: (i != 7).then_some(Report {
                    events: vec![Event::End {
                        phase: Phase::Initialize,
                        ms: (8 - i) as f64,
                        hr: E_FAIL.0,
                    }],
                    wall: 20.,
                    status: "OK".into(),
                }),
                skip: "BLOCKED",
            })
            .collect();
        let mut output = Vec::new();
        crate::print_overview(&mut output, &rows).unwrap();
        let text = String::from_utf8(output).unwrap();
        for e in extensions {
            assert!(text.contains(&e.name), "missing {}", e.name);
        }
        assert!(text.contains("初始化失败（未说明原因）"));
        assert!(text.contains("已屏蔽"));
        let blocks: Vec<_> = text
            .lines()
            .filter(|line| line.contains("Extension #"))
            .map(|line| line.matches('█').count())
            .collect();
        assert_eq!(blocks.len(), 8);
        assert!(blocks[..7].windows(2).all(|w| w[0] > w[1]));
        assert!(blocks[6] > 0);
        assert_eq!(blocks[7], 0);
    }

    #[test]
    fn sleeping_worker_fixture() {
        if let Some(path) = std::env::var_os("CTXPROF_TEST_SLEEP_LOG") {
            let mut j = Journal(File::create(path).unwrap());
            j.event(Event::End {
                phase: Phase::Fast,
                ms: 0.125,
                hr: E_PENDING.0,
            })
            .unwrap();
            j.event(Event::Begin(Phase::Slow)).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(20));
        }
    }

    #[test]
    fn deadline_preserves_pending_and_names_the_stalled_phase() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("timeout.jsonl");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "probe::tests::sleeping_worker_fixture"])
            .env("CTXPROF_TEST_SLEEP_LOG", &out);
        let r = supervise(command, &out).unwrap();
        assert!(r.timed_out());
        assert!(r.pending());
        assert_eq!(r.status(true), "TIMEOUT@State1");
        assert_eq!(r.duration(Phase::Fast), Some(0.125));
        assert!((2400.0..3500.0).contains(&r.wall));

        let ext = crate::Extension {
            kind: Kind::Modern,
            id: String::new(),
            name: "测试扩展".into(),
            path: String::new(),
            package: String::new(),
            scopes: Default::default(),
        };
        let mut output = Vec::new();
        crate::print_overview(
            &mut output,
            &[crate::Row {
                ext: &ext,
                case: "background".into(),
                report: Some(r),
                skip: "",
            }],
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        let row = text
            .lines()
            .find(|l| l.contains("测试扩展 · 文件夹空白处"))
            .unwrap();
        assert_eq!(text.matches("测试扩展 · 文件夹空白处").count(), 1);
        assert!(row.contains("灰字线索：延后检查未完成"));
        assert!(text.contains("超时没测完"));
        assert!(row.trim_start().starts_with('—'));
        assert!(!row.contains('█'));
    }
}
