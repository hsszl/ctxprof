mod blocker;
mod discover;
mod probe;
mod registry;

use discover::{BACKGROUND, DESKTOP_BACKGROUND, Extension, Kind};
use probe::{Phase, Report, TempDir};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SCAN_ONLY: bool = true;
const HELP: &str = if SCAN_ONLY {
    "ctxprof scan [PATH] [--background] [--details]\n\n传入实际卡顿的文件或文件夹；--background 测文件夹空白处。"
} else {
    "ctxprof optimize <PATH> [--background]  选一个扩展试停，可恢复\nctxprof scan [PATH] [--background] [--details]  只测不改\nctxprof discover\nctxprof block <CLSID>\nctxprof unblock <CLSID>\nctxprof rollback [CLSID]\n\n传入实际卡顿的文件或文件夹；--background 只测文件夹空白处。"
};

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn identity(e: &Extension) -> String {
    let mut fields = vec![e.name.as_str()];
    if !e.package.is_empty() {
        fields.push(&e.package);
    }
    fields.push(if e.path.is_empty() {
        "<unresolved path>"
    } else {
        &e.path
    });
    clean(&fields.join(" | "))
}

fn suffix(path: &Path) -> Option<String> {
    path.extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
}

struct Target<'a> {
    path: Option<&'a Path>,
    samples: &'a Path,
    directory: bool,
    background: bool,
    suffix: Option<String>,
    prog_id: Option<String>,
}

impl Target<'_> {
    fn cases<'a>(&self, ext: &'a Extension) -> Result<BTreeMap<&'static str, (&'a str, PathBuf)>> {
        let mut cases = BTreeMap::new();
        for scope in &ext.scopes {
            let eq = |s| scope.eq_ignore_ascii_case(s);
            let folder = eq("Directory") || eq("Folder");
            let broad = eq("AllFilesystemObjects");
            let generic = eq("*") || broad;
            let case = if let Some(path) = self.path {
                match (self.background, self.directory) {
                    (_, true) if eq(BACKGROUND) => ("background", path.into()),
                    (false, true)
                        if folder || broad || (eq("Drive") && path.parent().is_none()) =>
                    {
                        ("directory", path.into())
                    }
                    (false, false)
                        if generic
                            || self.suffix.as_deref().is_some_and(eq)
                            || self.prog_id.as_deref().is_some_and(eq) =>
                    {
                        ("file", path.into())
                    }
                    _ => continue,
                }
            } else if eq(DESKTOP_BACKGROUND) {
                ("desktop", self.samples.into())
            } else if eq("Drive") {
                let Some(mut drive) = std::env::var_os("SystemDrive") else {
                    continue;
                };
                drive.push("\\");
                ("drive", drive.into())
            } else if eq(BACKGROUND) {
                ("background", self.samples.into())
            } else if folder {
                ("directory", self.samples.into())
            } else {
                if broad {
                    cases
                        .entry("directory")
                        .or_insert((scope.as_str(), self.samples.into()));
                }
                if cases.contains_key("file") {
                    continue;
                }
                let ext = if generic {
                    ".txt".into()
                } else if scope.strip_prefix('.').is_some_and(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-+".contains(&b))
                }) {
                    scope.to_ascii_lowercase()
                } else {
                    continue;
                };
                let sample = self.samples.join(format!("sample{ext}"));
                if !sample.exists() {
                    fs::write(&sample, b"")?;
                }
                ("file", sample)
            };
            let chosen = cases.entry(case.0).or_insert((scope, case.1));
            if (chosen.0 == "*" || chosen.0.eq_ignore_ascii_case("AllFilesystemObjects"))
                && !generic
            {
                chosen.0 = scope;
            }
        }
        Ok(cases)
    }
}

struct Row<'a> {
    ext: &'a Extension,
    case: String,
    report: Option<Report>,
    skip: &'static str,
}

impl Row<'_> {
    fn plain_status(&self) -> String {
        if let Some(report) = &self.report {
            return report.status(false);
        }
        match self.skip {
            "BLOCKED" => "已屏蔽，未探测",
            "NEEDS PATH" => "需要指定文件或目录",
            "AMBIGUOUS CLSID" => "多个组件共用同一标识，未探测",
            _ => "未探测",
        }
        .into()
    }
}

fn scan(path: Option<&OsString>, background: bool, details: bool, optimize: bool) -> Result<()> {
    let path = path.map(std::path::absolute).transpose()?;
    let directory = path
        .as_deref()
        .map(fs::metadata)
        .transpose()?
        .is_some_and(|m| m.is_dir());
    if background && !directory {
        return Err("--background requires a directory PATH".into());
    }
    let scratch = TempDir::new()?;
    let samples = scratch.path().join("samples");
    fs::create_dir(&samples)?;
    let extension = path.as_deref().and_then(suffix);
    let prog_id = extension
        .as_deref()
        .and_then(|s| registry::Key::classes(s).ok()?.text(""));
    let target = Target {
        path: path.as_deref(),
        samples: &samples,
        directory,
        background,
        suffix: extension,
        prog_id,
    };
    let (exts, warnings) = discover::all();
    let exts = discover::combine_aliases(exts);
    let mut counts = BTreeMap::new();
    for e in exts.iter().filter(|e| e.kind == Kind::Modern) {
        *counts.entry(&e.id).or_insert(0) += 1;
    }
    let mut rows = Vec::new();
    for ext in &exts {
        let cases = target.cases(ext)?;
        if cases.is_empty() {
            if path.is_none() {
                rows.push(Row {
                    ext,
                    case: ext.scopes.iter().cloned().collect::<Vec<_>>().join(","),
                    report: None,
                    skip: "NEEDS PATH",
                });
            }
            continue;
        }
        let skip = if blocker::blocked(&ext.id) {
            "BLOCKED"
        } else if ext.kind == Kind::Modern && counts[&ext.id] > 1 {
            "AMBIGUOUS CLSID"
        } else {
            ""
        };
        for (category, (scope, input)) in cases {
            if optimize && !background && category == "background" {
                continue;
            }
            let case = if scope.eq_ignore_ascii_case("Drive") {
                "drive".into()
            } else if category == "file" {
                suffix(&input).unwrap_or_else(|| "file".into())
            } else {
                category.into()
            };
            let report = skip.is_empty().then(|| {
                probe::run(
                    ext.kind,
                    &ext.id,
                    &input,
                    scope,
                    &scratch.path().join(format!("{}.jsonl", rows.len())),
                )
                .unwrap_or_else(Report::error)
            });
            rows.push(Row {
                ext,
                case,
                report,
                skip,
            });
        }
    }
    let rank = |r: &Row<'_>| {
        r.report.as_ref().map_or(-1., |p| {
            if p.timed_out() {
                p.wall
            } else {
                p.measured().unwrap_or(0.)
            }
        })
    };
    rows.sort_by(|a, b| rank(b).total_cmp(&rank(a)));
    let mut out = io::stdout().lock();
    if optimize {
        print_warnings(&warnings);
        return offer_trial(&mut out, &rows);
    } else if details {
        print_warnings(&warnings);
        print_details(&mut out, &rows)?;
    } else {
        print_overview(&mut out, &rows)?;
        if !warnings.is_empty() {
            writeln!(out, "有些扩展信息读不到，详情见 --details。")?;
        }
    }
    Ok(())
}

fn offer_trial(out: &mut impl Write, rows: &[Row<'_>]) -> Result<()> {
    let score = |p: &Report, gray: bool| -> Option<f64> {
        let deferred = p.duration(Phase::Slow);
        if gray {
            p.pending()
                .then(|| deferred.unwrap_or(if p.timed_out() { p.wall } else { 0. }))
        } else if p.timed_out() && !p.pending() {
            Some(p.wall)
        } else {
            p.measured().map(|total| total - deferred.unwrap_or(0.))
        }
    };
    let best = |gray| {
        rows.iter()
            .filter_map(|r| {
                let report = r.report.as_ref()?;
                Some((r, report, score(report, gray)?))
            })
            .max_by(|(_, _, a), (_, _, b)| a.total_cmp(b))
    };
    let options = [best(false), best(true)];
    if options.iter().all(Option::is_none) {
        writeln!(out, "没有测到可试停的扩展。未修改设置。")?;
        return Ok(());
    }
    for (i, (row, symptom)) in options
        .into_iter()
        .zip(["菜单本身弹得慢", "菜单已弹出，灰字迟迟不消失"])
        .enumerate()
    {
        if let Some((row, p, ms)) = row {
            let menu = if row.ext.kind == Kind::Classic {
                "旧菜单线索"
            } else {
                "Win11 菜单线索"
            };
            let time = if p.timed_out() {
                "探测超时".into()
            } else if i == 1 && p.duration(Phase::Slow).is_none() {
                "未测完".into()
            } else {
                format!("{ms:.1} ms")
            };
            writeln!(
                out,
                "{}. {symptom}：{}（{menu}，{time}）",
                i + 1,
                row_label(row)
            )?;
        }
    }
    let stdin = io::stdin();
    if !stdin.is_terminal() || !io::stdout().is_terminal() {
        writeln!(out, "请在终端交互选择。未修改设置。")?;
        return Ok(());
    }
    trial(
        out,
        &mut stdin.lock(),
        options.map(|row| row.map(|(r, _, _)| r.ext.id.as_str())),
        blocker::edit,
    )
}

fn ask(out: &mut impl Write, input: &mut impl BufRead, prompt: &str) -> io::Result<String> {
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(answer)
}

fn trial(
    out: &mut impl Write,
    input: &mut impl BufRead,
    options: [Option<&str>; 2],
    mut edit: impl FnMut(&str, bool) -> Result<bool>,
) -> Result<()> {
    let answer = ask(
        out,
        input,
        "选编号试停当前账号的这个扩展，可能影响其他路径的右键；回车取消：",
    )?;
    let Some(id) = (match answer.trim() {
        "1" => options[0],
        "2" => options[1],
        _ => None,
    }) else {
        writeln!(out, "已取消，未修改设置。")?;
        return Ok(());
    };
    writeln!(out, "如需恢复：.\\ctxprof.exe unblock \"{id}\"")?;
    out.flush()?;
    if !edit(id, true)? {
        return Ok(());
    }
    let keep = ask(
        out,
        input,
        "在同一位置再右键几次；没改善就回车恢复。变快并想保留，输入 y：",
    )
    .map(|s| s.trim().eq_ignore_ascii_case("y"));
    if !matches!(keep, Ok(true)) {
        edit(id, false)?;
    }
    keep?;
    Ok(())
}

fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

fn row_label(row: &Row<'_>) -> String {
    let e = row.ext;
    let name = clean(&e.name);
    let name = if !name.contains("WPS Office")
        && Path::new(&e.path)
            .components()
            .any(|part| part.as_os_str().eq_ignore_ascii_case("WPS Office"))
    {
        format!("WPS Office / {name}")
    } else {
        name
    };
    let context = match row.case.as_str() {
        "background" => "文件夹空白处",
        "directory" => "文件夹",
        "desktop" => "桌面空白处",
        "drive" => "磁盘",
        "file" => "文件",
        other => other,
    };
    format!("{name} · {}", clean(context))
}

fn print_overview(out: &mut impl Write, rows: &[Row<'_>]) -> io::Result<()> {
    const WIDTH: usize = 20;
    let measured = |row: &Row<'_>| row.report.as_ref().and_then(Report::measured);
    let max = rows.iter().filter_map(measured).fold(0.0, f64::max);
    writeln!(out, "全部结果 · {} 条（单独探测耗时）", rows.len())?;
    for row in rows {
        let report = row.report.as_ref();
        let ms = measured(row);
        let time = ms.map_or_else(|| "—".into(), |ms| format!("{ms:.1} ms"));
        let blocks = ms.filter(|&ms| ms > 0.0).map_or(0, |ms| {
            ((ms / max * WIDTH as f64).round() as usize).clamp(1, WIDTH)
        });
        write!(
            out,
            "  {time:>10}  {:<WIDTH$}  {}",
            "█".repeat(blocks),
            row_label(row)
        )?;
        if let Some(report) = report.filter(|r| r.pending()) {
            match report.duration(Phase::Slow) {
                Some(ms) => write!(out, "  | 灰字线索：延后检查 {ms:.1} ms")?,
                None => write!(out, "  | 灰字线索：延后检查未完成")?,
            }
        }
        let status = row.plain_status();
        if !status.is_empty() {
            write!(out, "  | {status}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn print_details(out: &mut impl Write, rows: &[Row<'_>]) -> io::Result<()> {
    writeln!(
        out,
        "TOTAL(ms)     WALL   CREATE     INIT      QI    QUERY   STATE0   STATE1    TITLE E_PENDING TYPE    CASE        STATUS                  CLSID                                  APP | PACKAGE | COMPONENT"
    )?;
    for row in rows {
        let r = row.report.as_ref();
        let ms = |v: Option<f64>| v.map_or_else(|| "-".into(), |v| format!("{v:.3}"));
        let total = if r.is_some_and(Report::timed_out) {
            "T/O".into()
        } else {
            ms(r.and_then(Report::measured))
        };
        write!(out, "{total:>9} {:>8}", ms(r.map(|r| r.wall)))?;
        for phase in Phase::TIMED {
            write!(
                out,
                " {:>width$}",
                ms(r.and_then(|r| r.duration(phase))),
                width = if phase == Phase::Interface { 7 } else { 8 }
            )?;
        }
        let pending = if r.is_some_and(Report::pending) {
            "YES!"
        } else if r.and_then(|r| r.duration(Phase::Fast)).is_some() {
            "no"
        } else {
            "-"
        };
        let status = clean(&r.map_or_else(|| row.skip.into(), |r| r.status(true)));
        writeln!(
            out,
            " {pending:>9} {:<7} {:<11.11} {status:<23} {} {}",
            row.ext.kind.as_str(),
            clean(&row.case),
            row.ext.id,
            identity(row.ext)
        )?;
    }
    Ok(())
}

fn text(s: &OsString) -> Result<&str> {
    s.to_str()
        .ok_or_else(|| "argument is not valid Unicode".into())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let command = args.first().map(text).transpose()?;
    match (command, args.get(1..).unwrap_or_default()) {
        (None | Some("--help" | "-h" | "help"), []) => println!("{HELP}"),
        (Some("discover"), []) if !SCAN_ONLY => {
            let (exts, warnings) = discover::all();
            print_warnings(&warnings);
            for e in exts {
                println!(
                    "{:<7} {} [{}] {}",
                    e.kind.as_str(),
                    e.id,
                    clean(&e.scopes.iter().cloned().collect::<Vec<_>>().join(", ")),
                    identity(&e)
                );
            }
        }
        (Some(cmd @ ("scan" | "optimize")), rest) if cmd == "scan" || !SCAN_ONLY => {
            let optimize = cmd == "optimize";
            let (mut background, mut details, mut path) = (false, false, None);
            for v in rest {
                if v == "--background" && !background {
                    background = true;
                } else if v == "--details" && !details && !optimize {
                    details = true;
                } else if path.is_none() && !v.to_string_lossy().starts_with("--") {
                    path = Some(v);
                } else {
                    return Err(HELP.into());
                }
            }
            if optimize && path.is_none() {
                return Err("请指定实际卡顿的路径：ctxprof optimize <PATH>".into());
            }
            scan(path, background, details, optimize)?;
        }
        // Keep recovery callable for anyone who used an earlier build.
        (Some(cmd @ ("block" | "unblock")), [id]) if cmd == "unblock" || !SCAN_ONLY => {
            blocker::edit(text(id)?, cmd == "block")?;
        }
        (Some("rollback"), [] | [_]) => blocker::rollback(args.get(1).map(text).transpose()?)?,
        (Some("--probe"), [kind, id, path, scope, out]) => probe::worker(
            Kind::parse(text(kind)?).ok_or("invalid probe kind")?,
            text(id)?,
            Path::new(path),
            text(scope)?,
            Path::new(out),
        )?,
        _ => return Err(HELP.into()),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ctxprof: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trial_changes_only_the_selected_extension_and_defaults_to_restore() {
        for (input, changed, expected) in [
            ("\n", true, vec![]),
            ("3\n", true, vec![]),
            ("2\n\n", true, vec![("second", true), ("second", false)]),
            ("2\n", true, vec![("second", true), ("second", false)]),
            ("1\ny\n", true, vec![("first", true)]),
            ("1\n\n", false, vec![("first", true)]),
        ] {
            let mut edits = Vec::new();
            trial(
                &mut Vec::new(),
                &mut input.as_bytes(),
                [Some("first"), Some("second")],
                |id, block| {
                    edits.push((id.to_owned(), block));
                    Ok(changed)
                },
            )
            .unwrap();
            assert_eq!(
                edits
                    .iter()
                    .map(|(id, block)| (id.as_str(), *block))
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }
}
