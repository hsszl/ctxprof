use std::process::Command;

#[test]
fn help_only_lists_scan() {
    let result = Command::new(env!("CARGO_BIN_EXE_ctxprof"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("scan [PATH]"));
    assert!(text.contains("--details"));
    for extra in ["optimize", "discover", "block", "rollback", "--html"] {
        assert!(!text.contains(extra), "unexpected entry: {extra}");
    }
}

#[test]
fn scan_rejects_html_export() {
    let result = Command::new(env!("CARGO_BIN_EXE_ctxprof"))
        .args(["scan", "--html"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("--html"));
}

#[test]
fn non_scan_commands_are_paused() {
    for args in [&["optimize"][..], &["discover"], &["block", "invalid"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_ctxprof"))
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("ctxprof scan [PATH]"));
    }
}

#[test]
fn recovery_rejects_malformed_clsid() {
    let result = Command::new(env!("CARGO_BIN_EXE_ctxprof"))
        .args(["unblock", "{00000000-0000-0000-0000-000000000000}junk"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("invalid CLSID"));
}
