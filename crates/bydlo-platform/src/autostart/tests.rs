use super::*;
use std::{cell::RefCell, collections::HashMap};

fn command(program: &str, args: &[&str]) -> LaunchCommand {
    LaunchCommand {
        program: program.into(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
    }
}

#[test]
fn xdg_entry_is_written_replaced_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let autostart = XdgAutostart {
        dir: dir.path().join("autostart"),
    };
    assert!(!autostart.is_enabled().unwrap());
    autostart.disable().unwrap();

    autostart
        .enable(&command("/opt/bydlo/bydlo", &["--minimized"]))
        .unwrap();
    assert!(autostart.is_enabled().unwrap());
    autostart.enable(&command("/usr/bin/bydlo", &[])).unwrap();
    let text = fs::read_to_string(dir.path().join("autostart/bydlo.desktop")).unwrap();
    assert!(text.starts_with("[Desktop Entry]\nType=Application\n"));
    assert!(text.contains("\nExec=\"/usr/bin/bydlo\"\n"));
    assert_eq!(
        fs::read_dir(dir.path().join("autostart")).unwrap().count(),
        1
    );

    autostart.disable().unwrap();
    autostart.disable().unwrap();
    assert!(!autostart.is_enabled().unwrap());
}

#[test]
fn xdg_rejects_relative_programs_without_replacing_the_login_entry() {
    let dir = tempfile::tempdir().unwrap();
    let entry = XdgAutostart {
        dir: dir.path().to_owned(),
    };
    entry
        .enable(&command("/opt/Мои программы/bydlo", &[]))
        .unwrap();
    let saved = fs::read(entry.file()).unwrap();
    for relative in ["bydlo", "./bydlo", "../bin/bydlo"] {
        assert_eq!(
            entry.enable(&command(relative, &[])).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(entry.file()).unwrap(), saved);
    }
}

#[test]
fn desktop_exec_escapes_quotes_backslashes_and_field_codes() {
    assert_eq!(
        desktop_exec(&["/home/a b/bydlo", r#"x"$`\%u"#]),
        r#""/home/a b/bydlo" "x\\"\\$\\`\\\\%%u""#
    );
}

#[test]
fn launch_agent_plist_runs_at_load_with_escaped_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let agent = LaunchAgent {
        dir: dir.path().to_owned(),
    };
    agent
        .enable(&command("/Applications/BYDLO & Co.app/bydlo", &["<x>"]))
        .unwrap();
    let text = fs::read_to_string(dir.path().join("org.bydlo.desktop.plist")).unwrap();
    assert!(text.contains("<string>org.bydlo.desktop</string>"));
    assert!(text.contains("<string>/Applications/BYDLO &amp; Co.app/bydlo</string>"));
    assert!(text.contains("<string>&lt;x&gt;</string>"));
    assert!(text.contains("<key>RunAtLoad</key>\n\t<true/>"));
    agent.disable().unwrap();
    assert!(!agent.is_enabled().unwrap());
}

#[test]
fn launch_agent_replacement_preserves_unrelated_files_and_rejects_relative_paths() {
    let dir = tempfile::tempdir().unwrap();
    let agent = LaunchAgent {
        dir: dir.path().to_owned(),
    };
    let sibling = dir.path().join("org.bydlo.desktop.plist.tmp");
    fs::write(&sibling, "unrelated").unwrap();
    agent
        .enable(&command("/Applications/Old.app/bydlo", &[]))
        .unwrap();
    agent
        .enable(&command("/Applications/Мои программы/BYDLO.app/bydlo", &[]))
        .unwrap();
    let saved = fs::read_to_string(agent.file()).unwrap();
    assert!(saved.contains("Мои программы"));
    assert!(!saved.contains("Old.app"));
    assert!(agent.enable(&command("bydlo", &[])).is_err());
    assert_eq!(fs::read_to_string(agent.file()).unwrap(), saved);
    agent.disable().unwrap();
    agent.disable().unwrap();
    assert_eq!(fs::read_to_string(sibling).unwrap(), "unrelated");
}

#[test]
fn control_characters_and_empty_programs_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let autostart = XdgAutostart {
        dir: dir.path().to_owned(),
    };
    for bad in [command("/bin/bydlo", &["a\nExec=evil"]), command("", &[])] {
        let error = autostart.enable(&bad).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    assert!(!autostart.is_enabled().unwrap());
}

#[test]
fn windows_arguments_survive_command_line_parsing_rules() {
    assert_eq!(windows_argument("plain"), r#""plain""#);
    assert_eq!(windows_argument(r#"a"b"#), r#""a\"b""#);
    assert_eq!(windows_argument(r"dir\"), r#""dir\\""#);
    assert_eq!(windows_argument(r#"a\"b"#), r#""a\\\"b""#);
    assert_eq!(windows_argument(r"a\b"), r#""a\b""#);
    assert_eq!(windows_argument(""), r#""""#);
}

#[derive(Default)]
struct FakeRun(RefCell<HashMap<String, String>>);

impl RunValues for FakeRun {
    fn get(&self, name: &str) -> io::Result<Option<String>> {
        Ok(self.0.borrow().get(name).cloned())
    }
    fn set(&self, name: &str, value: &str) -> io::Result<()> {
        self.0
            .borrow_mut()
            .insert(name.to_owned(), value.to_owned());
        Ok(())
    }
    fn delete(&self, name: &str) -> io::Result<()> {
        self.0.borrow_mut().remove(name);
        Ok(())
    }
}

#[test]
fn run_key_stores_a_quoted_command_line_under_one_value() {
    let run = RunKey {
        values: FakeRun::default(),
    };
    assert!(!run.is_enabled().unwrap());
    run.enable(&command(
        r"C:\Program Files\BYDLO\bydlo.exe",
        &["--minimized"],
    ))
    .unwrap();
    assert!(run.is_enabled().unwrap());
    assert_eq!(
        run.values.get(ENTRY_NAME).unwrap().as_deref(),
        Some(r#""C:\Program Files\BYDLO\bydlo.exe" "--minimized""#)
    );
    assert_eq!(
        run.enable(&command(r#"C:\a"b.exe"#, &[]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let original = run.values.get(ENTRY_NAME).unwrap();
    assert!(
        run.enable(&command(r"C:\bydlo.exe", &[&"😀".repeat(130)]))
            .is_err()
    );
    assert_eq!(run.values.get(ENTRY_NAME).unwrap(), original);
    run.disable().unwrap();
    assert!(!run.is_enabled().unwrap());
}

#[test]
fn empty_run_values_can_be_repaired_without_touching_other_entries() {
    let run = RunKey {
        values: FakeRun::default(),
    };
    run.values.set("Other", "untouched").unwrap();
    for empty in ["", "   "] {
        run.values.set(ENTRY_NAME, empty).unwrap();
        assert!(!run.is_enabled().unwrap());
        assert_eq!(run.values.get(ENTRY_NAME).unwrap().as_deref(), Some(empty));
    }
    run.enable(&command(r"C:\Мои программы\bydlo.exe", &[]))
        .unwrap();
    assert!(run.is_enabled().unwrap());
    run.disable().unwrap();
    run.disable().unwrap();
    assert_eq!(
        run.values.get("Other").unwrap().as_deref(),
        Some("untouched")
    );
}

#[cfg(windows)]
#[test]
fn run_key_requires_an_absolute_executable_path() {
    let run = RunKey {
        values: FakeRun::default(),
    };
    run.enable(&command(r"C:\Мои программы\bydlo.exe", &[]))
        .unwrap();
    let saved = run.values.get(ENTRY_NAME).unwrap();
    for path in [
        r"bydlo.exe",
        r".\bydlo.exe",
        r"C:bydlo.exe",
        r"\bin\bydlo.exe",
    ] {
        assert_eq!(
            run.enable(&command(path, &[])).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(run.values.get(ENTRY_NAME).unwrap(), saved);
    }
}

#[test]
fn refresh_moves_an_existing_entry_and_never_creates_one() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = XdgAutostart {
        dir: dir.path().join("autostart"),
    };
    let agent = LaunchAgent {
        dir: dir.path().join("agents"),
    };
    let run = RunKey {
        values: FakeRun::default(),
    };
    let entries: [&dyn Autostart; 3] = [&xdg, &agent, &run];
    let absolute = |name: &str| {
        // Windows checks its own form of an absolute path.
        PathBuf::from(if cfg!(windows) { "C:/" } else { "/" }).join(name)
    };
    for (index, entry) in entries.into_iter().enumerate() {
        if cfg!(windows) && index < 2 {
            continue; // Unix entries refuse a drive letter.
        }
        let (old, new) = (
            absolute("apps/BYDLO & 1/bydlo"),
            absolute("apps/Новая 2/bydlo"),
        );
        assert!(!entry.refresh(&new).unwrap());
        assert!(!entry.is_enabled().unwrap());
        entry.enable(&only(&old)).unwrap();
        assert!(!entry.refresh(&old).unwrap());
        assert!(entry.refresh(&new).unwrap());
        assert!(!entry.refresh(&new).unwrap());
        assert!(entry.is_enabled().unwrap());
        // Arguments mean that the user changed the entry.
        entry
            .enable(&LaunchCommand {
                program: old,
                args: vec!["--mine".into()],
            })
            .unwrap();
        assert!(!entry.refresh(&new).unwrap());
    }
    assert!(xdg.refresh(Path::new("bydlo")).is_err());
}

#[test]
fn refresh_changes_only_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = XdgAutostart {
        dir: dir.path().to_owned(),
    };
    let agent = LaunchAgent {
        dir: dir.path().to_owned(),
    };
    let new = Path::new("/new & <2>/bydlo");
    // Disabled in the desktop settings, with a group of its own.
    let text = |exec: &str| {
        format!(
            "[Desktop Entry]\nExec={exec}\nHidden=true\nX-GNOME-Autostart-enabled=false\n\n[Desktop Action a]\nExec=\"/other\"\n"
        )
    };
    fs::write(xdg.file(), text("\"/old/bydlo\"")).unwrap();
    assert!(xdg.refresh(new).unwrap());
    assert_eq!(
        fs::read_to_string(xdg.file()).unwrap(),
        text("\"/new & <2>/bydlo\"")
    );
    for custom in ["env A=1 bydlo", "\"/old/bydlo\" \"--mine\"", "bydlo"] {
        fs::write(xdg.file(), text(custom)).unwrap();
        assert!(!xdg.refresh(new).unwrap());
        assert_eq!(fs::read_to_string(xdg.file()).unwrap(), text(custom));
    }

    agent.enable(&only(Path::new("/old/bydlo"))).unwrap();
    let old = fs::read_to_string(agent.file()).unwrap();
    assert!(agent.refresh(new).unwrap());
    assert_eq!(
        fs::read_to_string(agent.file()).unwrap(),
        old.replace("/old/bydlo", "/new &amp; &lt;2&gt;/bydlo")
    );
    fs::write(agent.file(), "<plist/>").unwrap();
    assert!(!agent.refresh(new).unwrap());
}

#[cfg(unix)]
#[test]
fn refresh_leaves_a_linked_entry_to_its_owner() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = XdgAutostart {
        dir: dir.path().join("autostart"),
    };
    let managed = dir.path().join("managed.desktop");
    let text = desktop_entry(&command("/old/bydlo", &[])).unwrap();
    fs::write(&managed, &text).unwrap();
    fs::create_dir(&xdg.dir).unwrap();
    std::os::unix::fs::symlink(&managed, xdg.file()).unwrap();
    assert!(!xdg.refresh(Path::new("/new/bydlo")).unwrap());
    assert!(xdg.file().is_symlink());
    assert_eq!(fs::read_to_string(&managed).unwrap(), text);
}
