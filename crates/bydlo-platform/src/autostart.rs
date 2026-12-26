//! Start BYDLO at the current user's login. Per-user entries only: never machine-wide
//! startup entries, services, scheduled tasks or policies.
//!
//! The entry formats are plain functions and are tested on every OS. Only the Windows
//! registry access is OS-specific; tests use [`RunValues`] fakes and temporary directories.
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

/// Name of the login entry on every OS.
pub const ENTRY_NAME: &str = "BYDLO";
use super::DESKTOP_ID;

/// What the login entry runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl LaunchCommand {
    // Both XDG and launchd must use the installed binary regardless of PATH at login.
    fn unix_parts(&self) -> io::Result<Vec<&str>> {
        let parts = self.parts()?;
        if !parts[0].starts_with('/') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(parts)
    }

    fn parts(&self) -> io::Result<Vec<&str>> {
        let program = self.program.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        if program.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parts: Vec<&str> = std::iter::once(program)
            .chain(self.args.iter().map(String::as_str))
            .collect();
        if parts.iter().any(|part| part.chars().any(char::is_control)) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(parts)
    }
}

pub trait Autostart {
    /// Whether BYDLO's login entry exists.
    fn is_enabled(&self) -> io::Result<bool>;
    /// Create or replace the login entry.
    fn enable(&self, command: &LaunchCommand) -> io::Result<()>;
    /// Point an existing entry at `program`, for example after an update moved the file.
    /// Returns whether it changed. A missing entry is never created, and one that runs
    /// anything besides a single program was edited by hand and stays as it is.
    fn refresh(&self, program: &Path) -> io::Result<bool>;
    /// Remove the login entry. Removing a missing entry succeeds.
    fn disable(&self) -> io::Result<()>;
}

fn write_replacing(path: &Path, contents: &str) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    // A previous crash or another process may have left a sibling .tmp file.
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(contents.as_bytes())?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Rewrite an entry in place. Links belong to a configuration manager such as home-manager.
fn refresh_file(path: &Path, update: impl Fn(&str) -> Option<String>) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(data) if data.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    let old = fs::read_to_string(path)?;
    match update(&old) {
        Some(new) if new != old => write_replacing(path, &new).map(|()| true),
        _ => Ok(false),
    }
}

fn only(program: &Path) -> LaunchCommand {
    LaunchCommand {
        program: program.to_owned(),
        args: Vec::new(),
    }
}

/// `"program"` as BYDLO writes it, without arguments.
fn is_one_quoted(command: &str) -> bool {
    command
        .trim()
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|inner| !inner.is_empty() && !inner.contains("\" "))
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// `$XDG_CONFIG_HOME/autostart/bydlo.desktop` (Linux and other freedesktop systems).
#[derive(Debug)]
pub struct XdgAutostart {
    pub dir: PathBuf,
}

impl XdgAutostart {
    fn file(&self) -> PathBuf {
        self.dir.join("bydlo.desktop")
    }
}

/// `Exec` value: every part quoted, with the escaping of the Desktop Entry spec applied
/// first for the quoted argument and then for the string value.
fn desktop_exec(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|part| {
            let mut quoted = String::from('"');
            for c in part.chars() {
                match c {
                    '"' | '`' | '$' => quoted.extend(['\\', '\\', c]),
                    '\\' => quoted.push_str("\\\\\\\\"),
                    '%' => quoted.push_str("%%"),
                    _ => quoted.push(c),
                }
            }
            quoted.push('"');
            quoted
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn desktop_entry(command: &LaunchCommand) -> io::Result<String> {
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName={ENTRY_NAME}\nExec={}\nIcon=bydlo\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        desktop_exec(&command.unix_parts()?)
    ))
}

/// Everything but the command stays, so an entry disabled in the desktop settings
/// (`Hidden`, `X-GNOME-Autostart-enabled`) remains disabled.
fn with_exec(entry: &str, exec: &str) -> Option<String> {
    let mut main = false;
    let mut found = false;
    let mut updated = String::with_capacity(entry.len() + exec.len());
    for line in entry.split_inclusive('\n') {
        let text = line.trim_end();
        if text.starts_with('[') {
            main = text == "[Desktop Entry]";
        }
        match text.strip_prefix("Exec=") {
            Some(old) if main => {
                if !is_one_quoted(old) {
                    return None;
                }
                found = true;
                updated.push_str("Exec=");
                updated.push_str(exec);
                updated.push_str(&line[text.len()..]);
            }
            _ => updated.push_str(line),
        }
    }
    found.then_some(updated)
}

impl Autostart for XdgAutostart {
    fn is_enabled(&self) -> io::Result<bool> {
        self.file().try_exists()
    }
    fn enable(&self, command: &LaunchCommand) -> io::Result<()> {
        write_replacing(&self.file(), &desktop_entry(command)?)
    }
    fn refresh(&self, program: &Path) -> io::Result<bool> {
        let exec = desktop_exec(&only(program).unix_parts()?);
        refresh_file(&self.file(), |entry| with_exec(entry, &exec))
    }
    fn disable(&self) -> io::Result<()> {
        remove_if_present(&self.file())
    }
}

/// `~/Library/LaunchAgents/org.bydlo.desktop.plist` (macOS), loaded by launchd at login.
#[derive(Debug)]
pub struct LaunchAgent {
    pub dir: PathBuf,
}

impl LaunchAgent {
    fn file(&self) -> PathBuf {
        self.dir.join(format!("{DESKTOP_ID}.plist"))
    }
}

fn xml_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

fn launch_agent_plist(command: &LaunchCommand) -> io::Result<String> {
    let parts = command.unix_parts()?;
    let arguments: String = parts
        .iter()
        .map(|part| format!("\t\t<string>{}</string>\n", xml_text(part)))
        .collect();
    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n<dict>\n",
            "\t<key>Label</key>\n\t<string>{label}</string>\n",
            "\t<key>ProgramArguments</key>\n\t<array>\n{arguments}\t</array>\n",
            "\t<key>RunAtLoad</key>\n\t<true/>\n",
            "\t<key>ProcessType</key>\n\t<string>Interactive</string>\n",
            "</dict>\n</plist>\n"
        ),
        label = DESKTOP_ID,
        arguments = arguments,
    ))
}

fn with_program(plist: &str, program: &str) -> Option<String> {
    let key = plist.find("<key>ProgramArguments</key>")?;
    let start = key + plist[key..].find("<string>")? + "<string>".len();
    let end = start + plist[start..].find("</string>")?;
    // One string between the key and the end of the array.
    let array = key + plist[key..].find("</array>")?;
    if end > array || plist[end..array].contains("<string>") {
        return None;
    }
    Some([&plist[..start], &xml_text(program), &plist[end..]].concat())
}

impl Autostart for LaunchAgent {
    fn is_enabled(&self) -> io::Result<bool> {
        self.file().try_exists()
    }
    fn enable(&self, command: &LaunchCommand) -> io::Result<()> {
        write_replacing(&self.file(), &launch_agent_plist(command)?)
    }
    fn refresh(&self, program: &Path) -> io::Result<bool> {
        let command = only(program);
        let parts = command.unix_parts()?;
        refresh_file(&self.file(), |plist| with_program(plist, parts[0]))
    }
    fn disable(&self) -> io::Result<()> {
        remove_if_present(&self.file())
    }
}

/// Values of `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub trait RunValues {
    fn get(&self, name: &str) -> io::Result<Option<String>>;
    fn set(&self, name: &str, value: &str) -> io::Result<()>;
    /// Deleting a missing value succeeds.
    fn delete(&self, name: &str) -> io::Result<()>;
}

/// The Windows `Run` entry. An entry disabled in Task Manager still counts as present.
#[derive(Debug)]
pub struct RunKey<R> {
    pub values: R,
}

/// One argument quoted so that `CommandLineToArgvW` returns it unchanged.
fn windows_argument(arg: &str) -> String {
    let mut quoted = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat_n('\\', backslashes));
                quoted.push(c);
                backslashes = 0;
            }
        }
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

fn windows_command_line(command: &LaunchCommand) -> io::Result<String> {
    let parts = command.parts()?;
    // The working directory at login may differ from the one used at registration.
    #[cfg(windows)]
    if !command.program.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The program name is parsed without escapes, so it may not contain quotes.
    if parts[0].contains('"') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut line = format!("\"{}\"", parts[0]);
    for arg in &parts[1..] {
        line.push(' ');
        line.push_str(&windows_argument(arg));
    }
    if line.encode_utf16().count() > 260 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(line)
}

impl<R: RunValues> Autostart for RunKey<R> {
    fn is_enabled(&self) -> io::Result<bool> {
        Ok(self
            .values
            .get(ENTRY_NAME)?
            .is_some_and(|line| !line.trim().is_empty()))
    }
    fn enable(&self, command: &LaunchCommand) -> io::Result<()> {
        self.values.set(ENTRY_NAME, &windows_command_line(command)?)
    }
    fn refresh(&self, program: &Path) -> io::Result<bool> {
        let line = windows_command_line(&only(program))?;
        match self.values.get(ENTRY_NAME)? {
            Some(old) if is_one_quoted(&old) && old != line => {
                self.values.set(ENTRY_NAME, &line).map(|()| true)
            }
            _ => Ok(false),
        }
    }
    fn disable(&self) -> io::Result<()> {
        self.values.delete(ENTRY_NAME)
    }
}

#[cfg(windows)]
mod registry;
#[cfg(windows)]
pub use registry::CurrentUserRun;

/// The login entry of the current user on this OS.
#[cfg(windows)]
pub fn current_user() -> Option<impl Autostart> {
    Some(RunKey {
        values: CurrentUserRun,
    })
}

/// The login entry of the current user on this OS.
#[cfg(target_os = "macos")]
pub fn current_user() -> Option<impl Autostart> {
    let home = directories::BaseDirs::new()?;
    Some(LaunchAgent {
        dir: super::mac_library(home.home_dir())?.join("LaunchAgents"),
    })
}

/// Android has no login entries; "Always-on VPN" in system settings replaces autostart
/// (ADR-0012). Callers report `Unsupported`.
#[cfg(target_os = "android")]
pub fn current_user() -> Option<impl Autostart> {
    None::<XdgAutostart>
}

/// The login entry of the current user on this OS.
#[cfg(all(unix, not(any(target_os = "macos", target_os = "android"))))]
pub fn current_user() -> Option<impl Autostart> {
    let config = directories::BaseDirs::new()?.config_dir().to_owned();
    Some(XdgAutostart {
        dir: config.join("autostart"),
    })
}

#[cfg(test)]
mod tests;
