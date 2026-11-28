//! Terminals, the browser and the config file.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Map, Value};

pub const IS_WINDOWS: bool = cfg!(windows);

fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let p = dir.join(prog);
        if p.is_file() {
            return Some(p);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{prog}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
        None
    })
}

/// Known Linux terminals: (program, args before the command). Also the fallback
/// order when no default terminal is set.
#[cfg(not(windows))]
const LINUX_TERMINALS: &[(&str, &[&str])] = &[
    ("konsole", &["--new-tab", "-p", "tabtitle={title}", "-e"]),
    ("gnome-terminal", &["--tab", "--title={title}", "--"]),
    ("ptyxis", &["--tab", "--"]),
    ("kgx", &["--tab", "--"]),
    ("xfce4-terminal", &["--tab", "--title={title}", "-x"]),
    ("kitty", &["--title={title}"]),
    ("alacritty", &["--title", "{title}", "-e"]),
    ("wezterm", &["start", "--"]),
    ("foot", &["--title={title}"]),
    ("tilix", &["-t", "{title}", "-e"]),
    ("x-terminal-emulator", &["-T", "{title}", "-e"]),
    ("xterm", &["-T", "{title}", "-e"]),
];

/// The args a terminal needs before the command; "-e" for one we don't know.
#[cfg(not(windows))]
fn terminal_args(prog: &str) -> Vec<&'static str> {
    let name = std::path::Path::new(prog).file_name().and_then(|n| n.to_str()).unwrap_or(prog);
    LINUX_TERMINALS
        .iter()
        .find(|(p, _)| *p == name)
        .map_or_else(|| vec!["-e"], |(_, a)| a.to_vec())
}

/// The terminals the user chose, most specific first: $TERMINAL, the desktop's
/// setting (KDE System Settings → Default Applications, or GNOME's), the
/// xdg-terminal-exec standard, and Debian's x-terminal-emulator alternative.
/// Each entry is (program, args before the command).
#[cfg(not(windows))]
fn preferred_terminals() -> Vec<(String, Vec<String>)> {
    fn add(out: &mut Vec<(String, Vec<String>)>, prog: &str) {
        let prog = prog.trim().trim_matches(|c| c == '\'' || c == '"');
        // The setting may carry options ("konsole --profile x"): keep just the program.
        let Some(prog) = prog.split_whitespace().next() else { return };
        if !out.iter().any(|(p, _)| p == prog) {
            out.push((prog.to_string(), terminal_args(prog).iter().map(|a| a.to_string()).collect()));
        }
    }
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    if let Ok(t) = std::env::var("TERMINAL") {
        add(&mut out, &t);
    }
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_uppercase();
    if desktop.contains("KDE") {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        if let Some(text) = config.and_then(|c| std::fs::read_to_string(c.join("kdeglobals")).ok())
            && let Some(app) = text.lines().find_map(|l| l.trim().strip_prefix("TerminalApplication="))
        {
            add(&mut out, app);
        }
    }
    if (desktop.contains("GNOME") || desktop.contains("UNITY") || desktop.contains("CINNAMON"))
        && let Ok(o) = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.default-applications.terminal", "exec"])
            .stderr(Stdio::null())
            .output()
    {
        add(&mut out, &String::from_utf8_lossy(&o.stdout));
    }
    if which("xdg-terminal-exec").is_some() && !out.iter().any(|(p, _)| p == "xdg-terminal-exec") {
        out.push(("xdg-terminal-exec".into(), Vec::new()));
    }
    // x-terminal-emulator is a symlink to the real terminal: use that one's options.
    if let Some(real) = which("x-terminal-emulator").and_then(|p| std::fs::canonicalize(p).ok()) {
        add(&mut out, &real.to_string_lossy());
    }
    out
}

/// Windows: a new Windows Terminal tab, or a console window if wt.exe is missing.
/// Linux: the default terminal (see preferred_terminals), else the first one
/// found in LINUX_TERMINALS.
pub fn open_in_terminal(cmd: &[String], title: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let result = if let Some(wt) = which("wt.exe") {
            Command::new(wt).args(["-w", "0", "new-tab", "--title", title]).args(cmd).spawn()
        } else {
            Command::new(&cmd[0]).args(&cmd[1..]).creation_flags(CREATE_NEW_CONSOLE).spawn()
        };
        return result.map(|_| ()).map_err(|e| format!("Could not start {}: {e}", cmd[0]));
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::process::CommandExt;
        // Keep the window open after the command ends so errors stay readable.
        let mut shell: Vec<String> = vec![
            "sh".into(),
            "-c".into(),
            r#""$@"; echo; printf "[exited] Press Enter to close "; read _"#.into(),
            "sh".into(),
        ];
        shell.extend(cmd.iter().cloned());
        let mut candidates = preferred_terminals();
        candidates.extend(LINUX_TERMINALS.iter().map(|(p, a)| (p.to_string(), a.iter().map(|s| s.to_string()).collect())));
        for (prog, args) in candidates {
            let exe = if prog.contains('/') { Some(PathBuf::from(&prog)).filter(|p| p.is_file()) } else { which(&prog) };
            if let Some(exe) = exe {
                let args: Vec<String> = args.iter().map(|a| a.replace("{title}", title)).collect();
                return Command::new(exe)
                    .args(args)
                    .args(&shell)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .process_group(0)
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("Could not start {prog}: {e}"));
            }
        }
        Err("No terminal program found. Install konsole, gnome-terminal or xterm, or set $TERMINAL.".into())
    }
}

pub fn open_url(url: &str) -> Result<(), String> {
    open::that_detached(url).map_err(|e| format!("Could not open {url}: {e}"))
}

// ----------------------------------------------------------------------- config

/// Shared with the Python version, so both remember the same targets.
pub fn config_path() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    base.unwrap_or_else(|| PathBuf::from(".")).join("pingtool").join("config.json")
}

/// The whole JSON object, so keys this version doesn't use are kept when saving.
pub fn load_config() -> Map<String, Value> {
    std::fs::read_to_string(config_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

pub fn save_config(cfg: &Map<String, Value>) {
    let path = config_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(text) = serde_json::to_string_pretty(cfg) {
        // Write then rename, so a crash never leaves half a file.
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

pub fn cfg_str(cfg: &Map<String, Value>, key: &str) -> String {
    cfg.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

pub fn cfg_bool(cfg: &Map<String, Value>, key: &str, default: bool) -> bool {
    cfg.get(key).and_then(Value::as_bool).unwrap_or(default)
}

pub fn cfg_list(cfg: &Map<String, Value>, key: &str) -> Vec<String> {
    cfg.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

/// Put `item` first in the list under `key`, keeping at most `keep` entries.
pub fn cfg_push_recent(cfg: &mut Map<String, Value>, key: &str, item: &str, keep: usize) {
    let mut list: Vec<String> = cfg_list(cfg, key).into_iter().filter(|h| h != item).collect();
    list.insert(0, item.to_string());
    list.truncate(keep);
    cfg.insert(key.into(), Value::from(list));
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn terminal_choice() {
        assert_eq!(terminal_args("/usr/bin/kitty"), ["--title={title}"]);
        assert_eq!(terminal_args("konsole"), ["--new-tab", "-p", "tabtitle={title}", "-e"]);
        assert_eq!(terminal_args("someterm"), ["-e"]);
        println!("preferred: {:?}", preferred_terminals());
    }

    /// Opens a real terminal window: `cargo test -- --ignored open_terminal`
    #[test]
    #[ignore]
    fn open_terminal() {
        open_in_terminal(&["echo".into(), "Ping Tool terminal test: this is where ssh would run".into()], "Ping Tool test").unwrap();
    }
}
