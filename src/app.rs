//! The main window (host scan, search, actions) and the port-scan windows.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use serde_json::{Map, Value};

use crate::net::{self, Kind, SSH_PORT, WEB_PORTS};
use crate::platform::{self, IS_WINDOWS, cfg_bool, cfg_list, cfg_push_recent, cfg_str};

pub const APP_NAME: &str = "Ping Tool";
const WORKERS: usize = 128;

#[derive(Clone, Debug)]
pub struct Host {
    pub name: String,
    pub ms: Option<u32>,
    pub ssh: bool,
    pub web: Vec<(u16, String)>,
    pub offline: bool,
}

impl Host {
    fn ping_text(&self) -> String {
        if self.offline {
            "offline".into()
        } else {
            self.ms.map_or("no reply".into(), |ms| format!("{ms} ms"))
        }
    }

    fn web_text(&self) -> String {
        let parts: Vec<String> = self
            .web
            .iter()
            .map(|(p, s)| if *p == 80 || *p == 443 { s.clone() } else { format!("{s}:{p}") })
            .collect();
        parts.join(", ")
    }

    /// Every word of the search must appear somewhere in the row (any case).
    fn matches(&self, ip: Ipv4Addr, words: &[String]) -> bool {
        if words.is_empty() {
            return true;
        }
        let mut text = format!(
            "{ip} {} {} {} {}",
            self.name,
            self.ping_text(),
            if self.ssh { "yes ssh:22" } else { "" },
            self.web_text()
        );
        for (p, s) in &self.web {
            text.push_str(&format!(" {s}:{p} :{p}"));
        }
        let text = text.to_lowercase();
        words.iter().all(|w| text.contains(w.as_str()))
    }
}

enum Event {
    Start { generation: u64, total: usize },
    Host { generation: u64, ip: Ipv4Addr, host: Host },
    Offline { ip: Ipv4Addr },
    Warn { generation: u64, msg: String },
    Error { generation: u64, msg: String },
    Done { generation: u64 },
    PortOpen { win: u64, generation: u64, port: u16, kind: Kind, detail: String },
    PortDone { win: u64, generation: u64 },
}

/// Sends events to the UI thread and wakes it up.
#[derive(Clone)]
struct Notify {
    tx: Sender<Event>,
    ctx: egui::Context,
}

impl Notify {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        self.ctx.request_repaint();
    }
}

/// Things the user asked for while the UI was being drawn; run afterwards.
enum Action {
    Select(Ipv4Addr),
    Default(Ipv4Addr),
    Ssh { ip: Ipv4Addr, port: u16, wsl: bool },
    OpenUrl(String),
    ScanPorts(Ipv4Addr),
    ContinuousPing(Ipv4Addr),
    PingAgain(Ipv4Addr),
    Copy(String),
}

pub struct App {
    rt: tokio::runtime::Runtime,
    notify: Notify,
    rx: Receiver<Event>,
    cfg: Map<String, Value>,

    target: String,
    local_nets: Vec<String>,
    ssh_user: String,
    deep: bool,
    search: String,
    last_search: String,
    focus_search: bool,
    focus_table: bool,

    hosts: BTreeMap<Ipv4Addr, Host>,
    selected: Option<Ipv4Addr>,
    scroll_to_selected: bool,

    scanning: bool,
    generation: u64,
    stop: Arc<AtomicBool>,
    total: usize,
    checked: Arc<AtomicUsize>,
    started: Instant,
    last_warning: Option<String>,
    status: String,
    error: Option<String>,

    port_windows: Vec<PortWindow>,
    next_window: u64,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (tx, rx) = channel();
        let cfg = platform::load_config();
        let local_nets = net::local_subnets();
        let history = cfg_list(&cfg, "history");
        let arg_target: Vec<String> = std::env::args().skip(1).collect();
        let arg_target = arg_target.join(" ");
        let target = Some(&arg_target)
            .filter(|t| !t.trim().is_empty())
            .or(history.first())
            .or(local_nets.first())
            .cloned()
            .unwrap_or_else(|| "192.168.1.0/24".into());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .max_blocking_threads(WORKERS * 2)
            .build()
            .expect("tokio runtime");
        let autoscan = !arg_target.trim().is_empty();
        let mut app = Self {
            rt,
            notify: Notify { tx, ctx: cc.egui_ctx.clone() },
            rx,
            ssh_user: cfg_str(&cfg, "ssh_user"),
            deep: cfg_bool(&cfg, "deep", false),
            cfg,
            target,
            local_nets,
            search: String::new(),
            last_search: String::new(),
            focus_search: false,
            focus_table: false,
            hosts: BTreeMap::new(),
            selected: None,
            scroll_to_selected: false,
            scanning: false,
            generation: 0,
            stop: Arc::new(AtomicBool::new(false)),
            total: 0,
            checked: Arc::new(AtomicUsize::new(0)),
            started: Instant::now(),
            last_warning: None,
            status: "Enter a subnet, range (192.168.1.10-50), IPs or hostnames and press Scan.".into(),
            error: None,
            port_windows: Vec::new(),
            next_window: 1,
        };
        if autoscan {
            // `pingtool 192.168.1.0/24` or `pingtool nas.lan`: scan it right away.
            app.toggle_scan();
        }
        app
    }

    // ------------------------------------------------------------- scanning

    fn toggle_scan(&mut self) {
        if self.scanning {
            self.stop.store(true, Ordering::Relaxed);
            self.status = "Stopping…".into();
            return;
        }
        let text = self.target.trim().to_string();
        self.generation += 1;
        self.stop = Arc::new(AtomicBool::new(false));
        self.checked = Arc::new(AtomicUsize::new(0));
        self.scanning = true;
        self.total = 0;
        self.hosts.clear();
        self.selected = None;
        self.last_warning = None;
        self.started = Instant::now();
        self.status = "Scanning…".into();
        cfg_push_recent(&mut self.cfg, "history", &text, 10);
        self.save();

        let (notify, stop, checked, generation, deep) =
            (self.notify.clone(), self.stop.clone(), self.checked.clone(), self.generation, self.deep);
        self.rt.spawn(async move {
            let targets = match tokio::task::spawn_blocking(move || net::parse_targets(&text)).await {
                Ok(Ok(t)) => t,
                Ok(Err(msg)) => return notify.send(Event::Error { generation, msg }),
                Err(e) => return notify.send(Event::Error { generation, msg: e.to_string() }),
            };
            notify.send(Event::Start { generation, total: targets.len() });
            let sem = Arc::new(tokio::sync::Semaphore::new(WORKERS));
            let mut tasks = tokio::task::JoinSet::new();
            for (ip, name) in targets {
                let permit = sem.clone().acquire_owned().await.expect("semaphore");
                let (notify, stop, checked) = (notify.clone(), stop.clone(), checked.clone());
                tasks.spawn(async move {
                    if !stop.load(Ordering::Relaxed) {
                        probe(&notify, generation, ip, name, deep, false).await;
                    }
                    checked.fetch_add(1, Ordering::Relaxed);
                    drop(permit);
                });
                while tasks.try_join_next().is_some() {}
            }
            while tasks.join_next().await.is_some() {}
            notify.send(Event::Done { generation });
        });
    }

    fn ping_again(&mut self, ip: Ipv4Addr) {
        let name = self.hosts.get(&ip).map(|h| h.name.clone()).unwrap_or_default();
        let (notify, generation, deep) = (self.notify.clone(), self.generation, self.deep);
        self.rt.spawn(async move { probe(&notify, generation, ip, name, deep, true).await });
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.rx.try_recv() {
            match event {
                Event::Start { generation, total } if generation == self.generation => self.total = total,
                Event::Host { generation, ip, host } if generation == self.generation => {
                    self.hosts.insert(ip, host);
                }
                Event::Offline { ip } => {
                    if let Some(h) = self.hosts.get_mut(&ip) {
                        h.offline = true;
                    }
                }
                Event::Warn { generation, msg } if generation == self.generation => self.last_warning = Some(msg),
                Event::Error { generation, msg } if generation == self.generation => {
                    self.scanning = false;
                    self.status = msg.clone();
                    self.error = Some(msg);
                }
                Event::Done { generation } if generation == self.generation => {
                    self.scanning = false;
                    let took = self.started.elapsed().as_secs_f64();
                    let stopped = if self.stop.load(Ordering::Relaxed) { " (stopped)" } else { "" };
                    let warn = self.last_warning.take().map(|w| format!(" · last error: {w}")).unwrap_or_default();
                    self.status = format!(
                        "{} hosts found among {} addresses in {took:.1} s{stopped}{warn}",
                        self.hosts.len(),
                        self.total
                    );
                }
                Event::PortOpen { win, generation, port, kind, detail } => {
                    if let Some(w) = self.port_windows.iter_mut().find(|w| w.id == win && w.generation == generation) {
                        w.found.insert(port, (kind, detail));
                        let ip = w.ip;
                        self.learn_port(ip, port, kind);
                    }
                }
                Event::PortDone { win, generation } => {
                    if let Some(w) = self.port_windows.iter_mut().find(|w| w.id == win && w.generation == generation) {
                        w.finish();
                    }
                }
                _ => {} // from a scan that has been replaced
            }
        }
        if self.scanning && self.total > 0 {
            self.status = format!(
                "Scanning… {}/{} checked, {} found",
                self.checked.load(Ordering::Relaxed),
                self.total,
                self.hosts.len()
            );
        }
    }

    /// A port scan found SSH or a web server: offer it from the main window too.
    fn learn_port(&mut self, ip: Ipv4Addr, port: u16, kind: Kind) {
        let Some(host) = self.hosts.get_mut(&ip) else { return };
        match kind {
            Kind::Ssh if port == SSH_PORT => host.ssh = true,
            Kind::Http | Kind::Https => {
                let scheme = kind.as_str().to_string();
                if host.web.contains(&(port, scheme.clone())) {
                    return;
                }
                // Replace a guessed scheme (443 = https) with what actually answered.
                host.web.retain(|(p, _)| *p != port);
                host.web.push((port, scheme));
                let order = |p: u16| WEB_PORTS.iter().position(|(w, _)| *w == p).unwrap_or(WEB_PORTS.len());
                host.web.sort_by_key(|(p, _)| (order(*p), *p));
            }
            _ => {}
        }
    }

    // -------------------------------------------------------------- actions

    fn ssh_target(&self, ip: Ipv4Addr) -> String {
        let user = self.ssh_user.trim();
        if user.is_empty() { ip.to_string() } else { format!("{user}@{ip}") }
    }

    fn run(&mut self, ctx: &egui::Context, action: Action) {
        let result = match action {
            Action::Select(ip) => {
                self.selected = Some(ip);
                Ok(())
            }
            Action::Default(ip) => {
                self.selected = Some(ip);
                match self.hosts.get(&ip) {
                    Some(h) if !h.web.is_empty() => {
                        let (p, s) = h.web[0].clone();
                        platform::open_url(&web_url(ip, p, &s))
                    }
                    Some(h) if h.ssh => self.ssh(ip, SSH_PORT, false),
                    _ => Ok(()),
                }
            }
            Action::Ssh { ip, port, wsl } => self.ssh(ip, port, wsl),
            Action::OpenUrl(url) => platform::open_url(&url),
            Action::ScanPorts(ip) => {
                self.open_port_window(ip);
                Ok(())
            }
            Action::ContinuousPing(ip) => {
                let cmd: Vec<String> = if IS_WINDOWS {
                    vec!["ping.exe".into(), "-t".into(), ip.to_string()]
                } else {
                    vec!["ping".into(), ip.to_string()]
                };
                platform::open_in_terminal(&cmd, &format!("ping {ip}"))
            }
            Action::PingAgain(ip) => {
                self.ping_again(ip);
                Ok(())
            }
            Action::Copy(text) => {
                ctx.copy_text(text);
                Ok(())
            }
        };
        if let Err(msg) = result {
            self.error = Some(msg);
        }
    }

    fn ssh(&self, ip: Ipv4Addr, port: u16, wsl: bool) -> Result<(), String> {
        let target = self.ssh_target(ip);
        let mut args = Vec::new();
        if port != SSH_PORT {
            args.extend(["-p".to_string(), port.to_string()]);
        }
        args.push(target.clone());
        let title = if port == SSH_PORT { format!("ssh {target}") } else { format!("ssh {target} -p {port}") };
        if wsl {
            let mut cmd: Vec<String> = vec!["wsl.exe".into(), "-e".into(), "ssh".into()];
            cmd.extend(args);
            platform::open_in_terminal(&cmd, &format!("{title} (WSL)"))
        } else {
            let mut cmd: Vec<String> = vec![if IS_WINDOWS { "ssh.exe" } else { "ssh" }.into()];
            cmd.extend(args);
            platform::open_in_terminal(&cmd, &title)
        }
    }

    fn open_port_window(&mut self, ip: Ipv4Addr) {
        if let Some(w) = self.port_windows.iter().find(|w| w.ip == ip) {
            w.ctx_focus.store(true, Ordering::Relaxed);
            return;
        }
        let presets = net::port_presets();
        let spec = Some(cfg_str(&self.cfg, "port_spec"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| presets[0].0.clone());
        let name = self.hosts.get(&ip).map(|h| h.name.clone()).unwrap_or_default();
        let mut w = PortWindow {
            id: self.next_window,
            ip,
            title: if name.is_empty() { format!("Ports – {ip}") } else { format!("Ports – {ip} ({name})") },
            spec,
            detect: cfg_bool(&self.cfg, "detect", true),
            running: false,
            generation: 0,
            stop: Arc::new(AtomicBool::new(false)),
            checked: Arc::new(AtomicUsize::new(0)),
            total: 0,
            started: Instant::now(),
            found: BTreeMap::new(),
            selected: None,
            status: String::new(),
            open: true,
            ctx_focus: Arc::new(AtomicBool::new(false)),
        };
        self.next_window += 1;
        self.start_port_scan(&mut w);
        self.port_windows.push(w);
    }

    /// 0.5 s on the LAN; more for hosts that are slow to answer ping (VPN, ZeroTier).
    fn port_timeout(&self, ip: Ipv4Addr) -> Duration {
        match self.hosts.get(&ip).and_then(|h| h.ms) {
            Some(ms) if ms > 0 => net::PORT_SCAN_TIMEOUT.max(Duration::from_millis(4 * u64::from(ms))),
            _ => net::PORT_SCAN_TIMEOUT,
        }
    }

    fn start_port_scan(&mut self, w: &mut PortWindow) {
        if w.running {
            w.stop.store(true, Ordering::Relaxed);
            w.status = "Stopping…".into();
            return;
        }
        let ports = match net::parse_ports(&w.spec) {
            Ok(p) => p,
            Err(msg) => {
                w.status = msg;
                return;
            }
        };
        let spec = w.spec.trim().to_string();
        self.cfg.insert("port_spec".into(), Value::from(spec.clone()));
        self.cfg.insert("detect".into(), Value::from(w.detect));
        if !net::port_presets().iter().any(|(name, _)| *name == spec) {
            cfg_push_recent(&mut self.cfg, "port_history", &spec, 10);
        }
        self.save();

        w.generation += 1;
        w.stop = Arc::new(AtomicBool::new(false));
        w.checked = Arc::new(AtomicUsize::new(0));
        w.running = true;
        w.total = ports.len();
        w.started = Instant::now();
        w.found.clear();
        w.selected = None;

        let (notify, win, generation, ip, detect) = (self.notify.clone(), w.id, w.generation, w.ip, w.detect);
        let (stop, checked, wait) = (w.stop.clone(), w.checked.clone(), self.port_timeout(w.ip));
        self.rt.spawn(async move {
            let detections = Arc::new(Mutex::new(Vec::new()));
            let detect_sem = Arc::new(tokio::sync::Semaphore::new(net::DETECT_WORKERS));
            let on_open = {
                let (notify, detections) = (notify.clone(), detections.clone());
                move |port: u16| {
                    let placeholder = if detect { "…" } else { "" };
                    notify.send(Event::PortOpen { win, generation, port, kind: Kind::Unknown, detail: placeholder.into() });
                    if detect {
                        let (notify, sem) = (notify.clone(), detect_sem.clone());
                        let task = tokio::spawn(async move {
                            let _permit = sem.acquire_owned().await;
                            let (kind, detail) = net::detect_service(ip, port).await;
                            let detail = if detail.is_empty() {
                                "no answer to HTTP, TLS or banner probes".into()
                            } else {
                                detail
                            };
                            notify.send(Event::PortOpen { win, generation, port, kind, detail });
                        });
                        detections.lock().unwrap().push(task);
                    }
                }
            };
            net::scan_ports(ip, ports, wait, stop, on_open, move || {
                checked.fetch_add(1, Ordering::Relaxed);
            })
            .await;
            let tasks: Vec<_> = std::mem::take(&mut *detections.lock().unwrap());
            for t in tasks {
                let _ = t.await;
            }
            notify.send(Event::PortDone { win, generation });
        });
    }

    fn save(&mut self) {
        self.cfg.insert("ssh_user".into(), Value::from(self.ssh_user.trim()));
        self.cfg.insert("deep".into(), Value::from(self.deep));
        platform::save_config(&self.cfg);
    }

    // ------------------------------------------------------------------- UI

    fn visible(&self) -> Vec<Ipv4Addr> {
        let words: Vec<String> = self.search.to_lowercase().split_whitespace().map(String::from).collect();
        self.hosts.iter().filter(|(ip, h)| h.matches(**ip, &words)).map(|(ip, _)| *ip).collect()
    }

    fn host_menu(&self, ui: &mut egui::Ui, ip: Ipv4Addr, actions: &mut Vec<Action>) {
        let host = self.hosts.get(&ip);
        let has_ssh = host.is_some_and(|h| h.ssh);
        let ssh_label = if IS_WINDOWS { "SSH (Terminal)" } else { "SSH" };
        if ui.add_enabled(has_ssh, egui::Button::new(format!("{ssh_label}   {}", self.ssh_target(ip)))).clicked() {
            actions.push(Action::Ssh { ip, port: SSH_PORT, wsl: false });
        }
        if IS_WINDOWS && ui.add_enabled(has_ssh, egui::Button::new("SSH (WSL)")).clicked() {
            actions.push(Action::Ssh { ip, port: SSH_PORT, wsl: true });
        }
        ui.separator();
        match host {
            Some(h) if !h.web.is_empty() => {
                for (port, scheme) in &h.web {
                    let url = web_url(ip, *port, scheme);
                    if ui.button(format!("Open {url}")).clicked() {
                        actions.push(Action::OpenUrl(url));
                    }
                }
            }
            _ => {
                ui.add_enabled(false, egui::Button::new("No web page found"));
            }
        }
        ui.separator();
        if ui.button("Scan ports…").clicked() {
            actions.push(Action::ScanPorts(ip));
        }
        if ui.button("Continuous ping in terminal").clicked() {
            actions.push(Action::ContinuousPing(ip));
        }
        if ui.button("Ping again").clicked() {
            actions.push(Action::PingAgain(ip));
        }
        if ui.button("Copy IP").clicked() {
            actions.push(Action::Copy(ip.to_string()));
        }
        if ui.button("Copy name").clicked() {
            actions.push(Action::Copy(host.map(|h| h.name.clone()).unwrap_or_default()));
        }
    }

    fn main_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = Vec::new();
        let visible = self.visible();
        let typing = ctx.egui_wants_keyboard_input();

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, Key::F)) {
            self.focus_search = true;
        }

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Hosts:");
                let width = ui.available_width() - 150.0;
                let r = ui.add(egui::TextEdit::singleline(&mut self.target).desired_width(width));
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) && !self.scanning {
                    self.toggle_scan();
                }
                ui.menu_button("Recent", |ui| {
                    let history = cfg_list(&self.cfg, "history");
                    let mut items = history.clone();
                    items.extend(self.local_nets.iter().filter(|n| !history.contains(n)).cloned());
                    if items.is_empty() {
                        ui.label("Nothing scanned yet");
                    }
                    for item in items {
                        if ui.button(&item).clicked() {
                            self.target = item;
                            ui.close();
                        }
                    }
                });
                let label = if self.scanning { "Stop" } else { "Scan" };
                if ui.add_sized([70.0, 20.0], egui::Button::new(label)).clicked() {
                    self.toggle_scan();
                }
            });
            ui.horizontal(|ui| {
                ui.label("SSH user:");
                ui.add(egui::TextEdit::singleline(&mut self.ssh_user).desired_width(120.0));
                ui.add_space(8.0);
                ui.checkbox(&mut self.deep, "Also find hosts that block ping (slower)");
            });
            ui.horizontal(|ui| {
                ui.label("Search:");
                let count = if self.search.trim().is_empty() {
                    String::new()
                } else {
                    format!("{} of {}", visible.len(), self.hosts.len())
                };
                let width = ui.available_width() - 110.0;
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .desired_width(width)
                        .hint_text("name, IP, ssh, https, 8123 …  (Ctrl+F)"),
                );
                if self.focus_search {
                    r.request_focus();
                    self.focus_search = false;
                }
                if r.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
                    self.search.clear();
                }
                if r.has_focus() && ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                    r.surrender_focus();
                    self.focus_table = true;
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.focus_table = true;
                }
                if ui.button("Clear").on_hover_text("Esc").clicked() {
                    self.search.clear();
                    self.focus_search = true;
                }
                ui.label(RichText::new(count).weak());
            });
            ui.add_space(4.0);
        });

        // Search changed: drop a selection that's now hidden; a single match gets selected.
        if self.search != self.last_search {
            self.last_search = self.search.clone();
            let visible = self.visible();
            if visible.len() == 1 {
                self.selected = Some(visible[0]);
            } else if self.selected.is_some_and(|s| !visible.contains(&s)) {
                self.selected = None;
            }
        }
        let visible = self.visible();
        if self.focus_table {
            self.focus_table = false;
            if self.selected.is_none() {
                self.selected = visible.first().copied();
            }
            self.scroll_to_selected = true;
        }

        // Keyboard in the list (when no text field has focus).
        if !typing && !visible.is_empty() {
            let pos = self.selected.and_then(|s| visible.iter().position(|v| *v == s));
            let (down, up, enter, copy) = ctx.input(|i| {
                (
                    i.key_pressed(Key::ArrowDown),
                    i.key_pressed(Key::ArrowUp),
                    i.key_pressed(Key::Enter),
                    i.modifiers.command && i.key_pressed(Key::C),
                )
            });
            if down {
                self.selected = Some(visible[pos.map_or(0, |p| (p + 1).min(visible.len() - 1))]);
                self.scroll_to_selected = true;
            }
            if up {
                self.selected = Some(visible[pos.map_or(0, |p| p.saturating_sub(1))]);
                self.scroll_to_selected = true;
            }
            if let Some(ip) = self.selected {
                if enter {
                    actions.push(Action::Default(ip));
                }
                if copy {
                    actions.push(Action::Copy(ip.to_string()));
                }
            }
        }

        egui::Panel::bottom("bottom").show(ui, |ui| {
            ui.add_space(6.0);
            let sel = self.selected.and_then(|ip| self.hosts.get(&ip).map(|h| (ip, h)));
            let has_ssh = sel.is_some_and(|(_, h)| h.ssh);
            let has_web = sel.is_some_and(|(_, h)| !h.web.is_empty());
            ui.horizontal(|ui| {
                let ssh_label = if IS_WINDOWS { "SSH (Terminal)" } else { "SSH" };
                if ui.add_enabled(has_ssh, egui::Button::new(ssh_label)).clicked() {
                    actions.push(Action::Ssh { ip: sel.unwrap().0, port: SSH_PORT, wsl: false });
                }
                if IS_WINDOWS && ui.add_enabled(has_ssh, egui::Button::new("SSH (WSL)")).clicked() {
                    actions.push(Action::Ssh { ip: sel.unwrap().0, port: SSH_PORT, wsl: true });
                }
                if ui.add_enabled(has_web, egui::Button::new("Open web page")).clicked()
                    && let Some((ip, h)) = sel
                {
                    actions.push(Action::OpenUrl(web_url(ip, h.web[0].0, &h.web[0].1)));
                }
                if ui.add_enabled(self.selected.is_some(), egui::Button::new("Scan ports…")).clicked() {
                    actions.push(Action::ScanPorts(self.selected.unwrap()));
                }
            });
            ui.label(RichText::new(&self.status).weak());
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            let mut table = TableBuilder::new(ui)
                .id_salt("hosts")
                .striped(true)
                .sense(Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(120.0).at_least(90.0).resizable(true))
                .column(Column::initial(230.0).at_least(80.0).resizable(true).clip(true))
                .column(Column::initial(70.0).at_least(50.0).resizable(true))
                .column(Column::initial(45.0).at_least(35.0).resizable(true))
                .column(Column::remainder().at_least(60.0).clip(true));
            if self.scroll_to_selected {
                if let Some(i) = self.selected.and_then(|s| visible.iter().position(|v| *v == s)) {
                    table = table.scroll_to_row(i, None);
                }
                self.scroll_to_selected = false;
            }
            table
                .header(row_h, |mut header| {
                    for title in ["IP address", "Name", "Ping", "SSH", "Web"] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, visible.len(), |mut row| {
                        let ip = visible[row.index()];
                        let h = &self.hosts[&ip];
                        row.set_selected(self.selected == Some(ip));
                        row.col(|ui| {
                            ui.label(ip.to_string());
                        });
                        row.col(|ui| {
                            ui.label(&h.name);
                        });
                        row.col(|ui| {
                            ui.label(h.ping_text());
                        });
                        row.col(|ui| {
                            ui.label(if h.ssh { "yes" } else { "" });
                        });
                        row.col(|ui| {
                            ui.label(h.web_text());
                        });
                        let r = row.response();
                        if r.clicked() || r.secondary_clicked() {
                            actions.push(Action::Select(ip));
                        }
                        if r.double_clicked() {
                            actions.push(Action::Default(ip));
                        }
                        r.context_menu(|ui| self.host_menu(ui, ip, &mut actions));
                    });
                });
        });

        for a in actions {
            self.run(&ctx, a);
        }
    }

    fn port_windows_ui(&mut self, ctx: &egui::Context) {
        let mut windows = std::mem::take(&mut self.port_windows);
        for w in &mut windows {
            let id = egui::ViewportId::from_hash_of(("ports", w.id));
            let size = self
                .cfg
                .get("rust_ports_size")
                .and_then(Value::as_array)
                .and_then(|a| Some([a.first()?.as_f64()? as f32, a.get(1)?.as_f64()? as f32]))
                .unwrap_or([640.0, 420.0]);
            let builder = egui::ViewportBuilder::default()
                .with_title(&w.title)
                .with_inner_size(size)
                .with_min_inner_size([480.0, 260.0])
                .with_app_id("pingtool");
            let mut out: Vec<PortAction> = Vec::new();
            ctx.show_viewport_immediate(id, builder, |ui, _class| {
                if w.ctx_focus.swap(false, Ordering::Relaxed) {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                w.ui(ui, &mut out, &cfg_list(&self.cfg, "port_history"), &self.ssh_user);
                let close = ui.input(|i| {
                    let close = i.viewport().close_requested();
                    if close && let Some(r) = i.viewport().inner_rect {
                        out.push(PortAction::RememberSize(r.width(), r.height()));
                    }
                    close
                });
                if close {
                    w.open = false;
                }
            });
            for a in out {
                match a {
                    PortAction::Toggle => self.start_port_scan(w),
                    PortAction::Host(action) => self.run(ctx, action),
                    PortAction::RememberSize(wd, ht) => {
                        self.cfg.insert("rust_ports_size".into(), serde_json::json!([wd, ht]));
                        self.cfg.insert("detect".into(), Value::from(w.detect));
                        self.save();
                    }
                }
            }
            if w.running && w.open {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        for w in windows.iter().filter(|w| !w.open) {
            w.stop.store(true, Ordering::Relaxed);
        }
        windows.retain(|w| w.open);
        // Windows opened while drawing (from a port window's menu) were pushed meanwhile.
        windows.append(&mut self.port_windows);
        self.port_windows = windows;
    }
}

/// Probe one address and report it. Blocking work runs on tokio's blocking pool.
async fn probe(notify: &Notify, generation: u64, ip: Ipv4Addr, given_name: String, deep: bool, report_offline: bool) {
    let ms = tokio::task::spawn_blocking(move || net::ping(ip)).await.ok().flatten();
    let check_ports = || async move {
        let ssh = net::port_open(ip, SSH_PORT, net::PORT_TIMEOUT);
        let web = futures_join_web(ip);
        let (ssh, web) = tokio::join!(ssh, web);
        (ssh, web)
    };
    let (ssh, web) = if ms.is_some() || deep { check_ports().await } else { (false, Vec::new()) };
    // No ping reply: alive only if a port answers (and only when asked to look).
    if ms.is_none() && !ssh && web.is_empty() {
        if report_offline {
            notify.send(Event::Offline { ip });
        }
        return;
    }
    let name = if given_name.is_empty() {
        match tokio::task::spawn_blocking(move || net::reverse_name(ip)).await {
            Ok(n) => n,
            Err(e) => {
                notify.send(Event::Warn { generation, msg: format!("{ip}: {e}") });
                String::new()
            }
        }
    } else {
        given_name
    };
    notify.send(Event::Host { generation, ip, host: Host { name, ms, ssh, web, offline: false } });
}

/// The web ports that accept a connection, in WEB_PORTS order; checked at once.
async fn futures_join_web(ip: Ipv4Addr) -> Vec<(u16, String)> {
    let mut set = tokio::task::JoinSet::new();
    for (i, (port, scheme)) in WEB_PORTS.iter().enumerate() {
        set.spawn(async move { (i, *port, *scheme, net::port_open(ip, *port, net::PORT_TIMEOUT).await) });
    }
    let mut open: Vec<(usize, u16, &str)> = Vec::new();
    while let Some(Ok((i, port, scheme, ok))) = set.join_next().await {
        if ok {
            open.push((i, port, scheme));
        }
    }
    open.sort_unstable();
    open.into_iter().map(|(_, p, s)| (p, s.to_string())).collect()
}

pub fn web_url(ip: Ipv4Addr, port: u16, scheme: &str) -> String {
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default { format!("{scheme}://{ip}/") } else { format!("{scheme}://{ip}:{port}/") }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_events();
        let ctx = ui.ctx().clone();
        self.main_ui(ui);
        self.port_windows_ui(&ctx);

        if let Some(msg) = self.error.clone() {
            let modal = egui::Modal::new(egui::Id::unique("error")).show(&ctx, |ui| {
                ui.set_max_width(420.0);
                ui.heading(APP_NAME);
                ui.add_space(4.0);
                ui.label(msg);
                ui.add_space(8.0);
                ui.button("OK").clicked() || ui.input(|i| i.key_pressed(Key::Enter))
            });
            if modal.inner || modal.should_close() {
                self.error = None;
            }
        }
        if self.scanning {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop.store(true, Ordering::Relaxed);
        self.save();
    }
}

// ------------------------------------------------------------- port windows

enum PortAction {
    Toggle,
    Host(Action),
    RememberSize(f32, f32),
}

struct PortWindow {
    id: u64,
    ip: Ipv4Addr,
    title: String,
    spec: String,
    detect: bool,
    running: bool,
    generation: u64,
    stop: Arc<AtomicBool>,
    checked: Arc<AtomicUsize>,
    total: usize,
    started: Instant,
    found: BTreeMap<u16, (Kind, String)>,
    selected: Option<u16>,
    status: String,
    open: bool,
    ctx_focus: Arc<AtomicBool>,
}

impl PortWindow {
    fn finish(&mut self) {
        self.running = false;
        let took = self.started.elapsed().as_secs_f64();
        let stopped = if self.stop.load(Ordering::Relaxed) {
            format!(" (stopped after {})", self.checked.load(Ordering::Relaxed))
        } else {
            String::new()
        };
        self.status = format!(
            "{} open of {} ports checked in {took:.1} s{stopped}. Double-click to open; right-click for more.",
            self.found.len(),
            self.total
        );
    }

    fn service(port: u16, kind: Kind) -> String {
        let known = net::service_name(port);
        match kind {
            Kind::Http | Kind::Https | Kind::Ssh => {
                let k = kind.as_str();
                if known.is_empty() || known == k { k.into() } else { format!("{k} ({known})") }
            }
            Kind::Tls => if known.is_empty() { "tls".into() } else { format!("tls ({known})") },
            _ => known,
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, out: &mut Vec<PortAction>, history: &[String], ssh_user: &str) {
        let ip = self.ip;
        egui::Panel::top("ports_top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Ports:");
                let width = ui.available_width() - 270.0;
                let r = ui.add(egui::TextEdit::singleline(&mut self.spec).desired_width(width));
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) && !self.running {
                    out.push(PortAction::Toggle);
                }
                ui.menu_button("Recent", |ui| {
                    let presets = net::port_presets();
                    let names = presets.iter().map(|(n, _)| n.clone());
                    for item in names.chain(history.iter().filter(|h| !presets.iter().any(|(n, _)| n == *h)).cloned()) {
                        if ui.button(&item).clicked() {
                            self.spec = item;
                            ui.close();
                        }
                    }
                });
                ui.checkbox(&mut self.detect, "Detect services");
                let label = if self.running { "Stop" } else { "Scan" };
                if ui.add_sized([70.0, 20.0], egui::Button::new(label)).clicked() {
                    out.push(PortAction::Toggle);
                }
            });
            ui.add_space(4.0);
        });
        egui::Panel::bottom("ports_bottom").show(ui, |ui| {
            ui.add_space(4.0);
            let status = if self.running {
                format!(
                    "Scanning… {}/{} checked, {} open",
                    self.checked.load(Ordering::Relaxed),
                    self.total,
                    self.found.len()
                )
            } else {
                self.status.clone()
            };
            ui.label(RichText::new(status).weak());
            ui.add_space(4.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            let rows: Vec<(u16, Kind, String)> =
                self.found.iter().map(|(p, (k, d))| (*p, *k, d.clone())).collect();
            TableBuilder::new(ui)
                .id_salt("ports")
                .striped(true)
                .sense(Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(70.0).at_least(50.0).resizable(true))
                .column(Column::initial(150.0).at_least(60.0).resizable(true).clip(true))
                .column(Column::remainder().at_least(100.0).clip(true))
                .header(row_h, |mut header| {
                    for title in ["Port", "Service", "What answered"] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(row_h, rows.len(), |mut row| {
                        let (port, kind, detail) = &rows[row.index()];
                        let (port, kind) = (*port, *kind);
                        let service = Self::service(port, kind);
                        row.set_selected(self.selected == Some(port));
                        row.col(|ui| {
                            ui.label(port.to_string());
                        });
                        row.col(|ui| {
                            ui.label(&service);
                        });
                        row.col(|ui| {
                            ui.label(detail);
                        });
                        let r = row.response();
                        if r.clicked() || r.secondary_clicked() {
                            self.selected = Some(port);
                        }
                        if r.double_clicked() {
                            match kind {
                                Kind::Http | Kind::Https => {
                                    out.push(PortAction::Host(Action::OpenUrl(web_url(ip, port, kind.as_str()))));
                                }
                                Kind::Ssh => out.push(PortAction::Host(Action::Ssh { ip, port, wsl: false })),
                                _ => {}
                            }
                        }
                        r.context_menu(|ui| {
                            for scheme in ["http", "https"] {
                                let url = web_url(ip, port, scheme);
                                if ui.button(format!("Open {url}")).clicked() {
                                    out.push(PortAction::Host(Action::OpenUrl(url)));
                                }
                            }
                            ui.separator();
                            let target = if ssh_user.trim().is_empty() { ip.to_string() } else { format!("{}@{ip}", ssh_user.trim()) };
                            let label = if IS_WINDOWS { "SSH (Terminal)" } else { "SSH" };
                            if ui.button(format!("{label} {target} on port {port}")).clicked() {
                                out.push(PortAction::Host(Action::Ssh { ip, port, wsl: false }));
                            }
                            if IS_WINDOWS && ui.button(format!("SSH (WSL) on port {port}")).clicked() {
                                out.push(PortAction::Host(Action::Ssh { ip, port, wsl: true }));
                            }
                            ui.separator();
                            if ui.button("Copy ip:port").clicked() {
                                out.push(PortAction::Host(Action::Copy(format!("{ip}:{port}"))));
                            }
                            if ui.button("Copy line").clicked() {
                                out.push(PortAction::Host(Action::Copy(format!("{port}  {service}  {detail}"))));
                            }
                        });
                    });
                });
        });
    }
}
