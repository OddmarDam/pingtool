"""Ping Tool: find live hosts on a subnet, then SSH to them or open their web page.

Windows only. Pure standard library: pings through the Windows ICMP API
(IcmpSendEcho, no admin rights needed) and checks a few TCP ports.
"""

import ctypes
import ctypes.wintypes as w
import ipaddress
import json
import os
import queue
import shutil
import socket
import struct
import subprocess
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor

import tkinter as tk
from tkinter import messagebox, ttk

APP_NAME = "Ping Tool"
CONFIG_PATH = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "pingtool", "config.json")
MAX_HOSTS = 4096
WORKERS = 128
PING_TIMEOUT_MS = 800
PORT_TIMEOUT_S = 0.6
SSH_PORT = 22
# Checked in this order; the first open one is what "Open web page" uses.
WEB_PORTS = [(443, "https"), (80, "http"), (8443, "https"), (8080, "http"),
             (5001, "https"), (5000, "http"), (8123, "http")]  # 5000/5001 Synology DSM, 8123 Home Assistant
CREATE_NEW_CONSOLE = 0x00000010


# --------------------------------------------------------------------------- ICMP


class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_ulong),
        ("Status", ctypes.c_ulong),
        ("RoundTripTime", ctypes.c_ulong),
        ("DataSize", ctypes.c_ushort),
        ("Reserved", ctypes.c_ushort),
        ("Data", ctypes.c_void_p),
        ("Options", IP_OPTION_INFORMATION),
    ]


_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_iphlpapi.IcmpCreateFile.restype = w.HANDLE
_iphlpapi.IcmpCreateFile.argtypes = []
_iphlpapi.IcmpCloseHandle.restype = w.BOOL
_iphlpapi.IcmpCloseHandle.argtypes = [w.HANDLE]
_iphlpapi.IcmpSendEcho.restype = w.DWORD
_iphlpapi.IcmpSendEcho.argtypes = [
    w.HANDLE, ctypes.c_ulong, ctypes.c_char_p, w.WORD,
    ctypes.c_void_p, ctypes.c_char_p, w.DWORD, w.DWORD,
]
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_PAYLOAD = b"pingtool" * 4


def ping_once(ip, timeout_ms=PING_TIMEOUT_MS):
    """Send one ICMP echo. Return the round-trip time in ms, or None."""
    handle = _iphlpapi.IcmpCreateFile()
    if not handle or handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        reply_buf = ctypes.create_string_buffer(ctypes.sizeof(ICMP_ECHO_REPLY) + len(_PAYLOAD) + 8)
        dest = struct.unpack("<I", socket.inet_aton(ip))[0]
        count = _iphlpapi.IcmpSendEcho(handle, dest, _PAYLOAD, len(_PAYLOAD), None,
                                       reply_buf, len(reply_buf), timeout_ms)
        if count == 0:
            return None
        reply = ICMP_ECHO_REPLY.from_buffer(reply_buf)
        if reply.Status != 0 or reply.Address != dest:
            return None
        return int(reply.RoundTripTime)
    finally:
        _iphlpapi.IcmpCloseHandle(handle)


def ping(ip):
    """Ping with one retry, since some devices drop the first packet while ARP resolves."""
    ms = ping_once(ip)
    return ms if ms is not None else ping_once(ip)


def port_open(ip, port, timeout=PORT_TIMEOUT_S):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def reverse_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


# ------------------------------------------------------------------- target parsing


def _expand(token):
    """Return a list of (ip, given_name) for one token."""
    if "/" in token:
        net = ipaddress.ip_network(token, strict=False)
        if net.version != 4:
            raise ValueError(f"{token}: only IPv4 is supported")
        if net.num_addresses > MAX_HOSTS + 2:
            raise ValueError(f"{token}: more than {MAX_HOSTS} addresses")
        hosts = list(net.hosts()) or [net.network_address]
        return [(str(h), "") for h in hosts]
    if "-" in token and token.replace("-", "").replace(".", "").isdigit():
        first, last = token.split("-", 1)
        start = ipaddress.IPv4Address(first)
        if "." in last:
            end = ipaddress.IPv4Address(last)
        else:  # 192.168.1.10-50
            end = ipaddress.IPv4Address((int(start) & 0xFFFFFF00) | int(last))
        if end < start:
            raise ValueError(f"{token}: range ends before it starts")
        if int(end) - int(start) + 1 > MAX_HOSTS:
            raise ValueError(f"{token}: more than {MAX_HOSTS} addresses")
        return [(str(ipaddress.IPv4Address(i)), "") for i in range(int(start), int(end) + 1)]
    try:
        return [(str(ipaddress.IPv4Address(token)), "")]
    except ValueError:
        pass
    try:
        return [(socket.gethostbyname(token), token)]
    except OSError:
        raise ValueError(f"{token}: hostname not found") from None


def parse_targets(text):
    """Accepts CIDR (192.168.1.0/24), ranges (192.168.1.10-50), IPs and hostnames,
    separated by commas or spaces."""
    index, targets = {}, []
    for token in text.replace(",", " ").split():
        for ip, name in _expand(token):
            if ip not in index:
                index[ip] = len(targets)
                targets.append((ip, name))
            elif name:  # "nas.lan" given as well as the subnet it lives in: keep the name
                targets[index[ip]] = (ip, name)
            if len(targets) > MAX_HOSTS:
                raise ValueError(f"More than {MAX_HOSTS} addresses in total")
    if not targets:
        raise ValueError("Enter a subnet, range, IP or hostname")
    return targets


def local_subnets():
    """The /24 around each local IPv4 address, e.g. 192.168.1.0/24."""
    nets = []
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        infos = []
    for info in infos:
        ip = info[4][0]
        if ip.startswith(("127.", "169.254.")):
            continue
        net = str(ipaddress.ip_network(ip + "/24", strict=False))
        if net not in nets:
            nets.append(net)
    return nets


# ------------------------------------------------------------------------ actions


def open_in_terminal(cmd, title):
    """New Windows Terminal tab, or a plain console window if wt.exe is missing."""
    wt_exe = shutil.which("wt.exe")
    if wt_exe:
        subprocess.Popen([wt_exe, "-w", "0", "new-tab", "--title", title, *cmd])
    else:
        subprocess.Popen(cmd, creationflags=CREATE_NEW_CONSOLE)


def load_config():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_config(cfg):
    try:
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except OSError:
        pass


# ----------------------------------------------------------------------------- UI


class App:
    COLUMNS = (("ip", "IP address", 120), ("name", "Name", 230), ("ms", "Ping", 60),
               ("ssh", "SSH", 50), ("web", "Web", 130))

    def __init__(self, root):
        self.root = root
        self.cfg = load_config()
        self.events = queue.Queue()
        self.stop_flag = threading.Event()
        self.scanning = False
        self.hosts = {}  # ip -> {"name", "ms", "ssh", "web": [(port, scheme)]}

        root.title(APP_NAME)
        root.geometry(self.cfg.get("geometry", "680x460"))
        root.minsize(560, 300)

        top = ttk.Frame(root, padding=(8, 8, 8, 4))
        top.pack(fill="x")
        ttk.Label(top, text="Hosts:").pack(side="left")
        history = self.cfg.get("history", [])
        values = history + [n for n in local_subnets() if n not in history]
        self.target = tk.StringVar(value=values[0] if values else "192.168.1.0/24")
        self.target_box = ttk.Combobox(top, textvariable=self.target, values=values)
        self.target_box.pack(side="left", fill="x", expand=True, padx=(4, 6))
        self.target_box.bind("<Return>", lambda e: self.toggle_scan())
        self.scan_btn = ttk.Button(top, text="Scan", width=8, command=self.toggle_scan)
        self.scan_btn.pack(side="left")

        opts = ttk.Frame(root, padding=(8, 0, 8, 4))
        opts.pack(fill="x")
        ttk.Label(opts, text="SSH user:").pack(side="left")
        self.ssh_user = tk.StringVar(value=self.cfg.get("ssh_user", ""))
        ttk.Entry(opts, textvariable=self.ssh_user, width=16).pack(side="left", padx=(4, 12))
        self.deep = tk.BooleanVar(value=self.cfg.get("deep", False))
        ttk.Checkbutton(opts, text="Also find hosts that block ping (slower)",
                        variable=self.deep).pack(side="left")

        mid = ttk.Frame(root, padding=(8, 0, 8, 0))
        mid.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(mid, columns=[c[0] for c in self.COLUMNS], show="headings",
                                 selectmode="browse")
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, stretch=key in ("name", "web"),
                             anchor="w" if key in ("ip", "name", "web") else "center")
        scroll = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.update_buttons())
        self.tree.bind("<Double-1>", lambda e: self.default_action())
        self.tree.bind("<Return>", lambda e: self.default_action())
        self.tree.bind("<Button-3>", self.show_menu)
        self.tree.bind("<Control-c>", lambda e: self.copy("ip"))

        bottom = ttk.Frame(root, padding=8)
        bottom.pack(fill="x")
        self.btn_ssh = ttk.Button(bottom, text="SSH (Terminal)", command=lambda: self.ssh(wsl=False))
        self.btn_wsl = ttk.Button(bottom, text="SSH (WSL)", command=lambda: self.ssh(wsl=True))
        self.btn_web = ttk.Button(bottom, text="Open web page", command=self.open_web)
        for b in (self.btn_ssh, self.btn_wsl, self.btn_web):
            b.pack(side="left", padx=(0, 6))
        self.status = tk.StringVar(value="Enter a subnet, range (192.168.1.10-50), IPs or hostnames and press Scan.")
        ttk.Label(root, textvariable=self.status, padding=(8, 0, 8, 8), foreground="#555").pack(fill="x")

        self.menu = tk.Menu(root, tearoff=False)
        self.update_buttons()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(50, self.drain_events)

    # ---------------------------------------------------------------- scanning

    def toggle_scan(self):
        if self.scanning:
            self.stop_flag.set()
            self.status.set("Stopping…")
            return
        text = self.target.get().strip()
        self.stop_flag.clear()
        self.scanning = True
        self.scan_btn.config(text="Stop")
        self.tree.delete(*self.tree.get_children())
        self.hosts.clear()
        self.update_buttons()
        self.remember(text)
        self.started = time.monotonic()
        threading.Thread(target=self.scan_worker, args=(text, self.deep.get()), daemon=True).start()

    def scan_worker(self, text, deep):
        try:
            targets = parse_targets(text)
        except ValueError as e:
            self.events.put(("error", str(e)))
            return
        self.events.put(("start", len(targets)))
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for ip, name in targets:
                pool.submit(self.probe, ip, name, deep)
        self.events.put(("done", None))

    def probe(self, ip, given_name, deep, report_offline=False):
        try:
            if self.stop_flag.is_set():
                return
            ms = ping(ip)
            ssh = None
            web = []
            if ms is None and deep:
                # No ping reply; treat it as alive only if a port answers.
                ssh = port_open(ip, SSH_PORT)
                web = [(p, s) for p, s in WEB_PORTS if port_open(ip, p)]
                if not ssh and not web:
                    ssh = None
            if ms is None and ssh is None:
                if report_offline:
                    self.events.put(("offline", ip))
                return
            if ssh is None:
                ssh = port_open(ip, SSH_PORT)
                web = [(p, s) for p, s in WEB_PORTS if port_open(ip, p)]
            name = given_name or reverse_name(ip)
            self.events.put(("host", (ip, {"name": name, "ms": ms, "ssh": ssh, "web": web})))
        except Exception as e:  # keep the scan going; show the problem
            self.events.put(("warn", f"{ip}: {e}"))
        finally:
            self.events.put(("progress", None))

    def drain_events(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "start":
                    self.total, self.checked = data, 0
                elif kind == "progress":
                    self.checked = getattr(self, "checked", 0) + 1
                elif kind == "host":
                    self.add_host(*data)
                elif kind == "offline":
                    if self.tree.exists(data):
                        self.tree.set(data, "ms", "offline")
                elif kind == "warn":
                    self.last_warning = data
                elif kind == "error":
                    self.finish()
                    messagebox.showerror(APP_NAME, data, parent=self.root)
                    self.status.set(data)
                elif kind == "done":
                    self.finish()
                    took = time.monotonic() - self.started
                    stopped = " (stopped)" if self.stop_flag.is_set() else ""
                    warn = f" · last error: {self.last_warning}" if getattr(self, "last_warning", None) else ""
                    self.status.set(f"{len(self.hosts)} hosts found among {self.total} addresses "
                                    f"in {took:.1f} s{stopped}{warn}")
                    self.last_warning = None
            # unreachable
        except queue.Empty:
            pass
        if self.scanning and hasattr(self, "total"):
            self.status.set(f"Scanning… {self.checked}/{self.total} checked, {len(self.hosts)} found")
        self.root.after(50, self.drain_events)

    def finish(self):
        self.scanning = False
        self.scan_btn.config(text="Scan")

    def add_host(self, ip, info):
        self.hosts[ip] = info
        values = (
            ip,
            info["name"],
            f"{info['ms']} ms" if info["ms"] is not None else "no reply",
            "yes" if info["ssh"] else "",
            ", ".join(f"{s}:{p}" if p not in (80, 443) else s for p, s in info["web"]),
        )
        if self.tree.exists(ip):
            self.tree.item(ip, values=values)
        else:
            key = int(ipaddress.IPv4Address(ip))
            index = sum(1 for other in self.tree.get_children()
                        if int(ipaddress.IPv4Address(other)) < key)
            self.tree.insert("", index, iid=ip, values=values)
        self.update_buttons()

    # ----------------------------------------------------------------- actions

    def selected(self):
        sel = self.tree.selection()
        return (sel[0], self.hosts.get(sel[0])) if sel else (None, None)

    def update_buttons(self):
        ip, info = self.selected()
        ssh_state = "normal" if info and info["ssh"] else "disabled"
        self.btn_ssh.config(state=ssh_state)
        self.btn_wsl.config(state=ssh_state)
        self.btn_web.config(state="normal" if info and info["web"] else "disabled")

    def ssh_target(self, ip):
        user = self.ssh_user.get().strip()
        return f"{user}@{ip}" if user else ip

    def ssh(self, wsl, ip=None):
        ip = ip or self.selected()[0]
        if not ip:
            return
        target = self.ssh_target(ip)
        if wsl:
            open_in_terminal(["wsl.exe", "-e", "ssh", target], f"ssh {target} (WSL)")
        else:
            open_in_terminal(["ssh.exe", target], f"ssh {target}")

    def web_url(self, ip, port, scheme):
        default = 443 if scheme == "https" else 80
        return f"{scheme}://{ip}/" if port == default else f"{scheme}://{ip}:{port}/"

    def open_web(self, ip=None, port=None, scheme=None):
        if ip is None:
            ip, info = self.selected()
            if not info or not info["web"]:
                return
            port, scheme = info["web"][0]
        webbrowser.open(self.web_url(ip, port, scheme))

    def default_action(self):
        ip, info = self.selected()
        if not info:
            return
        if info["web"]:
            self.open_web()
        elif info["ssh"]:
            self.ssh(wsl=False)

    def copy(self, field):
        ip, info = self.selected()
        if not ip:
            return
        text = ip if field == "ip" else (info or {}).get("name", "")
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def ping_again(self, ip):
        name = self.hosts.get(ip, {}).get("name", "")
        threading.Thread(target=self.probe, args=(ip, name, self.deep.get(), True), daemon=True).start()

    def show_menu(self, event):
        ip = self.tree.identify_row(event.y)
        if not ip:
            return
        self.tree.selection_set(ip)
        info = self.hosts.get(ip, {})
        m = self.menu
        m.delete(0, "end")
        has_ssh = "normal" if info.get("ssh") else "disabled"
        m.add_command(label=f"SSH (Terminal)   {self.ssh_target(ip)}", state=has_ssh,
                      command=lambda: self.ssh(False, ip))
        m.add_command(label="SSH (WSL)", state=has_ssh, command=lambda: self.ssh(True, ip))
        m.add_separator()
        if info.get("web"):
            for port, scheme in info["web"]:
                url = self.web_url(ip, port, scheme)
                m.add_command(label=f"Open {url}", command=lambda p=port, s=scheme: self.open_web(ip, p, s))
        else:
            m.add_command(label="No web page found", state="disabled")
        m.add_separator()
        m.add_command(label="Continuous ping in terminal",
                      command=lambda: open_in_terminal(["ping.exe", "-t", ip], f"ping {ip}"))
        m.add_command(label="Ping again", command=lambda: self.ping_again(ip))
        m.add_command(label="Copy IP", command=lambda: self.copy("ip"))
        m.add_command(label="Copy name", command=lambda: self.copy("name"))
        m.tk_popup(event.x_root, event.y_root)

    # ------------------------------------------------------------------ config

    def remember(self, text):
        history = [h for h in self.cfg.get("history", []) if h != text]
        self.cfg["history"] = [text] + history[:9]
        self.target_box.config(values=self.cfg["history"] +
                               [n for n in local_subnets() if n not in self.cfg["history"]])
        self.save()

    def save(self):
        self.cfg["ssh_user"] = self.ssh_user.get().strip()
        self.cfg["deep"] = self.deep.get()
        self.cfg["geometry"] = self.root.geometry()
        save_config(self.cfg)

    def on_close(self):
        self.stop_flag.set()
        self.save()
        self.root.destroy()


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # crisp text on scaled displays
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
