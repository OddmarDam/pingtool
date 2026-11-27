#!/usr/bin/env python3
"""Ping Tool: find live hosts on a subnet, then SSH to them or open their web page.

Windows and Linux. Pure standard library: pings through the Windows ICMP API
(IcmpSendEcho) or a Linux unprivileged ICMP socket, so no admin rights are
needed, and checks a few TCP ports.
"""

import asyncio
import ctypes
import ipaddress
import json
import os
import queue
import select
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor

import tkinter as tk
from tkinter import messagebox, ttk

APP_NAME = "Ping Tool"
IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    _CONFIG_DIR = os.environ.get("APPDATA", os.path.expanduser("~"))
else:
    _CONFIG_DIR = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
CONFIG_PATH = os.path.join(_CONFIG_DIR, "pingtool", "config.json")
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


_PAYLOAD = b"pingtool" * 4

if IS_WINDOWS:
    import ctypes.wintypes as w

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

else:
    _ICMP_SOCKET_OK = True  # False once the kernel refuses ICMP sockets; then use ping(8)
    _seq_lock = threading.Lock()
    _seq = 0

    def _icmp_checksum(data):
        if len(data) % 2:
            data += b"\0"
        total = sum(struct.unpack(f"!{len(data) // 2}H", data))
        total = (total >> 16) + (total & 0xFFFF)
        total += total >> 16
        return ~total & 0xFFFF

    def _ping_socket(ip, timeout_ms):
        """Unprivileged ICMP echo (SOCK_DGRAM), allowed by net.ipv4.ping_group_range.
        The kernel sets the identifier and only hands this socket its own replies."""
        global _seq
        with _seq_lock:
            _seq = (_seq + 1) & 0xFFFF
            seq = _seq
        header = struct.pack("!BBHHH", 8, 0, 0, 0, seq)
        packet = struct.pack("!BBHHH", 8, 0, _icmp_checksum(header + _PAYLOAD), 0, seq) + _PAYLOAD
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
            sent = time.perf_counter()
            deadline = sent + timeout_ms / 1000
            sock.sendto(packet, (ip, 0))
            while True:
                left = deadline - time.perf_counter()
                if left <= 0 or not select.select([sock], [], [], left)[0]:
                    return None
                data, addr = sock.recvfrom(1024)
                if addr[0] == ip and len(data) >= 8 and data[0] == 0 and \
                        struct.unpack("!H", data[6:8])[0] == seq:
                    return max(0, round((time.perf_counter() - sent) * 1000))

    def _ping_command(ip, timeout_ms):
        try:
            out = subprocess.run(["ping", "-n", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip],
                                 capture_output=True, text=True, timeout=timeout_ms / 1000 + 2).stdout
        except (OSError, subprocess.TimeoutExpired):
            return None
        for part in out.split():
            if part.startswith("time="):
                return round(float(part[5:]))
        return None

    def ping_once(ip, timeout_ms=PING_TIMEOUT_MS):
        """Send one ICMP echo. Return the round-trip time in ms, or None."""
        global _ICMP_SOCKET_OK
        if _ICMP_SOCKET_OK:
            try:
                return _ping_socket(ip, timeout_ms)
            except PermissionError:
                _ICMP_SOCKET_OK = False
            except OSError:
                return None  # e.g. network unreachable
        return _ping_command(ip, timeout_ms)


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


# --------------------------------------------------------------------- port scan

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http-alt",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 515: "lpd", 548: "afp", 554: "rtsp",
    587: "smtp-submission", 631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1080: "socks", 1194: "openvpn", 1400: "sonos", 1433: "mssql", 1521: "oracle", 1723: "pptp",
    1880: "node-red", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    3000: "http-dev/grafana", 3128: "squid", 3306: "mysql", 3389: "rdp", 3478: "stun",
    5000: "synology-dsm", 5001: "synology-dsm-tls", 5060: "sip", 5432: "postgresql",
    5555: "adb", 5900: "vnc", 5901: "vnc-1", 6053: "esphome", 6379: "redis", 6443: "kubernetes",
    7443: "https-alt", 8000: "http-alt", 8006: "proxmox", 8008: "http-alt", 8009: "ajp",
    8080: "http-proxy", 8081: "http-alt", 8086: "influxdb", 8088: "http-alt", 8096: "jellyfin",
    8123: "home-assistant", 8181: "http-alt", 8200: "vault", 8384: "syncthing", 8443: "https-alt",
    8883: "mqtt-tls", 8888: "http-alt", 9000: "http-alt/portainer", 9090: "cockpit/prometheus",
    9091: "transmission", 9100: "printer", 9200: "elasticsearch", 9443: "https-alt",
    10000: "webmin", 11434: "ollama", 27017: "mongodb", 32400: "plex",
}
COMMON_PORTS = sorted(SERVICE_NAMES)
PORT_PRESETS = {
    f"Common ({len(COMMON_PORTS)} ports)": COMMON_PORTS,
    "Well-known (1-1024)": range(1, 1025),
    "All (1-65535)": range(1, 65536),
}
# Windows waits ~2 s before reporting a closed port (it retries after the RST),
# so speed comes from many connects in flight at once rather than a short timeout.
PORT_SCAN_CONCURRENCY = 2000
PORT_SCAN_TIMEOUT_S = 0.5  # raised for slow hosts, see PortScanWindow.timeout()
if not IS_WINDOWS:
    # Each connect in flight is a file descriptor; stay under the soft limit.
    try:
        import resource
        _soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if _soft != resource.RLIM_INFINITY and _soft < PORT_SCAN_CONCURRENCY + 200:
            _want = PORT_SCAN_CONCURRENCY + 200
            if _hard == resource.RLIM_INFINITY or _hard >= _want:
                resource.setrlimit(resource.RLIMIT_NOFILE, (_want, _hard))
            else:
                PORT_SCAN_CONCURRENCY = max(100, _hard - 200)
    except (ImportError, ValueError, OSError):
        PORT_SCAN_CONCURRENCY = 500
DETECT_WORKERS = 32
DETECT_TIMEOUT_S = 1.5


def parse_ports(text):
    """A preset name, or ports and ranges like '22, 80, 8000-8100'."""
    text = text.strip()
    if text in PORT_PRESETS:
        return list(PORT_PRESETS[text])
    ports = set()
    for token in text.replace(",", " ").split():
        try:
            first, _, last = token.partition("-")
            a, b = int(first), int(last or first)
        except ValueError:
            raise ValueError(f"'{token}' is not a port or a range like 8000-8100") from None
        if not 1 <= a <= b <= 65535:
            raise ValueError(f"'{token}': ports go from 1 to 65535")
        ports.update(range(a, b + 1))
    if not ports:
        raise ValueError("Enter ports, e.g. 22, 80, 8000-8100, or pick a preset")
    return sorted(ports)


def service_name(port):
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def _recv(sock, size=4096):
    try:
        return sock.recv(size)
    except OSError:
        return b""


def _http_head(sock, ip):
    """Send a HEAD request; return 'status · server' or None if it isn't HTTP."""
    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: pingtool\r\n\r\n".encode())
    data = b""
    while len(data) < 8192 and b"\r\n\r\n" not in data:
        chunk = _recv(sock)
        if not chunk:
            break
        data += chunk
    if not data.startswith(b"HTTP/"):
        return None
    lines = data.decode("latin-1").split("\r\n")
    status = lines[0].split(" ", 1)[1] if " " in lines[0] else lines[0]
    server = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("server:")), "")
    return f"{status} · {server}" if server else status


def _describe_banner(data):
    """('ssh'|'banner', text) for a greeting; binary greetings become a hex preview."""
    line = data.split(b"\n")[0].strip()
    text = line.decode("utf-8", "replace")
    if line and all(ch.isprintable() for ch in text):
        return ("ssh" if text.startswith("SSH-") else "banner"), text[:160]
    if len(data) >= 9 and data[3] == 0x04 and data[5:9] == b"\0\0\0\0":  # SETTINGS frame on stream 0
        return "banner", "HTTP/2 without TLS (h2c), often gRPC"
    return "banner", f"binary greeting, {len(data)} bytes: {data[:16].hex(' ')}"


def _tls_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only want to know what answers, not trust it
    try:  # let old devices (printers, switches) with TLS 1.0 answer too
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    return ctx


def detect_service(ip, port, timeout=DETECT_TIMEOUT_S):
    """Work out what listens on an open port.

    Returns (kind, detail): kind is 'http', 'https', 'tls', 'ssh', 'banner' or ''.
    1. Services that speak first (SSH, FTP, SMTP, ...) send a greeting line.
    2. Otherwise try a TLS handshake, then HEAD inside it. This comes before plain
       HTTP because many HTTPS servers also answer plain HTTP (with a 400 error).
    3. Otherwise send an HTTP HEAD request in plain text.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(0.8)
            banner = _recv(s, 512)
            if banner:
                return _describe_banner(banner)
    except OSError:
        pass
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with _tls_context().wrap_socket(raw) as s:
                version = s.version()
                detail = _http_head(s, ip)
                return ("https", detail) if detail is not None else ("tls", f"TLS ({version})")
    except OSError:
        pass
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            detail = _http_head(s, ip)
            if detail is not None:
                return "http", detail
    except OSError:
        pass
    return "", ""


async def _scan_ports_async(ip, ports, timeout, stop_flag, on_open, on_checked):
    sem = asyncio.Semaphore(PORT_SCAN_CONCURRENCY)

    async def one(port):
        async with sem:
            if stop_flag.is_set():
                return
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
                writer.close()
                on_open(port)
            except (OSError, asyncio.TimeoutError):
                pass
            finally:
                on_checked()

    await asyncio.gather(*(one(p) for p in ports))


def scan_ports(ip, ports, timeout, stop_flag, on_open, on_checked):
    """TCP connect scan. Calls on_open(port) for each open port, from this thread."""
    asyncio.run(_scan_ports_async(ip, ports, timeout, stop_flag, on_open, on_checked))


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


def _local_ips():
    ips = []
    if not IS_WINDOWS:
        try:  # "2: wlan0    inet 192.168.1.23/24 brd ..."
            out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True,
                                 text=True, timeout=3).stdout
            ips = [line.split()[3].split("/")[0] for line in out.splitlines() if len(line.split()) > 3]
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        ips += [info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    if not ips or all(ip.startswith("127.") for ip in ips):
        try:  # the address the default route goes out of; sends nothing
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))
                ips.append(s.getsockname()[0])
        except OSError:
            pass
    return ips


def local_subnets():
    """The /24 around each local IPv4 address, e.g. 192.168.1.0/24."""
    nets = []
    for ip in _local_ips():
        if ip.startswith(("127.", "169.254.", "172.17.")):
            continue
        net = str(ipaddress.ip_network(ip + "/24", strict=False))
        if net not in nets:
            nets.append(net)
    return nets


# ------------------------------------------------------------------------ actions


# Linux terminals, tried in order after $TERMINAL: (program, args before the command).
LINUX_TERMINALS = [
    ("konsole", ["--new-tab", "-p", "tabtitle={title}", "-e"]),
    ("gnome-terminal", ["--tab", "--title={title}", "--"]),
    ("ptyxis", ["--tab", "--"]),
    ("kgx", ["--tab", "--"]),
    ("xfce4-terminal", ["--tab", "--title={title}", "-x"]),
    ("kitty", ["--title={title}"]),
    ("alacritty", ["--title", "{title}", "-e"]),
    ("wezterm", ["start", "--"]),
    ("foot", ["--title={title}"]),
    ("tilix", ["-t", "{title}", "-e"]),
    ("x-terminal-emulator", ["-T", "{title}", "-e"]),
    ("xterm", ["-T", "{title}", "-e"]),
]


def open_in_terminal(cmd, title):
    """Windows: a new Windows Terminal tab, or a console window if wt.exe is missing.
    Linux: $TERMINAL or the first terminal found in LINUX_TERMINALS."""
    if IS_WINDOWS:
        wt_exe = shutil.which("wt.exe")
        if wt_exe:
            subprocess.Popen([wt_exe, "-w", "0", "new-tab", "--title", title, *cmd])
        else:
            subprocess.Popen(cmd, creationflags=CREATE_NEW_CONSOLE)
        return
    # Keep the window open after the command ends so errors stay readable.
    shell_cmd = ["sh", "-c", '"$@"; echo; printf "[exited] Press Enter to close "; read _', "sh", *cmd]
    candidates = []
    env_term = os.environ.get("TERMINAL", "").strip()
    if env_term:
        candidates.append((env_term, ["-e"]))
    candidates += LINUX_TERMINALS
    for prog, args in candidates:
        exe = shutil.which(prog)
        if exe:
            subprocess.Popen([exe, *(a.format(title=title) for a in args), *shell_cmd],
                             start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    messagebox.showerror(APP_NAME, "No terminal program found. Install konsole, gnome-terminal or xterm, "
                                   "or set $TERMINAL.")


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

        search = ttk.Frame(root, padding=(8, 0, 8, 4))
        search.pack(fill="x")
        ttk.Label(search, text="Search:").pack(side="left")
        self.search_text = tk.StringVar()
        self.search_entry = ttk.Entry(search, textvariable=self.search_text)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(4, 6))
        ttk.Button(search, text="✕", width=3, command=self.clear_search).pack(side="left")
        self.search_count = tk.StringVar()
        ttk.Label(search, textvariable=self.search_count, foreground="#555", width=14,
                  anchor="e").pack(side="left")
        self.search_text.trace_add("write", lambda *a: self.apply_search())
        self.search_entry.bind("<Escape>", lambda e: self.clear_search())
        self.search_entry.bind("<Return>", lambda e: self.focus_first_result())
        self.search_entry.bind("<Down>", lambda e: self.focus_first_result())
        root.bind("<Control-f>", lambda e: self.focus_search())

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
        self.btn_ports = ttk.Button(bottom, text="Scan ports…", command=self.scan_ports)
        if not IS_WINDOWS:
            self.btn_ssh.config(text="SSH")
        for b in (self.btn_ssh, self.btn_wsl, self.btn_web, self.btn_ports):
            if b is self.btn_wsl and not IS_WINDOWS:
                continue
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
        self.tree.delete(*self.hosts)  # includes rows hidden by the search
        self.hosts.clear()
        self.update_search_count()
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
            self.tree.insert("", "end", iid=ip, values=values)
        if self.matches(ip):
            key = int(ipaddress.IPv4Address(ip))
            index = sum(1 for other in self.tree.get_children()
                        if other != ip and int(ipaddress.IPv4Address(other)) < key)
            self.tree.move(ip, "", index)
        else:
            self.tree.detach(ip)
        self.update_search_count()
        self.update_buttons()

    # ------------------------------------------------------------------ search

    def matches(self, ip):
        """Every word of the search must appear somewhere in the row (any case)."""
        words = self.search_text.get().lower().split()
        if not words:
            return True
        info = self.hosts.get(ip, {})
        text = " ".join(str(v) for v in self.tree.item(ip, "values"))
        if info.get("ssh"):
            text += " ssh:22"
        text += " " + " ".join(f"{s}:{p} :{p}" for p, s in info.get("web", []))
        text = text.lower()
        return all(w in text for w in words)

    def apply_search(self):
        """Show only the matching rows, in IP order; hidden rows are detached, not deleted."""
        shown = sorted((ip for ip in self.hosts if self.tree.exists(ip) and self.matches(ip)),
                       key=lambda ip: int(ipaddress.IPv4Address(ip)))
        visible = set(shown)
        for ip in self.hosts:
            if ip not in visible and self.tree.exists(ip):
                self.tree.detach(ip)
        for index, ip in enumerate(shown):
            self.tree.move(ip, "", index)
        sel = [s for s in self.tree.selection() if s in visible]
        if tuple(sel) != self.tree.selection():
            self.tree.selection_set(sel)
        if len(shown) == 1:
            self.tree.selection_set(shown[0])
            self.tree.focus(shown[0])
        self.update_search_count()
        self.update_buttons()

    def update_search_count(self):
        if self.search_text.get().strip():
            self.search_count.set(f"{len(self.tree.get_children())} of {len(self.hosts)}")
        else:
            self.search_count.set("")

    def clear_search(self):
        self.search_text.set("")
        self.search_entry.focus_set()

    def focus_search(self):
        self.search_entry.focus_set()
        self.search_entry.select_range(0, "end")

    def focus_first_result(self):
        rows = self.tree.get_children()
        if not rows:
            return
        current = self.tree.selection()
        row = current[0] if current else rows[0]
        self.tree.selection_set(row)
        self.tree.focus(row)
        self.tree.see(row)
        self.tree.focus_set()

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
        self.btn_ports.config(state="normal" if ip else "disabled")

    def ssh_target(self, ip):
        user = self.ssh_user.get().strip()
        return f"{user}@{ip}" if user else ip

    def ssh(self, wsl, ip=None, port=SSH_PORT):
        ip = ip or self.selected()[0]
        if not ip:
            return
        target = self.ssh_target(ip)
        args = [target] if port == SSH_PORT else ["-p", str(port), target]
        title = f"ssh {target}" + ("" if port == SSH_PORT else f" -p {port}")
        if wsl:
            open_in_terminal(["wsl.exe", "-e", "ssh", *args], f"{title} (WSL)")
        else:
            open_in_terminal(["ssh.exe" if IS_WINDOWS else "ssh", *args], title)

    def scan_ports(self, ip=None):
        ip = ip or self.selected()[0]
        if ip:
            PortScanWindow(self, ip)

    def learn_port(self, ip, port, kind):
        """A port scan found SSH or a web server: offer it from the main window too."""
        info = self.hosts.get(ip)
        if not info:
            return
        if kind == "ssh" and port == SSH_PORT:
            info["ssh"] = True
        elif kind in ("http", "https"):
            if (port, kind) in info["web"]:
                return
            # Replace a guessed scheme (443 = https) with what actually answered.
            web = [(p, s) for p, s in info["web"] if p != port] + [(port, kind)]
            order = [p for p, _ in WEB_PORTS]
            web.sort(key=lambda ps: (order.index(ps[0]) if ps[0] in order else len(order), ps[0]))
            info["web"] = web
        else:
            return
        self.add_host(ip, info)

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
        m.add_command(label=f"SSH {'(Terminal)' if IS_WINDOWS else ''}   {self.ssh_target(ip)}",
                      state=has_ssh, command=lambda: self.ssh(False, ip))
        if IS_WINDOWS:
            m.add_command(label="SSH (WSL)", state=has_ssh, command=lambda: self.ssh(True, ip))
        m.add_separator()
        if info.get("web"):
            for port, scheme in info["web"]:
                url = self.web_url(ip, port, scheme)
                m.add_command(label=f"Open {url}", command=lambda p=port, s=scheme: self.open_web(ip, p, s))
        else:
            m.add_command(label="No web page found", state="disabled")
        m.add_separator()
        m.add_command(label="Scan ports…", command=lambda: self.scan_ports(ip))
        m.add_command(label="Continuous ping in terminal",
                      command=lambda: open_in_terminal(["ping.exe", "-t", ip] if IS_WINDOWS else ["ping", ip],
                                                       f"ping {ip}"))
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


class PortScanWindow:
    """TCP connect scan of one host, with optional service detection."""

    def __init__(self, app, ip):
        self.app, self.ip = app, ip
        self.events = queue.Queue()
        self.stop_flag = threading.Event()
        self.running = False
        self.found = {}  # port -> (kind, detail)
        name = app.hosts.get(ip, {}).get("name", "")

        self.win = tk.Toplevel(app.root)
        self.win.title(f"Ports – {ip}" + (f" ({name})" if name else ""))
        self.win.geometry(app.cfg.get("ports_geometry", "640x420"))
        self.win.minsize(480, 260)

        top = ttk.Frame(self.win, padding=(8, 8, 8, 4))
        top.pack(fill="x")
        ttk.Label(top, text="Ports:").pack(side="left")
        history = app.cfg.get("port_history", [])
        values = list(PORT_PRESETS) + [h for h in history if h not in PORT_PRESETS]
        self.spec = tk.StringVar(value=app.cfg.get("port_spec", values[0]))
        box = ttk.Combobox(top, textvariable=self.spec, values=values)
        box.pack(side="left", fill="x", expand=True, padx=(4, 6))
        box.bind("<Return>", lambda e: self.toggle())
        self.detect = tk.BooleanVar(value=app.cfg.get("detect", True))
        ttk.Checkbutton(top, text="Detect services", variable=self.detect).pack(side="left", padx=(0, 6))
        self.btn = ttk.Button(top, text="Scan", width=8, command=self.toggle)
        self.btn.pack(side="left")

        mid = ttk.Frame(self.win, padding=(8, 0, 8, 0))
        mid.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(mid, columns=("port", "service", "detail"), show="headings",
                                 selectmode="browse")
        for key, title, width in (("port", "Port", 70), ("service", "Service", 140),
                                  ("detail", "What answered", 380)):
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, stretch=key == "detail",
                             anchor="center" if key == "port" else "w")
        scroll = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda e: self.default_action())
        self.tree.bind("<Return>", lambda e: self.default_action())
        self.tree.bind("<Button-3>", self.show_menu)

        self.status = tk.StringVar(value="")
        ttk.Label(self.win, textvariable=self.status, padding=8, foreground="#555").pack(fill="x")
        self.menu = tk.Menu(self.win, tearoff=False)
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        self.win.after(50, self.drain)
        self.toggle()

    def toggle(self):
        if self.running:
            self.stop_flag.set()
            self.status.set("Stopping…")
            return
        try:
            ports = parse_ports(self.spec.get())
        except ValueError as e:
            self.status.set(str(e))
            return
        self.remember(self.spec.get().strip())
        self.stop_flag.clear()
        self.running = True
        self.btn.config(text="Stop")
        self.tree.delete(*self.tree.get_children())
        self.found.clear()
        self.total, self.checked = len(ports), 0
        self.started = time.monotonic()
        threading.Thread(target=self.worker, args=(ports, self.detect.get()), daemon=True).start()

    def timeout(self):
        """0.5 s on the LAN; more for hosts that are slow to answer ping (VPN, ZeroTier)."""
        ms = self.app.hosts.get(self.ip, {}).get("ms")
        return max(PORT_SCAN_TIMEOUT_S, 4 * ms / 1000) if ms else PORT_SCAN_TIMEOUT_S

    def worker(self, ports, detect):
        def identify(port):
            kind, detail = detect_service(self.ip, port)
            self.events.put(("open", (port, kind, detail or "no answer to HTTP, TLS or banner probes")))

        with ThreadPoolExecutor(max_workers=DETECT_WORKERS) as pool:
            def on_open(port):
                self.events.put(("open", (port, "", "…" if detect else "")))
                if detect:
                    pool.submit(identify, port)

            try:
                scan_ports(self.ip, ports, self.timeout(), self.stop_flag, on_open,
                           lambda: self.events.put(("progress", None)))
            except Exception as e:  # e.g. out of sockets; report instead of hanging
                self.events.put(("open", (0, "", f"Scan failed: {e}")))
        self.events.put(("done", None))

    def drain(self):
        if not self.win.winfo_exists():
            return
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "progress":
                    self.checked += 1
                elif kind == "open":
                    self.show_port(*data)
                elif kind == "done":
                    self.running = False
                    self.btn.config(text="Scan")
                    took = time.monotonic() - self.started
                    stopped = f" (stopped after {self.checked})" if self.stop_flag.is_set() else ""
                    self.status.set(f"{len(self.found)} open of {self.total} ports checked "
                                    f"in {took:.1f} s{stopped}. Double-click to open; right-click for more.")
        except queue.Empty:
            pass
        if self.running:
            self.status.set(f"Scanning… {self.checked}/{self.total} checked, {len(self.found)} open")
        self.win.after(50, self.drain)

    def show_port(self, port, kind, detail):
        self.found[port] = (kind, detail)
        known = service_name(port)
        if kind in ("http", "https", "ssh"):
            service = kind if known in ("", kind) else f"{kind} ({known})"
        elif kind == "tls":
            service = f"tls ({known})" if known else "tls"
        else:
            service = known
        values = (port, service, detail)
        iid = str(port)
        if self.tree.exists(iid):
            self.tree.item(iid, values=values)
        else:
            index = sum(1 for other in self.tree.get_children() if int(other) < port)
            self.tree.insert("", index, iid=iid, values=values)
        if kind:
            self.app.learn_port(self.ip, port, kind)

    def selected(self):
        sel = self.tree.selection()
        if not sel:
            return None, ""
        port = int(sel[0])
        return port, self.found.get(port, ("", ""))[0]

    def open_url(self, port, scheme):
        webbrowser.open(self.app.web_url(self.ip, port, scheme))

    def default_action(self):
        port, kind = self.selected()
        if port is None:
            return
        if kind in ("http", "https"):
            self.open_url(port, kind)
        elif kind == "ssh":
            self.app.ssh(False, self.ip, port)

    def show_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        port, kind = self.selected()
        m = self.menu
        m.delete(0, "end")
        for scheme in ("http", "https"):
            url = self.app.web_url(self.ip, port, scheme)
            m.add_command(label=f"Open {url}", command=lambda s=scheme: self.open_url(port, s))
        m.add_separator()
        m.add_command(label=f"SSH{' (Terminal)' if IS_WINDOWS else ''} on port {port}", command=lambda: self.app.ssh(False, self.ip, port))
        if IS_WINDOWS:
            m.add_command(label=f"SSH (WSL) on port {port}", command=lambda: self.app.ssh(True, self.ip, port))
        m.add_separator()
        m.add_command(label="Copy ip:port", command=lambda: self.copy(f"{self.ip}:{port}"))
        m.add_command(label="Copy line", command=lambda: self.copy(
            "  ".join(str(v) for v in self.tree.item(iid, "values"))))
        m.tk_popup(event.x_root, event.y_root)

    def copy(self, text):
        self.win.clipboard_clear()
        self.win.clipboard_append(text)

    def remember(self, spec):
        cfg = self.app.cfg
        cfg["port_spec"] = spec
        cfg["detect"] = self.detect.get()
        if spec not in PORT_PRESETS:
            cfg["port_history"] = [spec] + [h for h in cfg.get("port_history", []) if h != spec][:9]
        self.app.save()

    def close(self):
        self.stop_flag.set()
        self.app.cfg["ports_geometry"] = self.win.geometry()
        self.app.cfg["detect"] = self.detect.get()
        self.app.save()
        self.win.destroy()


def main():
    if IS_WINDOWS:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # crisp text on scaled displays
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
