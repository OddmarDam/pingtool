# Ping Tool

A minimal network scanner for Linux and Windows: ping a subnet, see which hosts
are up, then SSH to one or open its web page. One native program, written in
Rust (egui), with no runtime to install.

## Download

Ready-made programs for Linux and Windows (x86-64) are on the
[Releases](https://github.com/OddmarDam/pingtool/releases) page: unpack and run
`pingtool` or `pingtool.exe`. On Linux, `chmod +x pingtool` if needed.

## Build and run

```sh
cargo build --release
./target/release/pingtool                  # opens with the last target
./target/release/pingtool 192.168.1.0/24   # scans this right away
cargo install --path .                     # installs it as ~/.cargo/bin/pingtool
```

Windows: `cargo build --release` on Windows gives `target\release\pingtool.exe`
(no console window). Cross-compiling from Linux needs MinGW
(`sudo apt install gcc-mingw-w64-x86-64`, then
`rustup target add x86_64-pc-windows-gnu` and
`cargo build --release --target x86_64-pc-windows-gnu`). The Windows build
hasn't been tested yet.

## Using it

- **Hosts:** a subnet (`192.168.1.0/24`), a range (`192.168.1.10-50` or
  `192.168.1.10-192.168.1.60`), single IPs or hostnames, separated by spaces or
  commas. It starts with the last target you scanned; **Recent** lists earlier
  ones and the /24 around each of this PC's addresses.
- **Results:** IP, name (reverse DNS), ping time, whether SSH (port 22) is open,
  and the web ports found (443, 80, 8443, 8080, 5001, 5000, 8123).
- **Search:** type in the box above the list (or press Ctrl+F) to show only the
  rows that contain every word you type, in the IP, name, ping time, `ssh` or web
  ports (`nas`, `192.168.1.4`, `ssh`, `8123`, `ssh https`). It filters live while
  a scan runs and shows how many rows match. Enter or Down moves into the list;
  Esc or **Clear** empties it. A single match is selected, so Enter then opens it.
- **SSH:** opens your default terminal running `ssh [user@]ip`: `$TERMINAL` if
  set, else the desktop's choice (KDE: System Settings → Default Applications →
  Terminal emulator; GNOME's setting on GNOME), else `xdg-terminal-exec` or
  `x-terminal-emulator`, else the first of Konsole, GNOME Terminal, Ptyxis,
  Console, Xfce Terminal, kitty, Alacritty, WezTerm, foot, Tilix or xterm found.
  On Windows it is **SSH (Terminal)**, a Windows Terminal tab, and **SSH (WSL)**
  runs `ssh` inside the default WSL distro (WSL has its own `~/.ssh`).
- **Open web page:** the first open web port in the order above. Right-click a
  row to choose another one, run a continuous ping in a terminal, ping again or
  copy the IP or name. Double-click a row (or Enter) to open its web page, or SSH
  if it has no web page. Up/Down move through the list, Ctrl+C copies the IP.
- **Scan ports…** (button or right-click) opens a port scan of the selected
  host, like a basic `nmap -sT -sV`. Pick a preset (common ports, 1-1024, all
  65535) or type ports and ranges (`22, 80, 8000-8100`). With **Detect
  services** on, each open port is identified: the greeting line of services
  that talk first (SSH, FTP, SMTP), otherwise TLS and/or an HTTP `HEAD` request,
  showing the status and `Server` header. Double-click a port to open it in the
  browser or SSH to it; right-click for http/https/SSH on any port. Web servers
  found this way are added to the host's "Open web page" choices.
- **Also find hosts that block ping:** Windows PCs drop ping by default. With
  this on, hosts that don't answer are also checked on the SSH and web ports.
  This is slower.

Targets, SSH user and options are saved in `~/.config/pingtool/config.json`
(`%APPDATA%\pingtool\config.json` on Windows); window sizes are kept by eframe
in `~/.local/share/pingtool/`.

## How it works

Pings need no root or admin rights. On Linux they use an unprivileged ICMP
socket (`SOCK_DGRAM`/`IPPROTO_ICMP`), which the kernel allows for the groups in
`net.ipv4.ping_group_range` (everyone, on most distros); if that is refused, it
falls back to running `ping -c 1`. On Windows they go through the ICMP API
(`IcmpSendEcho` in `iphlpapi.dll`). Up to 256 hosts are checked at a time; a
/24 takes about 2 seconds. Port checks are plain TCP connects with a 0.6 second
timeout. On Linux the open-file limit is raised to fit, or fewer hosts are checked at
a time when that is not allowed.

The port scan is a full TCP connect (no raw packets). On Linux it keeps 500
connects in flight: a closed port is refused at once, and bigger bursts made a
Synology NAS drop SYNs (missing DSM's 5000/5001). Ports that don't answer in
time get a second, slower try. All 65535 ports of a LAN host take under a
second. Windows takes about 2 seconds to report a closed port because it retries
after the RST, so there it keeps 2000 connects in flight.

Service detection uses rustls, which speaks TLS 1.2 and 1.3 only: a device that
only offers TLS 1.0/1.1 (old printers, switches) shows up as unidentified.

## Code

- `src/net.rs`: ping, TCP checks, port scan, service detection, target and port
  parsing.
- `src/app.rs`: the main window and the port-scan windows.
- `src/platform.rs`: terminals, browser, config file.

Tests: `cargo test`. Against the LAN:
`LAN_HOST=<ip of a host on your LAN> cargo test --release -- --ignored --nocapture`.

The earlier Python/Tkinter version (`pingtool.pyw`) is in the git history.
