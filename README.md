# Ping Tool

A minimal network scanner for Windows and Linux: ping a subnet, see which hosts
are up, then SSH to one or open its web page.

- **Windows:** double-click `pingtool.pyw`, or run `pythonw pingtool.pyw`.
  It needs only Python 3 with Tkinter (the standard Windows installer has it).
- **Linux:** run `./pingtool.pyw` or `python3 pingtool.pyw`. It needs Python 3
  with Tkinter (`sudo apt install python3-tk` on Debian/Ubuntu if it is missing).

There is also a native Rust version in [`rust/`](rust/README.md) that does the
same and shares the settings file.

## Using it

- **Hosts:** a subnet (`192.168.1.0/24`), a range (`192.168.1.10-50` or
  `192.168.1.10-192.168.1.60`), single IPs or hostnames, separated by spaces or
  commas. The list starts with the /24 around each of this PC's addresses and
  remembers what you scanned before.
- **Results:** IP, name (reverse DNS), ping time, whether SSH (port 22) is open,
  and the web ports found (443, 80, 8443, 8080, 5001, 5000, 8123).
- **Search:** type in the box above the list (or press Ctrl+F) to show only the
  rows that contain every word you type, in the IP, name, ping time, `ssh` or web
  ports (`nas`, `192.168.1.4`, `ssh`, `8123`, `ssh https`). It filters live while
  a scan runs and shows how many rows match. Enter or Down jumps into the list;
  Esc or ✕ clears it. A single match is selected, so Enter then opens it.
- **SSH (Terminal):** opens a Windows Terminal tab running `ssh [user@]ip`.
  On Linux the button is just **SSH** and opens `$TERMINAL` if set, otherwise
  the first of Konsole, GNOME Terminal, Ptyxis, Console, Xfce Terminal, kitty,
  Alacritty, WezTerm, foot, Tilix, `x-terminal-emulator` or xterm it finds.
- **SSH (WSL):** Windows only. The same, but runs `ssh` inside the default WSL
  distro. WSL has its own `~/.ssh`, so keys set up on Windows are not used there.
- **Open web page:** the first open web port in the order above. Right-click to
  choose another one, run a continuous ping in a terminal, ping again or copy
  the IP.
- Double-click a row to open its web page, or SSH if it has no web page.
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

Settings (SSH user, recent targets, window size) are saved in
`%APPDATA%\pingtool\config.json` on Windows and `~/.config/pingtool/config.json`
on Linux.

## How it works

Pings go through the Windows ICMP API (`IcmpSendEcho` in `iphlpapi.dll`), so no
admin rights are needed and no `ping.exe` processes are started. On Linux they
use an unprivileged ICMP socket (`SOCK_DGRAM`/`IPPROTO_ICMP`), which the kernel
allows for the groups in `net.ipv4.ping_group_range` (everyone, on most
distros); if that is refused, it falls back to running `ping -c 1`. 128 hosts are
checked at a time; a /24 takes about 2 seconds. Port checks are plain TCP
connects with a 0.6 second timeout.

The port scan is a full TCP connect (no raw packets, so no admin rights or
Npcap). Windows takes about 2 seconds to report a closed port because it
retries after the RST, so the scan keeps 2000 connects in flight with asyncio
and a 0.5 second timeout (longer for hosts with a slow ping). All 65535 ports
on a LAN host take about 18 seconds. Linux answers a closed port at once, so
the same scan takes about 4 seconds there.
