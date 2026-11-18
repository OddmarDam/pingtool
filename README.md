# Ping Tool

A minimal network scanner for Windows: ping a subnet, see which hosts are up,
then SSH to one or open its web page.

Run it by double-clicking `pingtool.pyw`, or with `pythonw pingtool.pyw`.
It needs only Python 3 with Tkinter (the standard Windows installer has it).

## Using it

- **Hosts:** a subnet (`192.168.1.0/24`), a range (`192.168.1.10-50` or
  `192.168.1.10-192.168.1.60`), single IPs or hostnames, separated by spaces or
  commas. The list starts with the /24 around each of this PC's addresses and
  remembers what you scanned before.
- **Results:** IP, name (reverse DNS), ping time, whether SSH (port 22) is open,
  and the web ports found (443, 80, 8443, 8080, 5001, 5000, 8123).
- **SSH (Terminal):** opens a Windows Terminal tab running `ssh [user@]ip`.
- **SSH (WSL):** the same, but runs `ssh` inside the default WSL distro.
  WSL has its own `~/.ssh`, so keys set up on Windows are not used there.
- **Open web page:** the first open web port in the order above. Right-click to
  choose another one, run a continuous ping in a terminal, ping again or copy
  the IP.
- Double-click a row to open its web page, or SSH if it has no web page.
- **Also find hosts that block ping:** Windows PCs drop ping by default. With
  this on, hosts that don't answer are also checked on the SSH and web ports.
  This is slower.

Settings (SSH user, recent targets, window size) are saved in
`%APPDATA%\pingtool\config.json`.

## How it works

Pings go through the Windows ICMP API (`IcmpSendEcho` in `iphlpapi.dll`), so no
admin rights are needed and no `ping.exe` processes are started. 128 hosts are
checked at a time; a /24 takes about 2 seconds. Port checks are plain TCP
connects with a 0.6 second timeout.
