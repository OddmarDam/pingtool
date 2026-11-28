# Ping Tool (Rust)

The same tool as `../pingtool.pyw`, as one native program for Linux and Windows:
no Python or Tkinter needed. It does everything the Python version does (host
scan, search, SSH, web pages, port scan with service detection) and shares its
settings file, so both remember the same targets.

## Build and run

```sh
cargo build --release
./target/release/pingtool                  # opens with the last target
./target/release/pingtool 192.168.1.0/24   # scans this right away
```

Windows: `cargo build --release` on Windows gives `target\release\pingtool.exe`
(no console window). Cross-compiling from Linux needs MinGW
(`sudo apt install gcc-mingw-w64-x86-64`, then
`rustup target add x86_64-pc-windows-gnu` and
`cargo build --release --target x86_64-pc-windows-gnu`). The Windows build
hasn't been tested yet.

## Differences from the Python version

- **Faster.** A /24 takes about 1.7 s, all 65535 ports of a LAN host about 0.3 s.
- **Port scan on Linux** keeps 500 connects in flight (not 2000): Linux hears a
  closed port at once, and bigger bursts made the NAS drop SYNs, so DSM's 5000/5001
  were missed. Ports that don't answer in time get a second, slower try.
- **TLS detection** uses rustls, which speaks TLS 1.2 and 1.3 only. A device that
  only offers TLS 1.0/1.1 (old printers, switches) shows up as unidentified or as
  plain HTTP where the Python version said `https`.
- The **Recent** button next to Hosts and Ports lists earlier targets (egui has no
  editable drop-down).
- Window sizes are kept by eframe (`~/.local/share/pingtool/`); the targets, SSH
  user and options are in the shared `~/.config/pingtool/config.json`
  (`%APPDATA%\pingtool\config.json` on Windows).

## Code

- `src/net.rs`: ping (ICMP socket / IcmpSendEcho), TCP checks, port scan, service
  detection, target and port parsing.
- `src/app.rs`: the main window and the port-scan windows (egui).
- `src/platform.rs`: terminals, browser, config file.

Tests: `cargo test`. Against the LAN:
`LAN_HOST=192.168.1.4 cargo test --release -- --ignored --nocapture`.
