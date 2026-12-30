//! Everything that touches the network: ping, TCP checks, the port scan, service
//! detection, reverse DNS, and parsing what the user types.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const MAX_HOSTS: usize = 4096;
pub const PING_TIMEOUT: Duration = Duration::from_millis(800);
pub const PORT_TIMEOUT: Duration = Duration::from_millis(600);
pub const SSH_PORT: u16 = 22;
/// Checked in this order; the first open one is what "Open web page" uses.
/// 5000/5001 Synology DSM, 8123 Home Assistant.
pub const WEB_PORTS: [(u16, &str); 7] = [
    (443, "https"),
    (80, "http"),
    (8443, "https"),
    (8080, "http"),
    (5001, "https"),
    (5000, "http"),
    (8123, "http"),
];
pub const PORT_SCAN_TIMEOUT: Duration = Duration::from_millis(500);
pub const DETECT_TIMEOUT: Duration = Duration::from_millis(1500);
pub const DETECT_WORKERS: usize = 32;

// ------------------------------------------------------------------------- ping

const PAYLOAD: &[u8] = b"pingtoolpingtoolpingtoolpingtool";

#[cfg(unix)]
mod icmp {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::sync::atomic::AtomicU16;

    /// False once the kernel refuses ICMP sockets; from then on ping(8) is used.
    static SOCKET_OK: AtomicBool = AtomicBool::new(true);
    static SEQ: AtomicU16 = AtomicU16::new(0);

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 { u16::from_be_bytes([chunk[0], chunk[1]]) } else { u16::from(chunk[0]) << 8 };
            sum += u32::from(word);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Unprivileged ICMP echo (SOCK_DGRAM), allowed by net.ipv4.ping_group_range.
    /// The kernel sets the identifier and only hands this socket its own replies.
    fn ping_socket(ip: Ipv4Addr, wait: Duration) -> std::io::Result<Option<u32>> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut packet = vec![8, 0, 0, 0, 0, 0];
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(PAYLOAD);
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());

        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
        let sock: std::net::UdpSocket = sock.into();
        let sent = Instant::now();
        let deadline = sent + wait;
        sock.send_to(&packet, SocketAddr::from((ip, 0)))?;
        let mut buf = [0u8; 1500];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            sock.set_read_timeout(Some(left))?;
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(r) => r,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            let mut data = &buf[..n];
            // macOS and the BSDs include the IP header; Linux does not.
            if !data.is_empty() && data[0] >> 4 == 4 {
                let ihl = usize::from(data[0] & 0x0F) * 4;
                data = data.get(ihl..).unwrap_or(&[]);
            }
            if from.ip() == IpAddr::V4(ip)
                && data.len() >= 8
                && data[0] == 0
                && u16::from_be_bytes([data[6], data[7]]) == seq
            {
                return Ok(Some(sent.elapsed().as_millis() as u32));
            }
        }
    }

    fn ping_command(ip: Ipv4Addr, wait: Duration) -> Option<u32> {
        let secs = wait.as_secs_f64().round().max(1.0) as u32;
        let out = std::process::Command::new("ping")
            .args(["-n", "-c", "1", "-W", &secs.to_string(), &ip.to_string()])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        text.split_whitespace()
            .find_map(|w| w.strip_prefix("time="))
            .and_then(|t| t.parse::<f64>().ok())
            .map(|ms| ms.round() as u32)
    }

    pub fn ping_once(ip: Ipv4Addr, wait: Duration) -> Option<u32> {
        if SOCKET_OK.load(Ordering::Relaxed) {
            match ping_socket(ip, wait) {
                Ok(r) => return r,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    SOCKET_OK.store(false, Ordering::Relaxed);
                }
                Err(_) => return None, // e.g. network unreachable
            }
        }
        ping_command(ip, wait)
    }
}

#[cfg(windows)]
mod icmp {
    use super::*;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };

    /// One ICMP echo through IcmpSendEcho: no admin rights, no ping.exe.
    pub fn ping_once(ip: Ipv4Addr, wait: Duration) -> Option<u32> {
        unsafe {
            let handle = IcmpCreateFile();
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + PAYLOAD.len() + 8];
            let dest = u32::from_ne_bytes(ip.octets());
            let count = IcmpSendEcho(
                handle,
                dest,
                PAYLOAD.as_ptr().cast(),
                PAYLOAD.len() as u16,
                std::ptr::null(),
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                wait.as_millis() as u32,
            );
            IcmpCloseHandle(handle);
            if count == 0 {
                return None;
            }
            let r = std::ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>());
            (r.Status == 0 && r.Address == dest).then_some(r.RoundTripTime)
        }
    }
}

/// Ping with one retry, since some devices drop the first packet while ARP resolves.
/// Blocking; call it from a blocking thread.
pub fn ping(ip: Ipv4Addr) -> Option<u32> {
    icmp::ping_once(ip, PING_TIMEOUT).or_else(|| icmp::ping_once(ip, PING_TIMEOUT))
}

pub async fn port_open(ip: Ipv4Addr, port: u16, wait: Duration) -> bool {
    probe_port(ip, port, wait).await == Some(true)
}

/// Some(true) open, Some(false) refused or unreachable, None no answer in time.
async fn probe_port(ip: Ipv4Addr, port: u16, wait: Duration) -> Option<bool> {
    match timeout(wait, TcpStream::connect((ip, port))).await {
        Ok(Ok(_)) => Some(true),
        Ok(Err(_)) => Some(false),
        Err(_) => None,
    }
}

/// Blocking reverse DNS; "" when there is no name.
pub fn reverse_name(ip: Ipv4Addr) -> String {
    dns_lookup::lookup_addr(&IpAddr::V4(ip)).unwrap_or_default()
}

// -------------------------------------------------------------------- port scan

pub const SERVICE_NAMES: &[(u16, &str)] = &[
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"), (80, "http"),
    (81, "http-alt"), (88, "kerberos"), (110, "pop3"), (111, "rpcbind"), (135, "msrpc"),
    (139, "netbios"), (143, "imap"), (389, "ldap"), (443, "https"), (445, "smb"),
    (465, "smtps"), (515, "lpd"), (548, "afp"), (554, "rtsp"), (587, "smtp-submission"),
    (631, "ipp"), (636, "ldaps"), (873, "rsync"), (993, "imaps"), (995, "pop3s"),
    (1080, "socks"), (1194, "openvpn"), (1400, "sonos"), (1433, "mssql"), (1521, "oracle"),
    (1723, "pptp"), (1880, "node-red"), (1883, "mqtt"), (2049, "nfs"), (2375, "docker"),
    (2376, "docker-tls"), (3000, "http-dev/grafana"), (3128, "squid"), (3306, "mysql"),
    (3389, "rdp"), (3478, "stun"), (5000, "synology-dsm"), (5001, "synology-dsm-tls"),
    (5060, "sip"), (5432, "postgresql"), (5555, "adb"), (5900, "vnc"), (5901, "vnc-1"),
    (6053, "esphome"), (6379, "redis"), (6443, "kubernetes"), (7443, "https-alt"),
    (8000, "http-alt"), (8006, "proxmox"), (8008, "http-alt"), (8009, "ajp"),
    (8080, "http-proxy"), (8081, "http-alt"), (8086, "influxdb"), (8088, "http-alt"),
    (8096, "jellyfin"), (8123, "home-assistant"), (8181, "http-alt"), (8200, "vault"),
    (8384, "syncthing"), (8443, "https-alt"), (8883, "mqtt-tls"), (8888, "http-alt"),
    (9000, "http-alt/portainer"), (9090, "cockpit/prometheus"), (9091, "transmission"),
    (9100, "printer"), (9200, "elasticsearch"), (9443, "https-alt"), (10000, "webmin"),
    (11434, "ollama"), (27017, "mongodb"), (32400, "plex"),
];

pub fn common_ports() -> Vec<u16> {
    let mut p: Vec<u16> = SERVICE_NAMES.iter().map(|(p, _)| *p).collect();
    p.sort_unstable();
    p
}

pub fn port_presets() -> Vec<(String, Vec<u16>)> {
    let common = common_ports();
    vec![
        (format!("Common ({} ports)", common.len()), common),
        ("Well-known (1-1024)".into(), (1..=1024).collect()),
        ("All (1-65535)".into(), (1..=65535).collect()),
    ]
}

/// A preset name, or ports and ranges like "22, 80, 8000-8100".
pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let text = text.trim();
    if let Some((_, ports)) = port_presets().into_iter().find(|(name, _)| name == text) {
        return Ok(ports);
    }
    let mut ports = BTreeSet::new();
    for token in text.replace(',', " ").split_whitespace() {
        let (first, last) = token.split_once('-').unwrap_or((token, token));
        let (a, b) = match (first.parse::<u32>(), last.parse::<u32>()) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return Err(format!("'{token}' is not a port or a range like 8000-8100")),
        };
        if !(1 <= a && a <= b && b <= 65535) {
            return Err(format!("'{token}': ports go from 1 to 65535"));
        }
        ports.extend((a..=b).map(|p| p as u16));
    }
    if ports.is_empty() {
        return Err("Enter ports, e.g. 22, 80, 8000-8100, or pick a preset".into());
    }
    Ok(ports.into_iter().collect())
}

fn system_services() -> &'static HashMap<u16, String> {
    static MAP: std::sync::OnceLock<HashMap<u16, String>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = HashMap::new();
        #[cfg(unix)]
        let path = "/etc/services";
        #[cfg(windows)]
        let path = r"C:\Windows\System32\drivers\etc\services";
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                let mut parts = line.split('#').next().unwrap_or("").split_whitespace();
                if let (Some(name), Some(spec)) = (parts.next(), parts.next())
                    && let Some(port) = spec.strip_suffix("/tcp").and_then(|p| p.parse().ok())
                {
                    map.entry(port).or_insert_with(|| name.to_string());
                }
            }
        }
        map
    })
}

pub fn service_name(port: u16) -> String {
    SERVICE_NAMES
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, n)| n.to_string())
        .or_else(|| system_services().get(&port).cloned())
        .unwrap_or_default()
}

/// Raises this process's soft limit on open files to `need` if it is lower and the hard limit
/// allows it. Returns the limit now in force.
#[cfg(unix)]
fn file_limit(need: usize) -> usize {
    unsafe {
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return 1024;
        }
        let want = (need as libc::rlim_t).min(lim.rlim_max);
        if lim.rlim_cur < want {
            let new = libc::rlimit { rlim_cur: want, rlim_max: lim.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                lim.rlim_cur = want;
            }
        }
        usize::try_from(lim.rlim_cur).unwrap_or(usize::MAX)
    }
}

/// Files left for everything but the scan itself (window, runtime, other scans).
#[cfg(unix)]
const SPARE_FILES: usize = 200;

/// The most hosts checked at a time.
pub const MAX_WORKERS: usize = 256;

/// How many hosts to check at a time. Each may need a socket for SSH and every web port at
/// once, and a connect that finds no free file would look like a closed port, so on Unix the
/// soft limit is raised (or the number lowered) to fit.
pub fn scan_workers() -> usize {
    #[cfg(unix)]
    {
        workers_for(file_limit(MAX_WORKERS * FILES_PER_HOST + SPARE_FILES))
    }
    #[cfg(not(unix))]
    MAX_WORKERS
}

#[cfg(unix)]
const FILES_PER_HOST: usize = WEB_PORTS.len() + 1;

#[cfg(unix)]
fn workers_for(files: usize) -> usize {
    (files.saturating_sub(SPARE_FILES) / FILES_PER_HOST).clamp(8, MAX_WORKERS)
}

/// How many connects the port scan keeps in flight. Windows waits ~2 s before
/// reporting a closed port (it retries after the RST), so speed comes from many
/// connects at once rather than a short timeout. Linux hears the RST at once, and
/// bigger bursts only make hosts drop SYNs (a Synology NAS lost DSM's 5000/5001 at 2000),
/// so it uses fewer. Each one is a file descriptor, so on Unix the soft limit is
/// raised (or the number lowered) to fit.
pub fn port_scan_concurrency() -> usize {
    #[cfg(unix)]
    {
        const WANT: usize = 500;
        file_limit(WANT + SPARE_FILES).saturating_sub(SPARE_FILES).clamp(100, WANT)
    }
    #[cfg(not(unix))]
    2000
}

/// TCP connect scan. Calls on_open(port) for each open port and on_checked() once per port.
///
/// On Unix a closed port is refused at once, so a port that doesn't answer in time
/// has most likely had its SYN dropped (busy host, rate limit): those get a second,
/// slower pass. On Windows a timeout usually just means closed (see above), so the
/// one pass is the answer.
pub async fn scan_ports(
    ip: Ipv4Addr,
    ports: Vec<u16>,
    wait: Duration,
    stop: Arc<AtomicBool>,
    on_open: impl Fn(u16) + Send + Sync + 'static,
    on_checked: impl Fn() + Send + Sync + 'static,
) {
    let on_open: Arc<dyn Fn(u16) + Send + Sync> = Arc::new(on_open);
    let on_checked: Arc<dyn Fn() + Send + Sync> = Arc::new(on_checked);
    let retry = cfg!(unix);
    let silent = scan_pass(ip, ports, wait, port_scan_concurrency(), retry, &stop, &on_open, &on_checked).await;
    if retry && !silent.is_empty() && !stop.load(Ordering::Relaxed) {
        let slow = (wait * 3).max(Duration::from_millis(1500));
        let n = port_scan_concurrency().min(100);
        scan_pass(ip, silent, slow, n, false, &stop, &on_open, &on_checked).await;
    }
}

/// One pass over `ports`. With `defer_silent`, ports that time out are returned
/// (not yet counted as checked) instead of being counted as closed.
#[allow(clippy::too_many_arguments)]
async fn scan_pass(
    ip: Ipv4Addr,
    ports: Vec<u16>,
    wait: Duration,
    concurrency: usize,
    defer_silent: bool,
    stop: &Arc<AtomicBool>,
    on_open: &Arc<dyn Fn(u16) + Send + Sync>,
    on_checked: &Arc<dyn Fn() + Send + Sync>,
) -> Vec<u16> {
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let silent = Arc::new(Mutex::new(Vec::new()));
    let mut tasks = tokio::task::JoinSet::new();
    for port in ports {
        let permit = sem.clone().acquire_owned().await.expect("semaphore closed");
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let (on_open, on_checked, silent) = (on_open.clone(), on_checked.clone(), silent.clone());
        tasks.spawn(async move {
            match probe_port(ip, port, wait).await {
                Some(true) => on_open(port),
                None if defer_silent => {
                    silent.lock().unwrap().push(port);
                    drop(permit);
                    return;
                }
                _ => {}
            }
            on_checked();
            drop(permit);
        });
        while tasks.try_join_next().is_some() {}
    }
    while tasks.join_next().await.is_some() {}
    let mut silent = std::mem::take(&mut *silent.lock().unwrap());
    silent.sort_unstable();
    silent
}

// ------------------------------------------------------------ service detection

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Unknown,
    Http,
    Https,
    Tls,
    Ssh,
    Banner,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Unknown => "",
            Kind::Http => "http",
            Kind::Https => "https",
            Kind::Tls => "tls",
            Kind::Ssh => "ssh",
            Kind::Banner => "banner",
        }
    }
}

async fn read_some<S: AsyncReadExt + Unpin>(s: &mut S, buf: &mut [u8], wait: Duration) -> usize {
    match timeout(wait, s.read(buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    }
}

/// Send a HEAD request; "status · server", or None if it isn't HTTP.
async fn http_head<S: AsyncReadExt + AsyncWriteExt + Unpin>(s: &mut S, ip: Ipv4Addr) -> Option<String> {
    let req = format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: pingtool\r\n\r\n");
    timeout(DETECT_TIMEOUT, s.write_all(req.as_bytes())).await.ok()?.ok()?;
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    while data.len() < 8192 && !data.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = read_some(s, &mut buf, DETECT_TIMEOUT).await;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    if !data.starts_with(b"HTTP/") {
        return None;
    }
    let text: String = data.iter().map(|&b| b as char).collect(); // latin-1
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let status = first.split_once(' ').map_or(first, |(_, s)| s).to_string();
    let server = lines
        .find(|l| l.to_ascii_lowercase().starts_with("server:"))
        .map(|l| l[7..].trim().to_string())
        .unwrap_or_default();
    Some(if server.is_empty() { status } else { format!("{status} · {server}") })
}

/// (Ssh|Banner, text) for a greeting; binary greetings become a hex preview.
fn describe_banner(data: &[u8]) -> (Kind, String) {
    let line = data.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let text = String::from_utf8_lossy(line).trim().to_string();
    if !text.is_empty() && !text.chars().any(|c| c.is_control() || c == '\u{FFFD}') {
        let kind = if text.starts_with("SSH-") { Kind::Ssh } else { Kind::Banner };
        return (kind, text.chars().take(160).collect());
    }
    if data.len() >= 9 && data[3] == 0x04 && data[5..9] == [0, 0, 0, 0] {
        // SETTINGS frame on stream 0
        return (Kind::Banner, "HTTP/2 without TLS (h2c), often gRPC".into());
    }
    let hex: Vec<String> = data.iter().take(16).map(|b| format!("{b:02x}")).collect();
    (Kind::Banner, format!("binary greeting, {} bytes: {}", data.len(), hex.join(" ")))
}

/// We only want to know what answers, not trust it: accept any certificate.
#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("TLS versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(config))
        })
        .clone()
}

async fn connect(ip: Ipv4Addr, port: u16) -> Option<TcpStream> {
    timeout(DETECT_TIMEOUT, TcpStream::connect((ip, port))).await.ok()?.ok()
}

/// Work out what listens on an open port.
/// 1. Services that speak first (SSH, FTP, SMTP, ...) send a greeting line.
/// 2. Otherwise try a TLS handshake, then HEAD inside it. This comes before plain
///    HTTP because many HTTPS servers also answer plain HTTP (with a 400 error).
/// 3. Otherwise send an HTTP HEAD request in plain text.
pub async fn detect_service(ip: Ipv4Addr, port: u16) -> (Kind, String) {
    if let Some(mut s) = connect(ip, port).await {
        let mut buf = [0u8; 512];
        let n = read_some(&mut s, &mut buf, Duration::from_millis(800)).await;
        if n > 0 {
            return describe_banner(&buf[..n]);
        }
    }
    if let Some(raw) = connect(ip, port).await {
        let name = rustls::pki_types::ServerName::IpAddress(IpAddr::V4(ip).into());
        if let Ok(Ok(mut s)) = timeout(DETECT_TIMEOUT, tls_connector().connect(name, raw)).await {
            let version = match s.get_ref().1.protocol_version() {
                Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
                Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
                _ => "TLS",
            };
            return match http_head(&mut s, ip).await {
                Some(detail) => (Kind::Https, detail),
                None => (Kind::Tls, format!("TLS ({version})")),
            };
        }
    }
    if let Some(mut s) = connect(ip, port).await
        && let Some(detail) = http_head(&mut s, ip).await
    {
        return (Kind::Http, detail);
    }
    (Kind::Unknown, String::new())
}

// --------------------------------------------------------------- target parsing

fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok()
}

/// (ip, given name) for one token. Blocking: hostnames are resolved.
fn expand(token: &str) -> Result<Vec<(Ipv4Addr, String)>, String> {
    if let Some((addr, len)) = token.split_once('/') {
        let ip = parse_ipv4(addr).ok_or_else(|| {
            if addr.contains(':') { format!("{token}: only IPv4 is supported") } else { format!("{token}: not a subnet") }
        })?;
        let len: u32 = len.parse().ok().filter(|l| *l <= 32).ok_or_else(|| format!("{token}: not a subnet"))?;
        let count = 1u64 << (32 - len);
        if count > (MAX_HOSTS + 2) as u64 {
            return Err(format!("{token}: more than {MAX_HOSTS} addresses"));
        }
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        let net = u32::from(ip) & mask;
        let hosts: Vec<u32> = if count <= 2 {
            (net..=net + (count as u32 - 1)).collect() // /31 and /32: every address
        } else {
            (net + 1..net + count as u32 - 1).collect()
        };
        return Ok(hosts.into_iter().map(|h| (Ipv4Addr::from(h), String::new())).collect());
    }
    if token.contains('-') && token.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-') {
        let (first, last) = token.split_once('-').unwrap();
        let start = parse_ipv4(first).ok_or_else(|| format!("{token}: not a range"))?;
        let end = if last.contains('.') {
            parse_ipv4(last).ok_or_else(|| format!("{token}: not a range"))?
        } else {
            // 192.168.1.10-50
            let n: u32 = last.parse().ok().filter(|n| *n <= 255).ok_or_else(|| format!("{token}: not a range"))?;
            Ipv4Addr::from((u32::from(start) & 0xFFFF_FF00) | n)
        };
        let (s, e) = (u32::from(start), u32::from(end));
        if e < s {
            return Err(format!("{token}: range ends before it starts"));
        }
        if (e - s) as usize + 1 > MAX_HOSTS {
            return Err(format!("{token}: more than {MAX_HOSTS} addresses"));
        }
        return Ok((s..=e).map(|i| (Ipv4Addr::from(i), String::new())).collect());
    }
    if let Some(ip) = parse_ipv4(token) {
        return Ok(vec![(ip, String::new())]);
    }
    let resolved = (token, 0u16)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.find_map(|a| match a.ip() { IpAddr::V4(v4) => Some(v4), _ => None }));
    match resolved {
        Some(ip) => Ok(vec![(ip, token.to_string())]),
        None => Err(format!("{token}: hostname not found")),
    }
}

/// CIDR (192.168.1.0/24), ranges (192.168.1.10-50), IPs and hostnames, separated
/// by commas or spaces. Blocking: hostnames are resolved.
pub fn parse_targets(text: &str) -> Result<Vec<(Ipv4Addr, String)>, String> {
    let mut index: HashMap<Ipv4Addr, usize> = HashMap::new();
    let mut targets: Vec<(Ipv4Addr, String)> = Vec::new();
    for token in text.replace(',', " ").split_whitespace() {
        for (ip, name) in expand(token)? {
            if let Some(&i) = index.get(&ip) {
                if !name.is_empty() {
                    // "nas.lan" given as well as the subnet it lives in: keep the name
                    targets[i].1 = name;
                }
            } else {
                index.insert(ip, targets.len());
                targets.push((ip, name));
            }
            if targets.len() > MAX_HOSTS {
                return Err(format!("More than {MAX_HOSTS} addresses in total"));
            }
        }
    }
    if targets.is_empty() {
        return Err("Enter a subnet, range, IP or hostname".into());
    }
    Ok(targets)
}

/// The /24 around each local IPv4 address, e.g. 192.168.1.0/24.
pub fn local_subnets() -> Vec<String> {
    let mut ips: Vec<Ipv4Addr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() { IpAddr::V4(v4) => Some(v4), _ => None })
        .collect();
    if ips.iter().all(|ip| ip.is_loopback()) {
        // The address the default route goes out of; sends nothing.
        if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0")
            && s.connect("192.0.2.1:9").is_ok()
            && let Ok(SocketAddr::V4(a)) = s.local_addr()
        {
            ips.push(*a.ip());
        }
    }
    let mut nets = Vec::new();
    for ip in ips {
        let o = ip.octets();
        if ip.is_loopback() || ip.is_link_local() || (o[0] == 172 && o[1] == 17) {
            continue; // 172.17/16 is Docker's bridge
        }
        let net = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
        if !nets.contains(&net) {
            nets.push(net);
        }
    }
    nets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let t = parse_targets("192.168.1.0/30, 192.168.1.10-12 10.0.0.1").unwrap();
        let ips: Vec<String> = t.iter().map(|(ip, _)| ip.to_string()).collect();
        assert_eq!(ips, ["192.168.1.1", "192.168.1.2", "192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.1"]);
        assert_eq!(parse_targets("192.168.1.0/24").unwrap().len(), 254);
        assert_eq!(parse_targets("10.0.0.5/32").unwrap().len(), 1);
        assert!(parse_targets("10.0.0.0/8").is_err());
        assert!(parse_targets("192.168.1.50-10").is_err());
        assert_eq!(parse_targets("192.168.1.250-192.168.2.3").unwrap().len(), 10);
        assert_eq!(parse_targets("localhost").unwrap()[0].1, "localhost");
    }

    #[test]
    fn ports() {
        assert_eq!(parse_ports("22, 80 8000-8002").unwrap(), [22, 80, 8000, 8001, 8002]);
        assert_eq!(parse_ports("All (1-65535)").unwrap().len(), 65535);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("http").is_err());
        assert!(parse_ports("").is_err());
    }

    /// Against a real host on the LAN: `LAN_HOST=<ip> cargo test --release -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn lan() {
        let host: Ipv4Addr = std::env::var("LAN_HOST").expect("set LAN_HOST to an IP on your LAN").parse().unwrap();
        println!("subnets {:?}", local_subnets());
        println!("ping {host} {:?}, 127.0.0.1 {:?}", ping(host), ping(Ipv4Addr::LOCALHOST));
        println!("name {:?}", reverse_name(host));

        let o = host.octets();
        let t = Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for i in 1..=254u8 {
            let ip = Ipv4Addr::new(o[0], o[1], o[2], i);
            tasks.spawn_blocking(move || ping(ip).is_some());
        }
        let up = tasks.join_all().await.into_iter().filter(|u| *u).count();
        println!("/24 ping: {up} up in {:.1} s", t.elapsed().as_secs_f64());

        let open = Arc::new(Mutex::new(Vec::new()));
        let t = Instant::now();
        let o2 = open.clone();
        scan_ports(host, (1..=65535).collect(), PORT_SCAN_TIMEOUT, Arc::new(AtomicBool::new(false)),
                   move |p| o2.lock().unwrap().push(p), || {}).await;
        let mut open = open.lock().unwrap().clone();
        open.sort();
        println!("all ports in {:.1} s (concurrency {}): {open:?}", t.elapsed().as_secs_f64(), port_scan_concurrency());
        for p in open.iter().take(12) {
            println!("  {p:>5} {:<20} {:?}", service_name(*p), detect_service(host, *p).await);
        }
    }

    #[cfg(unix)]
    #[test]
    fn workers_fit_the_file_limit() {
        assert_eq!(workers_for(usize::MAX), MAX_WORKERS);
        assert_eq!(workers_for(MAX_WORKERS * FILES_PER_HOST + SPARE_FILES), MAX_WORKERS);
        assert_eq!(workers_for(1024), 103);
        assert_eq!(workers_for(64), 8);
        let n = scan_workers();
        assert!((8..=MAX_WORKERS).contains(&n));
    }

    #[test]
    fn banners() {
        assert_eq!(describe_banner(b"SSH-2.0-OpenSSH_9.6\r\n").0, Kind::Ssh);
        assert_eq!(describe_banner(b"220 ftp ready\r\n"), (Kind::Banner, "220 ftp ready".into()));
        assert!(describe_banner(&[0, 0, 0x12, 4, 0, 0, 0, 0, 0]).1.contains("h2c"));
        assert!(describe_banner(&[1, 2, 3]).1.starts_with("binary greeting, 3 bytes: 01 02 03"));
    }
}
