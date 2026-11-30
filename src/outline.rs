use std::collections::VecDeque;
use std::fmt::Write as _;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::task::Poll;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, SocksHost, Socksaddr};
use sing_tun::sing_compat::{SingStackDialer, tun_err_to_io};
use sing_tun::{Go, IpPrefix, MemoryTun, Options, Stack, StackOptions, Tun, VirtualWire};
use wireguard_rs::bind::{UdpSocketBind, WgBind};
use wireguard_rs::device::DeviceOptions;
use wireguard_rs::tun_dev::WgTun;

use crate::hook::AwgDevice;

/// Zero-syscall async adapter bridging a [`sing_tun::MemoryTun`] directly to [`WgTun`].
pub struct MemoryTunWgAdapter {
    tun: Arc<MemoryTun>,
    rx_backlog: Mutex<VecDeque<Vec<u8>>>,
}

impl MemoryTunWgAdapter {
    pub fn new(tun: Arc<MemoryTun>) -> Arc<Self> {
        Arc::new(Self {
            tun,
            rx_backlog: Mutex::new(VecDeque::new()),
        })
    }
}

#[async_trait]
impl WgTun for MemoryTunWgAdapter {
    async fn read_ip_packet(&self) -> io::Result<Vec<u8>> {
        poll_fn(|cx| {
            {
                let mut backlog = self.rx_backlog.lock();
                if let Some(pkt) = backlog.pop_front() {
                    return Poll::Ready(Ok(pkt));
                }
            }

            self.tun.register_waker(cx.waker());

            match self.tun.read_inbound_batch(64, 0, 0) {
                Ok(pkts) if !pkts.is_empty() => {
                    let mut iter = pkts.into_iter().map(|b| b.as_slice().to_vec());
                    let first = iter.next().expect("non-empty batch");
                    let mut backlog = self.rx_backlog.lock();
                    backlog.extend(iter);
                    Poll::Ready(Ok(first))
                }
                Ok(_) => Poll::Pending,
                Err(e) => Poll::Ready(Err(tun_err_to_io(e))),
            }
        })
        .await
    }

    async fn write_ip_packet(&self, packet: Vec<u8>) -> io::Result<()> {
        self.tun
            .send_outbound_packets(&[packet.as_slice()])
            .map_err(tun_err_to_io)
    }

    fn mtu(&self) -> usize {
        self.tun.mtu() as usize
    }

    async fn close(&self) -> io::Result<()> {
        self.tun.close().map_err(tun_err_to_io)
    }
}

/// YAML schema matching `outline/fallback.go:DeviceConfig`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub private_key: String,
    #[serde(default)]
    pub address: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub mtu: usize,
    #[serde(default)]
    pub jc: u32,
    #[serde(default)]
    pub jmin: u32,
    #[serde(default)]
    pub jmax: u32,
    #[serde(default)]
    pub s1: u32,
    #[serde(default)]
    pub s2: u32,
    #[serde(default)]
    pub s3: u32,
    #[serde(default)]
    pub s4: u32,
    #[serde(default)]
    pub h1: String,
    #[serde(default)]
    pub h2: String,
    #[serde(default)]
    pub h3: String,
    #[serde(default)]
    pub h4: String,
    #[serde(default)]
    pub i1: String,
    #[serde(default)]
    pub i2: String,
    #[serde(default)]
    pub i3: String,
    #[serde(default)]
    pub i4: String,
    #[serde(default)]
    pub i5: String,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
}

/// YAML schema matching `outline/fallback.go:PeerConfig`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerConfig {
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: String,
    pub endpoint: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive_interval: u16,
}

pub fn parse_yaml_config(yaml_str: &str) -> Result<DeviceConfig, String> {
    serde_yaml_ng::from_str(yaml_str).map_err(|e| format!("failed to unmarshal yaml: {e}"))
}

/// Convert a base64-keyed [`DeviceConfig`] into an AmneziaWG UAPI configuration string (`genIpcString` parity).
pub fn gen_ipc_string(cfg: &DeviceConfig) -> Result<String, String> {
    let sk_bytes = BASE64_STD
        .decode(cfg.private_key.trim())
        .map_err(|e| format!("failed to decode private key: {e}"))?;
    let mut b = String::new();
    let _ = write!(b, "private_key={}", hex::encode(sk_bytes));

    if cfg.jc != 0 {
        let _ = write!(b, "\njc={}", cfg.jc);
    }
    if cfg.jmin != 0 {
        let _ = write!(b, "\njmin={}", cfg.jmin);
    }
    if cfg.jmax != 0 {
        let _ = write!(b, "\njmax={}", cfg.jmax);
    }
    if cfg.s1 != 0 {
        let _ = write!(b, "\ns1={}", cfg.s1);
    }
    if cfg.s2 != 0 {
        let _ = write!(b, "\ns2={}", cfg.s2);
    }
    if cfg.s3 != 0 {
        let _ = write!(b, "\ns3={}", cfg.s3);
    }
    if cfg.s4 != 0 {
        let _ = write!(b, "\ns4={}", cfg.s4);
    }
    for (k, v) in [
        ("h1", &cfg.h1),
        ("h2", &cfg.h2),
        ("h3", &cfg.h3),
        ("h4", &cfg.h4),
        ("i1", &cfg.i1),
        ("i2", &cfg.i2),
        ("i3", &cfg.i3),
        ("i4", &cfg.i4),
        ("i5", &cfg.i5),
    ] {
        if !v.is_empty() {
            let _ = write!(b, "\n{k}={v}");
        }
    }

    for peer in &cfg.peers {
        let pk_bytes = BASE64_STD
            .decode(peer.public_key.trim())
            .map_err(|e| format!("failed to decode public key: {e}"))?;
        let _ = write!(b, "\npublic_key={}", hex::encode(pk_bytes));
        let _ = write!(b, "\nendpoint={}", peer.endpoint);
        for aip in &peer.allowed_ips {
            let _ = write!(b, "\nallowed_ip={aip}");
        }
        if !peer.preshared_key.is_empty() {
            let psk_bytes = BASE64_STD
                .decode(peer.preshared_key.trim())
                .map_err(|e| format!("failed to decode preshared key: {e}"))?;
            let _ = write!(b, "\npreshared_key={}", hex::encode(psk_bytes));
        }
        if peer.persistent_keepalive_interval != 0 {
            let _ = write!(
                b,
                "\npersistent_keepalive_interval={}",
                peer.persistent_keepalive_interval
            );
        }
    }

    Ok(b)
}

#[derive(Clone, Debug)]
pub struct DialerOptions {
    pub ipc: String,
    pub prefixes: Vec<IpPrefix>,
    pub mtu: u32,
    pub dns: Vec<IpAddr>,
}

/// Userspace AmneziaWG [`sing::Dialer`] (`outline.StreamDialer` parity) backed by [`sing_tun::Go`] + [`AwgDevice`].
pub struct AwgStreamDialer {
    device: AwgDevice,
    stack: Arc<Go>,
    stack_dialer: SingStackDialer,
    _wire: VirtualWire,
}

impl AwgStreamDialer {
    pub async fn new(opts: DialerOptions) -> io::Result<Self> {
        let bind = Arc::new(UdpSocketBind::bind_v4(0).await?);
        Self::with_bind(opts, bind).await
    }

    pub async fn with_bind(opts: DialerOptions, bind: Arc<dyn WgBind>) -> io::Result<Self> {
        let mtu = if opts.mtu == 0 { 1408 } else { opts.mtu };
        let wire = VirtualWire::pair(mtu);
        let tun_for_stack = Arc::clone(&wire.a) as Arc<dyn Tun>;
        let wg_tun = MemoryTunWgAdapter::new(Arc::clone(&wire.b));

        let mut inet4 = Vec::new();
        let mut inet6 = Vec::new();
        let mut bind_v4: Option<Ipv4Addr> = None;
        let mut bind_v6: Option<Ipv6Addr> = None;

        for p in &opts.prefixes {
            match p.addr() {
                IpAddr::V4(v4) => {
                    if bind_v4.is_none() {
                        bind_v4 = Some(v4);
                    }
                    inet4.push(*p);
                }
                IpAddr::V6(v6) => {
                    if bind_v6.is_none() {
                        bind_v6 = Some(v6);
                    }
                    inet6.push(*p);
                }
            }
        }

        let tun_opts = Options {
            inet4_address: inet4,
            inet6_address: inet6,
            mtu,
            ..Options::default()
        };
        let stack = Go::new(StackOptions::new(tun_for_stack, tun_opts)).map_err(tun_err_to_io)?;
        stack.start().map_err(tun_err_to_io)?;

        let device = AwgDevice::new(wg_tun, bind, DeviceOptions::default());
        device
            .ipc_set(&opts.ipc)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        device.start();

        let stack_dialer = SingStackDialer::new(Arc::clone(&stack), bind_v4, bind_v6);
        Ok(Self {
            device,
            stack,
            stack_dialer,
            _wire: wire,
        })
    }

    pub async fn from_yaml(yaml_str: &str) -> io::Result<(Self, String)> {
        let mut cfg = parse_yaml_config(yaml_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let ipc =
            gen_ipc_string(&cfg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let prefixes = parse_ip_prefixes(&cfg.address)?;
        let dns = parse_ip_list(&cfg.dns)?;
        if cfg.mtu == 0 {
            cfg.mtu = 1408;
        }
        let dialer = Self::new(DialerOptions {
            ipc: ipc.clone(),
            prefixes,
            mtu: cfg.mtu as u32,
            dns,
        })
        .await?;
        Ok((dialer, ipc))
    }

    pub fn device(&self) -> &AwgDevice {
        &self.device
    }

    pub async fn close(&self) -> io::Result<()> {
        let _ = self.device.close().await;
        self.stack.close().map_err(tun_err_to_io)
    }
}

#[async_trait]
impl Dialer for AwgStreamDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        let normalized = strip_trailing_dot(destination);
        self.stack_dialer.dial_stream(cancel, &normalized).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let normalized = strip_trailing_dot(destination);
        self.stack_dialer.listen_packet(cancel, &normalized).await
    }
}

fn strip_trailing_dot(addr: &Socksaddr) -> Socksaddr {
    if let SocksHost::Fqdn(domain) = &addr.host
        && let Some(stripped) = domain.strip_suffix('.')
    {
        return Socksaddr::from_host_port(stripped, addr.port);
    }
    addr.clone()
}

pub fn parse_ip_prefixes(items: &[String]) -> io::Result<Vec<IpPrefix>> {
    let mut out = Vec::with_capacity(items.len());
    for s in items {
        let (ip_str, len_str) = s.trim().split_once('/').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid prefix: {s}"))
        })?;
        let ip: IpAddr = ip_str.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid ip {s}: {e}"))
        })?;
        let bits: u8 = len_str.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid prefix len {s}: {e}"),
            )
        })?;
        let p = IpPrefix::new(ip, bits)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        out.push(p);
    }
    Ok(out)
}

fn parse_ip_list(items: &[String]) -> io::Result<Vec<IpAddr>> {
    items
        .iter()
        .map(|s| {
            s.trim().parse::<IpAddr>().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid dns ip {s}: {e}"),
                )
            })
        })
        .collect()
}
