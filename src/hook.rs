use std::fmt::{self, Write as _};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use parking_lot::RwLock;
use rand::{Rng, RngCore};
use wireguard_rs::awg_tags::{TagPacketSpec, parse_tag_spec};
use wireguard_rs::bind::WgBind;
use wireguard_rs::device::{Device, DeviceOptions};
use wireguard_rs::hook::{PreHandshakePacket, WireGuardHook};
use wireguard_rs::transport::MESSAGE_TRANSPORT_HEADER_SIZE;
use wireguard_rs::tun_dev::WgTun;
use wireguard_rs::{
    MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_SIZE,
    MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE,
    MESSAGE_TRANSPORT_MIN_SIZE, MESSAGE_TRANSPORT_TYPE,
};

pub const HEADER_CIPHER_KEY_SIZE: usize = 32;
pub const HEADER_CIPHER_NONCE_SIZE: usize = 12;
pub const DEFAULT_UDP_WINDOW: usize = 500;

/// Inclusive `[lo..=hi]` `u32` range used by AmneziaWG `H1`–`H4`, `content_padding_addition`, and timing ranges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UintRange {
    pub lo: u32,
    pub hi: u32,
}

impl UintRange {
    pub const fn exact(v: u32) -> Self {
        Self { lo: v, hi: v }
    }

    pub const fn new(lo: u32, hi: u32) -> Result<Self, &'static str> {
        if hi < lo {
            Err("wrong range specified: hi < lo")
        } else {
            Ok(Self { lo, hi })
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err(format!("invalid range format: {s}"));
        }
        let lo: u32 = parts[0]
            .parse()
            .map_err(|e| format!("invalid range lo '{s}': {e}"))?;
        let hi: u32 = if parts.len() == 2 {
            parts[1]
                .parse()
                .map_err(|e| format!("invalid range hi '{s}': {e}"))?
        } else {
            lo
        };
        if hi < lo {
            return Err(format!("wrong range specified: {lo}..={hi}"));
        }
        Ok(Self { lo, hi })
    }

    pub const fn is_zero(&self) -> bool {
        self.lo == 0 && self.hi == 0
    }

    pub const fn contains(&self, num: u32) -> bool {
        self.lo <= num && num <= self.hi
    }

    pub const fn overlap(&self, other: Self) -> bool {
        self.lo <= other.hi && other.lo <= self.hi
    }

    pub fn pick_one(&self) -> u32 {
        if self.lo >= self.hi {
            return self.lo;
        }
        let mut rng = rand::thread_rng();
        rng.gen_range(self.lo..=self.hi)
    }
}

impl fmt::Display for UintRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lo == self.hi {
            write!(f, "{}", self.lo)
        } else {
            write!(f, "{}-{}", self.lo, self.hi)
        }
    }
}

#[derive(Clone)]
struct ParsedIpacket {
    spec: String,
    tag_spec: Arc<TagPacketSpec>,
}

/// Complete AmneziaWG v1.5 / v2 / v3 obfuscation parameters.
#[derive(Clone)]
pub struct AwgConfig {
    pub jc: u32,
    pub jmin: u32,
    pub jmax: u32,
    pub s1: u32,
    pub s2: u32,
    pub s3: u32,
    pub s4: u32,
    pub h1: UintRange,
    pub h2: UintRange,
    pub h3: UintRange,
    pub h4: UintRange,
    pub ipackets: [Option<String>; 5],
    pub header_protection_key: [u8; HEADER_CIPHER_KEY_SIZE],
    pub content_padding_addition: UintRange,
    pub rekey_after_time: UintRange,
    pub rekey_timeout: UintRange,
    pub reject_after_time: UintRange,
    pub keepalive_timeout: UintRange,
    pub max_handshake_attempts: UintRange,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

impl Default for AwgConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: UintRange::exact(MESSAGE_INITIATION_TYPE),
            h2: UintRange::exact(MESSAGE_RESPONSE_TYPE),
            h3: UintRange::exact(MESSAGE_COOKIE_REPLY_TYPE),
            h4: UintRange::exact(MESSAGE_TRANSPORT_TYPE),
            ipackets: Default::default(),
            header_protection_key: [0u8; HEADER_CIPHER_KEY_SIZE],
            content_padding_addition: UintRange::default(),
            rekey_after_time: UintRange::default(),
            rekey_timeout: UintRange::default(),
            reject_after_time: UintRange::default(),
            keepalive_timeout: UintRange::default(),
            max_handshake_attempts: UintRange::default(),
            random_trailers: false,
            disable_cookies: false,
        }
    }
}

impl AwgConfig {
    pub fn validate(&self) -> Result<(), String> {
        let headers = [self.h1, self.h2, self.h3, self.h4];
        for i in 0..headers.len() {
            for j in (i + 1)..headers.len() {
                if headers[i].overlap(headers[j]) {
                    return Err("headers H1..H4 must not overlap".to_string());
                }
            }
        }
        if self.header_protection_key != [0u8; HEADER_CIPHER_KEY_SIZE] {
            let paddings = [self.s1, self.s2, self.s3, self.s4];
            for (idx, &pad) in paddings.iter().enumerate() {
                if (pad as usize) < HEADER_CIPHER_NONCE_SIZE {
                    return Err(format!(
                        "S{} must be >= {} when header_protection_key is enabled",
                        idx + 1,
                        HEADER_CIPHER_NONCE_SIZE
                    ));
                }
            }
        }
        Ok(())
    }
}

struct AwgRuntimeState {
    cfg: AwgConfig,
    compiled_ipackets: [Option<ParsedIpacket>; 5],
}

impl AwgRuntimeState {
    fn from_config(cfg: AwgConfig) -> Result<Self, String> {
        cfg.validate()?;
        let mut compiled: [Option<ParsedIpacket>; 5] = Default::default();
        for (slot, spec_opt) in compiled.iter_mut().zip(cfg.ipackets.iter()) {
            if let Some(spec) = spec_opt
                && !spec.trim().is_empty()
            {
                let tag_spec = parse_tag_spec(spec)?;
                *slot = Some(ParsedIpacket {
                    spec: spec.clone(),
                    tag_spec: Arc::new(tag_spec),
                });
            }
        }
        Ok(Self {
            cfg,
            compiled_ipackets: compiled,
        })
    }
}

/// Pluggable AmneziaWG v1.5 / v2 / v3 wire hook implementing [`WireGuardHook`].
pub struct AwgHook {
    state: RwLock<AwgRuntimeState>,
    cps_counter: AtomicU64,
}

impl Default for AwgHook {
    fn default() -> Self {
        Self::new(AwgConfig::default()).expect("default AwgConfig is valid")
    }
}

impl AwgHook {
    pub fn new(cfg: AwgConfig) -> Result<Self, String> {
        Ok(Self {
            state: RwLock::new(AwgRuntimeState::from_config(cfg)?),
            cps_counter: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> AwgConfig {
        self.state.read().cfg.clone()
    }

    pub fn update_config(&self, cfg: AwgConfig) -> Result<(), String> {
        let next = AwgRuntimeState::from_config(cfg)?;
        *self.state.write() = next;
        Ok(())
    }

    pub fn format_uapi_lines(&self, out: &mut String) {
        let st = self.state.read();
        let c = &st.cfg;
        if c.jc != 0 {
            let _ = writeln!(out, "jc={}", c.jc);
        }
        if c.jmin != 0 {
            let _ = writeln!(out, "jmin={}", c.jmin);
        }
        if c.jmax != 0 {
            let _ = writeln!(out, "jmax={}", c.jmax);
        }
        if c.s1 != 0 {
            let _ = writeln!(out, "s1={}", c.s1);
        }
        if c.s2 != 0 {
            let _ = writeln!(out, "s2={}", c.s2);
        }
        if c.s3 != 0 {
            let _ = writeln!(out, "s3={}", c.s3);
        }
        if c.s4 != 0 {
            let _ = writeln!(out, "s4={}", c.s4);
        }
        if !c.h1.is_zero() {
            let _ = writeln!(out, "h1={}", c.h1);
        }
        if !c.h2.is_zero() {
            let _ = writeln!(out, "h2={}", c.h2);
        }
        if !c.h3.is_zero() {
            let _ = writeln!(out, "h3={}", c.h3);
        }
        if !c.h4.is_zero() {
            let _ = writeln!(out, "h4={}", c.h4);
        }
        for (idx, ipkt) in st.compiled_ipackets.iter().enumerate() {
            if let Some(ip) = ipkt {
                let _ = writeln!(out, "i{}={}", idx + 1, ip.spec);
            }
        }
        if c.header_protection_key != [0u8; HEADER_CIPHER_KEY_SIZE] {
            let _ = writeln!(
                out,
                "header_protection_key={}",
                hex::encode(c.header_protection_key)
            );
        }
        if !c.content_padding_addition.is_zero() {
            let _ = writeln!(out, "content_padding_addition={}", c.content_padding_addition);
        }
        if !c.rekey_after_time.is_zero() {
            let _ = writeln!(out, "rekey_after_time={}", c.rekey_after_time);
        }
        if !c.rekey_timeout.is_zero() {
            let _ = writeln!(out, "rekey_timeout={}", c.rekey_timeout);
        }
        if !c.reject_after_time.is_zero() {
            let _ = writeln!(out, "reject_after_time={}", c.reject_after_time);
        }
        if !c.keepalive_timeout.is_zero() {
            let _ = writeln!(out, "keepalive_timeout={}", c.keepalive_timeout);
        }
        if !c.max_handshake_attempts.is_zero() {
            let _ = writeln!(out, "max_handshake_attempts={}", c.max_handshake_attempts);
        }
        let _ = writeln!(
            out,
            "random_trailers={}",
            if c.random_trailers { 1 } else { 0 }
        );
        let _ = writeln!(
            out,
            "disable_cookies={}",
            if c.disable_cookies { 1 } else { 0 }
        );
    }
}

impl WireGuardHook for AwgHook {
    fn pick_wire_msg_type(&self, canonical_type: u32) -> u32 {
        let st = self.state.read();
        match canonical_type {
            MESSAGE_INITIATION_TYPE => st.cfg.h1.pick_one(),
            MESSAGE_RESPONSE_TYPE => st.cfg.h2.pick_one(),
            MESSAGE_COOKIE_REPLY_TYPE => st.cfg.h3.pick_one(),
            MESSAGE_TRANSPORT_TYPE => st.cfg.h4.pick_one(),
            _ => canonical_type,
        }
    }

    fn pre_handshake_packets(&self, unix_secs: i64) -> io::Result<Vec<PreHandshakePacket>> {
        let (specs, jc, jmin, jmax) = {
            let st = self.state.read();
            let specs: Vec<Arc<TagPacketSpec>> = st
                .compiled_ipackets
                .iter()
                .filter_map(|opt| opt.as_ref().map(|p| Arc::clone(&p.tag_spec)))
                .collect();
            (specs, st.cfg.jc, st.cfg.jmin, st.cfg.jmax)
        };

        let mut out = Vec::with_capacity(specs.len() + jc as usize);
        for spec in specs {
            let c = self.cps_counter.fetch_add(1, Ordering::Relaxed);
            let (buf, wait_ms) = spec.generate(c, unix_secs).map_err(io::Error::other)?;
            out.push(PreHandshakePacket {
                data: buf,
                no_modify: true,
                delay_after: Duration::from_millis(u64::from(wait_ms)),
            });
        }

        if jc > 0 {
            let lo = jmin.min(jmax.max(jmin));
            let hi = jmax.max(lo).max(1);
            let mut rng = rand::thread_rng();
            for _ in 0..jc {
                let sz = if lo >= hi {
                    lo as usize
                } else {
                    rng.gen_range(lo..=hi) as usize
                };
                let mut junk = vec![0u8; sz];
                rng.fill_bytes(&mut junk);
                out.push(PreHandshakePacket {
                    data: junk,
                    no_modify: true,
                    delay_after: Duration::ZERO,
                });
            }
        }
        Ok(out)
    }

    fn wrap_wire_packet(
        &self,
        canonical_type: u32,
        _dst: SocketAddr,
        wg_packet: &[u8],
    ) -> io::Result<Vec<u8>> {
        let (padding, hp_key, random_trailers) = {
            let st = self.state.read();
            let pad = match canonical_type {
                MESSAGE_INITIATION_TYPE => st.cfg.s1 as usize,
                MESSAGE_RESPONSE_TYPE => st.cfg.s2 as usize,
                MESSAGE_COOKIE_REPLY_TYPE => st.cfg.s3 as usize,
                MESSAGE_TRANSPORT_TYPE => st.cfg.s4 as usize,
                _ => 0,
            };
            (pad, st.cfg.header_protection_key, st.cfg.random_trailers)
        };

        let trailer_len = if random_trailers && canonical_type != MESSAGE_TRANSPORT_TYPE {
            let base_size = padding + wg_packet.len();
            if DEFAULT_UDP_WINDOW > base_size {
                rand::thread_rng().gen_range(0..(DEFAULT_UDP_WINDOW - base_size))
            } else {
                0
            }
        } else {
            0
        };

        let mut buf = vec![0u8; padding + wg_packet.len() + trailer_len];
        let mut rng = rand::thread_rng();
        if padding > 0 {
            rng.fill_bytes(&mut buf[..padding]);
        }
        buf[padding..padding + wg_packet.len()].copy_from_slice(wg_packet);

        if hp_key != [0u8; HEADER_CIPHER_KEY_SIZE] {
            if padding < HEADER_CIPHER_NONCE_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AmneziaWG header protection requires S1..S4 >= 12",
                ));
            }
            let header_len = match canonical_type {
                MESSAGE_INITIATION_TYPE => MESSAGE_INITIATION_SIZE,
                MESSAGE_RESPONSE_TYPE => MESSAGE_RESPONSE_SIZE,
                MESSAGE_COOKIE_REPLY_TYPE => MESSAGE_COOKIE_REPLY_SIZE,
                MESSAGE_TRANSPORT_TYPE => MESSAGE_TRANSPORT_HEADER_SIZE,
                _ => 0,
            };
            let mut nonce = [0u8; HEADER_CIPHER_NONCE_SIZE];
            nonce.copy_from_slice(&buf[..HEADER_CIPHER_NONCE_SIZE]);
            let mut cipher = ChaCha20::new((&hp_key).into(), (&nonce).into());
            cipher.apply_keystream(&mut buf[padding..padding + header_len]);
        }

        if trailer_len > 0 {
            rng.fill_bytes(&mut buf[padding + wg_packet.len()..]);
        }

        Ok(buf)
    }

    fn unwrap_wire_packet(&self, raw: &[u8]) -> Option<(u32, Vec<u8>)> {
        if raw.len() < MESSAGE_TRANSPORT_MIN_SIZE {
            return None;
        }
        let (s1, s2, s3, s4, h1, h2, h3, h4, hp_key, random_trailers) = {
            let st = self.state.read();
            let c = &st.cfg;
            (
                c.s1 as usize,
                c.s2 as usize,
                c.s3 as usize,
                c.s4 as usize,
                c.h1,
                c.h2,
                c.h3,
                c.h4,
                c.header_protection_key,
                c.random_trailers,
            )
        };

        let has_hp = hp_key != [0u8; HEADER_CIPHER_KEY_SIZE];
        let mut cipher_opt = if has_hp {
            if raw.len() < HEADER_CIPHER_NONCE_SIZE {
                return None;
            }
            let mut nonce = [0u8; HEADER_CIPHER_NONCE_SIZE];
            nonce.copy_from_slice(&raw[..HEADER_CIPHER_NONCE_SIZE]);
            Some(ChaCha20::new((&hp_key).into(), (&nonce).into()))
        } else {
            None
        };

        let mut type_hash = [0u8; 4];
        if let Some(cip) = cipher_opt.as_mut() {
            cip.apply_keystream(&mut type_hash);
        }

        let size = raw.len();
        let decode_magic = |pad: usize| -> Option<u32> {
            let bytes = raw.get(pad..pad + 4)?;
            Some(u32::from_le_bytes([
                bytes[0] ^ type_hash[0],
                bytes[1] ^ type_hash[1],
                bytes[2] ^ type_hash[2],
                bytes[3] ^ type_hash[3],
            ]))
        };

        let mut matched: Option<(u32, usize, usize)> = None;

        let exp_init = s1 + MESSAGE_INITIATION_SIZE;
        if (size == exp_init || (random_trailers && size > exp_init))
            && decode_magic(s1).is_some_and(|m| h1.contains(m))
        {
            matched = Some((MESSAGE_INITIATION_TYPE, s1, MESSAGE_INITIATION_SIZE));
        }

        if matched.is_none() {
            let exp_resp = s2 + MESSAGE_RESPONSE_SIZE;
            if (size == exp_resp || (random_trailers && size > exp_resp))
                && decode_magic(s2).is_some_and(|m| h2.contains(m))
            {
                matched = Some((MESSAGE_RESPONSE_TYPE, s2, MESSAGE_RESPONSE_SIZE));
            }
        }

        if matched.is_none() {
            let exp_cookie = s3 + MESSAGE_COOKIE_REPLY_SIZE;
            if (size == exp_cookie || (random_trailers && size > exp_cookie))
                && decode_magic(s3).is_some_and(|m| h3.contains(m))
            {
                matched = Some((MESSAGE_COOKIE_REPLY_TYPE, s3, MESSAGE_COOKIE_REPLY_SIZE));
            }
        }

        if matched.is_none() {
            let exp_tp = s4 + MESSAGE_TRANSPORT_MIN_SIZE;
            if size >= exp_tp && decode_magic(s4).is_some_and(|m| h4.contains(m)) {
                matched = Some((MESSAGE_TRANSPORT_TYPE, s4, size - s4));
            }
        }

        let (canonical_type, padding, pkt_len) = matched?;
        let mut pkt = raw.get(padding..padding + pkt_len)?.to_vec();

        if let Some(mut cip) = cipher_opt {
            for i in 0..4 {
                pkt[i] ^= type_hash[i];
            }
            let header_end = match canonical_type {
                MESSAGE_INITIATION_TYPE => MESSAGE_INITIATION_SIZE,
                MESSAGE_RESPONSE_TYPE => MESSAGE_RESPONSE_SIZE,
                MESSAGE_COOKIE_REPLY_TYPE => MESSAGE_COOKIE_REPLY_SIZE,
                MESSAGE_TRANSPORT_TYPE => MESSAGE_TRANSPORT_HEADER_SIZE,
                _ => 4,
            };
            cip.apply_keystream(&mut pkt[4..header_end]);
        }

        Some((canonical_type, pkt))
    }
}

/// High-level AmneziaWG device pairing [`wireguard_rs::Device`] with [`AwgHook`] and full AmneziaWG UAPI IPC.
pub struct AwgDevice {
    inner: Arc<Device>,
    hook: Arc<AwgHook>,
}

impl AwgDevice {
    pub fn new(tun: Arc<dyn WgTun>, bind: Arc<dyn WgBind>, opts: DeviceOptions) -> Self {
        Self::with_config(tun, bind, AwgConfig::default(), opts)
            .expect("default AwgConfig is valid")
    }

    pub fn with_config(
        tun: Arc<dyn WgTun>,
        bind: Arc<dyn WgBind>,
        cfg: AwgConfig,
        mut opts: DeviceOptions,
    ) -> Result<Self, String> {
        let hook = Arc::new(AwgHook::new(cfg)?);
        opts.hook = Some(Arc::clone(&hook) as Arc<dyn WireGuardHook>);
        let inner = Device::new(tun, bind, opts);
        Ok(Self { inner, hook })
    }

    pub fn inner(&self) -> &Arc<Device> {
        &self.inner
    }

    pub fn hook(&self) -> &Arc<AwgHook> {
        &self.hook
    }

    pub fn start(&self) {
        self.inner.start();
    }

    pub async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }

    /// Apply a UAPI configuration containing both standard WireGuard keys and AmneziaWG keys
    /// (`jc`, `jmin`, `jmax`, `s1`..`s4`, `h1`..`h4`, `i1`..`i5`, `header_protection_key`,
    /// `random_trailers`, `content_padding_addition`, timing ranges, and range `persistent_keepalive_interval`).
    pub fn ipc_set(&self, uapi_conf: &str) -> Result<(), String> {
        let mut cfg = self.hook.config();
        let mut wg_lines = String::new();
        let mut in_peer = false;

        for raw_line in uapi_conf.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                break;
            }
            let Some((key, val)) = line.split_once('=') else {
                return Err(format!("invalid UAPI line: {line}"));
            };
            if key == "public_key" {
                in_peer = true;
                let _ = writeln!(wg_lines, "{line}");
                continue;
            }
            if !in_peer {
                match key {
                    "jc" => {
                        cfg.jc = val.parse().map_err(|e| format!("invalid jc: {e}"))?;
                    }
                    "jmin" => {
                        cfg.jmin = val.parse().map_err(|e| format!("invalid jmin: {e}"))?;
                    }
                    "jmax" => {
                        cfg.jmax = val.parse().map_err(|e| format!("invalid jmax: {e}"))?;
                    }
                    "s1" => {
                        let v: u16 = val.parse().map_err(|e| format!("invalid s1: {e}"))?;
                        cfg.s1 = u32::from(v);
                    }
                    "s2" => {
                        let v: u16 = val.parse().map_err(|e| format!("invalid s2: {e}"))?;
                        cfg.s2 = u32::from(v);
                    }
                    "s3" => {
                        let v: u16 = val.parse().map_err(|e| format!("invalid s3: {e}"))?;
                        cfg.s3 = u32::from(v);
                    }
                    "s4" => {
                        let v: u16 = val.parse().map_err(|e| format!("invalid s4: {e}"))?;
                        cfg.s4 = u32::from(v);
                    }
                    "h1" => cfg.h1 = UintRange::parse(val)?,
                    "h2" => cfg.h2 = UintRange::parse(val)?,
                    "h3" => cfg.h3 = UintRange::parse(val)?,
                    "h4" => cfg.h4 = UintRange::parse(val)?,
                    "i1" => cfg.ipackets[0] = Some(val.to_string()),
                    "i2" => cfg.ipackets[1] = Some(val.to_string()),
                    "i3" => cfg.ipackets[2] = Some(val.to_string()),
                    "i4" => cfg.ipackets[3] = Some(val.to_string()),
                    "i5" => cfg.ipackets[4] = Some(val.to_string()),
                    "header_protection_key" => {
                        let bytes = hex::decode(val)
                            .map_err(|e| format!("invalid header_protection_key hex: {e}"))?;
                        cfg.header_protection_key = bytes.try_into().map_err(|_| {
                            "header_protection_key must be 32 bytes (64 hex chars)".to_string()
                        })?;
                    }
                    "content_padding_addition" => {
                        cfg.content_padding_addition = UintRange::parse(val)?;
                    }
                    "rekey_after_time" => cfg.rekey_after_time = UintRange::parse(val)?,
                    "rekey_timeout" => cfg.rekey_timeout = UintRange::parse(val)?,
                    "reject_after_time" => cfg.reject_after_time = UintRange::parse(val)?,
                    "keepalive_timeout" => cfg.keepalive_timeout = UintRange::parse(val)?,
                    "max_handshake_attempts" => cfg.max_handshake_attempts = UintRange::parse(val)?,
                    "random_trailers" => cfg.random_trailers = parse_uapi_bool(val)?,
                    "disable_cookies" => cfg.disable_cookies = parse_uapi_bool(val)?,
                    _ => {
                        let _ = writeln!(wg_lines, "{line}");
                    }
                }
            } else if key == "persistent_keepalive_interval" {
                let r = UintRange::parse(val)?;
                let picked = r.pick_one().min(u32::from(u16::MAX)) as u16;
                let _ = writeln!(wg_lines, "persistent_keepalive_interval={picked}");
            } else {
                let _ = writeln!(wg_lines, "{line}");
            }
        }

        self.hook.update_config(cfg)?;
        if !wg_lines.is_empty() {
            self.inner.ipc_set(&wg_lines)?;
        }
        Ok(())
    }

    pub fn ipc_get(&self) -> String {
        let base = self.inner.ipc_get();
        let mut out = String::with_capacity(base.len() + 256);
        let mut inserted_awg = false;
        for line in base.lines() {
            if !inserted_awg && line.starts_with("public_key=") {
                self.hook.format_uapi_lines(&mut out);
                inserted_awg = true;
            }
            let _ = writeln!(out, "{line}");
        }
        if !inserted_awg {
            self.hook.format_uapi_lines(&mut out);
        }
        out
    }
}

fn parse_uapi_bool(val: &str) -> Result<bool, String> {
    match val.trim() {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        other => Err(format!("invalid boolean value: {other}")),
    }
}
