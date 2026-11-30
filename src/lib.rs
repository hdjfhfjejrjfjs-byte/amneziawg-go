#![forbid(unsafe_code)]

//! `amneziawg-rs` — Pure-Rust async AmneziaWG v1.5 / v2 / v3 implementation and Outline `StreamDialer`.
//!
//! Built cleanly on top of [`wireguard_rs`] (`WireGuardHook`), [`sing`], and [`sing_tun`] with zero
//! protocol state-machine duplication and `#![forbid(unsafe_code)]`.

pub mod hook;
pub mod outline;

pub use hook::{
    AwgConfig, AwgDevice, AwgHook, DEFAULT_UDP_WINDOW, HEADER_CIPHER_KEY_SIZE,
    HEADER_CIPHER_NONCE_SIZE, UintRange,
};
pub use outline::{
    AwgStreamDialer, DeviceConfig, DialerOptions, MemoryTunWgAdapter, PeerConfig, gen_ipc_string,
    parse_ip_prefixes, parse_yaml_config,
};
pub use wireguard_rs;
