use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use amneziawg_rs::{
    AwgDevice, AwgStreamDialer, DeviceConfig, DialerOptions, MemoryTunWgAdapter, PeerConfig,
    gen_ipc_string, parse_ip_prefixes,
};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, Socksaddr};
use sing_tun::sing_compat::{AsyncTunHandler, TokioHandlerBridge};
use sing_tun::{Go, IpPrefix, Options, Stack, StackOptions, Tun, VirtualWire};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wireguard_rs::bind::VirtualUdpNetwork;
use wireguard_rs::device::DeviceOptions;
use wireguard_rs::noise::random_private_key;
use wireguard_rs::noise_kdf::x25519_public_key;
use wireguard_rs::tun_dev::ChannelTun;

fn make_ipv4_icmp_echo(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(1);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    pkt.push(8);
    pkt.push(0);
    pkt.extend_from_slice(&[0, 0, 0, 1, 0, 1]);
    pkt.extend_from_slice(payload);
    pkt
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn amneziawg_v2_and_v3_header_protection_e2e() {
    let net = Arc::new(VirtualUdpNetwork::new());
    let server_bind = net.bind(Ipv4Addr::new(198, 51, 100, 1), 51820);
    let client_bind = net.bind(Ipv4Addr::new(198, 51, 100, 2), 49100);

    let (server_tun, server_app) = ChannelTun::pair(1420, 64);
    let (client_tun, client_app) = ChannelTun::pair(1420, 64);

    let server_sk = random_private_key().unwrap();
    let server_pk = x25519_public_key(&server_sk);
    let client_sk = random_private_key().unwrap();
    let client_pk = x25519_public_key(&client_sk);
    let hp_key = [0x99u8; 32];

    let server_dev = AwgDevice::new(server_tun, server_bind, DeviceOptions::default());
    let client_dev = AwgDevice::new(client_tun, client_bind, DeviceOptions::default());

    // Verify validation rejects overlapping H1/H2 or S1 < 12 when header_protection_key is enabled
    let bad_overlap = format!(
        "private_key={}\nh1=100-200\nh2=150-250\n",
        hex::encode(server_sk)
    );
    assert!(server_dev.ipc_set(&bad_overlap).is_err());

    let bad_s1 = format!(
        "private_key={}\ns1=8\ns2=20\ns3=16\ns4=16\nheader_protection_key={}\n",
        hex::encode(server_sk),
        hex::encode(hp_key)
    );
    assert!(server_dev.ipc_set(&bad_s1).is_err());

    let awg_common = format!(
        "jc=3\njmin=40\njmax=90\ns1=24\ns2=28\ns3=16\ns4=20\nh1=100001-100010\nh2=200001-200010\nh3=300001-300010\nh4=400001-400010\ni1=<b 0xc0000001><t><c><r 16>\ni2=<qi cloudflare.com>\nheader_protection_key={}\nrandom_trailers=true",
        hex::encode(hp_key)
    );

    let server_uapi = format!(
        "private_key={}\n{}\npublic_key={}\nallowed_ip=10.66.0.2/32\n",
        hex::encode(server_sk),
        awg_common,
        hex::encode(client_pk)
    );
    server_dev.ipc_set(&server_uapi).unwrap();

    let client_uapi = format!(
        "private_key={}\n{}\npublic_key={}\nendpoint=198.51.100.1:51820\nallowed_ip=10.66.0.1/32\n",
        hex::encode(client_sk),
        awg_common,
        hex::encode(server_pk)
    );
    client_dev.ipc_set(&client_uapi).unwrap();

    server_dev.start();
    client_dev.start();

    let ping = make_ipv4_icmp_echo([10, 66, 0, 2], [10, 66, 0, 1], b"awg-v3-secret-ping");
    client_app.send_ip_packet(ping.clone()).await.unwrap();

    let recv_on_server = tokio::time::timeout(Duration::from_secs(3), server_app.recv_ip_packet())
        .await
        .expect("timed out waiting for AWG v3 packet")
        .expect("server tun closed");
    assert_eq!(recv_on_server, ping);

    let pong = make_ipv4_icmp_echo([10, 66, 0, 1], [10, 66, 0, 2], b"awg-v3-secret-pong");
    server_app.send_ip_packet(pong.clone()).await.unwrap();

    let recv_on_client = tokio::time::timeout(Duration::from_secs(3), client_app.recv_ip_packet())
        .await
        .expect("timed out waiting for AWG v3 reply")
        .expect("client tun closed");
    assert_eq!(recv_on_client, pong);

    // Inspect wire log: I1 + I2 (1200B QUIC Initial) + 3 Jc junk + padded & ChaCha20-encrypted AWG packets!
    let log = net.captured_packets();
    assert!(
        log.len() >= 7,
        "expected I1 + I2 + 3 Jc + handshake + transport packets, got {}",
        log.len()
    );
    assert!(
        log.iter().any(|(_, _, p)| p.len() >= 1200),
        "expected I2 QUIC Initial decoy >= 1200 bytes"
    );

    let uapi_dump = client_dev.ipc_get();
    assert!(uapi_dump.contains("h1=100001-100010"));
    assert!(uapi_dump.contains("random_trailers=1"));

    client_dev.close().await.unwrap();
    server_dev.close().await.unwrap();
}

struct EchoTcpServerHandler;

#[async_trait]
impl AsyncTunHandler for EchoTcpServerHandler {
    async fn handle_tcp_connection(
        &self,
        _cancel: CancelToken,
        mut stream: BoxStream,
        _source: Socksaddr,
        _destination: Socksaddr,
    ) -> io::Result<()> {
        let mut buf = [0u8; 1024];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    async fn handle_udp_connection(
        &self,
        _cancel: CancelToken,
        _conn: ArcPacketConn,
        _source: Socksaddr,
        _destination: Socksaddr,
    ) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outline_awg_stream_dialer_tcp_roundtrip() {
    let net = Arc::new(VirtualUdpNetwork::new());
    let server_bind = net.bind(Ipv4Addr::new(203, 0, 113, 10), 51820);
    let client_bind = net.bind(Ipv4Addr::new(203, 0, 113, 20), 49200);

    let server_sk = random_private_key().unwrap();
    let server_pk = x25519_public_key(&server_sk);
    let client_sk = random_private_key().unwrap();
    let client_pk = x25519_public_key(&client_sk);

    // Server side: AwgDevice + sing_tun::Go stack terminating TCP streams via EchoTcpServerHandler
    let srv_wire = VirtualWire::pair(1408);
    let srv_stack_tun = Arc::clone(&srv_wire.a) as Arc<dyn Tun>;
    let srv_wg_tun = MemoryTunWgAdapter::new(Arc::clone(&srv_wire.b));

    let srv_opts = Options {
        inet4_address: vec![IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)), 24).unwrap()],
        mtu: 1408,
        ..Options::default()
    };
    let mut srv_stack_opts = StackOptions::new(srv_stack_tun, srv_opts);
    srv_stack_opts.handler = Some(TokioHandlerBridge::new(
        tokio::runtime::Handle::current(),
        Arc::new(EchoTcpServerHandler),
    ));
    let srv_stack = Go::new(srv_stack_opts).unwrap();
    srv_stack.start().unwrap();

    let srv_dev = AwgDevice::new(srv_wg_tun, server_bind, DeviceOptions::default());
    let srv_uapi = format!(
        "private_key={}\njc=2\njmin=30\njmax=60\ns1=16\ns2=20\nh1=50001\nh2=50002\nh3=50003\nh4=50004\npublic_key={}\nallowed_ip=10.88.0.2/32\n",
        hex::encode(server_sk),
        hex::encode(client_pk)
    );
    srv_dev.ipc_set(&srv_uapi).unwrap();
    srv_dev.start();

    // Client side: Outline DeviceConfig -> gen_ipc_string -> AwgStreamDialer
    let yaml_cfg = DeviceConfig {
        private_key: BASE64_STD.encode(client_sk),
        address: vec!["10.88.0.2/24".to_string()],
        dns: vec!["1.1.1.1".to_string()],
        mtu: 1408,
        jc: 2,
        jmin: 30,
        jmax: 60,
        s1: 16,
        s2: 20,
        h1: "50001".to_string(),
        h2: "50002".to_string(),
        h3: "50003".to_string(),
        h4: "50004".to_string(),
        peers: vec![PeerConfig {
            public_key: BASE64_STD.encode(server_pk),
            endpoint: "203.0.113.10:51820".to_string(),
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let ipc = gen_ipc_string(&yaml_cfg).unwrap();
    let prefixes = parse_ip_prefixes(&yaml_cfg.address).unwrap();
    let dialer = AwgStreamDialer::with_bind(
        DialerOptions {
            ipc,
            prefixes,
            mtu: 1408,
            dns: vec![],
        },
        client_bind,
    )
    .await
    .unwrap();

    let cancel = CancelToken::new();
    let dst = Socksaddr::from_socket_addr("1.1.1.1:443".parse().unwrap());
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.dial_stream(&cancel, &dst),
    )
    .await
    .expect("dial_stream timed out")
    .expect("dial_stream failed");

    stream
        .write_all(b"outline-amneziawg-tcp-echo")
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let mut echoed = [0u8; 26];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"outline-amneziawg-tcp-echo");
    drop(stream);

    dialer.close().await.unwrap();
    srv_dev.close().await.unwrap();
    srv_stack.close().unwrap();
}
