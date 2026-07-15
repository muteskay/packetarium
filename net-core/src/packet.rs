use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use pnet_packet::ethernet::{EtherTypes, EthernetPacket};
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::Ipv4Packet;
use pnet_packet::tcp::TcpPacket;
use pnet_packet::udp::UdpPacket;
use pnet_packet::Packet as _;
use serde::{Deserialize, Serialize};

/// Transport / network protocol carried by a captured packet.
///
/// `Other(u8)` holds the raw IPv4 next-level protocol number for anything over
/// IPv4 that isn't TCP or UDP (e.g. ICMP = 1). `Unknown` is used for frames
/// that are valid Ethernet but not IPv4 (e.g. ARP, IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketProtocol {
    Tcp,
    Udp,
    Other(u8),
    Unknown,
}

/// A single captured and parsed frame.
///
/// `raw_bytes` always holds the full original frame as delivered by pcap (never
/// truncated) so it can back a hex-dump view later.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedPacket {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub src_mac: String,
    pub dst_mac: String,
    pub src_ip: Option<Ipv4Addr>,
    pub dst_ip: Option<Ipv4Addr>,
    pub protocol: PacketProtocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub length: usize,
    pub raw_bytes: Vec<u8>,
}

/// Parse a raw Ethernet frame into a [`CapturedPacket`].
///
/// Behaviour on non-Ethernet+IPv4 input (documented choice):
/// * A frame that is not even a valid Ethernet header (too short) returns
///   `None` and logs at debug level — nothing usable to show.
/// * A valid Ethernet frame that is *not* IPv4 (ARP, IPv6, …) returns
///   `Some` with `protocol: Unknown`, MACs filled in, and no IPs/ports. This
///   keeps such frames visible in the capture without crashing the loop.
///
/// This function never panics on malformed or truncated input: every layer is
/// parsed with `pnet`'s checked constructors and short/garbage buffers simply
/// stop the descent, yielding whatever was decoded so far.
pub fn parse_ethernet_frame(data: &[u8], id: u64) -> Option<CapturedPacket> {
    let timestamp = Utc::now();
    let length = data.len();

    let eth = match EthernetPacket::new(data) {
        Some(eth) => eth,
        None => {
            tracing::debug!(id, length, "frame too short to be an Ethernet header; dropping");
            return None;
        }
    };

    let mut packet = CapturedPacket {
        id,
        timestamp,
        src_mac: eth.get_source().to_string(),
        dst_mac: eth.get_destination().to_string(),
        src_ip: None,
        dst_ip: None,
        protocol: PacketProtocol::Unknown,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        length,
        raw_bytes: data.to_vec(),
    };

    // Only IPv4 is decoded further in Stage 1; everything else stays Unknown.
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        dbg!(eth.get_ethertype().to_string());
        tracing::debug!(
            id,
            ethertype = ?eth.get_ethertype(),
            "non-IPv4 frame; recording as Unknown"
        );
        return Some(packet);
    }

    let ipv4 = match Ipv4Packet::new(eth.payload()) {
        Some(ipv4) => ipv4,
        None => {
            tracing::debug!(id, "truncated/invalid IPv4 header; recording MACs only");
            return Some(packet);
        }
    };

    packet.src_ip = Some(ipv4.get_source());
    packet.dst_ip = Some(ipv4.get_destination());

    let next = ipv4.get_next_level_protocol();
    match next {
        IpNextHeaderProtocols::Tcp => {
            packet.protocol = PacketProtocol::Tcp;
            if let Some(tcp) = TcpPacket::new(ipv4.payload()) {
                packet.src_port = Some(tcp.get_source());
                packet.dst_port = Some(tcp.get_destination());
                packet.tcp_flags = Some(tcp.get_flags());
            } else {
                tracing::debug!(id, "truncated TCP header; ports/flags omitted");
            }
        }
        IpNextHeaderProtocols::Udp => {
            packet.protocol = PacketProtocol::Udp;
            if let Some(udp) = UdpPacket::new(ipv4.payload()) {
                packet.src_port = Some(udp.get_source());
                packet.dst_port = Some(udp.get_destination());
            } else {
                tracing::debug!(id, "truncated UDP header; ports omitted");
            }
        }
        other => {
            packet.protocol = PacketProtocol::Other(other.0);
        }
    }

    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hand-built Ethernet + IPv4 + UDP frame (DNS-ish), used to exercise the
    /// happy path without needing a live capture.
    fn sample_udp_frame() -> Vec<u8> {
        let mut f = Vec::new();
        // Ethernet: dst MAC, src MAC, ethertype IPv4 (0x0800)
        f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // dst
        f.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // src
        f.extend_from_slice(&[0x08, 0x00]); // IPv4
        // IPv4 header (20 bytes, IHL=5)
        f.push(0x45); // version 4, IHL 5
        f.push(0x00); // DSCP/ECN
        f.extend_from_slice(&[0x00, 0x24]); // total length = 36
        f.extend_from_slice(&[0x00, 0x00]); // identification
        f.extend_from_slice(&[0x40, 0x00]); // flags (DF) + fragment offset
        f.push(0x40); // TTL 64
        f.push(0x11); // protocol 17 = UDP
        f.extend_from_slice(&[0x00, 0x00]); // header checksum (unchecked here)
        f.extend_from_slice(&[192, 168, 1, 10]); // src IP
        f.extend_from_slice(&[8, 8, 8, 8]); // dst IP
        // UDP header (8 bytes)
        f.extend_from_slice(&[0xC3, 0x50]); // src port 50000
        f.extend_from_slice(&[0x00, 0x35]); // dst port 53
        f.extend_from_slice(&[0x00, 0x08]); // length 8
        f.extend_from_slice(&[0x00, 0x00]); // checksum
        f
    }

    #[test]
    fn parses_ipv4_udp_frame() {
        let frame = sample_udp_frame();
        let pkt = parse_ethernet_frame(&frame, 1).expect("valid frame should parse");
        assert_eq!(pkt.protocol, PacketProtocol::Udp);
        assert_eq!(pkt.src_ip, Some(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(pkt.dst_ip, Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(pkt.src_port, Some(50000));
        assert_eq!(pkt.dst_port, Some(53));
        assert_eq!(pkt.src_mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(pkt.dst_mac, "11:22:33:44:55:66");
        assert_eq!(pkt.length, frame.len());
        assert_eq!(pkt.raw_bytes, frame); // full frame preserved, untruncated
    }

    #[test]
    fn non_ipv4_frame_is_unknown_not_none() {
        // Ethernet frame with ARP ethertype (0x0806) and a few payload bytes.
        let mut frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst (broadcast)
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // src
            0x08, 0x06, // ARP
        ];
        frame.extend_from_slice(&[0x00; 28]); // ARP body
        let pkt = parse_ethernet_frame(&frame, 2).expect("valid ethernet should yield Some");
        assert_eq!(pkt.protocol, PacketProtocol::Unknown);
        assert_eq!(pkt.src_ip, None);
        assert_eq!(pkt.dst_ip, None);
        assert_eq!(pkt.src_port, None);
        assert_eq!(pkt.dst_port, None);
        assert_eq!(pkt.src_mac, "00:11:22:33:44:55");
    }

    #[test]
    fn ipv4_icmp_is_other() {
        let mut frame = sample_udp_frame();
        frame[23] = 0x01; // IPv4 protocol byte -> ICMP (1)
        let pkt = parse_ethernet_frame(&frame, 3).expect("valid frame");
        assert_eq!(pkt.protocol, PacketProtocol::Other(1));
        assert_eq!(pkt.src_port, None);
    }

    #[test]
    fn malformed_and_truncated_never_panics() {
        // Empty, sub-header, exactly-14 (ethernet only), IPv4 claim but no body,
        // and random garbage — none of these may panic.
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x00],
            vec![0x11, 0x22, 0x33], // 3 bytes
            vec![0u8; 13],          // one short of an Ethernet header
            vec![0u8; 14],          // Ethernet header only, ethertype 0x0000
            {
                // Valid IPv4 ethertype but no IP payload at all.
                let mut v = vec![0u8; 12];
                v.extend_from_slice(&[0x08, 0x00]);
                v
            },
            {
                // IPv4 ethertype + a couple stray bytes (truncated IP header).
                let mut v = vec![0u8; 12];
                v.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
                v
            },
            (0..64).map(|i| (i * 7) as u8).collect(), // arbitrary garbage
        ];
        for (i, c) in cases.into_iter().enumerate() {
            // Must return (Some or None) without unwinding.
            let _ = parse_ethernet_frame(&c, i as u64);
        }
    }
}
