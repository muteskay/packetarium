use std::net::IpAddr;

use chrono::{DateTime, Utc};
use pcap::Linktype;
use pnet_packet::ethernet::{EtherType, EtherTypes, EthernetPacket};
use pnet_packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet_packet::ipv4::Ipv4Packet;
use pnet_packet::ipv6::Ipv6Packet;
use pnet_packet::sll::SLLPacket;
use pnet_packet::sll2::SLL2Packet;
use pnet_packet::tcp::TcpPacket;
use pnet_packet::udp::UdpPacket;
use pnet_packet::Packet as _;
use serde::{Deserialize, Serialize};

/// libpcap's `DLT_RAW` for this platform — bare IP with no link header, which
/// is what a live capture on a Linux TUN/VPN interface reports.
///
/// This is *not* [`Linktype::RAW`]: that constant is 101, the `LINKTYPE_RAW`
/// value used inside savefiles, and `pcap_datalink()` never returns it on Linux
/// (101 isn't even a valid DLT there). libpcap picks the DLT by platform the
/// same way this does, so both encodings must route to the raw-IP parser or TUN
/// packets get dropped as an unsupported link type.
#[cfg(target_os = "openbsd")]
const DLT_RAW: Linktype = Linktype(14);
#[cfg(not(target_os = "openbsd"))]
const DLT_RAW: Linktype = Linktype(12);

/// Transport / network protocol carried by a captured packet.
///
/// `Other(u8)` holds the raw IP next-level protocol number for anything over
/// IPv4/IPv6 that isn't TCP or UDP (e.g. ICMP = 1). `Unknown` is used for link
/// frames that carry no IP payload we decode (e.g. ARP over Ethernet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketProtocol {
    Tcp,
    Udp,
    Other(u8),
    Unknown,
}

/// A single captured and parsed packet.
///
/// `raw_bytes` always holds the full original buffer as delivered by pcap
/// (never truncated, and never just the network-layer slice) so it can back a
/// hex-dump view later.
///
/// MAC addresses are `None` for link types that have no Ethernet header —
/// TUN/RAW packets never carry fabricated MACs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedPacket {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub src_mac: Option<String>,
    pub dst_mac: Option<String>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub protocol: PacketProtocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub length: usize,
    pub raw_bytes: Vec<u8>,
}

impl CapturedPacket {
    /// A packet with only the frame-wide facts filled in: everything the link
    /// type and layers above it contribute is decoded on top of this.
    fn new(data: &[u8], id: u64) -> Self {
        CapturedPacket {
            id,
            timestamp: Utc::now(),
            src_mac: None,
            dst_mac: None,
            src_ip: None,
            dst_ip: None,
            protocol: PacketProtocol::Unknown,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            length: data.len(),
            // The complete original pcap buffer, not the network-layer payload.
            raw_bytes: data.to_vec(),
        }
    }
}

/// Parse one packet exactly as the capture's link type describes it.
///
/// The link type must come from `Capture::get_datalink()` — the packet format
/// is never guessed from the interface name.
///
/// Routing:
/// * [`Linktype::ETHERNET`] — Ethernet header, then its network payload.
/// * `DLT_RAW` / [`Linktype::RAW`] — no link header; the leading IP version
///   nibble selects IPv4 or IPv6. This is what Linux TUN/VPN interfaces
///   deliver. Both raw encodings are accepted; see [`DLT_RAW`].
/// * [`Linktype::IPV4`] / [`Linktype::IPV6`] — no link header, family fixed by
///   the link type itself.
/// * [`Linktype::LINUX_SLL`] / [`Linktype::LINUX_SLL2`] — Linux cooked capture
///   (the `any` interface).
///
/// Returns `None` for link types we don't decode, and for buffers with nothing
/// usable in them (see the "`None` vs `Some`" rule below).
///
/// # `None` vs `Some`
///
/// `Some` means we identified *something* worth showing:
/// * Link types with a header of their own (Ethernet, SLL) yield `Some` as soon
///   as that header parses, even when the payload is not IP — MACs alone are
///   useful, so such frames stay visible with `protocol: Unknown`.
/// * Link types that are bare IP (RAW, IPV4, IPV6) have no such header, so the
///   IP header *is* the identity: if it doesn't decode there is nothing to show
///   and the packet is dropped with a debug log.
///
/// This function never panics on malformed or truncated input: every layer is
/// parsed with `pnet`'s checked constructors, and short/garbage buffers simply
/// stop the descent, yielding whatever was decoded so far.
pub fn parse_captured_packet(data: &[u8], linktype: Linktype, id: u64) -> Option<CapturedPacket> {
    match linktype {
        Linktype::ETHERNET => parse_ethernet_frame(data, id),
        // Live captures report DLT_RAW; savefiles carry LINKTYPE_RAW (101).
        DLT_RAW | Linktype::RAW => parse_raw_ip_packet(data, id),
        Linktype::IPV4 => {
            let mut packet = CapturedPacket::new(data, id);
            parse_ipv4_into(data, id, &mut packet).then_some(packet)
        }
        Linktype::IPV6 => {
            let mut packet = CapturedPacket::new(data, id);
            parse_ipv6_into(data, id, &mut packet).then_some(packet)
        }
        Linktype::LINUX_SLL => parse_sll_frame(data, id),
        Linktype::LINUX_SLL2 => parse_sll2_frame(data, id),
        other => {
            tracing::debug!(
                id,
                linktype = other.0,
                "unsupported link type; dropping packet"
            );
            None
        }
    }
}

/// Parse a raw Ethernet frame into a [`CapturedPacket`].
///
/// Returns `None` only when the buffer is too short to hold an Ethernet header.
/// A valid frame whose payload isn't IP (ARP, …) yields `Some` with the MACs
/// filled in and `protocol: Unknown`.
pub fn parse_ethernet_frame(data: &[u8], id: u64) -> Option<CapturedPacket> {
    let mut packet = CapturedPacket::new(data, id);

    let eth = match EthernetPacket::new(data) {
        Some(eth) => eth,
        None => {
            tracing::debug!(
                id,
                length = packet.length,
                "frame too short to be an Ethernet header; dropping"
            );
            return None;
        }
    };

    packet.src_mac = Some(eth.get_source().to_string());
    packet.dst_mac = Some(eth.get_destination().to_string());

    parse_network_into(eth.get_ethertype(), eth.payload(), id, &mut packet);
    Some(packet)
}

/// Parse a bare IP packet with no link header, as delivered by TUN/VPN
/// interfaces ([`Linktype::RAW`]). The IP version nibble picks the family.
fn parse_raw_ip_packet(data: &[u8], id: u64) -> Option<CapturedPacket> {
    let version = data.first()? >> 4;
    let mut packet = CapturedPacket::new(data, id);

    let decoded = match version {
        4 => parse_ipv4_into(data, id, &mut packet),
        6 => parse_ipv6_into(data, id, &mut packet),
        other => {
            tracing::debug!(id, version = other, "raw packet is neither IPv4 nor IPv6");
            false
        }
    };

    decoded.then_some(packet)
}

/// Parse a Linux cooked-mode (v1) frame: a 16-byte pseudo-header whose
/// `protocol` field plays the role of an ethertype. Cooked captures carry no
/// destination MAC, so MACs stay `None`.
fn parse_sll_frame(data: &[u8], id: u64) -> Option<CapturedPacket> {
    let mut packet = CapturedPacket::new(data, id);

    let sll = match SLLPacket::new(data) {
        Some(sll) => sll,
        None => {
            tracing::debug!(
                id,
                "frame too short for a Linux cooked (SLL) header; dropping"
            );
            return None;
        }
    };

    parse_network_into(sll.get_protocol(), sll.payload(), id, &mut packet);
    Some(packet)
}

/// Parse a Linux cooked-mode v2 frame (20-byte pseudo-header).
fn parse_sll2_frame(data: &[u8], id: u64) -> Option<CapturedPacket> {
    let mut packet = CapturedPacket::new(data, id);

    let sll = match SLL2Packet::new(data) {
        Some(sll) => sll,
        None => {
            tracing::debug!(
                id,
                "frame too short for a Linux cooked v2 (SLL2) header; dropping"
            );
            return None;
        }
    };

    parse_network_into(sll.get_protocol_type(), sll.payload(), id, &mut packet);
    Some(packet)
}

/// Decode the network layer named by `ethertype` out of a link payload.
///
/// Shared by every link type that prefixes its payload with an ethertype
/// (Ethernet, SLL, SLL2). Anything other than IPv4/IPv6 leaves `packet` at
/// `protocol: Unknown`.
fn parse_network_into(ethertype: EtherType, payload: &[u8], id: u64, packet: &mut CapturedPacket) {
    match ethertype {
        EtherTypes::Ipv4 => {
            parse_ipv4_into(payload, id, packet);
        }
        EtherTypes::Ipv6 => {
            parse_ipv6_into(payload, id, packet);
        }
        other => {
            tracing::debug!(id, ethertype = ?other, "non-IP payload; recording as Unknown");
        }
    }
}

/// Decode an IPv4 datagram into `packet`, then descend into TCP/UDP.
///
/// Returns whether the IPv4 header itself decoded; a truncated transport header
/// still counts as success (addresses and protocol were recovered).
fn parse_ipv4_into(data: &[u8], id: u64, packet: &mut CapturedPacket) -> bool {
    let ipv4 = match Ipv4Packet::new(data) {
        Some(ipv4) => ipv4,
        None => {
            tracing::debug!(id, "truncated/invalid IPv4 header");
            return false;
        }
    };

    packet.src_ip = Some(IpAddr::V4(ipv4.get_source()));
    packet.dst_ip = Some(IpAddr::V4(ipv4.get_destination()));
    parse_transport_into(ipv4.get_next_level_protocol(), ipv4.payload(), id, packet);
    true
}

/// Decode an IPv6 datagram into `packet`, then descend into TCP/UDP.
///
/// Extension headers are not walked: a packet whose next header is an extension
/// (fragment, hop-by-hop, …) is recorded as [`PacketProtocol::Other`] with that
/// header's number and no ports.
fn parse_ipv6_into(data: &[u8], id: u64, packet: &mut CapturedPacket) -> bool {
    let ipv6 = match Ipv6Packet::new(data) {
        Some(ipv6) => ipv6,
        None => {
            tracing::debug!(id, "truncated/invalid IPv6 header");
            return false;
        }
    };

    packet.src_ip = Some(IpAddr::V6(ipv6.get_source()));
    packet.dst_ip = Some(IpAddr::V6(ipv6.get_destination()));
    parse_transport_into(ipv6.get_next_header(), ipv6.payload(), id, packet);
    true
}

/// Decode the TCP/UDP header out of an IP payload, shared by both families.
fn parse_transport_into(
    protocol: IpNextHeaderProtocol,
    payload: &[u8],
    id: u64,
    packet: &mut CapturedPacket,
) {
    match protocol {
        IpNextHeaderProtocols::Tcp => {
            packet.protocol = PacketProtocol::Tcp;
            if let Some(tcp) = TcpPacket::new(payload) {
                packet.src_port = Some(tcp.get_source());
                packet.dst_port = Some(tcp.get_destination());
                packet.tcp_flags = Some(tcp.get_flags());
            } else {
                tracing::debug!(id, "truncated TCP header; ports/flags omitted");
            }
        }
        IpNextHeaderProtocols::Udp => {
            packet.protocol = PacketProtocol::Udp;
            if let Some(udp) = UdpPacket::new(payload) {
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
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    /// An IPv4 + UDP datagram (DNS-ish): 192.168.1.10:50000 -> 8.8.8.8:53.
    fn ipv4_udp_datagram() -> Vec<u8> {
        let mut d = Vec::new();
        // IPv4 header (20 bytes, IHL=5)
        d.push(0x45); // version 4, IHL 5
        d.push(0x00); // DSCP/ECN
        d.extend_from_slice(&[0x00, 0x1c]); // total length = 28
        d.extend_from_slice(&[0x00, 0x00]); // identification
        d.extend_from_slice(&[0x40, 0x00]); // flags (DF) + fragment offset
        d.push(0x40); // TTL 64
        d.push(0x11); // protocol 17 = UDP
        d.extend_from_slice(&[0x00, 0x00]); // header checksum (unchecked here)
        d.extend_from_slice(&[192, 168, 1, 10]); // src IP
        d.extend_from_slice(&[8, 8, 8, 8]); // dst IP
                                            // UDP header (8 bytes)
        d.extend_from_slice(&[0xC3, 0x50]); // src port 50000
        d.extend_from_slice(&[0x00, 0x35]); // dst port 53
        d.extend_from_slice(&[0x00, 0x08]); // length 8
        d.extend_from_slice(&[0x00, 0x00]); // checksum
        d
    }

    /// An IPv6 + TCP segment: [2001:db8::1]:1234 -> [2001:db8::2]:443.
    fn ipv6_tcp_datagram() -> Vec<u8> {
        let mut d = Vec::new();
        // IPv6 header (40 bytes)
        d.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version 6, TC/flow 0
        d.extend_from_slice(&[0x00, 0x14]); // payload length = 20 (TCP header)
        d.push(0x06); // next header 6 = TCP
        d.push(0x40); // hop limit 64
        d.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        d.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
        // TCP header (20 bytes)
        d.extend_from_slice(&[0x04, 0xd2]); // src port 1234
        d.extend_from_slice(&[0x01, 0xbb]); // dst port 443
        d.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // sequence
        d.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ack
        d.push(0x50); // data offset 5, reserved
        d.push(0x02); // flags = SYN
        d.extend_from_slice(&[0xff, 0xff]); // window
        d.extend_from_slice(&[0x00, 0x00]); // checksum
        d.extend_from_slice(&[0x00, 0x00]); // urgent pointer
        d
    }

    /// Wrap `payload` in an Ethernet header with the given ethertype.
    fn with_ethernet(ethertype: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // dst
        f.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // src
        f.extend_from_slice(&ethertype);
        f.extend_from_slice(payload);
        f
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    // --- Ethernet: behaviour preserved from before TUN support ---------------

    #[test]
    fn parses_ethernet_ipv4_udp_frame() {
        let frame = with_ethernet([0x08, 0x00], &ipv4_udp_datagram());
        let pkt = parse_captured_packet(&frame, Linktype::ETHERNET, 1).expect("valid frame parses");

        assert_eq!(pkt.protocol, PacketProtocol::Udp);
        assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
        assert_eq!(pkt.dst_ip, Some(v4(8, 8, 8, 8)));
        assert_eq!(pkt.src_port, Some(50000));
        assert_eq!(pkt.dst_port, Some(53));
        assert_eq!(pkt.src_mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(pkt.dst_mac.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(pkt.length, frame.len());
        assert_eq!(pkt.raw_bytes, frame); // full frame preserved, untruncated
    }

    #[test]
    fn non_ip_ethernet_frame_is_unknown_not_none() {
        // Ethernet frame with ARP ethertype (0x0806) and a few payload bytes.
        let frame = with_ethernet([0x08, 0x06], &[0x00; 28]);
        let pkt =
            parse_captured_packet(&frame, Linktype::ETHERNET, 2).expect("valid ethernet is Some");

        assert_eq!(pkt.protocol, PacketProtocol::Unknown);
        assert_eq!(pkt.src_ip, None);
        assert_eq!(pkt.dst_ip, None);
        assert_eq!(pkt.src_port, None);
        assert_eq!(pkt.dst_port, None);
        assert_eq!(pkt.src_mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn ethernet_ipv4_icmp_is_other() {
        let mut datagram = ipv4_udp_datagram();
        datagram[9] = 0x01; // IPv4 protocol byte -> ICMP (1)
        let frame = with_ethernet([0x08, 0x00], &datagram);
        let pkt = parse_captured_packet(&frame, Linktype::ETHERNET, 3).expect("valid frame");

        assert_eq!(pkt.protocol, PacketProtocol::Other(1));
        assert_eq!(pkt.src_port, None);
    }

    #[test]
    fn ethernet_truncated_ip_keeps_macs() {
        // Valid Ethernet header claiming IPv4, but the IP header is truncated.
        let frame = with_ethernet([0x08, 0x00], &[0x45, 0x00]);
        let pkt = parse_captured_packet(&frame, Linktype::ETHERNET, 4).expect("MACs are usable");

        assert_eq!(pkt.src_mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(pkt.src_ip, None);
        assert_eq!(pkt.protocol, PacketProtocol::Unknown);
    }

    #[test]
    fn ethernet_ipv6_tcp_is_parsed() {
        let frame = with_ethernet([0x86, 0xdd], &ipv6_tcp_datagram());
        let pkt = parse_captured_packet(&frame, Linktype::ETHERNET, 5).expect("valid frame");

        assert_eq!(pkt.protocol, PacketProtocol::Tcp);
        assert_eq!(pkt.src_ip, Some(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert_eq!(pkt.dst_port, Some(443));
        assert_eq!(pkt.src_mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn ethernet_frame_shorter_than_header_is_none() {
        let frame = vec![0u8; 13]; // one short of an Ethernet header
        assert!(parse_captured_packet(&frame, Linktype::ETHERNET, 6).is_none());
    }

    // --- RAW / TUN ----------------------------------------------------------

    /// Both encodings libpcap uses for "bare IP": the platform `DLT_RAW` that a
    /// live TUN capture reports, and `LINKTYPE_RAW` (101) from savefiles.
    const RAW_LINKTYPES: [Linktype; 2] = [DLT_RAW, Linktype::RAW];

    #[test]
    fn live_tun_dlt_raw_is_recognised() {
        // Regression guard: `pcap::Linktype::RAW` is 101 (the savefile
        // encoding), but `get_datalink()` on a Linux TUN device returns
        // DLT_RAW = 12. Matching only the former drops every TUN packet.
        assert_ne!(DLT_RAW, Linktype::RAW, "the two raw encodings differ");

        let datagram = ipv4_udp_datagram();
        let pkt = parse_captured_packet(&datagram, DLT_RAW, 9)
            .expect("a live TUN capture's link type must parse as raw IP");
        assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
        assert_eq!(pkt.src_mac, None);
    }

    #[test]
    fn parses_raw_ipv4_udp_packet() {
        for linktype in RAW_LINKTYPES {
            let datagram = ipv4_udp_datagram();
            let pkt =
                parse_captured_packet(&datagram, linktype, 10).expect("valid raw IPv4 parses");
            assert_eq!(pkt.protocol, PacketProtocol::Udp);
            assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
            assert_eq!(pkt.src_port, Some(50000));
            assert_eq!(pkt.src_mac, None);
        }

        let datagram = ipv4_udp_datagram();
        let pkt = parse_captured_packet(&datagram, Linktype::RAW, 10).expect("valid raw IPv4");

        assert_eq!(pkt.protocol, PacketProtocol::Udp);
        assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
        assert_eq!(pkt.dst_ip, Some(v4(8, 8, 8, 8)));
        assert_eq!(pkt.src_port, Some(50000));
        assert_eq!(pkt.dst_port, Some(53));
        // No Ethernet header on a TUN interface: no fabricated MACs.
        assert_eq!(pkt.src_mac, None);
        assert_eq!(pkt.dst_mac, None);
        assert_eq!(pkt.raw_bytes, datagram); // whole pcap buffer, not just the payload
        assert_eq!(pkt.length, datagram.len());
    }

    #[test]
    fn parses_raw_ipv6_tcp_packet() {
        let datagram = ipv6_tcp_datagram();
        let pkt = parse_captured_packet(&datagram, Linktype::RAW, 11).expect("valid raw IPv6");

        assert_eq!(pkt.protocol, PacketProtocol::Tcp);
        assert_eq!(pkt.src_ip, Some(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert_eq!(pkt.dst_ip, Some(IpAddr::V6("2001:db8::2".parse().unwrap())));
        assert_eq!(pkt.src_port, Some(1234));
        assert_eq!(pkt.dst_port, Some(443));
        assert_eq!(pkt.tcp_flags, Some(0x02)); // SYN
        assert_eq!(pkt.src_mac, None);
        assert_eq!(pkt.dst_mac, None);
        assert_eq!(pkt.raw_bytes, datagram);
    }

    #[test]
    fn raw_ipv4_is_not_mistaken_for_ethernet() {
        // The bytes an Ethernet parser would read as MACs are really the IP
        // header — proof the link type, not the layout, drives the decision.
        let datagram = ipv4_udp_datagram();
        let as_raw = parse_captured_packet(&datagram, Linktype::RAW, 12).expect("raw parses");
        let as_eth = parse_captured_packet(&datagram, Linktype::ETHERNET, 12).expect("eth parses");

        assert_eq!(as_raw.src_ip, Some(v4(192, 168, 1, 10)));
        assert!(as_raw.src_mac.is_none());
        assert!(as_eth.src_mac.is_some()); // misparsed, which is why linktype matters
        assert_eq!(as_eth.src_ip, None);
    }

    #[test]
    fn raw_with_unknown_ip_version_is_none() {
        // Version nibble 7: neither IPv4 nor IPv6, nothing usable to report.
        let mut datagram = ipv4_udp_datagram();
        datagram[0] = 0x75;
        assert!(parse_captured_packet(&datagram, Linktype::RAW, 13).is_none());
    }

    #[test]
    fn raw_malformed_and_truncated_never_panics() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x45],                         // IPv4 version only
            vec![0x60],                         // IPv6 version only
            vec![0x45, 0x00, 0x00],             // truncated IPv4 header
            ipv4_udp_datagram()[..14].to_vec(), // IPv4 header cut in half
            ipv6_tcp_datagram()[..20].to_vec(), // IPv6 header cut in half
            {
                // Valid IPv4 header, but the UDP header is truncated away.
                let mut v = ipv4_udp_datagram();
                v.truncate(24);
                v
            },
            (0..64).map(|i| (i * 7) as u8).collect(), // arbitrary garbage
        ];
        for (i, c) in cases.into_iter().enumerate() {
            // Must return (Some or None) without unwinding.
            let _ = parse_captured_packet(&c, Linktype::RAW, i as u64);
        }
    }

    #[test]
    fn raw_ipv4_with_truncated_udp_keeps_addresses() {
        let mut datagram = ipv4_udp_datagram();
        datagram.truncate(24); // IPv4 header + 4 bytes of a UDP header
        let pkt = parse_captured_packet(&datagram, Linktype::RAW, 14).expect("IPs are usable");

        assert_eq!(pkt.protocol, PacketProtocol::Udp);
        assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
        assert_eq!(pkt.src_port, None); // header too short to trust
        assert_eq!(pkt.dst_port, None);
    }

    // --- Explicit IPv4 / IPv6 link types ------------------------------------

    #[test]
    fn parses_explicit_ipv4_linktype() {
        let datagram = ipv4_udp_datagram();
        let pkt = parse_captured_packet(&datagram, Linktype::IPV4, 20).expect("valid IPv4");

        assert_eq!(pkt.protocol, PacketProtocol::Udp);
        assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
        assert_eq!(pkt.dst_port, Some(53));
        assert_eq!(pkt.src_mac, None);
    }

    #[test]
    fn explicit_ipv4_linktype_does_not_sniff_version() {
        // Link type says IPv4, so it is parsed as IPv4 regardless of the nibble;
        // this buffer is short for the IHL it claims, so it fails to decode.
        assert!(parse_captured_packet(&[0x60, 0x00], Linktype::IPV4, 21).is_none());
    }

    #[test]
    fn parses_explicit_ipv6_linktype() {
        let datagram = ipv6_tcp_datagram();
        let pkt = parse_captured_packet(&datagram, Linktype::IPV6, 22).expect("valid IPv6");

        assert_eq!(pkt.protocol, PacketProtocol::Tcp);
        assert_eq!(pkt.dst_ip, Some(IpAddr::V6("2001:db8::2".parse().unwrap())));
        assert_eq!(pkt.src_mac, None);
    }

    #[test]
    fn truncated_explicit_ipv6_is_none() {
        assert!(parse_captured_packet(&[0x60, 0x00, 0x00], Linktype::IPV6, 23).is_none());
    }

    // --- Linux cooked capture (`any`) ---------------------------------------

    #[test]
    fn parses_linux_sll_ipv4() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x00, 0x00]); // packet type
        frame.extend_from_slice(&[0x00, 0x01]); // ARPHRD ethernet
        frame.extend_from_slice(&[0x00, 0x06]); // address length
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00]); // address
        frame.extend_from_slice(&[0x08, 0x00]); // protocol IPv4
        frame.extend_from_slice(&ipv4_udp_datagram());

        let pkt = parse_captured_packet(&frame, Linktype::LINUX_SLL, 30).expect("valid SLL");
        assert_eq!(pkt.protocol, PacketProtocol::Udp);
        assert_eq!(pkt.src_ip, Some(v4(192, 168, 1, 10)));
        assert_eq!(pkt.dst_port, Some(53));
    }

    #[test]
    fn parses_linux_sll2_ipv6() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x86, 0xdd]); // protocol IPv6
        frame.extend_from_slice(&[0x00, 0x00]); // reserved
        frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x02]); // interface index
        frame.extend_from_slice(&[0x00, 0x01]); // ARPHRD ethernet
        frame.push(0x00); // packet type
        frame.push(0x06); // address length
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00]); // address
        frame.extend_from_slice(&ipv6_tcp_datagram());

        let pkt = parse_captured_packet(&frame, Linktype::LINUX_SLL2, 31).expect("valid SLL2");
        assert_eq!(pkt.protocol, PacketProtocol::Tcp);
        assert_eq!(pkt.src_ip, Some(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert_eq!(pkt.dst_port, Some(443));
    }

    // --- Unsupported link types ---------------------------------------------

    #[test]
    fn unsupported_link_types_are_dropped() {
        let datagram = ipv4_udp_datagram();
        for linktype in [
            Linktype::NULL,
            Linktype::IEEE802_11,
            Linktype::LOOP,
            Linktype(1234), // not a real link type at all
        ] {
            assert!(
                parse_captured_packet(&datagram, linktype, 40).is_none(),
                "link type {} should be dropped, not guessed at",
                linktype.0
            );
        }
    }
}
