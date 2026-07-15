//! `net-core` — core networking library for the packet capture & crafting tool.
//!
//! This crate holds all non-GUI logic:
//!   * [`capture`] — live packet capture via `pcap`
//!   * [`packet`] — the parsed-packet data model and frame parser

pub mod capture;
pub mod packet;

pub use capture::{list_interfaces, run_capture, CaptureError, NetworkInterface};
pub use packet::{parse_captured_packet, parse_ethernet_frame, CapturedPacket, PacketProtocol};
