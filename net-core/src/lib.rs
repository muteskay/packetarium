//! `net-core` — core networking library for the packet capture & crafting tool.
//!
//! This crate will hold all non-GUI logic:
//!   * **capture** — live packet capture via `pcap` with BPF capture filters
//!   * **parsing** — decoding raw frames (Ethernet → IPv4 → TCP/UDP) via `pnet_packet`
//!   * **building** — manual packet construction and checksum calculation
//!   * **scenarios** — presets and (later) sequenced send scenarios
//!
//! Stage 0 is scaffolding only: no capture, parsing, building, or filtering
//! logic is implemented yet. Those arrive in later stages (see `docs/mvp_plan.md`).

/// Placeholder returning the crate name, so the library has at least one
/// public symbol during the scaffolding stage. Will be removed once real
/// modules land.
pub fn crate_name() -> &'static str {
    "net-core"
}
