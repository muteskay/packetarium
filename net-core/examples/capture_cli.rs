//! Manual verification harness for the Stage 1 capture pipeline.
//!
//! Lists interfaces, picks one (CLI arg or a sensible default), spawns the
//! capture thread, and prints each parsed `CapturedPacket` until a small limit
//! or a timeout is reached.
//!
//! Run (needs privileges to capture):
//!
//! ```sh
//! cargo build -p net-core --example capture_cli
//! sudo -E ./target/debug/examples/capture_cli                     # auto-pick iface
//! sudo -E ./target/debug/examples/capture_cli eth0              # explicit iface
//! ```
//!
//! Set `RUST_LOG=net_core=debug` to see per-frame parser debug logs.

use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, RecvTimeoutError};
use net_core::capture::{list_interfaces, run_capture};
use net_core::packet::{CapturedPacket, PacketProtocol};

/// Stop after this many packets so the example terminates on its own.
const MAX_PACKETS: usize = 100;
/// ...or after this long, whichever comes first.
const MAX_DURATION: Duration = Duration::from_secs(15);

fn main() {
    // `tracing` logs go to stderr; controlled via RUST_LOG (default: warn).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug")),
        )
        .with_writer(std::io::stderr)
        .init();

    let interfaces = match list_interfaces() {
        Ok(i) => i,
        Err(e) => {
            eprintln!("error: could not list interfaces: {e}");
            std::process::exit(1);
        }
    };

    println!("Available interfaces:");
    for iface in &interfaces {
        let desc = iface.description.as_deref().unwrap_or("");
        let flags = format!(
            "{}{}{}",
            if iface.is_up { "UP " } else { "" },
            if iface.is_running { "RUNNING " } else { "" },
            if iface.is_loopback { "LOOPBACK " } else { "" },
        );
        println!("  {:<16} [{}] {}", iface.name, flags.trim(), desc);
    }
    println!();

    // Choose interface: CLI arg, else first non-loopback running device, else first.
    let chosen = match std::env::args().nth(1) {
        Some(name) => name,
        None => pick_default(&interfaces).unwrap_or_else(|| {
            eprintln!("error: no capture interfaces available");
            std::process::exit(1);
        }),
    };
    println!("Capturing on '{chosen}' (up to {MAX_PACKETS} packets or {MAX_DURATION:?})...\n");

    let (tx, rx) = unbounded::<CapturedPacket>();
    let iface = chosen.clone();
    let handle = thread::spawn(move || run_capture(&iface, tx));

    let mut count = 0usize;
    let deadline = Instant::now() + MAX_DURATION;
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(pkt) => {
                print_packet(&pkt);
                count += 1;
                if count >= MAX_PACKETS {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                // Capture thread may have died (e.g. permission error) before
                // producing anything — surface that promptly.
                if handle.is_finished() || Instant::now() >= deadline {
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    // Drop the receiver so a still-running capture loop stops on its next send.
    drop(rx);

    // If the capture thread has ended, report why (this is how permission and
    // other fatal errors reach the user with an actionable message).
    if handle.is_finished() {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                eprintln!("\ncapture ended with error:\n  {e}");
                std::process::exit(1);
            }
            Err(_) => {
                eprintln!("\ncapture thread panicked");
                std::process::exit(1);
            }
        }
    }

    println!("\nDone. Captured {count} packet(s).");
}

/// Prefer the first non-loopback, running interface; fall back to the first.
fn pick_default(interfaces: &[net_core::capture::NetworkInterface]) -> Option<String> {
    interfaces
        .iter()
        .find(|i| !i.is_loopback && i.is_running)
        .or_else(|| interfaces.iter().find(|i| !i.is_loopback))
        .or_else(|| interfaces.first())
        .map(|i| i.name.clone())
}

fn print_packet(p: &CapturedPacket) {
    let proto = match p.protocol {
        PacketProtocol::Tcp => "TCP".to_string(),
        PacketProtocol::Udp => "UDP".to_string(),
        PacketProtocol::Other(n) => format!("IPproto({n})"),
        PacketProtocol::Unknown => "non-IP".to_string(),
    };
    let src = fmt_endpoint(p.src_ip, p.src_port);
    let dst = fmt_endpoint(p.dst_ip, p.dst_port);
    let flags = p
        .tcp_flags
        .map(|f| format!(" flags=0x{f:02x}"))
        .unwrap_or_default();
    // TUN/RAW packets have no MACs at all; only mention them when present.
    let macs = match (&p.src_mac, &p.dst_mac) {
        (Some(src), Some(dst)) => format!(" [{src} -> {dst}]"),
        _ => String::new(),
    };

    println!(
        "#{:<4} {} {:<8} {:>47} -> {:<47} len={}{}{}",
        p.id,
        p.timestamp.format("%H:%M:%S%.3f"),
        proto,
        src,
        dst,
        p.length,
        flags,
        macs,
    );
}

fn fmt_endpoint(ip: Option<std::net::IpAddr>, port: Option<u16>) -> String {
    match (ip, port) {
        // Bracket IPv6 so the port stays readable: [2001:db8::1]:443.
        (Some(ip @ std::net::IpAddr::V6(_)), Some(port)) => format!("[{ip}]:{port}"),
        (Some(ip), Some(port)) => format!("{ip}:{port}"),
        (Some(ip), None) => ip.to_string(),
        _ => "-".to_string(),
    }
}
