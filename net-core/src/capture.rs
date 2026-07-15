use crossbeam_channel::Sender;
use pcap::{Active, Capture, Device};

use crate::packet::{parse_ethernet_frame, CapturedPacket};

/// Snapshot length: capture whole frames (max standard we care about) so
/// `raw_bytes` is never truncated.
const SNAPLEN: i32 = 65_535;

/// Read timeout in milliseconds. Keeps the blocking loop responsive so a
/// caller can observe shutdown / channel closure reasonably promptly instead
/// of blocking indefinitely inside libpcap.
const READ_TIMEOUT_MS: i32 = 100;

/// Errors that can occur while listing interfaces or capturing.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    /// The requested interface name was not present in `pcap::Device::list()`.
    #[error("network interface '{0}' not found (see the interface list for valid names)")]
    InterfaceNotFound(String),

    /// libpcap refused to open the device for lack of privileges.
    #[error(
        "permission denied opening interface '{interface}': \
         run with sudo (e.g. `sudo -E cargo run -p net-core --example capture_cli`) \
         or grant the binary CAP_NET_RAW \
         (`sudo setcap cap_net_raw,cap_net_admin+eip <binary>`). \
         underlying pcap error: {source}"
    )]
    PermissionDenied {
        interface: String,
        source: pcap::Error,
    },

    /// Any other error surfaced by libpcap.
    #[error("pcap error: {0}")]
    Pcap(#[from] pcap::Error),
}

/// A network interface as reported by libpcap, in a GUI-friendly shape.
#[derive(Debug, Clone)]
pub struct NetworkInterface {
    pub name: String,
    pub description: Option<String>,
    pub is_loopback: bool,
    pub is_up: bool,
    pub is_running: bool,
}

impl From<&Device> for NetworkInterface {
    fn from(d: &Device) -> Self {
        NetworkInterface {
            name: d.name.clone(),
            description: d.desc.clone(),
            is_loopback: d.flags.is_loopback(),
            is_up: d.flags.is_up(),
            is_running: d.flags.is_running(),
        }
    }
}

/// List the network interfaces available for capture.
pub fn list_interfaces() -> Result<Vec<NetworkInterface>, CaptureError> {
    let devices = Device::list()?;
    Ok(devices.iter().map(NetworkInterface::from).collect())
}

/// Open a live capture on `interface` with promiscuous mode, a full-frame
/// snaplen, and a short read timeout.
///
/// Returns [`CaptureError::InterfaceNotFound`] if the name isn't among the
/// listed devices, and [`CaptureError::PermissionDenied`] with an actionable
/// message when libpcap reports a privilege problem.
pub fn open_capture(interface: &str) -> Result<Capture<Active>, CaptureError> {
    // Pre-check for a clean "not found" instead of an opaque pcap message.
    let devices = Device::list()?;
    if !devices.iter().any(|d| d.name == interface) {
        return Err(CaptureError::InterfaceNotFound(interface.to_string()));
    }

    let inactive = Capture::from_device(interface)?
        .promisc(true)
        .snaplen(SNAPLEN)
        .timeout(READ_TIMEOUT_MS);

    inactive.open().map_err(|e| classify_open_error(interface, e))
}

/// Map a raw pcap open() error onto our richer [`CaptureError`], detecting the
/// permission case (which libpcap reports as a generic `PcapError(String)`).
fn classify_open_error(interface: &str, err: pcap::Error) -> CaptureError {
    if let pcap::Error::PcapError(ref msg) = err {
        let m = msg.to_ascii_lowercase();
        // libpcap phrases the privilege failure several ways depending on the
        // capture backend, e.g.:
        //   "You don't have permission to capture on that device ..."
        //   "socket: Operation not permitted"
        //   "Attempt to create packet socket failed - CAP_NET_RAW may be required"
        let permission_like = m.contains("permission")
            || m.contains("not permitted")
            || m.contains("cap_net_raw")
            || m.contains("packet socket failed");
        if permission_like {
            return CaptureError::PermissionDenied {
                interface: interface.to_string(),
                source: err,
            };
        }
    }
    CaptureError::Pcap(err)
}

/// Run the blocking capture loop on `interface`, sending every successfully
/// parsed frame through `tx`.
///
/// Intended to be run on its own thread by the caller:
/// ```no_run
/// # use crossbeam_channel::unbounded;
/// # use net_core::capture::run_capture;
/// let (tx, rx) = unbounded();
/// let handle = std::thread::spawn(move || run_capture("eth0", tx));
/// # drop((rx, handle));
/// ```
///
/// Behaviour:
/// * pcap read-timeout errors ([`pcap::Error::TimeoutExpired`]) are ignored and
///   the loop continues — they are the expected result of the read timeout on a
///   quiet interface, not a failure.
/// * If the receiver is dropped (`tx.send` fails), the loop exits with `Ok(())`:
///   the consumer has gone away, which is a normal shutdown, not an error.
/// * [`pcap::Error::NoMorePackets`] also ends the loop with `Ok(())`.
/// * Any other pcap error (interface removed, etc.) is returned as `Err`.
pub fn run_capture(interface: &str, tx: Sender<CapturedPacket>) -> Result<(), CaptureError> {
    let mut cap = open_capture(interface)?;
    let mut next_id: u64 = 0;

    loop {
        match cap.next_packet() {
            Ok(frame) => {
                if let Some(packet) = parse_ethernet_frame(frame.data, next_id) {
                    next_id += 1;
                    if tx.send(packet).is_err() {
                        // Receiver dropped: normal shutdown.
                        tracing::debug!("capture channel closed by receiver; stopping capture loop");
                        return Ok(());
                    }
                }
            }
            // Expected on a quiet interface with our read timeout — keep going.
            Err(pcap::Error::TimeoutExpired) => continue,
            // End of a (finite) source; nothing more to read.
            Err(pcap::Error::NoMorePackets) => return Ok(()),
            // Genuine failure (interface closed/removed, etc.).
            Err(e) => return Err(CaptureError::Pcap(e)),
        }
    }
}
