# Packetarium

A network packet capture and crafting tool written in Rust.

Stack: [`pcap`](https://crates.io/crates/pcap) (capture + BPF filters),
[`pnet_packet`](https://crates.io/crates/pnet_packet) (parsing / building /
checksums), and [`eframe`/`egui`](https://github.com/emilk/egui) (GUI).

See [`docs/mvp_plan.md`](docs/mvp_plan.md) for the staged implementation plan.

## Workspace layout

```
packetarium/
├── Cargo.toml        # workspace manifest (resolver 2)
├── net-core/         # library crate: capture / parsing / building / scenarios
│   ├── Cargo.toml
│   └── src/lib.rs
└── net-gui/          # binary crate: egui GUI, depends on net-core (path dep)
    ├── Cargo.toml
    └── src/main.rs
```

## Build & run

```sh
# Build the whole workspace
cargo build --workspace

# Launch the GUI
cargo run -p net-gui
```

This opens an empty window titled **"Packet Tool"**. At this stage (Stage 0)
the project is scaffolding only — no capture, parsing, or packet-building logic
is implemented yet.

## System dependency: libpcap

The `pcap` crate links against the system **libpcap** library. On Linux you
need the *development* package, which provides the `libpcap.so` linker symlink
and headers:

| Distro            | Package         |
| ----------------- | --------------- |
| Fedora / RHEL     | `libpcap-devel` |
| Debian / Ubuntu   | `libpcap-dev`   |
| Arch              | `libpcap`       |

```sh
# Fedora
sudo dnf install libpcap-devel
```

> **Note (Stage 0):** the scaffolding compiles and runs *without* the dev
> package, because no `pcap` symbol is referenced yet. The moment capture code
> lands (Stage 1) the link step will fail with:
>
> ```
> rust-lld: error: unable to find library -lpcap
> ```
>
> Install `libpcap-devel` (Fedora) / `libpcap-dev` (Debian) before Stage 1.

## Privileges

Live packet capture and sending raw packets require elevated privileges. Run
the built binary either as root:

```sh
sudo ./target/debug/net-gui
```

or grant the binary the `CAP_NET_RAW` (and typically `CAP_NET_ADMIN`)
capability so it can capture without full root:

```sh
sudo setcap cap_net_raw,cap_net_admin+eip ./target/debug/net-gui
```

Without these privileges the GUI still launches, but interface enumeration and
capture will fail (this will be surfaced as a user-facing error in a later
stage, not a panic).
