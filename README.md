# IPK-ZETA: Packet Sniffer

A command-line network packet sniffer built in C++ using `libpcap`. Captures and displays packets on a specified network interface, with filtering support for various protocols and ports.

**Author:** Martin Božko  
**Login:** xbozko01  
**Date:** 22.04.2024

---

## Requirements

- Linux (uses Linux-specific headers such as `<netinet/igmp.h>`)
- `libpcap` development library
- C++17 or later
- Root / `sudo` privileges (required for raw packet capture)

Install `libpcap` on Debian/Ubuntu:

```bash
sudo apt install libpcap-dev
```

---

## Build

```bash
g++ -std=c++17 -o ipk-sniffer main.cpp -lpcap
```

---

## Usage

```
sudo ./ipk-sniffer -i <interface> [options]
```

Run without arguments, or with `-i` / `--interface` alone, to list available network interfaces:

```bash
sudo ./ipk-sniffer
sudo ./ipk-sniffer -i
```

---

## Options

| Option | Description |
|---|---|
| `-i`, `--interface <name>` | Network interface to sniff on (required). Omit value to list interfaces. |
| `-t`, `--tcp` | Capture TCP segments. |
| `-u`, `--udp` | Capture UDP datagrams. |
| `-p`, `--port <number>` | Filter TCP/UDP by port (source or destination). Requires `-t` or `-u`. |
| `--port-source <number>` | Filter TCP/UDP by source port only. Requires `-t` or `-u`. |
| `--port-destination <number>` | Filter TCP/UDP by destination port only. Requires `-t` or `-u`. |
| `--icmp4` | Capture ICMPv4 packets. |
| `--icmp6` | Capture ICMPv6 echo request/reply packets. |
| `--ndp` | Capture NDP packets (Router/Neighbor Solicit & Advert, Redirect). |
| `--mld` | Capture MLD packets (Listener Query, Report, Reduction). |
| `--arp` | Capture ARP frames. |
| `--igmp` | Capture IGMP packets. |
| `-n <number>` | Number of packets to capture (default: 1). |
| `-h`, `--help` | Print help and exit. |

---

## Examples

List available interfaces:
```bash
sudo ./ipk-sniffer -i
```

Capture 10 TCP packets on `eth0`:
```bash
sudo ./ipk-sniffer -i eth0 --tcp -n 10
```

Capture UDP packets on port 53 (DNS):
```bash
sudo ./ipk-sniffer -i eth0 --udp --port 53
```

Capture UDP with a specific source port:
```bash
sudo ./ipk-sniffer -i eth0 --udp --port-source 12345
```

Capture ARP and ICMPv4 packets:
```bash
sudo ./ipk-sniffer -i eth0 --arp --icmp4 -n 5
```

Capture NDP and MLD (IPv6 neighbour discovery and multicast):
```bash
sudo ./ipk-sniffer -i eth0 --ndp --mld
```

---

## Output Format

Each captured packet is printed with the following fields:

```
timestamp: <RFC3339 timestamp with milliseconds>
src MAC:   <source MAC address>
dst MAC:   <destination MAC address>
frame length: <bytes>
src IP:    <source IP address>
dst IP:    <destination IP address>
src port:  <source port>      (TCP/UDP only)
dst port:  <destination port> (TCP/UDP only)
packet type: <protocol>
extra packet info: <additional info> (where applicable)

0x0000: 45 00 00 3c ...   E..<...
...
```

Timestamps follow [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339) (`YYYY-MM-DDTHH:MM:SS.mmmZ`).  
The byte dump shows the hex representation alongside printable ASCII characters; non-printable bytes are displayed as `.`.

### Supported Packet Types

| Type | Details |
|---|---|
| `TCP` / `TCPv6` | Source and destination ports displayed |
| `UDP` / `UDPv6` | Source and destination ports displayed |
| `ICMPv4` | ICMP type code shown as extra info |
| `ICMPv6` | Specific sub-type shown (echo request/reply, NDP, MLD) |
| `ARP` | MAC addresses only (no IP/port) |
| `IGMP` | Multicast group address shown as extra info |

---

## Argument Constraints

- `--port`, `--port-source`, and `--port-destination` require at least one of `--tcp` or `--udp`.
- `--port` cannot be combined with `--port-source` or `--port-destination` (redundant).
- Port numbers must be in the range `0–65535`.
- Each flag may only be specified once; duplicates cause an error.
- `-n` must be a non-negative integer.

---

## Signal Handling

Press `Ctrl+C` to stop capture at any time. The sniffer handles `SIGINT` and exits cleanly.

---

## Known Limitations

- Only Ethernet (`DLT_EN10MB` / `DLT_EN3MB`) interfaces are supported.
- IPv6 extension headers are not parsed; only the first `Next Header` field is inspected.
- ICMP type codes are printed as raw integers rather than human-readable names.
- IPv6 source/destination addresses contain a bug in the current code: both `ip_source_address` and `ip_destination_address` are set from `ip6_dst` (see `handle_packets`).

---

## License

This project was developed as part of the IPK course. See your institution's academic guidelines regarding reuse and redistribution.
