# ZenScan-go

The Go version of [ZenScan](https://github.com/0Day3xpl0it/ZenScan), a network and port scanner. It is
written from scratch with the Go standard library alone, including the raw packets, and builds into a
single program with nothing to install beside it.

Both versions take the same options, use the same exit codes and write the same reports. Comparison
tests keep them in step.

> Only scan networks and systems you own or have written permission to test.

## Install

With Go 1.27 or later, this downloads, builds and installs the latest release:

    go install github.com/0Day3xpl0it/ZenScan-go/cmd/zenscan-go@latest

`zenscan-go` goes into your Go bin folder (`go env GOPATH`, then `bin`); add that folder to your
`PATH` to run it from anywhere. Run the same command again to update. For the smallest program, add
`-trimpath -ldflags="-s -w"` after `go install`; the release builds are made that way.

Without Go, download the program for your system from the
[Releases page](https://github.com/0Day3xpl0it/ZenScan-go/releases): Windows, Linux and macOS, each for
Intel (`amd64`) and ARM (`arm64`). Check the download against `SHA256SUMS` from the same page:

    sha256sum -c SHA256SUMS --ignore-missing        # Linux
    shasum -a 256 -c SHA256SUMS --ignore-missing    # macOS
    Get-FileHash .\zenscan-go-windows-amd64.exe     # Windows PowerShell; compare with SHA256SUMS

## Releases

Pushing a version tag such as `v1.1.0` runs the tests, builds the programs with SHA-256 checksums and
attaches them to a GitHub release. `./build.sh` builds the same files locally. The tag has to match the
version the program prints (`zenscan-go --version`), which is the version of the Python ZenScan it matches.

## Usage

    zenscan-go [options] targets...

    zenscan-go 192.168.1.0/24 -sn                  # host discovery
    zenscan-go 192.168.1.0/24 -F -sV --open        # top 100 TCP ports with versions
    zenscan-go 192.168.1.10 -p 1-1024,8080 --reason
    zenscan-go 192.168.1.10 -sU -F                 # common UDP ports
    zenscan-go 192.168.1.10 -sT -sU -p T:22,80,U:53,161
    zenscan-go 192.168.1.10 -A --script all -oN scan.txt -oX scan.xml -oJ scan.json -oG scan.gnmap

## Options

Run `zenscan-go -h` for the built-in help.

### Targets

Targets can be IPv4 or IPv6 addresses, hostnames, CIDR blocks (`192.168.1.0/24`) or IPv4 octet ranges (`192.168.1-3.10,20-25`). One run covers at most 65536 targets.

| Option | Meaning |
|---|---|
| `targets` | One or more targets, separated by spaces |
| `-iL FILE`, `--input-list FILE` | Read targets from a file, one per line; lines starting with `#` are ignored |
| `--exclude LIST` | Comma-separated targets or CIDRs to leave out; CIDRs of any size are accepted |

### Host discovery

| Option | Meaning |
|---|---|
| `-sn` | Discovery only, no port scan |
| `-Pn` | Skip discovery and treat every target as up |
| `-PS PORTS` | TCP ports used for discovery (default `80,443,22,21,25,3389`) |
| `-n`, `--no-dns` | Skip reverse DNS lookups |

ICMP ping is also used when run as root, or as administrator on Windows.

### Scan types

| Option | Meaning | Needs |
|---|---|---|
| `-sT` | TCP connect scan (default) | |
| `-sU` | UDP scan; on its own it skips TCP, add `-sT` to scan both | |
| `-sS` | TCP SYN scan; falls back to `-sT` if raw scans are unavailable | Linux, root, IPv4 |
| `-sF` | TCP FIN scan | Linux, root, IPv4 |
| `-sN` | TCP NULL scan | Linux, root, IPv4 |
| `-sX` | TCP Xmas scan | Linux, root, IPv4 |
| `-sA` | TCP ACK scan (shows which ports are filtered) | Linux, root, IPv4 |
| `-sW` | TCP Window scan | Linux, root, IPv4 |

### Ports

| Option | Meaning |
|---|---|
| `-p SPEC`, `--ports SPEC` | Ports to scan: `22,80,443`, `1-1024`, `-1024`, `8000-`, `-` for all, or `T:80,U:53` to set the protocol |
| `-F`, `--fast` | The top 100 TCP ports, or 24 common UDP ports |
| `--top-ports N` | The N most common ports; beyond the built-in list (112 TCP, 24 UDP) it adds low-numbered ports |
| `-r`, `--sequential` | Scan ports in order instead of randomly |

Without `-p`, `-F` or `--top-ports`, ZenScan scans the top 100 TCP ports (24 for UDP). `-p` takes priority over the other two.

### Service, script and OS detection

| Option | Meaning |
|---|---|
| `-sV`, `--version-detect` | Probe open TCP ports for service and version information |
| `-sC` | Run the default scripts |
| `--script LIST` | Comma-separated script names, `default` or `all` |
| `-O`, `--os-detect` | Guess the operating system from banners, services and TTL |
| `-A` | Same as `-O -sV -sC` |

| Script | What it does | In `default` |
|---|---|---|
| `http-title` | Page title of web services | yes |
| `http-headers` | First HTTP response headers | no |
| `banner` | First line of the service banner (banners are collected by `-sV`) | yes |
| `ftp-anon` | Tries an anonymous FTP login | yes |
| `redis-info` | Redis version, or whether it asks for authentication | yes |
| `ssl-cert` | TLS certificate details and fingerprint | yes |
| `smtp-commands` | Commands offered by a mail server | yes |

### Timing and performance

| Option | Meaning |
|---|---|
| `-T 0` to `-T 5` | Timing template, from slowest to fastest (default 3); `-T4` also works |
| `--max-rate N` | Send no more than N probes per second across all hosts |
| `--max-retries N` | Number of retries for TCP connect probes |
| `--scan-delay SECONDS` | Gap between port probes to the same host |
| `--randomize-hosts` | Scan targets in random order |
| `-g PORT`, `--source-port PORT` | Source port for raw scans |

| Template | Name | Connections | First timeout | Retries | Scan delay | Hosts at once |
|---|---|---|---|---|---|---|
| `-T0` | paranoid | 1 | 5 s | 2 | 300 s | 1 |
| `-T1` | sneaky | 5 | 3 s | 2 | 15 s | 2 |
| `-T2` | polite | 25 | 2 s | 2 | 0.4 s | 8 |
| `-T3` | normal | 200 | 1.5 s | 1 | none | 64 |
| `-T4` | aggressive | 500 | 0.75 s | 1 | none | 64 |
| `-T5` | insane | 1000 | 0.35 s | 0 | none | 64 |

### Output

| Option | Meaning |
|---|---|
| `-oN FILE` | Write the normal text report |
| `-oX FILE` | Write XML |
| `-oJ FILE` | Write JSON |
| `-oG FILE` | Write the greppable format |
| `--open` | Show only open or possibly open ports, and leave hosts without any out of the text report |
| `--reason` | Show why each port is in its state |
| `-v`, `--verbose` | Show progress; may be repeated |
| `-V`, `--version` | Print the version and exit |
| `-h`, `--help` | Print help and exit |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | No targets, a report could not be written, or a host could not be scanned |
| 2 | Invalid option or value, or another error |
| 130 | Interrupted with Ctrl-C |

## Behaviour notes

- One connection budget (set by `-T`) is shared by all hosts, including discovery probes.
- `-T0` to `-T2` send discovery probes one at a time.
- `--max-rate` also covers raw probes and ICMP pings.
- The scan delay (`-T0` to `-T2`, `--scan-delay`) does not cover `-sV` or script connections.
- If no reverse-DNS lookup finishes for a whole DNS timeout, waiting hosts are reported without a name.
- Control characters are removed from every report format.
- A host that cannot be scanned is reported with status `error`; the others are still reported.
- The connection budget is lowered to fit the open-file limit. Running out of local resources is reported as an error, never as a filtered port or a down host.

## Windows notes

- Without admin rights discovery uses TCP only, so quiet devices may look down. Use `-Pn`.
- Windows can take about 2 s to report a refused connection, so closed TCP ports may show as `filtered`.
- A VPN can block the LAN. Enable its "Allow LAN connections" option if every host looks down.

## Differences from the Python version

- Error messages start with `zenscan-go:`, and the `-h` text is laid out differently.
- `-g` values above 65535 are rejected with exit code 2.
- Certificate details come from Go's parser; a certificate it refuses to parse shows only its fingerprint.
- On Windows, scanning `127.0.0.1` reports closed ports as `closed`, where Python reports `filtered`:
  Go skips the 2 s connection retry on loopback addresses. Other addresses match.

## Development

Needs Go 1.27 or later.

    go build ./cmd/zenscan-go
    go test ./...              # tests use local servers only

To run the comparison tests, install the Python version, then point `ZENSCAN_PY` at its command
and `ZENSCAN_PYTHON` at the interpreter it was installed into:

    ZENSCAN_PY=$(which zenscan) ZENSCAN_PYTHON=$(which python) go test ./parity

## Licence

MIT, see [LICENSE](LICENSE).
