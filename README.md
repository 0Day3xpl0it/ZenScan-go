# ZenScan-go

The Go version of [ZenScan](https://github.com/0Day3xpl0it/ZenScan), a network and port scanner.
It is written from scratch with the standard library, including the raw packets.

> **Not usable yet.** The port is in progress: only `zenscan-go --version` works.
> Use the [Python version](https://github.com/0Day3xpl0it/ZenScan) to scan.

> Only scan networks and systems you own or have written permission to test.

## Goal

The same options, exit codes and report formats as the Python ZenScan, documented in its
[README](https://github.com/0Day3xpl0it/ZenScan#options). Both versions are maintained, and
comparison tests keep them in step.

## Progress

| Part | Status |
|---|---|
| Project layout, CI, comparison harness | done |
| Targets, ports, services, banner patterns, timing | done, matches Python |
| Report formats (normal, JSON, XML, greppable) | done, matches Python |
| Connect and UDP scans, host discovery | to do |
| Version detection and scripts | to do |
| Raw scans (Linux) | to do |
| Command line options | to do |
| Release builds | to do |

## Development

Needs Go 1.27 or later.

    go build ./cmd/zenscan-go
    go test ./...

To run the comparison tests, install the Python version, then point `ZENSCAN_PY` at its command
and `ZENSCAN_PYTHON` at the interpreter it was installed into:

    ZENSCAN_PY=$(which zenscan) ZENSCAN_PYTHON=$(which python) go test ./parity

## Licence

MIT, see [LICENSE](LICENSE).
