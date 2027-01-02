# namesieve™

namesieve™: yet another name filter

A declarative DNS filter that can replace the filter of Pi-hole. It gives the same block decisions as Pi-hole.

It answers DNS queries: block decisions, local records and their PTR records, local names, a cache and upstream servers. It has no DHCP server. It can read the leases and local records of a Pi-hole that serves DHCP.

- [Design](docs/design.md)
- [Repo rules](AGENTS.md)
- [Issues](https://github.com/namesieve/namesieve/issues)
- [Example config](examples/config.toml)

## Compared with Pi-hole

Measured 2027-01-02 with `namesieve` 0.2.20. Both servers ran in an LXC with 1 core and 512 MiB, each with `unbound` as the local resolver. Both had the settings of a typical Pi-hole (12 lists, 1.8 million domains, DNSSEC validation on, DHCP off). One of the lists was not available, for both servers. Pi-hole had its rate limit off. The host runs Proxmox VE on an 8-core AMD Ryzen 7 CPU. Pi-hole was core v6.7 and FTL v6.9.1; the script installs the latest release.

`dnsperf` sent the load from a second machine on the same network: 90 popular names and 10 blocked names over UDP, after a warm-up. Each speed and latency value is the median of 3 runs, with the range. Each memory value is one measurement. `namesieve` ran with the unit in `deploy/systemd`, and with `dns.udp_replies_per_second = 0`, because all queries came from one address. In the load test, the rate limit of `journald` dropped most lines of its query log.

| Measure | namesieve | Pi-hole |
|---|---|---|
| Queries per second | **67 000** (67 000 to 68 000) | 28 000 (19 000 to 29 000) |
| Latency p50 at 25 queries per second | 0.23 ms (0.22 to 0.23) | 0.23 ms (0.20 to 0.23) |
| Latency p99 at 25 queries per second | 0.50 ms (0.43 to 0.57) | 0.55 ms (0.41 to 1.78) |
| Memory of the LXC after the warm-up | 117 MiB | 118 MiB |
| Memory of the LXC after the load test | **119 MiB**, no swap | 444 MiB, plus 121 MiB of swap |

The memory values do not include the file cache. A reload of the lists had a peak of 212 to 224 MiB in `namesieve`, with the file cache. The load test sends much more traffic than a small network does.

| | namesieve | Pi-hole |
|---|---|---|
| Pros | DNSSEC signing of local records. DNS over TLS for clients and upstream. TLS 1.3 only, and post-quantum only except for list downloads. Prometheus metrics. Flat memory. Protection against DNS rebinding, on by default. Limits for the connections and the UDP replies of each client. | Web UI and REST API. DHCP server. Rules by MAC address with no other server. Rate limit for each client. |
| Cons | No web UI, no DHCP. | No DNSSEC signing. No DNS over TLS for clients. |

**Blocking.** The two made the same decision in each group for 942 names from the StevenBlack and OISD lists, and for 199 names from the `hole.cert.pl` list.

To run it again, make the zip file in the Pi-hole web UI (Settings, Teleporter) and unpack it outside the repository. The script makes two containers on the Proxmox VE host.

```sh
make build
PVE=root@pve.example bench/lxc.sh all <export> <state-dir>
PVE=root@pve.example bench/lxc.sh down <export> <state-dir>
```

## Commands

```sh
# Answer DNS queries until SIGTERM or SIGINT.
namesieve serve config.toml

# Validate a config file.
namesieve check config.toml

# Show the decision for a domain and its cause.
namesieve compare --pihole http://pihole.example/api --config config.toml names.txt
namesieve explain ads.example.com --config config.toml [--client <ip|mac>] [--type <A|AAAA|OTHER>]
```

The exit code is 0 for a completed command, also when the domain is blocked. It is 1 for an error.

`namesieve --version` shows the release. A build that is not a release ends with `-dev`. `namesieve --build-info` shows the commit and the UTC time of the build. A `-dirty` commit had local changes.

`serve` downloads the lists that have a `url` and keeps a copy of each in `downloads.directory`. If a list has no copy yet, `serve` waits for the first download before it listens, at most `downloads.start_wait_seconds`. `explain` reads that copy. It does not download. Run it as the user of `serve` or as root, because no other user can read the copies.

`namesieve lights-out --config config.toml --enable kids` blocks all names for a group, except its allowed names. `--disable` ends this.

With `[peer]`, a second instance gets each `lights-out` change, and the two report a different config, list or version (see [Sync](docs/design.md#sync-between-two-instances)).

`[metrics]` gives a Prometheus page, and each query gives one JSON line on standard output. The Grafana dashboard is `deploy/grafana/namesieve.json`.

With `[[forwards]]`, the DHCP server answers the names of the LAN and the PTR queries of the networks, at once and for each VLAN (see [Forward](docs/design.md#forward-the-lan-to-the-dhcp-server)).

With `[leases]`, the lease of a client selects its groups, and the names of the devices get an answer. The local DNS records of Pi-hole answer too.

[`deploy/systemd/namesieve.service`](deploy/systemd/namesieve.service) runs the server with few rights (see [Service](docs/design.md#service)).

With `[update]`, [`namesieve-update.timer`](deploy/systemd/namesieve-update.timer) installs new releases from GitHub or from a local directory, and goes back if one is not healthy (see [Updates](docs/design.md#updates)).

`serve` needs at least one address in `dns.listen` and one server in `dns.upstreams`. It validates DNSSEC if `dns.dnssec` is on. It reads the config again on SIGHUP.

## Releases

All releases are alpha releases for now: the config and the behavior can change between two versions. GitHub shows them as pre-releases.

The [releases](https://github.com/namesieve/namesieve/releases) have these programs for Debian 13 or later:

| File | Computer |
|---|---|
| `namesieve-<version>-x86_64-linux-gnu` | 64-bit Intel and AMD |
| `namesieve-<version>-aarch64-linux-gnu` | 64-bit ARM, for example a Raspberry Pi 4. |

A release also has the systemd unit and `namesieve-<version>-licenses.tar.gz`, with the license of namesieve and those of the dependencies.

### On a Raspberry Pi 4

Load test on 2027-01-02 with `namesieve` 0.2.20, on a Raspberry Pi 4 with Debian 13. The settings and the names were the same as in the comparison with Pi-hole. The server had one core of the CPU and a low priority, because the board also did other work. `dnsperf` ran on two other cores of the same board. So the latency has no network time: do not compare it with the values above. Each speed and latency value is the median of 3 runs, with the range.

| Measure | Result |
|---|---|
| Queries per second, on one core | 16 600 (16 400 to 17 100) |
| Latency p50 at 25 queries per second | 0.56 ms (0.52 to 0.68) |
| Latency p99 at 25 queries per second | 0.86 ms (0.80 to 0.90) |
| Memory of the process after the warm-up | 77 MiB |
| Memory of the process after the load test | 77 MiB, no swap |
| Largest memory of the process in a reload of the lists | 202 MiB |

Measured on 2026-12-26 and 2026-12-27, on the same type of board. One instance served a small test network, with 11 lists.

| Measure | Result |
|---|---|
| CPU in the first 35 minutes, with the start | 0.75% of one core |
| AES-256-GCM, messages of 512 bytes | 42 MB/s on one core |
| ChaCha20-Poly1305, messages of 512 bytes | 248 MB/s on one core |
| ECDSA P-384 signatures | 932 each second on one core |

`openssl speed` measured the last three rows of this table. The CPU has no AES instructions, but this has little effect in a small network: 1000 encrypted messages each second use about 1.2% of one core.

### Check the files of a release

Check the files of a release before you install them. You need OpenSSL 3.5 or later (Debian 13 has it) and [`deploy/release.pub.pem`](deploy/release.pub.pem) from this repo, not from the release.

```sh
openssl pkeyutl -verify -rawin -pubin -inkey release.pub.pem -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --check --strict SHA256SUMS
```

In a clone, `scripts/ci/release.sh verify <dir>` does the same. See [Releases](docs/design.md#releases) in the design.

## Build and test

Each tool runs in a container. You need Docker and `make`.

| Target | Action |
|---|---|
| `make ci` | All checks |
| `make test` | Rust tests |
| `make e2e` | [End-to-end scenarios](e2e/test_scenarios.md) |
| `make e2e-docs` | Format the scenarios and write `test_scenarios.md` |
| `make fmt`, `make lint` | Format and lint the Rust code |
| `make bench` | Index benchmark with two million entries |
| `make build` | Release binary |
| `make release` | The files of a release for your computer in `dist/`, without a signature |
| `make e2e-release` | End-to-end scenarios with the program in `dist/` |
| `make lock` | Update `Cargo.lock` |
| `make cargo-audit` | Check `Cargo.lock` for known advisories |

## History

Developed in a private repository since December 2026, with the help of AI tools. Each public release is one commit.

## Security

Report a security problem with the private vulnerability report of GitHub: open the Security tab of this repository and select "Report a vulnerability". Do not open a public issue for it.

## License

Copyright (C) 2026-2027 spudster23, the author of namesieve. See [NOTICE](NOTICE).

namesieve is free software under the [GNU Affero General Public License 3.0](LICENSE) (`AGPL-3.0-only`).

## Trademarks

namesieve™ is a trademark of its author. It is not a registered trademark.

This project is not affiliated with or endorsed by Pi-hole. Pi-hole is a registered trademark of Pi-hole LLC. This project names Pi-hole only to say which product it is compatible with.
