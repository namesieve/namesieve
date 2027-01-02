# namesieve v1 design

Status: approved. The block decisions were corrected after a check of the Pi-hole source.

Items marked **(proposal)** are design choices that are not confirmed.

## Intent

Replace the Pi-hole DNS filter with a small Rust service. The goals are:

- Rust, for memory safety.
- Declarative configuration.
- Prometheus metrics, so that Grafana replaces the Pi-hole UI.
- No web UI.
- The same block list results as Pi-hole.

This is a hobby project. It must still be safe for a home network that depends on it.

## Goals

1. Give the same block decision as Pi-hole for the same lists, rules, client and domain.
2. Read all policy from one file that is kept in git.
3. Show why a domain is blocked, from the CLI and from the log.
4. Continue to answer queries when a list download or the lease source fails.

## Non-goals for v1

- A DHCP server. Pi-hole continues to serve DHCP.
- A Terraform provider or a write API.
- A web UI.
- DoH service to clients.
- Deployment and cutover. They get a separate design.

## Anti-goals

- A bad config file or a failed download stops DNS.
- A lease problem gives a device a less strict tier than it must have.
- Real household names, MAC addresses or query logs enter this repo. Test data is synthetic.

## Approaches

| Approach | Trade-off | Result |
|---|---|---|
| Blocky (Go) | Works now. It matched Pi-hole in a test, but it cannot match clients by MAC address. | Not chosen |
| Rust daemon on the `hickory-dns` libraries | We own the filter and the policy. The libraries own the DNS protocol. | **Chosen** |
| Full DNS server in Rust | We also write the protocol code, with no gain for the goals. | Not chosen |

The design is a Rust service. The use of `hickory-dns` is a **(proposal)**. The stable version on 2026-12-25 is 0.26.4.

## Structure (proposal)

One Cargo workspace with two crates:

- `namesieve-core`: list parser, rule engine, config model. It has no network code, so tests are fast.
- `namesieve`: the daemon and the CLI in one binary.

Query path:

1. Find the client: source IP address, then MAC address, then groups.
2. Answer from local DNS records if a record exists.
3. Decide on the queried name. If it is blocked, return `0.0.0.0` or `::`.
4. Answer from the cache, or forward the query to an upstream server.
5. Unless the name is allowed, decide on each CNAME, HTTPS and SVCB target in the answer. Block the answer if a target is blocked.
6. Write the metrics and the log entry.

The cache holds upstream answers, not decisions, because tiers share the cache.

### CLI

- `namesieve serve`: start the daemon.
- `namesieve check <config>`: validate a config file. The exit code is not zero after an error. Each command that reads the config prints a warning for a client subnet with host bits.
- `namesieve update --config <file>`: install a newer release (see "Updates"). `--force` does not ask the peer, and tries a version again that was not healthy.
- `namesieve explain <domain> --client <ip|mac>`: show the decision and the list or rule that caused it. For a blocked query, show the reply type.
- `namesieve compare --pihole <url> --config <file> <names>`: compare decisions and client groups with a live Pi-hole. The names file has one domain on each line. `--password-file` gives the password of the Pi-hole API. The exit code is not zero after a difference.

## Configuration (proposal)

The format is TOML. The daemon reloads on `SIGHUP`. It validates the full file first, and keeps the old config after an error.

```toml
[dns]
listen = ["0.0.0.0:53"]
upstreams = ["tls://9.9.9.10"]

[leases]
source = "pihole"
url = "http://pihole.example/api"
password_file = "/run/secrets/pihole"   # optional
ca_file = "pihole-ca.pem"               # optional
record_domains = ["lab.example"]        # optional, see "Local DNS records of Pi-hole"

[[forwards]]                            # optional, see "Forward the LAN to the DHCP server"
server = "192.0.2.1"
domains = ["home.example"]
networks = ["192.0.2.0/24"]

[peer]                                  # optional, see "Sync between two instances"
listen = "192.0.2.2:8853"
address = "192.0.2.3:8853"
certificate = "own.pem"
key = "own.key"
peer_certificate = "peer.pem"

[update]                                # optional, see "Updates"
token_file = "/etc/namesieve/github-token"
order = "first"
check_allowed = "example.org"
check_blocked = "ads.example.com"
check_local = "nas.home.example"

[groups.default]
[groups.adults]

[[clients]]
match = "02:00:00:00:00:01"             # MAC address, IP address or subnet
groups = ["adults"]

[[lists]]
name = "hosts"                          # optional, for the logs and the metrics
url = "https://lists.example/hosts"
groups = ["default", "adults"]

[[rules]]
action = "deny"
regex = '(\.|^)example\.com$'
groups = ["default"]

[[records]]
name = "nas.home.example"
ip = "192.0.2.10"

[[records]]
name = "files.home.example"
cname = "nas.home.example"              # or txt = "...", or srv = { port = 445, target = "..." }
# mx, caa, https, svcb, tlsa and sshfp take the zone file form:
# mx = "10 mail.home.example."

[[records]]
name = "*.apps.example"                 # all names below apps.example
ip = "192.0.2.11"
```

## Block decisions

Pi-hole is the reference. Where this text and Pi-hole v6 differ, Pi-hole is correct. This section was checked against the FTL v6.9.1 source.

List formats:

- Hosts files and plain domains: each entry matches the exact name.
- ABP `||domain^` in a block list: the entry matches the domain and all its subdomains.
- ABP `@@||domain^` in an allow list: the entry matches the domain and all its subdomains. In a block list, this entry is not valid.
- An entry that is not valid is counted and ignored. The daemon warns if a list has no usable entries.

A list has the action `block` or `allow`. The default is `block`.

The first match in this order decides:

1. Allow rule, exact or regex: allow the query.
2. Special domain: block the query.
3. Exact deny rule: block the query.
4. Allow list: allow the query.
5. Block list: block the query.
6. Deny regex rule: block the query.
7. No match: continue.

Lights out is a mode of a group (`lights_out = true`). Pi-hole does not have it. For a client in such a group, a query with no allow match is blocked at step 7. So are its CNAME targets, because only an allowed name goes upstream. If one group of a client is in lights out, the client is in lights out. Local records and device names still answer.

`namesieve lights-out --config <file> --enable <group>` (or `--disable`) changes the running server at once. The switch is saved in `downloads.directory` and has priority over the config, also after a restart. Without a flag, the command shows all groups. With a peer, the change goes to the second instance too. The command uses the socket `control.sock` in that directory, which only the user of `serve` can open. If the saved file is damaged, `serve` logs a warning and the config decides, so that DNS stays up.

If step 1 or step 4 allows a name, the daemon does not check the CNAME targets of that query. If there is no match, it checks each CNAME target with the same order. An allowed target stops the checks.

If no CNAME target has a match, the daemon also checks the target of each HTTPS and SVCB record, each on its own. One blocked target blocks the full answer. Pi-hole v6.9.1 does not check these targets. Without this check, a tracker can use such a record in place of a CNAME, and give its addresses as hints.

Special domains, each with a config switch that is on by default:

| Domain | Reply | Purpose |
|---|---|---|
| `use-application-dns.net` (A and AAAA only) | NXDOMAIN | Tells Firefox not to use DoH by default |
| `mask.icloud.com`, `mask-h2.icloud.com` | NXDOMAIN | Stops iCloud Private Relay, which bypasses the filter |
| `resolver.arpa` and its subdomains | NODATA | RFC 9462 |

Client policy:

- A client gets the lists and rules of all its groups.
- An IP address or subnet entry has priority over a MAC address entry. The longest subnet prefix has priority. The groups of two entries are not combined.
- A client that is not listed gets the `default` group only. A listed client does not get `default` unless the config says so.

Known differences from Pi-hole:

- No client match by host name, and no `_esni.` check.
- The Rust `regex` crate does not support back-references. `check` rejects them.
- `check` rejects the Pi-hole extensions `;querytype`, `;reply` and `;invert`.

## Dependencies

Each dependency is pinned by a hash. A name or version alone is not sufficient.

| Dependency | Pin |
|---|---|
| Rust crates | `Cargo.lock` checksum. Only crates from crates.io: no `git` sources, because they have no checksum. |
| Python packages (tests) | `uv.lock` hashes |
| Container images | `tag@sha256:digest`, in the `Makefile` |
| GitHub actions | Commit hash, in `.github/workflows` |
| Rust tools (`clippy`, `rustfmt`, `cargo-audit`) | SHA-256 of each archive, in `scripts/ci/rust-tools.sha256` |

- Builds and tests use the lock files as they are (`cargo --locked`, `uv sync --locked`).
- A tool that is not in a lock file or an image does not run in a build.
- Change a lock file only with `make lock`, or with a pull request of Dependabot (`.github/dependabot.yml`). Audit it for CVEs after each change.
- `make cargo-audit` checks `Cargo.lock` against the RustSec advisories. GitHub runs it for each pull request, each push to `main` and each day. It checks the `hickory` fork as the crates.io release with the same version.

## Lists

`serve` reads the lists that have a `path` and the last good copy of each list that has a `url`. If each list has a copy, it listens at once and downloads in the background. If a list with a `url` has no copy, it first tries one download of each list. It waits at most `downloads.start_wait_seconds`, then listens.

| Item | Value |
|---|---|
| `downloads.directory` | `list-cache`, relative to the config file. One file for each URL. |
| `downloads.interval_seconds` | 86400 |
| `downloads.start_wait_seconds` | 30. With 0, `serve` does not wait. |
| After a failed download | The next try is after 300 seconds, or after the interval if it is shorter. |
| Good copy | A download with at least one usable entry. An error reply, a web page or an empty list does not replace the copy. |
| Much smaller list | A download with less than half the entries of the copy does not replace it for 7 days after the last good download. This does not apply to a copy with fewer than 100 entries. The next try is after the interval. |
| Panic in a pass | The downloader writes the cause and tries again, the same as after a failed download. |
| New index | Built in the background from all lists, then used in one step. Lists with a `path` are read again. |
| Much larger list | A download with more than 100000 entries and more than 4 times the entries of the copy does not replace it for the same 7 days. |
| Limits of one list | 120 seconds, 64 MiB, 2 million entries, and 48 MiB of names |
| Limits of all lists | 4 million entries and 96 MiB of names. If the lists do not fit together, the smaller ones come first, so that a very large list cannot push them out. Two or more very large lists can still push out a good list that is larger than each of them. |
| List above a limit | A download does not replace the copy. A file or copy is not used, and `serve` starts without it and writes a warning. |
| HTTPS | The server certificate must chain to a public root. A URL with `http` gives a warning, because the network can change the list. |

Before the first successful download, a list with a `url` blocks nothing. In that state the next try after a failed download is after 10 seconds. The time doubles for each try, up to 300 seconds or the interval. After a list that is too large, the next try is after the interval.

A host that uses only its own `namesieve` cannot find the list servers before `namesieve` listens. The first try then fails, and the next try succeeds.

A typical set of lists has about 1.9 million entries. With 4 million entries, `serve` used 336 MiB at the peak of an update and 150 MiB after it. The memory of the cache is not in these values.

## Client identity from Pi-hole DHCP

The Pi-hole v6 API supplies two read-only sources for the devices:

- `GET /api/dhcp/leases`: MAC address, IP address, host name and expiry time.
- `GET /api/config/dhcp`: static reservations in `dhcp.hosts`.

Facts:

- Only one Pi-hole serves DHCP. A Pi-hole that does not serve DHCP can have old leases, so do not read them.
- A lease can be only a few minutes long, so read the leases often.
- The API can work with or without a password. The design supports both.

Behavior:

1. Read both sources at startup, and then every `leases.interval_seconds` (30). Without a copy, `serve` waits at most 5 seconds for the first read before it listens.
2. If an unknown IP address sends a query, request one early read. Limit early reads to one every 5 seconds.
3. An active lease has priority over a static reservation for the same IP address.
4. If the API fails, keep the last map in memory and on disk. Remove each entry 10 minutes after its lease expires. A reply with more than 10,000 leases, or with more than 20,000 fields in the reservations, is also an error.
5. If no entry exists, use the neighbor table for an IPv6 client (see "IPv6 clients"). If this has no entry, use the `default` group. Make this group the strictest tier.
6. A device name answers A, AAAA and PTR, also with `dns.local_domain` appended. A local record has priority. A name with a dot from a device is ignored.
7. A device selects its own name, so the name of a lease is ignored, with a warning, in these cases:
   - A reservation has the name, and it is not for this device. The MAC addresses must be equal. If one of the two has no MAC address (a reservation by client identifier, or a DHCPv6 lease), the address must be equal. A reservation with a full name counts with its first label, as in dnsmasq.
   - A record has the name, also with `dns.local_domain` appended, and the lease does not have an address of the record.
   - A wildcard record with an address or a CNAME includes the name, with the same rules. If not, a guest could take the name of a service behind a reverse proxy.
   - The name is `wpad`, `isatap` or `localhost`, the local domain itself, or `ns` with `dns.zone_key`.

   The name of a reservation comes from the administrator, so it has priority over a wildcard. With a wildcard directly below `dns.local_domain`, only devices with a reservation have a name.

The copy of each reply is in `downloads.directory`. `explain` with an IP address reads it. The copies have the devices of the home, so only the user of `serve` can read the files that `serve` writes (mode 0600). `serve` makes the directory with mode 0700, but does not change a directory that exists. It corrects the modes of its files at each start and reload. `serve` and `check` write a warning if each local user can read `dns.zone_key`, `dns.tls_key` or `leases.password_file`. With `leases.password_file`, `namesieve` logs in (`POST /api/auth`) and keeps the session. After a failed login, the next login is after 60 seconds. The time doubles for each failure, up to 15 minutes.

With an `https` URL, `leases.ca_file` can give a private CA. `namesieve` then trusts only that CA. Pi-hole v6 has no post-quantum exchange (see TLS), so it works only with `http`. The host in the URL must be a name in the certificate. A password with an `http` URL gives a warning. `compare` uses `leases.ca_file` also.

Known limits:

- A device with a manual IP address has no lease. Configure it by IP address.
- Two devices without a reservation can have the same name. The name then has the addresses of both.
- While the API fails, an expired lease keeps its groups for 10 minutes. A new device that gets the same address in that time gets those groups.
- A `dhcp.hosts` line with two MAC addresses gives a name, but no group.
- A DHCPv6 lease has no MAC address in the API. If a reservation has the name but not the IPv6 address of the device, the name has no AAAA record.
- A device whose record has only an IPv4 address loses the name of its DHCPv6 lease. A device with a record without an address, such as `sshfp`, loses its lease name. A reservation with the MAC address and the name corrects both.
- A `dhcp.hosts` line with a client identifier and a name, but no address, does not protect the name.
- A device that changes its private MAC address becomes unknown. Pi-hole has the same limit.
- A new device can get the `default` tier for its first queries.
- DHCP continues to use dnsmasq, which is C code. The lease source is one Rust trait, so another DHCP server can replace it later.

### IPv6 clients

A DHCPv4 lease has no IPv6 address, and a device selects its IPv6 addresses itself. For an IPv6 client without a lease, `namesieve` finds the MAC address in the neighbor table of its host, as Pi-hole does. This also works without `[leases]`, and needs no privilege.

- It reads the table only if the config has a MAC address, and no IP address or subnet entry matches the client.
- The kernel gives the full table (`RTM_GETNEIGH`). An unknown client causes a read, but at most one each 0.1 seconds. A known client causes a read after 5 seconds. One read has a limit of 0.1 seconds. Only the client that causes it and other unknown IPv6 clients wait for it.
- The host forgets a quiet device. `namesieve` keeps the device for 10 minutes after the table had it for the last time. A new entry for the address replaces the old one at once.
- If an address has two MAC addresses, the device is not known. This stays for 10 minutes after the last read that had both. Two networks can have the same link-local address.
- If the read fails or is not complete, there is one warning, and the devices that are known stay. The systemd unit must permit `AF_NETLINK`.
- `explain` reads the table of the host on which it runs.

Known limits:

- The device must be on a network of the host. Behind a router, configure the subnet.
- `dns.allow_clients` refuses a global IPv6 address by default. Add the prefix of the network if the devices use one.
- In a container, the table is that of the container. Use the network of the host.
- A device can send a false MAC address. The same is true for DHCP.

### Local DNS records of Pi-hole

`namesieve` also reads `GET /api/config/dns`: the records in `dns.hosts` and `dns.cnameRecords`. Other tools, such as `external-dns`, write names there. It reads them together with the leases and keeps a copy on disk in the same way. It never writes to Pi-hole. `leases.records = false` turns this off.

- The order for a name is: a record of the config, a record of Pi-hole, a reservation, a wildcard, a lease. A lease cannot take the name of a record.
- A name without a dot also answers with `dns.local_domain` appended. A name with the first label `wpad`, `isatap` or `localhost` is also ignored, with a warning, the same as for a lease. Only a record of the config can have these names.
- The API uses `http`, so a person on the network can change the reply. Thus only a name without a dot, a name in `dns.local_domain` and a name in `leases.record_domains` is used. Other entries are ignored, with a warning.
- With an address record for only IPv4 or only IPv6, a device with a reservation for the same name adds its address of the other kind.
- A reply with more than 10,000 names is an error, and the old records stay.
- An entry that is not valid is ignored, with a warning. The others stay. A reply without the two lists is an error, and the old records stay. An empty list removes the records.
- The records do not expire while Pi-hole is down.
- A CNAME loop between the config and Pi-hole gets SERVFAIL.
- `compare` shows the records that the config replaces or refuses.

## Serve

`serve` answers each query from the first source that has an answer:

1. A local record. The reply has the AA flag and TTL 0. A type without an address gets no data (NODATA). The query does not go upstream. A record without a dot also answers with `dns.local_domain` appended, the same as `dns.expandHosts` of Pi-hole. This includes a wildcard such as `*.apps`. A CNAME or SRV target without a dot gets `dns.local_domain` too, except `localhost`. A name with a trailing dot (`nas.`) is complete: it does not get `dns.local_domain`. This is the form of a root name in a zone file. A name in a record, also a complete one, has at most 253 characters (a longer name does not fit in a DNS message). If a name is too long with `dns.local_domain` appended, `check` rejects the config. Names from the Pi-hole API do not use the trailing dot rule.
   A record is `ip`, `cname`, `txt`, `srv`, `mx`, `caa`, `https`, `svcb`, `tlsa` or `sshfp`. The last six take the zone file form, the text that `dig` prints. A name in such a value is complete: `local_domain` is not added. Put `;`, `(` and `)` in quotes. A name `*.domain` answers all names below the domain, not the domain itself. An exact record has priority over a device name, and the name of a reservation over a wildcard. A wildcard has priority over the name of a lease (see "Client identity from Pi-hole DHCP"). A wildcard follows RFC 4592, section 3.3.1. It does not apply to a name that exists. A name exists if it has a record of the config or of Pi-hole, a wildcard, or a record below it. For such a name, the reply is local and has no data (NOERROR), also outside `dns.local_domain`, and it does not go upstream. A local record below a name that a wildcard covers makes that name exist. Example: with `*.apps.example`, a TXT record `_acme-challenge.web.apps.example` removes the wildcard address of `web.apps.example`: it has no data. Names below an existing name, with no wildcard of their own at that level, get NXDOMAIN. The target of a local CNAME follows the same rule and does not go upstream when it exists. Example: with `*.apps.example` and a TXT record at `x.apps.example`, `A x.apps.example` has no data and `A y.x.apps.example` is NXDOMAIN, but `A z.apps.example` has the wildcard address. With `*.home.example` and `*.apps.home.example`, the name `apps.home.example` has no address. The rules for the names of devices do not change: a wildcard still keeps its names from a device, so a guest cannot take the name `grafana` if a record exists below `grafana.home.example`. A wildcard under `arpa` is an error. An exact name without an address or CNAME record keeps its other types: they resolve the same as without the record, and a name at home has no data for them. The record also takes the name from a lease without a reservation.
   A `mandatory` list of an HTTPS or SVCB record is sorted for the wire form (RFC 9460). `check` rejects a list that has a key two times, the key `mandatory`, or a key that the record does not have. A null MX record (`0 .`) must be the only MX record of its name (RFC 7505), else `check` rejects it.
   A CNAME record is the only record of its name. The reply follows local records. The upstream resolves a target that is not local. The lists and lights out do not apply to the target. `check` rejects a CNAME loop, and a chain of more than 16 local CNAME records.
   A PTR query for the address of a local record gets the name of the first record with that address.
2. A name that has a fixed meaning, for each type. It does not go upstream.
   - A name in a private reverse zone (RFC 6303 and RFC 7793, the same list as `dns.bogusPriv` of Pi-hole): the zone name has the SOA record and the NS record `localhost`, and no data for other types. A name of a local address has no data for a type other than PTR. A name with fewer labels than an address (for example `23.10.in-addr.arpa`) has no data, because names can be below it (RFC 8020). All other names are NXDOMAIN. `special_domains.private_reverse = false` sends these names to the upstream. `dns.private_reverse_upstream` lists single zones (for example `["10.in-addr.arpa"]`) that go to the upstream. A `[[forwards]]` network has priority: the DHCP server answers the PTR query (see "Forward the LAN to the DHCP server"), after the block decision, and the other types of an address of the network go to the same DHCP server, so that a private address does not go to the public upstream.
   - `onion` (RFC 7686) and `invalid` (RFC 6761): NXDOMAIN, for the name and all names below it.
   - `test` (RFC 6761): the same. `special_domains.test_domain = false` sends the names to the upstream.
   - `localhost` and the names below it (RFC 6761): `127.0.0.1` and `::1`, and no data for other types.
   - `home.arpa` (RFC 8375): the name has no data, and the names below it are NXDOMAIN. `special_domains.home_arpa = false` sends them to the upstream. A DS query for `home.arpa` always goes to the upstream, because the parent zone has that answer.
   A local record, a lease, `dns.local_domain` and a `[[forwards]]` domain have priority over the reserved names, so a network can forward `home.arpa` or `test` to its own server. A reserved name with a local record, or with local records below it, has no data (NOERROR) and not NXDOMAIN, also if `dns.local_domain` is another domain. The SOA query for the unsigned `dns.local_domain` gets an SOA record in the answer.
3. A block decision. A null address reply has TTL 2, the same as Pi-hole.
4. A name that stays at home: a name with local records below it, and `dns.local_domain` itself, have no data (NOERROR, RFC 4592 and RFC 8020). Local records outside `dns.local_domain` do not make such a name. If a forward has the name, the DHCP server answers first, and only its NXDOMAIN becomes no data. Other names stay home with NXDOMAIN: a name in `dns.local_domain`, or an A or AAAA query for a name without a dot (`dns.domainNeeded` of Pi-hole). Pi-hole has this rule off by default. Here it is always on, because a plain name has no meaning outside the home. A forward for the domain replaces this NXDOMAIN with the answer of the DHCP server. A device selects its own name, and this can be `com`. So DS, DNSKEY, NS and SOA queries for a plain device name go to the upstream.
5. The cache.
6. An upstream server.

More rules of the server:

- A negative reply that the server makes (NXDOMAIN or no data, local, blocked, reserved and private reverse names) has an SOA record in the authority section (RFC 2308), so that clients can cache it. The owner is `dns.local_domain`, the private reverse zone, the reserved domain, or else the queried name. The TTL and the minimum field are 2 seconds, the same as the block TTL, so that an operator who changes a list or a record does not wait long. With `dns.zone_key`, this is the SOA of the signed zone, and its TTL is 2 too. A reply with DO has the signed proof, as before. A DS query for the signed zone itself has no SOA, because the parent zone has the answer.
- `ANY` for a local name that exists gets one HINFO record (RFC 8482), with and without DO. The signed zone signs it for a client with DO.
- A query without the RD flag gets an answer from local data, the DHCP server of a forward and the cache only. A name that is not in the cache gets REFUSED, and no query goes upstream. A stale cache entry answers without a refresh. The checks of the peer, the update and the tests send RD.
- A query for a type that only a query has gets no forward: type 128 (NXNAME, RFC 9824), OPT and TSIG get FORMERR, AXFR and IXFR get REFUSED.

An answer from step 5 or 6 also has its CNAME, HTTPS and SVCB targets checked for the client, unless an allow match permits the name (see "Block decisions"). A blocked target gives the block reply for the queried name.

An answer from step 5 or 6 must not have a private address (`dns.rebind_protection`, on by default). If not, a web page could point its own name at a device at home, and then read from it (DNS rebinding). The whole answer is blocked, with NODATA and the reason `private address in the answer`.

- Private is: loopback, RFC 1918, link-local, site-local, unique local, shared (`100.64.0.0/10`), `0.0.0.0/8`, `::`, `192.0.0.0/24` (but not `192.0.0.9`, `192.0.0.10`, and `192.0.0.170` and `192.0.0.171`, the names `ipv4only.arpa` of DNS64 and 464XLAT, also inside a NAT64 address), the benchmark ranges `198.18.0.0/15` and `2001:2::/48`, IPv4 multicast and reserved addresses (`224.0.0.0/3`, with the broadcast address) and IPv6 multicast (`ff00::/8`). An IPv4 address in a mapped, compatible, translated (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4, ISATAP (`::5efe:a.b.c.d` with any prefix) or Teredo address counts. The forms can be nested (ISATAP in a 6to4 prefix), so each form is checked. A Teredo address has two IPv4 addresses, the server and the client, and one private address is enough. The local NAT64 network `64:ff9b:1::/48` is private. The address hints of HTTPS and SVCB records count too.
- `0.0.0.0` does not pass, because some systems connect it to the host itself. An upstream that blocks a name with `0.0.0.0` thus gives NODATA.
- A name can have a dot inside a label (`x\.cdn.example`). All checks of a name against a domain compare labels, not text: this name is below `example`, and not below `cdn.example`. This is true for list entries, `dns.rebind_allow`, `dns.local_domain`, forwards, local records and the DNSSEC skip of private reverse zones. An allow regex never matches a name that has an escaped dot (a `\` in the name), so that `(\.|^)cdn\.example$` does not allow `x\.cdn.example`. A deny regex keeps its text match.
- An allow match does not disable this check. `dns.rebind_allow` has the domains that can have private addresses, with all names below them. The name of the query must be in it. A CNAME target is not sufficient, because an attacker can point an alias at a permitted name.
- Some known names have such an address, and need an entry: `plex.direct` for Plex at home, and the block lists of mail filters, which answer with `127.0.0.x`.
- Local records and device names are not checked. If a local CNAME record has a target on the internet, the target is the name of the query to the upstream, so the target must be in `dns.rebind_allow`.
- The cache holds the answer as it came. The check is for each reply, also with the CD flag.

| Item | Value |
|---|---|
| `dns.local_domain` | No default |
| `localhost` | 127.0.0.1 and ::1, also for PTR. A local record replaces them. |
| Cache size, `dns.cache_size` | 10000 answers. 0 disables the cache. |
| Cache memory | 8 KiB for each answer of `dns.cache_size` on average, so 78 MiB by default. The size of an answer is an estimate for the worst case. At the limit, the answers that expire first leave. |
| Largest cached answer | 4096 bytes of records, without name compression. A larger answer goes to the client, but not to the cache. With a `dns.cache_size` of less than about 100, the memory limit can make this smaller. |
| Expired answers, `dns.serve_stale_seconds` | 3600 seconds, as in Pi-hole. The reply has a TTL of 30 seconds (RFC 8767 section 4), and one query to the upstream gets a new answer. A failed query keeps the old answer, also when it fails DNSSEC validation. An expired reply never has the AD flag. A client with the DO flag does not get an expired answer whose signatures are past their validity time. `namesieve_cache_stale_hits_total` counts the hits that had expired. The maximum is 86400 seconds. 0 disables this. |
| Cache key | Name (lower case), type, and for DNSSEC off whether the query to the upstream had the DO flag |
| Queries that wait for an upstream | 150 at most, also across a reload. More get REFUSED, the same as dnsmasq. |
| Queries of one client that wait for an upstream | 100 at most for one IPv4 address or IPv6 /64, also across a reload. More get REFUSED. One client with pipelined connections cannot use all 150. A browser asks for A, AAAA and HTTPS for each name, so 30 names on a cold cache are 90 queries. With 100, one busy client resolves normally and 50 slots stay for the others. All hosts of an IPv6 /64 share the limit. A loopback client has no limit of its own, because a local forwarder asks for all the clients behind it. The total limit still holds for it. A forwarder that is not on loopback has one limit for all its clients. A lookup in the cache does not use a slot. |
| Upstream response code | NOERROR, NXDOMAIN and REFUSED go to the client. Others become SERVFAIL. |
| EDNS version | Only version 0. Others get BADVERS. |
| A message that does not parse | The reply is FORMERR with the ID, the opcode and RD of the query. If the question is correct and the message has an OPT record (for example two of them, or one with a wrong length), the reply has the question and an empty OPT record (RFC 6891 section 7). Otherwise it has only the header. |
| `SIGHUP` | Reads the config, the lists and the leases again, and empties the cache. After an error, the old config stays. A change of `dns.listen`, `dns.tcp_connections` or `dns.tcp_idle_seconds` needs a restart. |
| Cached replies | Answers, NXDOMAIN and NODATA. A negative reply needs an SOA record. A CNAME chain to nothing uses the negative TTL. |
| Longest cache time | 86400 seconds. The TTLs in a cached reply are not longer than its cache time. |
| TTL of a record set | An upstream answer gets the lowest TTL of the set for all records of the set, also for its signatures (RFC 2181 section 5.2). This is before the cache and before the reply. |
| Invalid TTL | A TTL of an upstream record with the top bit set (above 2147483647) counts as 0 (RFC 2181 section 8). The answer is not cached. |
| Upstream address | IP address. The default port is 53, or 853 with `tls://`. |
| DoT certificate | It must name the IP address of the server. |
| Upstream without EDNS | If an upstream answers FORMERR, NOTIMP or BADVERS to a query with an OPT record, the server asks again once without it (RFC 6891 section 7). If that works, the next queries for 60 seconds have no OPT record, so there is no second query for each name. After one answer with an OPT record, the server knows that the upstream has EDNS, and this memory is off until the next restart or reload. If not, the server of one domain could turn EDNS off for all names with a FORMERR. The memory is for all upstreams together. An answer to a query without EDNS has no signatures, so the cache does not keep it for clients with DO. The memory is not for the queries of the DNSSEC validation, which need EDNS. |
| Records that do not belong to the query | The server removes the answer records that are not for the name of the query or for its CNAME and DNAME chain, with the signatures of the kept records. It removes the authority records that are not an SOA, NSEC or NSEC3 record, or a signature for one. This is before the cache, the check for private addresses and the reply, so all three see the same records. The records for the name of the query get its case. |
| Random case of the query name (0x20) | On a query without DNSSEC validation, the server uses random case in the name for UDP, and checks it in the reply. If the case is wrong, the server asks again over TCP (`hickory`). If TCP fails, it asks once more over UDP without the check, for at most 1 second. If that reply has the name in lower case, the upstream changes the case, and the names have no random case for 5 minutes. A false reply alone cannot start this time, because TCP must fail too. An upstream that drops TCP packets costs the first client a wait of 5 seconds. The queries to the servers of `[[forwards]]` have no random case, because small DHCP servers can change the case and have no TCP. Most servers keep the case. The validator of `hickory` makes its own queries without 0x20, because DNSSEC protects those answers. |
| Upstream failure | SERVFAIL, if there is no expired answer. It is not cached. |
| Largest UDP reply | 1232 bytes. A larger reply is truncated, so the client uses TCP. |
| Padding (RFC 7830, RFC 8467) | A reply on DoT is padded to a multiple of 468 bytes if the query has the padding option. A reply on UDP, TCP or DoT without the option has no padding. The server has no DoH. Queries to an upstream are padded to a multiple of 128 bytes if all upstreams use DoT. This is only for the queries of a server with DNSSEC off, because the validator of `hickory` makes its own queries without padding. |
| Idle TCP connection, `dns.tcp_idle_seconds` | 10 seconds after the last query (1 to 3600), then the replies in work (RFC 9210 section 4.2). The rest of a message must follow its start within 10 seconds. A client that sends an empty `edns-tcp-keepalive` option (RFC 7828) over TCP or DoT gets the option back with this time in units of 100 ms. A UDP query gets no such option. |
| Queries of one TCP or DoT connection | At most 16 in work at the same time. The replies can change their order (RFC 7766). |
| TCP connections, `dns.tcp_connections` | 150 for TCP and 150 more for DoT. At the limit, the connection that is idle for the longest time closes, and the new client gets its place. Idle means that no complete query is in work. If all have a query in work, the new connection closes at once. |
| TCP connections of one client | 16 for one IPv4 address or IPv6 /64, for TCP and for DoT. At the limit, the oldest idle connection of the same address or /64 closes. If all 16 have a query in work, the new connection closes at once. All devices of a home can share one IPv6 /64, so a device with 16 slow queries can keep the others from TCP and DoT for that time. A flood of new connections from the same address or /64 can also do this, most of all to DoT. |
| Permitted clients, `dns.allow_clients` | Addresses and subnets. The default is loopback, private IPv4 (RFC 1918), link-local, and unique local IPv6 (`fc00::/7`). A list replaces the default. An empty list is an error. |
| Client that is not permitted | No reply to UDP. A TCP or DoT connection is closed at once. `namesieve_clients_refused_total` counts them by protocol, without the address. |
| UDP replies, `dns.udp_replies_per_second` | 200 to one IPv4 address or IPv6 /64, for each listen address. A client can use the replies of 5 seconds at once. Above the limit, the reply is truncated and has no answer, so that a real client uses TCP. `namesieve_udp_limited_total` counts them. 0 disables the limit. |
| A listener that stops | `serve` exits with an error, so that the supervisor restarts it. |

An IPv6 listen address takes IPv6 only. List an IPv4 address too.

A home with public IPv6 addresses must add its prefix to `dns.allow_clients`. If a `clients` entry has an address that is not permitted, `check` and `serve` write a warning. The networks prevent an open resolver, and the reply rate limits an attack on another host through false source addresses. They do not replace the firewall. A query above the reply rate is not in the query log. All hosts of an IPv6 LAN share one /64, so one busy host can send the others to TCP.

A UDP reply uses the address that got the query, also on a wildcard address (`0.0.0.0` or `[::]`).

### Forward the LAN to the DHCP server

`[[forwards]]` sends the names of the LAN and the PTR queries of the VLANs to the DHCP server. The leases that `namesieve` reads are up to 30 seconds old, and a DHCP server without the Pi-hole API has no names there. The option is off by default.

```toml
[[forwards]]
server = "192.0.2.1"                           # IP or IP:port, port 53 by default
domains = ["home.example"]                     # these domains and all names below them
networks = ["192.0.2.0/24", "198.51.100.0/24"] # PTR queries for the addresses of these networks
```

- More than one `[[forwards]]` is possible. The longest domain and the smallest network win. A PTR query needs a complete name, so a small network such as `198.51.100.64/26` works.
- The order in "Serve" stays. A local record, a record of Pi-hole and a lease answer first. The forward replaces only the NXDOMAIN of step 2 (PTR) and of step 4 (a name in `dns.local_domain`). A block decision comes before the forward, also for a PTR query.
- A name of a forwarded domain never goes to `dns.upstreams`, also if it is not in `dns.local_domain`. A name that the DHCP server does not know gets its NXDOMAIN.
- An A or AAAA query for a name without a dot goes to the server with `dns.local_domain` appended, if that domain is in `domains`. The reply has the name of the query.
- A name that the lease rules refuse (see "Client identity from Pi-hole DHCP") stays NXDOMAIN and does not go to the server. If not, a guest device could take the name through `dnsmasq`. These names are refused: `wpad`, `isatap`, `localhost`, `ns` with `dns.zone_key`, `dns.local_domain` itself, a name that a record or a wildcard keeps, and a name that a reservation gives, also when the device is offline and the reservation has no address. A PTR query for the address of a lease that these rules ignore is refused too. A name that a record keeps has NODATA for a type without data, if the record exists, and NXDOMAIN if not. A name of this kind is refused also when the owner gave it to a device. Use a local record for it.
- Limits of this protection: a reserved name is kept only as `nas` and `nas.<dns.local_domain>`, not in another forwarded domain. Without `[leases]`, or before the first read, the reservations are not known. A new guest lease can show in a PTR answer for up to 30 seconds, until the next read.
- The answer can have a private address: the check of `dns.rebind_protection` does not apply. DNSSEC does not apply: these zones are not signed.
- The cache keeps the answer for its TTL. An expired answer is not used (`dns.serve_stale_seconds` does not apply). Queries to the DHCP servers have their own slots, with the same limits as the upstreams (150 in all, 100 for one client, see "Serve"), so that a server that is down cannot use the slots of the upstreams. More get REFUSED.
- If the server does not answer in 1 second, or answers with an error, the reply is NXDOMAIN, the same as without a forward. SERVFAIL would be a problem: many clients add the LAN domain to an external name, and `musl` stops at the SERVFAIL and does not ask for the external name. The cache does not keep this NXDOMAIN. A query has two tries, because one packet can get lost. With the second try, `namesieve` also asks for the PTR record of the address of the server. If the server answers neither, it is down: it gets no query for 10 seconds, so clients do not wait. A server that is silent for one name only stays in use. Records and leases still answer.
- The queries have the results `lan`, `lan_cached` and `lan_failed` in the metrics and the query log, so that a DHCP server that is down does not look like a failed upstream (`failed`). The latency has the source `lan`.
- `check` and `serve` reject: a server that is an address of `dns.listen` (a loop, also `127.0.0.1` with a wildcard address), a network that has a public address, a forward without a domain and a network, an empty entry, the same domain or network two times, a network that is not inside one private block (`0.0.0.0/0` is an error), and a domain that is in `dns.local_domain` or above it when `dns.zone_key` is set. The loop check compares only the addresses in `dns.listen`: a server with the own LAN address of this host, with the listen address `0.0.0.0`, is a loop that `check` does not find.
- The peers compare the forwards as part of the config hash. `explain` shows the server of a name or an address.
- `SIGHUP` reads the forwards again. A plain server uses UDP, and TCP for a truncated reply.
- The log line `the server ... of [[forwards]] is down` shows the address of the server. Known limit: for a network error, the line says `upstream query failed`.
- The DHCP server must not send these domains to its own upstream, or an unknown name goes out of the house (`dnsmasq`: `local=/home.example/`). `namesieve` does not check this.

## Sync between two instances

Two instances must give the same answers. `[peer]` connects them. Without this section, nothing changes. The two are equal: there is no primary.

| Data | How it stays the same |
|---|---|
| `lights-out` switches | The peers exchange them. |
| Config | The deployment writes the same file to both. The peers compare a hash. |
| Lists | Each instance downloads its own. The peers compare a hash of each list. |
| Leases and LAN names | Each instance reads them from Pi-hole. |

An instance does not take lists, leases or records from its peer. It keeps its own copies on disk, so a failed download or a stopped Pi-hole does not remove data that it had. Thus a bad peer can change only the switches. Query logs, metrics and the cache stay local.

The config hash does not include the settings of one host: `[peer]`, `[update]`, `[metrics]`, `[log]`, `[downloads]`, and in `[dns]` the listeners, the TLS files, `cache_size`, `tcp_connections` and `tcp_idle_seconds`. It does not include comments, the order of the keys, or the content of other files, such as `dns.zone_key`.

### Protocol

1. An instance calls its peer at the start, after each `lights-out` command, and each `peer.interval_seconds` (30). It does not wait for the interval after a command. Two calls have at least 0.5 seconds between them.
2. The caller sends one line of JSON: its version, how long it runs, the config hash, the list hashes, the pin of the updater, and all switches.
3. The peer takes each switch that is newer than its own, saves it, and sends its own state in the same form.
4. The caller does the same with the reply. Now the two have the same switches.
5. The updater of a host asks with the key `probe` set. The peer sends its state and does not take the switches or the run time of the question.

Each message has the full state, so a lost message needs no repair, and an instance does not send a received change again.

- The version of a switch is the time of the command in milliseconds. If this is not larger than the last version of the switch, it is the last version plus one. The larger version wins. With equal versions, `on` wins, because it is stricter. An incorrect clock can thus select the older of two changes that occur during a break, but the two sides always end in one state, and a later command on the synced state always wins.
- A group that the config does not have is ignored.
- A version of more than one year after the clock is damage. An instance ignores it from the peer, and changes its own one to the time now. Thus a bad peer or an old clock error does not leave a version that a new peer refuses. A clock that is more than one year late can lose a command until it is correct.
- Unknown keys are ignored, so that the two can have different versions during an update. A change that is not compatible gets a new protocol name (`namesieve-peer/1`), and the TLS handshake then fails.

### Security

- TLS 1.3 with the post-quantum key exchange, on its own port. Each side must show the one certificate that the other side has in `peer.peer_certificate`, and must have its key. There is no CA. The end time of the certificate has no effect. To end the trust, replace the file and restart.
- The listener closes a connection from an IP address other than the one in `peer.address`, before the handshake. Thus the two cannot have address translation between them. It answers one connection at a time.
- A connection has 5 seconds, and a message has at most 256 KiB.
- DNS does not wait for the peer. When the peer is down, slow or not valid, each instance works alone, with a warning and a metric.
- A person who controls one instance can change the switches of the other. They cannot change its config, lists or records. They can delay its updates, but not install a program that the release key did not sign.
- A host on the network that takes the IP address of the peer can block the sync, but cannot read or change it.

Make a certificate on each host, and copy only the `.pem` file to the other one:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -days 3650 -subj /CN=namesieve-1 -keyout own.key -out own.pem
```

A change of `[peer]` or of its files needs a restart.

## DNSSEC of the local domain

`dns.zone_key` is a PEM file with an ECDSA P-384 key. With it, `namesieve` signs `dns.local_domain`. `namesieve zone-key <file> <domain>` makes the key and prints the trust anchor as `DNSKEY` and `DS`. DNSSEC has no post-quantum algorithm yet.

- A signature is made when a client first asks for the records with the DO flag. It is valid for 25 hours from one hour before that time, and stays in use for one hour. New data gets a new signature. At most 1024 signatures stay in memory. The proof for a name that does not exist does not stay.
- UDP queries can cause 200 new signatures in a second, for all clients together, and 200 more at once after a quiet second. Above that, the reply is truncated and has no answer, so that a real client uses TCP. `namesieve_udp_limited_total` counts these replies too, and the query log shows them as `local`. A flood of names below a wildcard also pushes out the kept signatures.
- One query at a time makes new signatures, away from the threads that answer other queries. UDP and TCP queries share this queue, so a flood over TCP delays new signatures, but not other answers.
- A name or a type that does not exist has a compact proof (RFC 9824): `NOERROR` with one NSEC record. Without DO, the reply stays `NXDOMAIN`.
- Only records from the config, Pi-hole, a lease or the apex get a signature. Data from an upstream never does.
- With DO, an `ANY` query gets a signed HINFO record (RFC 8482), and an `RRSIG` query gets `REFUSED`.
- The zone is complete: a name in the local domain that has no record does not exist. The lists and lights out do not apply to it.
- A blocked local name gets no signature, so a validating client sees it as bogus.
- The apex has SOA, NS and DNSKEY records.
- `namesieve` does not set AD for its own records. A client validates them with the trust anchor. Without the anchor, the records stay unverified.
- A change of the key needs a new anchor on each client. There is no key rollover.

## TLS

All TLS connections except list downloads use TLS 1.3 and a hybrid ML-KEM key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024). There is no option to permit other ones. The rule covers DoT clients, DoT upstream servers, the lease API and the peer. A server or client without these gets no connection.

List downloads also use TLS 1.3 and offer the hybrid groups first. They also accept X25519, secp256r1 and secp384r1, because some list hosts have no post-quantum exchange. A list is public data.

A list with an `https` URL does not follow a redirect to `http`. An `http` URL in the config has no TLS.

The API of Pi-hole v6 has no post-quantum exchange, so `leases.url` with `https` does not work with Pi-hole. `http` sends the password as clear text. `compare --pihole` with an `http` URL and `--password-file` writes the same warning.

Certificate signatures are classical: no public CA signs with a post-quantum key.

## DNS over TLS for clients

`dns.tls_listen` gives the addresses, usually port 853. `dns.tls_certificate` and `dns.tls_key` are PEM files. A path that is not absolute starts at the directory of the config.

- The ALPN protocol is `dot`.
- The same limits as TCP, with a separate count: `dns.tcp_connections`, 16 per client, `dns.tcp_idle_seconds` for an idle connection, and 10 seconds for a handshake.
- SIGHUP reads the certificate and key again. A new address needs a restart.
- The clients must trust the certificate. Its name must be the one that the client uses for the server.

## Upstream and DNSSEC

Forward queries to plain or DoT servers. The `unbound` upstream of a Pi-hole host listens on its loopback address only, so `namesieve` cannot use it from another host.

`dns.dnssec = true` turns on DNSSEC validation. It is off by default, the same as in Pi-hole. `namesieve` does the validation itself (`hickory`), so the upstream does not have to.

| Case | Reply |
|---|---|
| All records validate | The answer. The AD flag is set if the client sends AD or DO. |
| A zone that is not signed | The answer, without AD |
| A zone with only RSASHA1 (RFC 9905) | The answer, without AD |
| A signed CNAME record whose target has no record of the asked type | The server asks for the target itself. SERVFAIL if that reply does not validate. |
| A signature is wrong or absent in a signed zone | SERVFAIL, if there is no expired answer. It is not cached. |
| The reply is larger than 16 KiB without name compression, or needs too much signature work | SERVFAIL, the same as for a wrong signature |
| The client sends CD | The data as the upstream sends it, without AD. The cache is not used, also with DNSSEC off. |
| The client does not send DO | RRSIG, NSEC and NSEC3 records are removed |
| DNSSEC is off and the client sends DO | The query to the upstream has the DO flag, so that the client can validate for itself (RFC 4035 section 3.2.1). The reply has the signatures and no AD flag. Answers with and without the flag are two cache entries. Signatures make an answer larger, so more answers pass over the limit of the largest cached answer, and are not cached. |
| A query in a reverse zone of a private address (RFC 6303, RFC 7793) | Not validated. These zones are not signed. |
| A blocked name or a local record | No validation |
| A name of a forward, and its PTR queries | Not validated. These zones are not signed. |

`dns.trust_anchor` names a file of DNSKEY records. These keys replace the keys of the root zone.

A private name that only the upstream knows, below a zone that says it does not exist, gets SERVFAIL. Use a local record for it.

### Queries of the validation

The validation makes NS, DS and DNSKEY queries for itself.

- Each of them has the CD flag (RFC 6840, section 5.9), so that an upstream that validates does not give SERVFAIL for a zone that it thinks is bogus. A name below a negative trust anchor is also asked with CD.
- `namesieve` keeps their replies for their TTL, at least 5 seconds and at most 60 seconds. With the 5 seconds, all steps of one validation see the same records, also for a TTL of 0. The replies together use at most 64 MiB, as an estimate for the worst case.
- Validations that need the same reply at the same time share one query.
- `namesieve` also keeps the last 64 good results of the validation, with their records. It does not keep a bad result: a query that has no work left would then make a zone fail for all clients.
- A reply with more than 16 KiB, counted without name compression, or with more than 1 MiB of memory in the estimate, gets SERVFAIL before the validation: queries that wait for a key hold copies of their replies. A client that sends CD still gets it.

### Limits for the signature work

RFC 4035, section 5.3.3: a hostile zone can use much CPU, with false signatures and with keys that have the same tag. `hickory` checks the keys above a record set again for each signature of the set, at the same time. With 8 signatures, the work grows 8 times for each zone below the root: 3 zones used 43 seconds of CPU for one query.

- `namesieve` looks at each upstream reply before `hickory`. A record set with more than one signature keeps one: the first that a key of the signer made. Thus the work grows only by a constant for each zone. A set with one signature has no additional check.
- A DNSKEY set keeps all its valid signatures. This check is additional, one time for each query to the upstream. Another record set in the reply to a DNSKEY query keeps the first signature that can be valid, without a check. A question for its keys could wait for itself.
- All signature checks for one client query share a budget of 500 units, also those for its CNAME targets. A check with P-256 or Ed25519 costs 1 unit, with RSA 3 units, and with P-384 or RSA of more than 4096 bits 10 units, and with ED448 20 units. `namesieve` counts its own checks, and the most that `hickory` can do with each DNSKEY reply that it gets. Above the budget, the answer is SERVFAIL, and there is a warning.
- One reply can cost at most 100 units before `hickory` gets it. This work also counts for the client query.
- The size of the budget comes from measurements on an x86 computer. One check needs 0.05 ms with P-256, 0.04 ms with Ed25519, 0.02 to 0.07 ms with RSA of 2048 to 4096 bits, 0.57 ms with P-384, and 0.9 ms with ED448. 138 real names needed at most 68 units with a cold cache: deep names, names that do not exist, CNAME chains through some signed zones, two algorithms, `.gov` and `.mil`. Thus a real answer has a margin of 7 times. The most that an attack used was 30 ms of CPU for one query, for each number of zones.
- NSEC3 with more than 150 iterations gives SERVFAIL. There is one limit, as RFC 9276, section 4 asks. A second, lower limit for an answer that is not secure lets an attacker who changes replies remove the AD flag. The limit 150 keeps each zone that was valid before.
- The validations have their own threads: one less than the CPU cores, but at least one. A flood of bad answers cannot use the threads that answer other queries. With one core, the system divides the time. There is no limit for validations that wait for a name server, so a dead server does not stop other names. The limit for all queries that wait for an upstream still applies. A validation ends after 20 seconds.

### Rules that `hickory` 0.26.4 does not have

- RFC 4035, section 5.2: if a zone has a DS set, a DS record or a trust anchor must prove a key that signed the DNSKEY set. `hickory` accepts a DNSKEY set without a signature if each key has a DS record. `namesieve` gives SERVFAIL. Without a DS set the zone is not secure, and its keys do not count.
- RFC 4509, section 3: a SHA-1 DS record does not count if the DS set has a stronger digest. If only a SHA-1 record proves the key, the zone gets SERVFAIL. A DS set with only SHA-1 records stays valid.
- RFC 9905: a zone whose DS records are only for RSASHA1 or RSASHA1-NSEC3-SHA1 (algorithms 5 and 7) is not secure, and also the zones below it. The answers have no AD flag, also if the signatures are wrong. `namesieve` validates the DS set before it accepts wrong data for this reason. It remembers at most 1024 such zones. If a zone also has another algorithm, an answer that only an RSASHA1 signature proves is accepted, without the AD flag.

### The end of a CNAME chain

`hickory` validates the CNAME records of a reply, but not the proof that the last target does not exist or has no record of the asked type (RFC 4035, section 5.4). An attacker could remove the records of the target. Thus `namesieve` does this:

- If the reply has no record of the asked type for the last target, it asks the upstream for the target itself. This reply has the full check. It replaces the end of the first reply, with its response code. The NSEC and NSEC3 records of the first reply stay, because a client that validates needs the proof for a CNAME record from a wildcard.
- It asks for at most 3 targets for one client query. All share the budget for signature checks and one time limit of 20 seconds. If the chain then has no end, or is a loop, the answer is SERVFAIL.
- If the last target has a secure record of the asked type, the response code is NOERROR. The response code has no signature, so a false NXDOMAIN has no effect.
- A chain with a CNAME record that is not secure has no more queries. An attacker can change such a record, so a check of its target has no use.

This costs one more query for a signed CNAME record without the asked type, for example for an IPv6 address. The cache keeps the result.

### Our fork of `hickory`

`Cargo.toml` uses [our fork](https://github.com/namesieve/hickory-dns/tree/namesieve-0.26) of `hickory` 0.26.4, fixed to one commit. The fork has the license of `hickory` (MIT or Apache 2.0) and three changes.

The zone of the signer:

- RFC 4035, section 5.3.1: the signer of a record set must be the zone that contains it. `hickory` accepted each zone above the name, so the key of a parent zone could sign a name below a delegation. Now such an answer gets SERVFAIL, or has no AD flag if the zone of the name is not secure.
- To find the zone, the validator sends one NS query for a name below the apex of the signer. It does not depend on the number of labels. CNAME, DS and NSEC records start one label higher, and need no query in most cases. This costs one more round trip to the upstream for a new name, and only with `dnssec = true`.
- The reply of the NS query is not validated, so it is only a hint. The validated DS set decides. If the upstream fails for the NS query, the answer stays valid.

Wildcard answers:

- RFC 4035, section 5.3.4: a record set that comes from a wildcard needs a proof that no closer name exists. `hickory` 0.26.4 refused the correct proof of a zone that uses NSEC. It also did this if the query name has a CNAME record to such a name.
- The change is the fix of `hickory` ([PR #4055](https://github.com/hickory-dns/hickory-dns/pull/4055), merged 2026-11-06, not in 0.26.4), with the functions of 0.26.4. The next minor release of `hickory` has it. Then do not move this change.

ED448:

- RFC 9904 asks validators to support the signature algorithm ED448 (algorithm 16). `hickory` does not have it, because `ring` and `aws-lc-rs` do not have it. Without it, a zone with only ED448 keys counts as not signed.
- The fork uses `ed448-goldilocks` of RustCrypto, fixed to one version. It only verifies, so it gets no secret data. `namesieve` does not sign with ED448.
- Risk: this crate is a pre-release, and nobody has audited it. A fault in it can only affect zones that have an ED448 key.

Trivy checks the versions of the fork as those of `hickory`.

For a new `hickory` release, first look if it has the two rules and ED448. Move each change that it does not have:

1. In a clone of the fork, get the release tag from `hickory-dns/hickory-dns`. Make a new branch `namesieve-<major.minor>` from the tag. For a patch release, add the version to the name of the branch.
2. Cherry-pick our commits for these changes. Run the tests of `crates/proto` and `crates/net`. The tests of the rules are in `crates/net/src/dnssec/handle_tests.rs`, and the test of ED448 is in `crates/proto/src/dnssec/crypto.rs`. Make sure that these tests fail without the change.
3. Push the new branch. Do not delete or force-push the old branch: older versions of `namesieve` build from its commits.
4. In `Cargo.toml`, set the new version of the `hickory` crates and the new `rev` in all lines of `[patch.crates-io]`. Run `make lock`.
5. Make sure that each `hickory` crate in `Cargo.lock` has the fork as its `source`. If the version of the fork does not match, Cargo gives only a warning (`Patch ... was not used in the crate graph`) and uses the crate without the rules.
6. Look at "Rules that `hickory` 0.26.4 does not have" again, and change the version and the links in this section. Run `make ci`.

If the release has all three changes, remove `[patch.crates-io]` and this section, and run `make lock` and `make ci`. First run the tests from our commits against the release.

### Negative trust anchors

`dns.negative_trust_anchors` is a list of domains that are not validated, with all names below them (RFC 7646). An entry is one of these:

- A domain. It has no end. Use it for a private name that only the upstream knows, below a zone that proves that the name does not exist. Without it, such a name gets SERVFAIL.
- A table `{ domain = "x.example", until = 2027-02-01 }`. Use it for a public zone that is broken for some time (RFC 7646 asks for an end). `until` is `YYYY-MM-DD` (the start of that day, UTC) or `YYYY-MM-DDTHH:MM:SSZ`, with or without quotes. After it, the names are validated again. `check` and the start give a warning, and the server logs a warning for a query below the domain.

If two entries are for the same name, one that has not ended is sufficient. A CNAME from another domain into a listed domain is still validated. An upstream that validates needs its own anchor for the domain.

## Metrics and logs

Prometheus metrics on `metrics.listen` (off by default), at `/metrics`:

- Queries by query type and result, and queries by client. The client count keeps the 256 clients that were active last.
- Blocked queries by client (`namesieve_client_blocked_total`).
- The name of each of these clients (`namesieve_client_info`), from a record, a reservation or a lease, without `dns.local_domain`. A client without a name has its address as the name.
- Queries by protocol (`udp`, `tcp`, `tls`) and by the IP version of the client (`namesieve_transport_queries_total`).
- The version and the commit (`namesieve_build_info`), and the start time (`namesieve_start_time_seconds`).
- Blocks by list or rule group.
- Latency for cached and forwarded queries.
- Cache hits, misses and entries.
- Entries, age and last download result for each list.
- Queries that go to a DHCP server have the results `lan`, `lan_cached` and `lan_failed`, and the latency source `lan`.
- Age of the lease map, and lease read errors. The number of names from the records of Pi-hole.
- Config reload result.
- The peer: if the last call had an answer (`namesieve_peer_up`), the age of the last sync, and a difference of the version, the config, a list or the pin of the updater (`namesieve_peer_differs`).
- With `[update]`: the age of the last run of the updater without a problem (`namesieve_update_age_seconds`), and if the last update went back (`namesieve_update_rolled_back`).
- Clients that are not permitted, by protocol, and UDP replies above the limit.

The name of a list in the metrics, the logs and `explain` is `lists.name`. The default is the path, or the URL without the user, the password and the query. If a `@` comes after the first `/`, `?` or `#` of the URL, the name is `list 1`, with the number of the list: the text can be a password that is not percent-encoded. If two lists have the same name, the number of the list follows it. A secret in the path of a URL is shown, so give such a list a `name`. A config error does not show the URL of a list. A URL in the place of a group, an upstream or an address can show.

The names that clients ask for are never metric labels. The names of the clients are labels, so the metrics show the devices of the home. A JSON query log on standard output has the time, client, domain, type, result and reason. Loki can collect it. The lines are written together, at most about 50 ms after the first one, so that the log does not delay the replies. `log.queries = false` disables the log, and removes the queried names from the warnings. If the reader is slow, lines are dropped and counted, so that a query does not wait.

The warnings on standard error have the same protection. `namesieve_log_dropped_total` counts the dropped lines of both. A warning that queries can cause again and again has a limit for each kind: 10 lines at once, then one line in 6 seconds. That line gives the number of the warnings that are not in the log.

The page and the log have no password. Give `metrics.listen` an address that only the monitoring can reach. The log has each name that a client asked for.

The Grafana dashboard is `deploy/grafana/namesieve.json`.

## Service

`deploy/systemd/namesieve.service` runs `serve` as a user without root rights. The only capability is the one for ports below 1024. The rest of the system is read-only for the server, and `MemoryMax` protects the host. 1 GiB is more than three times the peak with 1.9 million domains, with a reload. The unit sets a fixed `MALLOC_MMAP_THRESHOLD_`, so that the memory of an old index goes back to the system. Set it also if you start `serve` in a different way.

- The config is `/etc/namesieve/config.toml`. `downloads.directory` must be `/var/lib/namesieve`, because the server cannot write to `/etc`.
- The user of the server exists only while it runs, so the config must be readable by all. On a host with other users, do not put a list URL with a password or a token in it. Put the keys and the Pi-hole password in files that only root can read. `LoadCredential=` gives them to the server, at `/run/credentials/namesieve.service/<name>`.
- A reload does not read a changed credential. Restart the service after such a change.
- Root can use `namesieve lights-out` and `namesieve explain` on the host.

`bench/lxc.sh unit` tests the unit in an unprivileged LXC: the start, a reload, and the restart after a crash.

## Releases

The owner starts a release by hand on `main` (`.github/workflows/release.yml`). GitHub builds and tests it, waits for the approval of the owner, then signs and publishes it (`scripts/ci/release.sh`).

| Item | Value |
|---|---|
| Version | `<major>.<minor>` from `Cargo.toml`, then the number of merges on `main`. It goes up with each merge, so releases skip numbers. |
| Files | The programs for `x86_64` and `aarch64`, the systemd unit, the licenses, `SHA256SUMS` and `SHA256SUMS.sig` |
| Licenses | `LICENSE` and `NOTICE` of namesieve, and the license and notice files of each crate and of the Rust library. A crate without such a file stops the build. |
| Signature | ML-DSA-87 (post-quantum) on `SHA256SUMS`. The version is in each file name, so the signature of an old release does not fit a new version. |
| Private key | A secret of the GitHub environment `release`. It is not in this repo. |
| Public key | `deploy/release.pub.pem`. Take it from this repo, not from a release. |
| Kept releases | All. The tags are protected, and a published release cannot change. |

- A release is a draft until it has all files.
- Each release is an alpha release for now. GitHub marks it as a pre-release, so the updater does not install it on its own. Without `update.pin`, a run fails with status 404 until there is a stable release. To install an alpha release from GitHub, set `update.pin` to its version.
- Each program is built and tested on a computer of its own type. There is no cross compiler and no emulator. The programs have no settings for one CPU.
- The unit tests use a debug build. The end-to-end tests use the program of the release. If one fails, there is no release.
- The build jobs run code of dependencies. They get no key, and a token that can only read. The publish job runs on a different computer, and runs no code of a dependency. It takes only the files of the release from the build jobs, by their exact names.
- Only a run on `main` can use the environment, and each run needs the approval of the owner. A pull request that changes the release files runs only the build jobs.
- The signature shows that the workflow built the files. It does not protect against a bad dependency: this can change the program before the signature.
- The signature protects against changed files on GitHub and against a stolen GitHub token that cannot approve a release.
- The versions up to 0.1.75 have a different public key. To update from them, set `update.public_key` to the new key.

## Updates

Each instance pulls its own updates, from GitHub or from a local directory. The CI does not log in to the hosts. A systemd timer runs `namesieve update` each hour, as root (`deploy/systemd/namesieve-update.timer`). Without `[update]`, nothing changes.

| File | Content |
|---|---|
| `/usr/local/bin/namesieve` | The program that the server runs |
| `/usr/local/lib/namesieve/good` | The last program that was healthy. The updater runs from it, so a bad release cannot stop the way back. |
| `/var/lib/namesieve-update/state.json` | The result for the metrics, and the versions that were not healthy |

An update has these steps. An error in step 1 to 4 changes nothing.

1. Select the version (see below). It must be newer, unless `update.pin` names it.
2. Make sure that the server is healthy now. Without this, a problem of the network would look like a bad release.
3. Get the release. Check the signature with the key in the program, then the checksum. The name of the file has the version, so signed files of an old release do not pass.
4. Run the new program: it must show the correct version and accept the config of this host.
5. Ask for the state of the peer again. Then replace the program in one step and restart the server.
6. Make sure that the server is healthy in at most 120 seconds, and then for 30 seconds more.
7. If it is healthy, the program becomes the last good one. If not, put the last good one back and restart. If the old version is then healthy, do not try the bad version again. The unit ends with an error.

A reply with an error, such as `REFUSED` from a server with too much work, gets two more tries. The server is healthy if it answers three queries on the first address of `dns.listen`: `check_allowed` and `check_local` have an address, and `check_blocked` gives `0.0.0.0`. The query comes from the host itself, so `dns.allow_clients` must permit it, and `lights_out` of its group must be off.

If the two programs are not the same at the start, a power loss stopped an update, or a person installed a program. The updater restarts the server and does step 6 and 7 for this program.

### Source of the releases

| Key | Source |
|---|---|
| `update.token_file` | GitHub, with a token that can only read the repository |
| `update.release_directory` | A local directory with the files of one release: the program, `SHA256SUMS` and `SHA256SUMS.sig` |

- Set one of the two. A directory needs no token and no access to GitHub.
- The writer of the directory needs no trust: the updater makes the same checks for the signature, the checksum and the version. A bad writer can only stop or delay the updates.
- Write `SHA256SUMS.sig` last. Without this file, there is no release.
- With `namesieve-update.path`, the updater starts at once when this file arrives. The timer continues to run, for an update that must wait and after a power loss.
- An empty directory is a good run, so the metrics do not show a delivery that stopped. A delivery that cannot finish fails.

### Order of the two instances

| `update.order` | Version | When |
|---|---|---|
| `first` | The newest release, or the pinned one | The peer has the same version as this instance or a newer one, and did not start in the last 5 minutes. With a pin, the version of the peer does not matter. |
| `second` | The version of its peer | The peer has a newer version, or the pinned one, and ran for `update.after_hours` (24) without a restart. |

- The second instance changes only when the first one has a newer version, or the pinned one. In that state, the first one starts nothing. So the two do not update at the same time. The peers tell each other the pin. While the two are different, the updater installs nothing without `--force`.
- The second instance gets a tested version, also if there are many releases on one day. Each release stays for 7 days for this reason.
- If the peer does not answer, there is no update.
- The updater asks the peer itself, over the pinned TLS connection of `[peer]`, with the key of this host. It does not use `control.sock`, because the user of `serve` owns that socket and a bad server could tell a false version or run time. The question has `"probe": true`. The peer answers with its state and takes nothing from the question. An older peer does not know the key. It takes the question as a normal exchange, so for up to 30 seconds (until the next normal exchange) it sees a short run time of this host, and it reports a different list with a warning in its log. A short run time can only delay an update. A wrong key or certificate on this host is an error of the updater. A peer that does not answer is a wait.
- A bad local server can stop the updates: it can hold the connection place of the peer, or fail the health check. It cannot start an update too early.
- If a version is not healthy on the second instance, the first one also gets no more updates. The metrics show this. After a correction, run `update --force` on the first one.
- After a crash or a restart of the first instance, the 24 hours start again.
- An instance that waits for its peer does not reset `namesieve_update_age_seconds`. A normal wait is a little more than one day. So a larger age shows a wait that does not end.

### Work of the operator

- Install a version now: `namesieve update --config /etc/namesieve/config.toml --force`. `--force` does not look at the other host, so first stop the timer and the watch there (`systemctl stop namesieve-update.timer namesieve-update.path`), make sure that no update runs, and start the two again after the update. After this on the second instance, the first one follows in its next run.
- Stay on a version, or go back to one: set `update.pin` on the two hosts, and reload `namesieve` on each, so that it tells the other one. Remove it in the same way to go on. The first releases with an updater do not tell their pin. After a pin to one of them, `namesieve_peer_differs{what="pin"}` stays 1 on the second host, so use `--force` there. The second instance follows after `update.after_hours`, or at once with `--force`.
- With `update.release_directory`, a pin needs the files of that version. The directory has only the newest one. So first stop the delivery, and copy the three signed files of the pinned version to each host.
- Stop the updates: `systemctl disable --now namesieve-update.timer namesieve-update.path`.
- Alert on `namesieve_update_rolled_back == 1`, and on `namesieve_update_age_seconds` of more than two days.
- Deploy a config with a new key only after the update to the version that knows it, and before the update to a version that needs it.

### Security

- The token, if there is one, can only read this repository. Only root can read its file. It goes to the GitHub API only, not to the host of a redirect.
- GitHub has no post-quantum key exchange on its API, so this connection also accepts a classical one. A person who records it can get the token later, but not change the program: that has the ML-DSA-87 signature.
- The unit of the updater can read the credentials of the server, because the new program tests the config with them.
- The updater installs only the program. The systemd units and the config come from the deployment.
- A person who controls GitHub can hide a new release, but cannot install an older one or a changed one.

## Tests

- Unit tests for each list format and each priority rule.
- Property tests for the parser: no input can cause a panic.
- Integration tests with a local stub upstream and a stub Pi-hole API.
- End-to-end tests in Python with Given/When/Then scenarios. Each focus area is a folder with a base class that extends `BaseTestCase`. Leaf classes extend the base class of their area. `e2e/build_docs.py` writes the scenarios to `e2e/test_scenarios.md`.
- `compare` against a Pi-hole, run by hand. It reads `/api/search/<domain>?partial=false` and does not change Pi-hole.

Acceptance: `compare` uses at least 1,000 names in all tiers. It has no difference except those caused by list age. An earlier test of this method had 5,835 decisions, and 20 differed because of list age.

`compare` compares these items:

- The groups of each client that Pi-hole or the config names. It tests the first and the last address of each subnet. A Pi-hole client by host name or interface is always a difference.
- The names of the groups. A group of the config that Pi-hole does not have is a difference.
- The decision of each set of groups for each name. It does not compare special domains, CNAME targets or lights out.

CI runs format, `clippy`, tests, the end-to-end tests and a dependency audit with no known CVEs (`make ci`). On GitHub, workflows run the unit tests (`make test`), the end-to-end tests (`make e2e`) and `make cargo-audit` for each pull request and each change of `main`. The release workflow also builds and tests on both types of computer. The workflows do not run the format check of the Rust code, `clippy` and the Trivy scan.

## Milestones

1. Parser, rule engine, `check` and `explain`.
2. DNS forwarding, cache, local records, CNAME checks and DNSSEC.
3. Client identity from Pi-hole leases.
4. Metrics, query log and a Grafana dashboard.
5. `compare`, then a trial with one test device. An end-to-end scenario does the trial.

## Left to the builder

- The index data structure, the async task layout, and the crate choices for metrics and logs.
- Cache size limits and default timeouts. Record each default in the config reference.
