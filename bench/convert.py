"""Convert a Pi-hole teleporter export into the settings of both targets.

Use: convert.py <export> <out>. <export> is the unpacked zip file. The output
holds private data. Keep <out> outside the repository.
"""

import ipaddress
import json
import re
import sqlite3
import sys
import tomllib
from pathlib import Path

TABLES = {
    "group": ("id", "enabled", "name"),
    "adlist": ("id", "address", "enabled", "type"),
    "domainlist": ("id", "type", "domain", "enabled"),
    "client": ("id", "ip"),
}
LINKS = ("adlist", "domainlist", "client")


def quote(value) -> str:
    """Return a value as an SQL literal."""
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def pihole_toml(source: dict) -> str:
    """Return a pihole.toml with DHCP off, no password and no rate limit."""
    dns = source["dns"]
    keys = (
        "upstreams",
        "CNAMEdeepInspect",
        "hosts",
        "expandHosts",
        "dnssec",
        "listeningMode",
    )
    lines = ["[dns]"] + [f"{key} = {json.dumps(dns[key])}" for key in keys]
    lines += ["[dns.cache]", f"size = {dns['cache']['size']}"]
    lines += ["[dns.rateLimit]", "count = 0", "interval = 0"]
    lines += ["[dhcp]", "active = false"]
    lines += ["[misc]", "etc_dnsmasq_d = true"]
    lines += ["[ntp.ipv6]", "active = false"]
    lines += ["[webserver.api]", 'pwhash = ""']
    return "\n".join(lines) + "\n"


def gravity_sql(db: sqlite3.Connection) -> str:
    """Return the SQL that copies lists, rules, groups and clients."""
    lines = []
    for table, columns in TABLES.items():
        names = ", ".join(columns)
        for row in db.execute(f'SELECT {names} FROM "{table}"'):
            values = ", ".join(quote(value) for value in row)
            lines.append(
                f'INSERT OR REPLACE INTO "{table}" ({names}) VALUES ({values});'
            )
    # Triggers put each new row in group 0. Replace these links.
    for table in LINKS:
        link = f"{table}_by_group"
        lines.append(f"DELETE FROM {link};")
        for item, group in db.execute(f"SELECT {table}_id, group_id FROM {link}"):
            lines.append(f"INSERT INTO {link} VALUES ({item}, {group});")
    return "\n".join(lines) + "\n"


def groups_of(db: sqlite3.Connection, table: str, item: int) -> list[str]:
    """Return the names of the groups of one row."""
    query = (
        'SELECT g.name FROM "group" g JOIN '
        f"{table}_by_group l ON l.group_id = g.id "
        f"WHERE l.{table}_id = ? AND g.enabled = 1 ORDER BY g.id"
    )
    return [
        "default" if name == "Default" else name
        for (name,) in db.execute(query, (item,))
    ]


def is_client(match: str) -> bool:
    """Tell if namesieve can match a client by this text."""
    if re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", match):
        return True
    try:
        ipaddress.ip_network(match, strict=False)
    except ValueError:
        return False
    return True


def host_port(upstream: str) -> str:
    """Return an upstream of Pi-hole in the form of namesieve."""
    host, _, port = upstream.partition("#")
    if ":" in host:
        host = f"[{host}]"
    return f"{host}:{port or 53}"


def rust_config(source: dict, db: sqlite3.Connection) -> str:
    """Return the namesieve config."""
    text = json.dumps
    upstreams = [host_port(u) for u in source["dns"]["upstreams"]]
    out = [
        "[dns]",
        'listen = ["0.0.0.0:53"]',
        f"upstreams = {text(upstreams)}",
        f"cache_size = {source['dns']['cache']['size']}",
        f"dnssec = {text(source['dns']['dnssec'])}",
        # The load comes from one address.
        "udp_replies_per_second = 0",
        "[downloads]",
        'directory = "/var/lib/namesieve"',
        "start_wait_seconds = 600",
    ]
    for (name,) in db.execute('SELECT name FROM "group" WHERE enabled = 1'):
        name = "default" if name == "Default" else name
        out.append(f"[groups.{text(name)}]")
    for item, match in db.execute("SELECT id, ip FROM client"):
        groups = groups_of(db, "client", item)
        if groups and is_client(match):
            out += ["[[clients]]", f"match = {text(match)}"]
            out.append(f"groups = {text(groups)}")
        else:
            print("skipped one client: no group, or a host name", file=sys.stderr)
    query = "SELECT id, address, type FROM adlist WHERE enabled = 1"
    for item, url, kind in db.execute(query):
        if groups := groups_of(db, "adlist", item):
            out += ["[[lists]]", f"url = {text(url)}"]
            if kind == 1:
                out.append('action = "allow"')
            out.append(f"groups = {text(groups)}")
    query = "SELECT id, type, domain FROM domainlist WHERE enabled = 1"
    for item, kind, domain in db.execute(query):
        if groups := groups_of(db, "domainlist", item):
            action = "allow" if kind in (0, 2) else "deny"
            form = "regex" if kind >= 2 else "exact"
            out += ["[[rules]]", f'action = "{action}"']
            out += [f"{form} = {text(domain)}", f"groups = {text(groups)}"]
    for line in source["dns"]["hosts"]:
        address, *names = line.split()
        for name in names:
            out += ["[[records]]", f"name = {text(name)}", f"ip = {text(address)}"]
    return "\n".join(out) + "\n"


def main() -> None:
    """Write pihole.toml, gravity.sql and config.toml."""
    export, out = Path(sys.argv[1]), Path(sys.argv[2])
    source = tomllib.loads((export / "etc/pihole/pihole.toml").read_text())
    db = sqlite3.connect(export / "etc/pihole/gravity.db")
    (out / "pihole.toml").write_text(pihole_toml(source))
    (out / "gravity.sql").write_text(gravity_sql(db))
    (out / "config.toml").write_text(rust_config(source, db))


if __name__ == "__main__":
    main()
