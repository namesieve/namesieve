#!/usr/bin/env bash
# Compare namesieve with Pi-hole in two throwaway LXCs on Proxmox VE.
#
#   make build
#   bench/lxc.sh all <pihole-export> <state-dir>
#
# <pihole-export> is the unpacked teleporter zip of the Pi-hole to copy.
# <state-dir> must be outside the repository: it gets private settings.
# Needs ssh access to the PVE host (PVE=user@host), Docker and uv.
# The test Pi-hole has DHCP off before it first starts.
# Each target gets unbound on 127.0.0.1 port 5335. It is used only if the
# copied Pi-hole has that upstream.
# If a step fails, the containers stay. Remove them with the step `down`.
set -euo pipefail

PVE=${PVE:?set PVE=user@host}
TEMPLATE=${TEMPLATE:-local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst}
STORAGE=${STORAGE:-local-lvm}
RATE=${RATE:-25}
# The installer script runs as root in the container, so pin it by the hash of the commit.
# The installer then gets the core, web and FTL itself, at the latest release (not pinned).
PIHOLE_TAG=v6.7
PIHOLE_COMMIT=f961c0b318cbfdb2e3e628e2f60c35952a915968
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
step=$1 export_dir=$2 state=$3
mkdir -p "$state"
case $(cd "$state" && pwd -P)/ in
"$repo"/*) echo "<state-dir> must be outside the repository" >&2 && exit 2 ;;
esac

pve() { timeout "${T:-120}" ssh -o BatchMode=yes "$PVE" "$@"; }
in_ct() { pve "pct exec $1 -- env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C bash -euo pipefail -c $(printf %q "$2")"; }
put() { pve "pct exec $1 -- sh -c $(printf %q "umask 077; cat > '$3'")" <"$2"; }
ct_id() { cat "$state/$1.id"; }
ct_ip() { in_ct "$(ct_id "$1")" 'hostname -I' | awk '{print $1}'; }

create() {
    local name=$1 id
    if [ -f "$state/$name.id" ]; then
        echo "a $name container exists. Run the step down first." >&2 && return 1
    fi
    id=$(pve pvesh get /cluster/nextid)
    pve "pct create $id $TEMPLATE --hostname namesieve-bench-$name \
        --unprivileged 1 --features nesting=1 --cores 1 --memory 512 \
        --rootfs $STORAGE:4 --net0 name=eth0,bridge=vmbr0,ip=dhcp" >/dev/null
    echo "$id" >"$state/$name.id"
    pve "pct start $id"
    in_ct "$id" 'for _ in $(seq 60); do getent hosts deb.debian.org >/dev/null && exit; sleep 1; done; exit 1'
    T=600 in_ct "$id" 'apt-get -qq update && DEBIAN_FRONTEND=noninteractive \
        apt-get -qq install -y ca-certificates curl git unbound >/dev/null'
    # The same recursive resolver next to each target: 127.0.0.1 port 5335.
    in_ct "$id" 'printf "%s\n" "server:" "  interface: 127.0.0.1" "  port: 5335" \
    >/etc/unbound/unbound.conf.d/bench.conf
systemctl restart unbound'
}

up_rust() {
    create rust
    local id
    id=$(ct_id rust)
    in_ct "$id" 'mkdir -p /etc/namesieve'
    put "$id" "$repo/target/release/namesieve" /usr/local/bin/namesieve
    put "$id" "$state/config.toml" /etc/namesieve/config.toml
    put "$id" "$repo/deploy/systemd/namesieve.service" /etc/systemd/system/namesieve.service
    in_ct "$id" 'chmod 755 /usr/local/bin/namesieve
chmod 644 /etc/namesieve/config.toml /etc/systemd/system/namesieve.service
systemctl enable -q --now namesieve'
}

# Test the unit: reload, restart after a crash, and the rights of the server.
unit() {
    local id
    id=$(ct_id rust)
    # `set -e` is off here too, as in `up_pihole`.
    build_dnsperf || return 1
    wait_dns "$(ct_ip rust)" || return 1
    in_ct "$id" 'main() { systemctl show -P MainPID namesieve; }
systemd-analyze verify /etc/systemd/system/namesieve.service
systemd-analyze security --no-pager namesieve | tail -1
first=$(main)
grep -E "^(Uid|CapEff|NoNewPrivs|Seccomp):" /proc/$first/status
stat -Lc "%a %U %n" /var/lib/namesieve /var/lib/namesieve/*
reloaded() { journalctl _PID=$first -o cat | grep "^config reloaded" || true; }
systemctl reload namesieve
for _ in $(seq 60); do [ -n "$(reloaded)" ] && break; sleep 1; done
[ -n "$(reloaded)" ]
[ "$(main)" = "$first" ]
echo "memory peak with a reload: $(($(systemctl show -P MemoryPeak namesieve) >> 20)) MiB"
kill -KILL "$first"
sleep 5
systemctl is-active namesieve
[ "$(main)" != "$first" ]' || return 1
    wait_dns "$(ct_ip rust)" || return 1
    in_ct "$id" 'namesieve lights-out --config /etc/namesieve/config.toml >/dev/null' || return 1
    echo "the unit is correct"
}

# The step `all` calls this in a `&&` list, where `set -e` is off. So each command ends with `|| return 1`.
up_pihole() {
    create pihole || return 1
    local id
    id=$(ct_id pihole) || return 1
    in_ct "$id" 'mkdir -p /etc/pihole /etc/dnsmasq.d' || return 1
    put "$id" "$state/pihole.toml" /etc/pihole/pihole.toml || return 1
    put "$id" "$state/gravity.sql" /root/gravity.sql || return 1
    # Only this file. The other dnsmasq files of a DHCP server start DHCP.
    put "$id" "$export_dir/etc/dnsmasq.d/99-edns.conf" /etc/dnsmasq.d/99-edns.conf || return 1
    in_ct "$id" 'chmod 644 /etc/pihole/pihole.toml /etc/dnsmasq.d/99-edns.conf' || return 1
    in_ct "$id" "git clone -q --depth 1 --branch $PIHOLE_TAG https://github.com/pi-hole/pi-hole.git /opt/pi-hole-src
[ \"\$(git -C /opt/pi-hole-src rev-parse HEAD)\" = $PIHOLE_COMMIT ]" || return 1
    T=900 in_ct "$id" 'bash "/opt/pi-hole-src/automated install/basic-install.sh" --unattended >/root/install.log 2>&1' || return 1
    in_ct "$id" '[ "$(pihole-FTL --config dhcp.active)" = false ]
pihole-FTL sqlite3 /etc/pihole/gravity.db </root/gravity.sql' || return 1
    T=900 in_ct "$id" 'pihole -g >/root/gravity.log 2>&1' || return 1
    in_ct "$id" 'systemctl restart pihole-FTL; sleep 5
[ "$(pihole-FTL --config dhcp.active)" = false ]
if ss -lun | grep -q ":67 "; then echo "DHCP port is open" && exit 1; fi
pihole -v; pihole-FTL --config dns.upstreams >/dev/null' || return 1
}

# Wait until one pass over all names gets an answer for each query.
wait_dns() {
    local out
    for _ in $(seq 120); do
        out=$(dnsperf_run "$1" -n 1 2>/dev/null) || true
        if grep -q 'Queries lost: *0 ' <<<"$out" && ! grep -q SERVFAIL <<<"$out"; then
            return
        fi
        sleep 5
    done
    echo "$1 does not answer all names" >&2
    return 1
}

build_dnsperf() {
    timeout 600 docker build -q -t namesieve-dnsperf - <"$here/dnsperf.Dockerfile" >/dev/null
}

dnsperf_run() {
    local ip=$1
    shift
    timeout 180 docker run --rm --network host -v "$here:/bench:ro" \
        namesieve-dnsperf dnsperf -s "$ip" -d /bench/names.txt "$@"
}

memory() {
    # Memory of the whole LXC without the file cache, and its swap, in MiB.
    pve "d=/sys/fs/cgroup/lxc/$1; awk -v now=\$(cat \$d/memory.current) \
        -v swap=\$(cat \$d/memory.swap.current) '/^(in)?active_file / {f += \$2} \
        END {printf \"%.0f swap %.0f\", (now - f) / 1048576, swap / 1048576}' \$d/memory.stat"
}

measure_one() {
    local name=$1 id ip run
    id=$(ct_id "$name")
    ip=$(ct_ip "$name")
    wait_dns "$ip"
    dnsperf_run "$ip" -l 10 >/dev/null
    sleep 10
    echo "$name memory after warm-up (MiB): $(memory "$id")"
    for run in 1 2 3; do
        dnsperf_run "$ip" -l 20 -c 8 -q 64 |
            awk -v n="$name $run" '/Queries per second/ {q = $4} /Queries lost/ {l = $3 " " $4}
                /Response codes/ {sub(/.*codes: */, ""); c = $0}
                END {printf "%s queries/s %.0f lost %s, %s\n", n, q, l, c}'
    done
    for run in 1 2 3; do
        dnsperf_run "$ip" -l 60 -Q "$RATE" -v |
            awk '/^> / {print $NF}' | sort -n |
            awk -v n="$name $run" '{v[NR] = $1}
                END {printf "%s p50 %.2f ms p99 %.2f ms of %d queries\n", n,
                     v[int(NR * 0.5)] * 1000, v[int(NR * 0.99)] * 1000, NR}'
    done
    echo "$name memory after load (MiB): $(memory "$id")"
}

measure() {
    build_dnsperf
    measure_one pihole
    measure_one rust
}

# Run compare in the namesieve LXC. It reads the list copies of the server.
# The second run takes names from a list whose host has no post-quantum TLS.
# It shows that namesieve loads that list.
compare() {
    local id url file
    id=$(ct_id rust)
    url="http://$(ct_ip pihole)/api"
    timeout 60 curl -sfL https://hole.cert.pl/domains/domains.txt | tr -d '\r' |
        grep -v '^#' | awk 'NR % 650 == 1' | head -200 >"$state/cert-names.txt"
    put "$id" "$here/compare-names.txt" /etc/namesieve/compare-names.txt
    put "$id" "$state/cert-names.txt" /etc/namesieve/cert-names.txt
    for file in compare-names.txt cert-names.txt; do
        echo "== $file"
        in_ct "$id" "namesieve compare --pihole $url \\
            --config /etc/namesieve/config.toml /etc/namesieve/$file" >"$state/$file.log" || true
        grep -E '^(names|differences):' "$state/$file.log"
        echo "default group, only Pi-hole blocks: $(grep -c '(groups default): Pi-hole blocked' "$state/$file.log" || true)"
    done
}

down() {
    local name id
    for name in rust pihole; do
        [ -f "$state/$name.id" ] || continue
        id=$(ct_id "$name")
        # Destroy a container only if it still has the name that this script gave.
        pve "pct config $id | grep -qx 'hostname: namesieve-bench-$name'"
        pve "pct stop $id || true; pct destroy $id --purge 1" >/dev/null
        rm "$state/$name.id"
    done
}

convert() {
    uv run --no-project --python 3.14 "$here/convert.py" "$export_dir" "$state"
}

case $step in
all) convert && up_rust && unit && up_pihole && measure && compare ;;
convert | up_rust | unit | up_pihole | measure | compare | down) "$step" ;;
*) echo "unknown step: $step" >&2 && exit 2 ;;
esac
