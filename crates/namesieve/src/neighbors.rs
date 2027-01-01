//! The MAC addresses of IPv6 clients, from the neighbor table of the host.

use crate::log;
use namesieve_core::client::MacAddr;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io::{Error, ErrorKind, Read, Result};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Shortest time between two reads that unknown clients cause.
const GAP: Duration = Duration::from_millis(100);
/// Time after which a known client causes a read.
const REFRESH: Duration = Duration::from_secs(5);
/// Time that a device stays when the host forgets it. The host does this when the device is quiet.
const KEEP: Duration = Duration::from_secs(600);
/// Most devices that stay when the host forgets them.
const MOST: usize = 10_000;
/// Longest time for all tries of a read. The kernel answers at once.
const TIMEOUT: Duration = Duration::from_millis(100);
/// Most reads for one table, if changes interrupt them.
const TRIES: usize = 3;
/// Size of the receive buffer. The kernel sends at most 32 KiB in one part.
const BUFFER: usize = 65_536;
/// Size of `nlmsghdr` and of `ndmsg` in `linux/netlink.h` and `linux/neighbour.h`.
const HEADER: usize = 16;
const NEIGHBOR: usize = 12;

type Entry = (Ipv6Addr, MacAddr);

/// The devices that the host knows or knew.
#[derive(Default)]
pub struct Neighbors {
    /// Nothing waits with this lock.
    known: Mutex<Known>,
    /// Only one client at a time reads the table.
    turn: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Known {
    /// The device of each address, and when the table had it for the last time.
    /// An address of two devices has no MAC address.
    devices: HashMap<Ipv6Addr, (Option<MacAddr>, Instant)>,
    read: Option<Instant>,
    failed: bool,
}

impl Neighbors {
    /// The MAC address of an IPv6 client on a network of this host.
    ///
    /// An unknown client waits for a read, so that its first query gets the correct group. A known
    /// client does not wait for the read of another one.
    pub async fn mac(&self, client: IpAddr) -> Option<MacAddr> {
        let client = address(client)?;
        let (mac, is_due) = self.look_up(&client);
        if !is_due {
            return mac;
        }
        let _turn = match mac {
            Some(_) => match self.turn.try_lock() {
                Ok(turn) => turn,
                Err(_) => return mac,
            },
            None => self.turn.lock().await,
        };
        // The client before this one can have read the table.
        let (mac, is_due) = self.look_up(&client);
        if !is_due {
            return mac;
        }
        // Also keep the gap if the query ends during the read.
        self.known().read = Some(Instant::now());
        let table = tokio::task::spawn_blocking(read_table).await.unwrap_or_else(|e| Err(e.into()));
        self.known().replace(table, Instant::now());
        self.look_up(&client).0
    }

    /// The MAC address that is known now, and if a read is due.
    fn look_up(&self, client: &Ipv6Addr) -> (Option<MacAddr>, bool) {
        let (known, now) = (self.known(), Instant::now());
        (known.mac(client, now), known.is_due(client, now))
    }

    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The MAC address of an IPv6 client, for a command that does not serve.
pub fn find(client: IpAddr) -> Option<MacAddr> {
    let client = address(client)?;
    let now = Instant::now();
    let mut known = Known::default();
    known.update(&read_table().ok()?, now);
    known.mac(&client, now)
}

/// The address that the table can have.
fn address(client: IpAddr) -> Option<Ipv6Addr> {
    match client {
        IpAddr::V6(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

impl Known {
    fn mac(&self, client: &Ipv6Addr, now: Instant) -> Option<MacAddr> {
        let (mac, seen) = self.devices.get(client)?;
        mac.filter(|_| now.duration_since(*seen) <= KEEP)
    }

    fn is_due(&self, client: &Ipv6Addr, now: Instant) -> bool {
        let wait = if self.mac(client, now).is_some() { REFRESH } else { GAP };
        self.read.is_none_or(|read| now.duration_since(read) >= wait)
    }

    /// Use the result of a read that ended now.
    fn replace(&mut self, table: Result<Vec<Entry>>, now: Instant) {
        self.read = Some(now);
        match &table {
            Ok(table) => self.update(table, now),
            // Log a failure one time, not at each read.
            Err(e) if !self.failed => log::write(format!("warning: cannot read the neighbor table: {e}")),
            Err(_) => {}
        }
        self.failed = table.is_err();
    }

    fn update(&mut self, table: &[Entry], now: Instant) {
        let mut found = HashMap::new();
        for (ip, mac) in table {
            let same = found.entry(*ip).or_insert(Some(*mac));
            // Two networks can have the same link-local address. Then the device is not known.
            if *same != Some(*mac) {
                *same = None;
            }
        }
        self.devices.retain(|_, (_, seen)| now.duration_since(*seen) <= KEEP);
        if self.devices.len() > MOST {
            self.devices.clear();
        }
        for (ip, mac) in found {
            // The host can forget one of two devices before the other.
            if mac.is_none() || !matches!(self.devices.get(&ip), Some((None, _))) {
                self.devices.insert(ip, (mac, now));
            }
        }
    }
}

/// Ask the kernel for the IPv6 neighbor table. This needs no privilege.
fn read_table() -> Result<Vec<Entry>> {
    let end = Instant::now() + TIMEOUT;
    // A change of the table can interrupt a read.
    let mut result = read_once(end);
    for _ in 1..TRIES {
        if !matches!(&result, Err(e) if e.kind() == ErrorKind::Interrupted) {
            break;
        }
        result = read_once(end);
    }
    result
}

fn read_once(end: Instant) -> Result<Vec<Entry>> {
    let protocol = Protocol::from(libc::NETLINK_ROUTE);
    let mut socket = Socket::new(Domain::from(libc::AF_NETLINK), Type::RAW, Some(protocol))?;
    socket.send(&request())?;
    let mut table = Vec::new();
    let mut buffer = vec![0; BUFFER];
    loop {
        let rest = end.saturating_duration_since(Instant::now());
        if rest.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        socket.set_read_timeout(Some(rest))?;
        let size = socket.read(&mut buffer)?;
        if size == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if parse(&buffer[..size], &mut table)? {
            return Ok(table);
        }
    }
}

/// A request for all IPv6 entries: `nlmsghdr`, then `ndmsg`.
fn request() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER + NEIGHBOR);
    bytes.extend(((HEADER + NEIGHBOR) as u32).to_ne_bytes());
    bytes.extend(libc::RTM_GETNEIGH.to_ne_bytes());
    bytes.extend(((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    // The sequence number and the port of the sender.
    bytes.extend([0; 8]);
    bytes.push(libc::AF_INET6 as u8);
    bytes.resize(HEADER + NEIGHBOR, 0);
    bytes
}

/// Add the devices of one part of the reply. Return true after the last part.
/// A table that is not complete is an error, because it can hide that an address has two devices.
fn parse(mut bytes: &[u8], table: &mut Vec<Entry>) -> Result<bool> {
    while let Some((kind, flags, body, rest)) = message(bytes) {
        if i32::from(flags) & libc::NLM_F_DUMP_INTR != 0 {
            return Err(ErrorKind::Interrupted.into());
        }
        let code = body.first_chunk().map_or(0, |code| i32::from_ne_bytes(*code));
        match i32::from(kind) {
            // The last message can also have an error.
            libc::NLMSG_DONE if code >= 0 => return Ok(true),
            libc::NLMSG_DONE | libc::NLMSG_ERROR => {
                return Err(Error::from_raw_os_error(code.saturating_neg()));
            }
            _ if kind == libc::RTM_NEWNEIGH => table.extend(device(body)),
            _ => {}
        }
        bytes = rest;
    }
    if bytes.is_empty() { Ok(false) } else { Err(ErrorKind::InvalidData.into()) }
}

/// The type, the flags and the body of the first message, and the bytes after it.
fn message(bytes: &[u8]) -> Option<(u16, u16, &[u8], &[u8])> {
    let size = u32::from_ne_bytes(*bytes.first_chunk()?) as usize;
    let kind = u16::from_ne_bytes(*bytes.get(4..)?.first_chunk()?);
    let flags = u16::from_ne_bytes(*bytes.get(6..)?.first_chunk()?);
    Some((kind, flags, bytes.get(HEADER..size)?, after(bytes, size)))
}

/// The device of one entry. The kernel gives no MAC address if the device did not answer.
fn device(body: &[u8]) -> Option<Entry> {
    let mut attributes = body.get(NEIGHBOR..)?;
    let (mut ip, mut mac) = (None, None);
    // Each attribute has a size, a type and a value.
    while let (Some(size), Some(kind)) =
        (attributes.first_chunk(), attributes.get(2..).and_then(|rest| rest.first_chunk()))
    {
        let size = usize::from(u16::from_ne_bytes(*size));
        let value = attributes.get(4..size)?;
        match u16::from_ne_bytes(*kind) {
            libc::NDA_DST => ip = <[u8; 16]>::try_from(value).ok().map(Ipv6Addr::from),
            libc::NDA_LLADDR => mac = <[u8; 6]>::try_from(value).ok(),
            _ => {}
        }
        attributes = after(attributes, size);
    }
    // The first bit marks a group of devices. An interface without MAC addresses gives zeros.
    let mac = mac.filter(|mac| mac[0] & 1 == 0 && *mac != [0; 6])?;
    Some((ip?, MacAddr::from(mac)))
}

/// The bytes after an item. Each item starts at a multiple of 4 bytes.
fn after(bytes: &[u8], size: usize) -> &[u8] {
    bytes.get(size.next_multiple_of(4)..).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const TWO: [u8; 6] = [2, 0, 0, 0, 0, 2];

    fn ip(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)
    }

    fn item(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn reply(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = ((HEADER + body.len()) as u32).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.resize(HEADER, 0);
        bytes.extend(body);
        bytes
    }

    fn neighbor(ip: Ipv6Addr, mac: &[u8]) -> Vec<u8> {
        let items = [item(libc::NDA_DST, &ip.octets()), item(libc::NDA_LLADDR, mac), item(3, &[0; 16])];
        reply(libc::RTM_NEWNEIGH, &[vec![0; NEIGHBOR], items.concat()].concat())
    }

    fn known(table: &[Entry], now: Instant) -> Known {
        let mut known = Known::default();
        known.update(table, now);
        known.read = Some(now);
        known
    }

    #[test]
    fn only_entries_with_a_mac_address_give_a_device() {
        let mut bytes = neighbor(ip(1), &ONE);
        for mac in [&[][..], &[0; 6], &[0x33, 0x33, 0, 0, 0, 1], &[2; 8]] {
            bytes.extend(neighbor(ip(9), mac));
        }
        bytes.extend(neighbor(ip(2), &TWO));
        let mut table = Vec::new();
        assert!(!parse(&bytes, &mut table).unwrap());
        assert_eq!(table, [(ip(1), ONE.into()), (ip(2), TWO.into())]);
        assert!(parse(&reply(libc::NLMSG_DONE as u16, &[0; 4]), &mut table).unwrap());
    }

    #[test]
    fn an_error_of_the_kernel_is_an_error() {
        for kind in [libc::NLMSG_ERROR, libc::NLMSG_DONE] {
            let bytes = reply(kind as u16, &(-libc::EPERM).to_ne_bytes());
            let error = parse(&bytes, &mut Vec::new()).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        }
    }

    #[test]
    fn a_table_that_changes_during_the_read_is_an_error() {
        for mut bytes in [neighbor(ip(1), &ONE), reply(libc::NLMSG_DONE as u16, &[0; 4])] {
            bytes[6..8].copy_from_slice(&(libc::NLM_F_DUMP_INTR as u16).to_ne_bytes());
            let error = parse(&bytes, &mut Vec::new()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Interrupted);
        }
    }

    #[test]
    fn data_that_is_cut_is_an_error() {
        let done = reply(libc::NLMSG_DONE as u16, &[0; 4]);
        let bytes = neighbor(ip(1), &TWO);
        for size in 1..bytes.len() {
            // The part that is cut can hide a second device of the address.
            let mut table = Vec::new();
            let part = [neighbor(ip(1), &ONE), bytes[..size].to_vec()].concat();
            assert_eq!(parse(&part, &mut table).unwrap_err().kind(), ErrorKind::InvalidData, "{size}");
        }
        assert!(parse(&[bytes, done].concat(), &mut Vec::new()).unwrap());
        // An item with a size of zero.
        let empty = reply(libc::RTM_NEWNEIGH, &[0; NEIGHBOR + 8]);
        assert!(!parse(&empty, &mut Vec::new()).unwrap());
    }

    #[test]
    fn the_kernel_answers_the_request() {
        read_table().unwrap();
    }

    #[tokio::test]
    async fn a_client_that_the_table_does_not_have_gets_no_mac_address() {
        let neighbors = Neighbors::default();
        assert_eq!(neighbors.mac(ip(1).into()).await, None);
        let known = neighbors.known();
        assert!(known.read.is_some() && !known.failed);
    }

    #[tokio::test]
    async fn a_known_client_does_not_wait_for_a_read() {
        let neighbors = Neighbors::default();
        neighbors.known().update(&[(ip(1), ONE.into())], Instant::now());
        let _turn = neighbors.turn.lock().await;
        let wait = |client: Ipv6Addr| tokio::time::timeout(GAP, neighbors.mac(client.into()));
        assert_eq!(wait(ip(1)).await, Ok(Some(ONE.into())));
        assert!(wait(ip(2)).await.is_err());
    }

    #[tokio::test]
    async fn a_query_that_ends_early_keeps_the_gap() {
        let neighbors = Neighbors::default();
        {
            let mut query = std::pin::pin!(neighbors.mac(ip(1).into()));
            // One step starts the read. Then the query ends.
            std::future::poll_fn(|context| {
                assert!(query.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        assert!(neighbors.known().read.is_some());
    }

    #[test]
    fn a_read_has_an_end() {
        assert_eq!(read_once(Instant::now()).unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn a_failed_read_keeps_the_devices() {
        let now = Instant::now();
        let mut known = known(&[(ip(1), ONE.into())], now);
        known.replace(Err(ErrorKind::TimedOut.into()), now);
        assert!(known.failed && known.mac(&ip(1), now) == Some(ONE.into()));
        known.replace(Ok(Vec::new()), now);
        assert!(!known.failed);
    }

    #[test]
    fn a_device_stays_for_a_time_when_the_host_forgets_it() {
        let start = Instant::now();
        let mut known = known(&[(ip(1), ONE.into())], start);
        known.update(&[], start + KEEP);
        assert_eq!(known.mac(&ip(1), start + KEEP), Some(ONE.into()));
        let later = start + KEEP + Duration::from_secs(1);
        assert_eq!(known.mac(&ip(1), later), None);
        known.update(&[], later);
        assert!(known.devices.is_empty());
    }

    #[test]
    fn a_new_entry_replaces_the_old_one() {
        let now = Instant::now();
        let mut known = known(&[(ip(1), ONE.into())], now);
        known.update(&[(ip(1), TWO.into())], now);
        assert_eq!(known.mac(&ip(1), now), Some(TWO.into()));
    }

    #[test]
    fn an_address_of_two_devices_gives_no_mac_address() {
        let now = Instant::now();
        let mut known = known(&[(ip(1), ONE.into())], now);
        known.update(&[(ip(1), ONE.into()), (ip(1), TWO.into()), (ip(1), ONE.into())], now);
        assert_eq!(known.mac(&ip(1), now), None);
        // The host forgets one of them.
        known.update(&[(ip(1), ONE.into())], now + KEEP);
        assert_eq!(known.mac(&ip(1), now + KEEP), None);
        let later = now + KEEP + GAP;
        known.update(&[(ip(1), ONE.into())], later);
        assert_eq!(known.mac(&ip(1), later), Some(ONE.into()));
    }

    #[test]
    fn a_device_can_be_on_two_interfaces() {
        let now = Instant::now();
        let known = known(&[(ip(1), ONE.into()), (ip(1), ONE.into())], now);
        assert_eq!(known.mac(&ip(1), now), Some(ONE.into()));
    }

    #[test]
    fn an_unknown_client_causes_a_read_sooner() {
        let start = Instant::now();
        let known = known(&[(ip(1), ONE.into())], start);
        assert!(!known.is_due(&ip(2), start) && known.is_due(&ip(2), start + GAP));
        assert!(!known.is_due(&ip(1), start + GAP) && known.is_due(&ip(1), start + REFRESH));
        assert!(Known::default().is_due(&ip(1), start));
    }
}
