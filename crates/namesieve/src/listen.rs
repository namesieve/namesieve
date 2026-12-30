//! The UDP, TCP and TLS listeners.
//!
//! The listeners of `hickory-server` cannot limit connections, and they reply from the address
//! that the route selects. A client drops a reply from an address that it did not ask.

use crate::handler::Current;
use crate::log;
use crate::metrics;
use crate::rate;
use futures_util::StreamExt;
use hickory_server::net::BufDnsStreamHandle;
use hickory_server::net::runtime::TokioTime;
use hickory_server::net::xfer::Protocol;
use hickory_server::server::{Request, RequestHandler, ResponseHandle};
use quinn_udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use socket2::{Domain, Socket, Type};
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// Time for a TLS handshake, for the rest of a message after its start, and for a write.
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Seconds that an idle TCP connection stays open (`dns.tcp_idle_seconds`). A restart changes it.
static TCP_IDLE: AtomicU32 = AtomicU32::new(10);
/// Most TCP connections of one client, so that one client cannot use all of them.
const MAX_PER_CLIENT: usize = 16;
/// Most queries of one TCP connection that are in work at the same time.
const MAX_PIPELINE: usize = 16;
/// Errors in sequence after which a UDP listener stops.
const MAX_ERRORS: u32 = 100;
/// Time after an error, so that a listener does not use all of a CPU.
const ERROR_PAUSE: Duration = Duration::from_millis(100);
/// Size of a DNS header.
const HEADER: usize = 12;
/// Tries to find one port that is free for UDP and for TCP.
const PORT_TRIES: u32 = 16;
/// The replies of this time can go to one address at once. A web page asks for many names.
const BURST: Duration = Duration::from_secs(5);
/// Number of rate limits. Addresses with the same hash share one.
const SLOTS: usize = 4096;

/// The rate of the UDP replies to each client.
///
/// A sender with a false source address must not send many large replies to another host. The
/// size is fixed, so many false addresses cannot use the memory or remove the limit of one.
struct ReplyRate {
    start: Instant,
    hasher: RandomState,
    /// For each slot, the time at which its replies are paid.
    paid: Vec<Duration>,
}

impl ReplyRate {
    fn new() -> ReplyRate {
        ReplyRate { start: Instant::now(), hasher: RandomState::new(), paid: vec![Duration::ZERO; SLOTS] }
    }

    /// Count a reply. False if it is above the limit of `rate` replies in a second.
    fn permits(&mut self, client: IpAddr, rate: u32) -> bool {
        self.permits_at(client, rate, self.start.elapsed())
    }

    fn permits_at(&mut self, client: IpAddr, rate: u32, now: Duration) -> bool {
        let Some(cost) = Duration::from_secs(1).checked_div(rate) else { return true };
        let slot = &mut self.paid[self.hasher.hash_one(network(client)) as usize % SLOTS];
        rate::pay(slot, cost, BURST, now)
    }
}

/// What a limit for one client counts: an IPv4 address, or an IPv6 /64.
///
/// One host can use all addresses of its IPv6 /64.
pub(crate) fn network(client: IpAddr) -> IpAddr {
    match client.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64)),
        ip => ip,
    }
}

/// The connections that are open, for all listeners of one kind.
pub struct Connections {
    most: usize,
    open: Mutex<OpenConnections>,
}

#[derive(Default)]
struct OpenConnections {
    /// The number of the next connection.
    next: u64,
    by_number: HashMap<u64, Connection>,
}

struct Connection {
    network: IpAddr,
    /// Since when no query is in work. `None` while one is.
    idle: Option<Instant>,
    /// The drop of this closes the connection.
    _close: oneshot::Sender<()>,
}

impl Connections {
    pub fn new(most: usize) -> Arc<Connections> {
        Arc::new(Connections { most, open: Mutex::default() })
    }

    fn lock(&self) -> MutexGuard<'_, OpenConnections> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a new connection, if the limits permit it.
    ///
    /// At a limit, the connection that is idle for the longest time closes. At the limit for one
    /// network, only a connection of that network closes. All devices of a home can share an IPv6
    /// /64, so one of them must not keep the others out with idle connections.
    /// The receiver ends when this connection must close.
    fn open(self: &Arc<Connections>, client: IpAddr) -> Option<(Open, oneshot::Receiver<()>)> {
        let network = network(client);
        let mut open = self.lock();
        let full = open.by_number.values().filter(|c| c.network == network).count() >= MAX_PER_CLIENT;
        if full || open.by_number.len() >= self.most {
            let usable = open.by_number.iter().filter(|(_, c)| !full || c.network == network);
            let (_, oldest) = usable.filter_map(|(number, c)| Some((c.idle?, *number))).min()?;
            open.by_number.remove(&oldest);
        }
        let number = open.next;
        open.next += 1;
        let (close, closed) = oneshot::channel();
        open.by_number.insert(number, Connection { network, idle: Some(Instant::now()), _close: close });
        Some((Open { connections: Arc::clone(self), number }, closed))
    }
}

/// One open connection. The drop removes it from the count, also after an abort.
struct Open {
    connections: Arc<Connections>,
    number: u64,
}

impl Open {
    /// Note if a query is in work.
    fn set_busy(&self, busy: bool) {
        if let Some(connection) = self.connections.lock().by_number.get_mut(&self.number) {
            connection.idle = (!busy).then(Instant::now);
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.connections.lock().by_number.remove(&self.number);
    }
}

/// The time that an idle TCP or DoT connection stays open.
pub fn tcp_idle() -> Duration {
    Duration::from_secs(TCP_IDLE.load(Ordering::Relaxed).into())
}

/// Keep the idle time of the config at the start. The listeners and the replies use it.
fn remember_idle(handler: &Current) {
    let idle = handler.read().unwrap_or_else(PoisonError::into_inner).config().tcp_idle();
    TCP_IDLE.store(u32::try_from(idle.as_secs()).unwrap_or(u32::MAX), Ordering::Relaxed);
}

/// Serve UDP and TCP on one address. Return the address with the port that is in use.
///
/// The tasks end only after an error on the UDP socket.
pub fn start(
    tasks: &mut JoinSet<io::Result<()>>,
    handler: &Arc<Current>,
    address: SocketAddr,
    connections: &Arc<Connections>,
) -> io::Result<SocketAddr> {
    remember_idle(handler);
    let (udp, tcp) = bind_pair(address, bind)?;
    let udp = UdpSocket::from_std(udp.into())?;
    let address = udp.local_addr()?;
    let state = UdpSocketState::new(UdpSockRef::from(&udp))?;
    let tcp = TcpListener::from_std(tcp.into())?;
    tasks.spawn(serve_udp(Arc::new((udp, state)), Arc::clone(handler)));
    tasks.spawn(serve_tcp(tcp, Arc::clone(handler), Arc::clone(connections), false));
    Ok(address)
}

/// Serve DNS over TLS on one address. Return the address with the port that is in use.
pub fn start_tls(
    tasks: &mut JoinSet<io::Result<()>>,
    handler: &Arc<Current>,
    address: SocketAddr,
    connections: &Arc<Connections>,
) -> io::Result<SocketAddr> {
    remember_idle(handler);
    let tcp = bind(address, Type::STREAM)?;
    tcp.listen(1024)?;
    let tcp = TcpListener::from_std(tcp.into())?;
    let address = tcp.local_addr()?;
    tasks.spawn(serve_tcp(tcp, Arc::clone(handler), Arc::clone(connections), true));
    Ok(address)
}

/// Bind UDP and TCP to one port.
///
/// With port 0, the kernel selects a port that is free for UDP only. Another socket can have
/// that port for TCP, so try again with a new port.
fn bind_pair(
    address: SocketAddr,
    mut bind: impl FnMut(SocketAddr, Type) -> io::Result<Socket>,
) -> io::Result<(Socket, Socket)> {
    let mut tries = 1;
    loop {
        let udp = bind(address, Type::DGRAM)?;
        let bound = udp.local_addr()?.as_socket().ok_or(io::ErrorKind::AddrNotAvailable)?;
        // `listen` can also find that the port is in use.
        match bind(bound, Type::STREAM).and_then(|tcp| tcp.listen(1024).map(|()| tcp)) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(error)
                if address.port() == 0 && error.kind() == io::ErrorKind::AddrInUse && tries < PORT_TRIES =>
            {
                tries += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn bind(address: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    // Without this, `[::]` also takes the IPv4 port, and `0.0.0.0` cannot bind it.
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if kind == Type::STREAM {
        // A restart can bind at once.
        socket.set_reuse_address(true)?;
    }
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Count errors in sequence, and stop after too many.
async fn note_error(errors: &mut u32, error: io::Error) -> io::Result<()> {
    *errors += 1;
    if *errors >= MAX_ERRORS {
        return Err(error);
    }
    log::write(format!("warning: listener error: {error}"));
    tokio::time::sleep(ERROR_PAUSE).await;
    Ok(())
}

async fn serve_udp(socket: Arc<(UdpSocket, UdpSocketState)>, handler: Arc<Current>) -> io::Result<()> {
    let mut queries = JoinSet::new();
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let mut errors = 0;
    let mut rate = ReplyRate::new();
    loop {
        let (udp, state) = &*socket;
        let mut meta = [RecvMeta::default()];
        let mut slices = [IoSliceMut::new(&mut buffer)];
        let received = udp
            .async_io(Interest::READABLE, || state.recv(UdpSockRef::from(udp), &mut slices, &mut meta))
            .await;
        if let Err(error) = received {
            note_error(&mut errors, error).await?;
            continue;
        }
        errors = 0;
        let [meta] = meta;
        let client = meta.addr.ip();
        let (permitted, most) = {
            let handler = handler.read().unwrap_or_else(PoisonError::into_inner);
            (handler.config().permits(client), handler.config().udp_replies())
        };

        // The kernel can join datagrams of one sender. Each has the length `stride`.
        for datagram in buffer[..meta.len].chunks(meta.stride.max(1)) {
            if !permitted {
                metrics::refused("udp");
                continue;
            }
            queries.spawn(answer_udp(
                Arc::clone(&socket),
                Arc::clone(&handler),
                datagram.to_vec(),
                meta.addr,
                meta.dst_ip,
                !rate.permits(client, most),
            ));
        }
        while queries.try_join_next().is_some() {}
    }
}

/// Send the reply from the address that got the query.
async fn answer_udp(
    socket: Arc<(UdpSocket, UdpSocketState)>,
    handler: Arc<Current>,
    message: Vec<u8>,
    client: SocketAddr,
    local: Option<IpAddr>,
    limited: bool,
) {
    let Some(reply) = answer(&handler, message, client, Protocol::Udp, limited).await else { return };
    let (udp, state) = &*socket;
    let transmit = Transmit {
        destination: client,
        ecn: None,
        contents: &reply,
        segment_size: None,
        // A reply cannot come from a multicast or broadcast address.
        src_ip: local.filter(|ip| !is_group(*ip)),
    };
    let sent = udp.async_io(Interest::WRITABLE, || state.try_send(UdpSockRef::from(udp), &transmit)).await;
    // The kernel refuses some sources, for example the broadcast address of a subnet.
    let sent = match sent {
        Err(_) if transmit.src_ip.is_some() => {
            let transmit = Transmit { src_ip: None, ..transmit };
            udp.async_io(Interest::WRITABLE, || state.try_send(UdpSockRef::from(udp), &transmit)).await
        }
        sent => sent,
    };
    if let Err(error) = sent {
        log::repeated("reply", format!("warning: cannot send a reply to {client}: {error}"));
    }
}

fn is_group(ip: IpAddr) -> bool {
    ip.is_multicast() || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

/// The reply to one message, or `None` if the message gets no reply.
///
/// With `limited`, the reply has no answer, only the flag that sends the client to TCP.
async fn answer(
    handler: &Current,
    message: Vec<u8>,
    client: SocketAddr,
    protocol: Protocol,
    limited: bool,
) -> Option<Vec<u8>> {
    // A reply to a reply or to a false address can make a loop.
    let reply_bit = message.get(2).is_none_or(|flags| flags & 0x80 != 0);
    if message.len() < HEADER
        || reply_bit
        || client.port() == 0
        || client.ip().is_unspecified()
        || is_group(client.ip())
    {
        return None;
    }
    // One config for the whole query, also if a reload comes now.
    let handler = Arc::clone(&handler.read().unwrap_or_else(PoisonError::into_inner));
    // A connection can be older than the config.
    if !handler.config().permits(client.ip()) {
        return None;
    }
    // The start of the message makes the FORMERR reply, if the message does not parse.
    let mut start = [0; FORMERR_START];
    let size = message.len().min(FORMERR_START);
    start[..size].copy_from_slice(&message[..size]);
    let Ok(request) = Request::from_bytes(message, client, protocol) else {
        return Some(format_error(&start[..size]));
    };
    let (stream, mut replies) = BufDnsStreamHandle::new(client);
    let response = ResponseHandle::new(client, stream, protocol);
    if limited {
        metrics::udp_limited();
        handler.send_truncated(&request, response).await;
    } else {
        handler.handle_request::<_, TokioTime>(&request, response).await;
    }
    replies.next().await.map(|reply| reply.into_parts().0)
}

/// The bytes of a message that a FORMERR reply uses: the header, the longest name, the type and the class.
/// The last part is for the start of the next records, to find an OPT record.
const FORMERR_START: usize = HEADER + 255 + 4 + 64;
/// The UDP size in the OPT record of a FORMERR reply.
const OPT_PAYLOAD: u16 = 1232;

/// The end of the question of a message, if it has one question with a name that is not compressed.
fn question_end(start: &[u8]) -> Option<usize> {
    if start.get(4..6)? != [0, 1] {
        return None;
    }
    let mut at = HEADER;
    loop {
        let length = usize::from(*start.get(at)?);
        at += 1 + length;
        // A compression pointer or a label that is too long has a length above 63.
        if length > 63 || at > HEADER + 255 {
            return None;
        }
        if length == 0 {
            break;
        }
    }
    (start.len() >= at + 4).then_some(at + 4)
}

/// If an OPT record is in the records after the question, as far as `start` shows them.
fn has_opt(start: &[u8], question_end: usize) -> bool {
    let mut at = question_end;
    loop {
        // An OPT record has the root name. Another name is one that this code does not follow.
        match start.get(at..at + 3) {
            Some([0, 0, 41]) => return true,
            Some([0, ..]) => {}
            _ => return false,
        }
        // The name, the type, the class and the TTL are 9 bytes. Then comes the length of the data.
        let Some(&[high, low]) = start.get(at + 9..at + 11) else { return false };
        at += 11 + usize::from(u16::from_be_bytes([high, low]));
    }
}

/// The FORMERR reply to a message that does not parse. `start` is the start of the message.
///
/// The header has the ID, the opcode and RD of the query. If the question is correct, and the query
/// has an OPT record (one that is not valid), the reply has the question and an empty OPT record.
/// A client sees then that the server knows EDNS (RFC 6891 section 7).
fn format_error(start: &[u8]) -> Vec<u8> {
    let mut reply = vec![0; HEADER];
    reply[..2].copy_from_slice(&start[..2]);
    reply[2] = 0x80 | (start[2] & 0x79);
    reply[3] = 1;
    if let Some(end) = question_end(start).filter(|&end| has_opt(start, end)) {
        reply[5] = 1;
        reply[11] = 1;
        reply.extend_from_slice(&start[HEADER..end]);
        // The root name, the type OPT, the UDP size, and no TTL and no data.
        reply.extend_from_slice(&[0, 0, 41]);
        reply.extend_from_slice(&OPT_PAYLOAD.to_be_bytes());
        reply.extend_from_slice(&[0; 6]);
    }
    reply
}

async fn serve_tcp(
    listener: TcpListener,
    handler: Arc<Current>,
    connections: Arc<Connections>,
    tls: bool,
) -> io::Result<()> {
    let mut clients = JoinSet::new();
    loop {
        // An error here does not stop the listener. Too many open files end after some time.
        let (stream, client) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                log::repeated("accept", format!("warning: cannot accept a connection: {error}"));
                tokio::time::sleep(ERROR_PAUSE).await;
                continue;
            }
        };
        let permitted = handler.read().unwrap_or_else(PoisonError::into_inner).config().permits(client.ip());
        if !permitted {
            metrics::refused(if tls { "tls" } else { "tcp" });
            continue;
        }
        // Too many connections use all file descriptors. Then upstream queries fail.
        let Some((open, closed)) = connections.open(client.ip()) else { continue };
        let handler = Arc::clone(&handler);
        clients.spawn(async move {
            let answers = async {
                if tls {
                    answer_tls(stream, handler, client, &open).await;
                } else {
                    answer_tcp(stream, handler, client, &open, Protocol::Tcp).await;
                }
            };
            tokio::select! {
                () = answers => {}
                // A new client needs the place.
                _ = closed => {}
            }
        });
        while clients.try_join_next().is_some() {}
    }
}

/// Do the TLS handshake, then answer the queries.
async fn answer_tls(stream: TcpStream, handler: Arc<Current>, client: SocketAddr, open: &Open) {
    // The certificate of the config that is in use now. A reload can change it.
    let setup = handler.read().unwrap_or_else(PoisonError::into_inner).tls();
    let Some(setup) = setup else { return };
    // A client that sends nothing must not hold a connection.
    if let Ok(Ok(mut stream)) = timeout(TCP_TIMEOUT, TlsAcceptor::from(setup).accept(stream)).await {
        answer_tcp(&mut stream, handler, client, open, Protocol::Tls).await;
        // Tell the client that the end is not an attack.
        let _closed = timeout(TCP_TIMEOUT, stream.shutdown()).await;
    }
}

/// Answer the queries of one connection until it is idle or closed.
///
/// A slow query does not delay the others (RFC 7766), so the replies can change their order.
async fn answer_tcp<S>(stream: S, handler: Arc<Current>, client: SocketAddr, place: &Open, protocol: Protocol)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut queries = JoinSet::new();
    // It lives through the loop: a read that stops in the middle of a message loses data.
    let mut next = pin!(read_message(reader));
    let mut open = true;
    loop {
        tokio::select! {
            (reader, message) = &mut next, if open && queries.len() < MAX_PIPELINE => match message {
                Some(message) => {
                    if queries.is_empty() {
                        place.set_busy(true);
                    }
                    let handler = Arc::clone(&handler);
                    queries.spawn(async move { answer(&handler, message, client, protocol, false).await });
                    next.set(read_message(reader));
                }
                // No more queries. The ones in work still get their replies.
                None => open = false,
            },
            Some(reply) = queries.join_next() => {
                // A message without a reply ends the connection, after the other replies.
                let Ok(Some(reply)) = reply else {
                    open = false;
                    continue;
                };
                let Ok(length) = u16::try_from(reply.len()) else { return };
                let framed = [&length.to_be_bytes()[..], &reply].concat();
                let write = async {
                    writer.write_all(&framed).await?;
                    writer.flush().await
                };
                if !matches!(timeout(TCP_TIMEOUT, write).await, Ok(Ok(()))) {
                    return;
                }
                if queries.is_empty() {
                    place.set_busy(false);
                }
            }
            else => return,
        }
    }
}

/// Read one message with its length. `None` after an error, a close or the idle time.
async fn read_message<R: AsyncRead + Unpin>(mut reader: R) -> (R, Option<Vec<u8>>) {
    // The idle time is for the wait for a new message. The rest of it must come soon.
    let read = async {
        let length = timeout(tcp_idle(), reader.read_u16()).await??;
        let mut message = vec![0; usize::from(length)];
        timeout(TCP_TIMEOUT, reader.read_exact(&mut message)).await??;
        io::Result::Ok(message)
    };
    let message = read.await.ok();
    (reader, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query with a question for `a.example`, with `extra` records at the end.
    fn query(extra: u16, tail: &[u8]) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0];
        message[10..12].copy_from_slice(&extra.to_be_bytes());
        message.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
        message.extend_from_slice(tail);
        message
    }

    #[test]
    fn a_format_error_for_a_wrong_opt_record_has_an_opt_record() {
        // Two OPT records.
        let opt = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];
        let message = query(2, &[opt, opt].concat());
        let reply = format_error(&message);
        let mut expected = vec![0x12, 0x34, 0x81, 1, 0, 1, 0, 0, 0, 0, 0, 1];
        expected.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
        expected.extend_from_slice(&opt);
        assert_eq!(reply, expected);
    }

    #[test]
    fn a_format_error_has_no_opt_record_if_the_query_had_none() {
        // One additional record of type A, with the root name.
        let record = [0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1];
        let reply = format_error(&query(1, &record));
        assert_eq!(reply.len(), HEADER);
        assert_eq!(reply[11], 0);
    }

    #[test]
    fn a_format_error_has_only_a_header_without_a_correct_question() {
        let header = [0x12, 0x34, 0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        // No more records, no question, a name that is cut off, a compressed name.
        let cut = &query(1, &[])[..16];
        let mut pointer = query(1, &[]);
        pointer[12] = 0xC0;
        for message in [query(0, &[]), query(1, &[])[..HEADER].to_vec(), cut.to_vec(), pointer] {
            assert_eq!(format_error(&message), header, "{message:?}");
        }
    }

    #[test]
    fn a_port_that_only_listen_finds_in_use_is_tried_again() {
        // A bound socket that does not listen lets another socket bind the same port.
        // The first one to listen then wins, and the other `listen` fails.
        let address: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut holders = Vec::new();
        let mut first = None;
        let mut calls = 0;
        let (udp, tcp) = bind_pair(address, |address, kind| {
            let socket = bind(address, kind)?;
            if kind == Type::DGRAM {
                first.get_or_insert(socket.local_addr()?.as_socket().unwrap());
            } else {
                calls += 1;
                if calls == 1 {
                    let other = bind(address, kind)?;
                    other.listen(1)?;
                    holders.push(other);
                }
            }
            Ok(socket)
        })
        .unwrap();
        assert_eq!(calls, 2);
        let port = |socket: &Socket| socket.local_addr().unwrap().as_socket().unwrap().port();
        assert_eq!(port(&udp), port(&tcp));
        assert_ne!(Some(port(&udp)), first.map(|a| a.port()));
    }

    #[test]
    fn the_reply_rate_has_a_burst_and_a_limit() {
        let mut rate = ReplyRate::new();
        let client = "192.0.2.1".parse().unwrap();
        let mut permitted =
            |seconds| (0..100).filter(|_| rate.permits_at(client, 10, Duration::from_secs(seconds))).count();
        assert_eq!(
            [permitted(0), permitted(1), permitted(1), permitted(3), permitted(60)],
            [50, 10, 0, 20, 50]
        );
        assert!((0..100).all(|_| rate.permits_at(client, 0, Duration::ZERO)));
    }

    #[test]
    fn the_reply_rate_is_for_a_network_of_ipv6() {
        let mut rate = ReplyRate::new();
        let mut permits = |ip: &str| rate.permits_at(ip.parse().unwrap(), 1, Duration::ZERO);
        assert!((1..=5).all(|host| permits(&format!("2001:db8::{host}"))));
        assert!(!permits("2001:db8::6"));
    }

    #[test]
    fn two_addresses_of_one_ipv6_network_share_the_count() {
        let connections = Connections::new(150);
        let open = |ip: String| connections.open(ip.parse().unwrap());
        let held: Vec<_> = (0..MAX_PER_CLIENT).filter_map(|n| open(format!("2001:db8::{n}"))).collect();
        assert_eq!(held.len(), MAX_PER_CLIENT);
        for (one, _) in &held {
            one.set_busy(true);
        }
        assert!(open("2001:db8::ffff".into()).is_none());
        assert!(open("2001:db8:0:1::1".into()).is_some());
        drop(held);
        assert!(open("2001:db8::ffff".into()).is_some());
    }

    #[test]
    fn a_full_network_replaces_only_its_own_connections() {
        let connections = Connections::new(MAX_PER_CLIENT + 1);
        let open = |ip: String| connections.open(ip.parse().unwrap()).unwrap();
        let is_closed = |held: &mut (Open, oneshot::Receiver<()>)| {
            matches!(held.1.try_recv(), Err(oneshot::error::TryRecvError::Closed))
        };
        let mut other = open("2001:db8:0:1::1".into());
        let mut held: Vec<_> = (0..MAX_PER_CLIENT).map(|n| open(format!("2001:db8::{n}"))).collect();
        let _new = open("2001:db8::ffff".into());
        assert!(!is_closed(&mut other));
        let closed: Vec<bool> = held.iter_mut().map(is_closed).collect();
        assert!(closed[0] && !closed[1..].contains(&true));
    }

    #[test]
    fn a_new_connection_replaces_the_oldest_idle_one() {
        let connections = Connections::new(3);
        let open = |last: u8| connections.open(IpAddr::from([192, 0, 2, last]));
        let (mut busy, mut old, mut young) = (open(1).unwrap(), open(2).unwrap(), open(3).unwrap());
        busy.0.set_busy(true);
        let new = open(4).unwrap();
        // An end of the channel means that the connection must close.
        assert!(matches!(old.1.try_recv(), Err(oneshot::error::TryRecvError::Closed)));
        for kept in [&mut busy, &mut young] {
            assert!(matches!(kept.1.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        }
        // The drop of a connection that was replaced does not change the count.
        drop(old);
        for one in [&young, &new] {
            one.0.set_busy(true);
        }
        assert!(open(5).is_none());
        busy.0.set_busy(false);
        assert!(open(5).is_some());
    }

    /// Bind a pair, but refuse the first `refused` TCP binds. Return the result and the TCP binds.
    fn pair(address: &str, refused: u32) -> (io::Result<(Socket, Socket)>, u32) {
        let mut binds = 0;
        let found = bind_pair(address.parse().unwrap(), |address, kind| {
            if kind == Type::STREAM {
                binds += 1;
                if binds <= refused {
                    return Err(io::ErrorKind::AddrInUse.into());
                }
            }
            bind(address, kind)
        });
        (found, binds)
    }

    #[test]
    fn port_zero_tries_a_new_port() {
        let (found, binds) = pair("127.0.0.1:0", 2);
        let (udp, tcp) = found.unwrap();
        assert_eq!(binds, 3);
        assert_eq!(udp.local_addr().unwrap().as_socket(), tcp.local_addr().unwrap().as_socket());
    }

    #[test]
    fn port_zero_gives_up() {
        let (found, binds) = pair("127.0.0.1:0", u32::MAX);
        assert_eq!(found.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(binds, PORT_TRIES);
    }

    #[test]
    fn a_fixed_port_has_one_try() {
        // A port that was free a moment ago.
        let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (found, binds) = pair(&free.to_string(), 1);
        assert_eq!(found.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(binds, 1);
    }
}
