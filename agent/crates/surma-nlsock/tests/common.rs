//! Shared fixtures for the `surma-nlsock` Tier 2 tests (ADR 0002 section 10
//! and N1-N7; spec §25, §27, §42, §44 nftables tests and Test harness).
//!
//! Tier 2 runs the real netlink sockets and the real kernel, so every test must
//! run in a private network namespace with `CAP_NET_ADMIN` over it, and every
//! test starts with [`setup`]: the namespace guard, the serialising lock and
//! `nft flush ruleset`. `nft` is the out-of-process oracle (ADR 0002 D3); a
//! missing `nft` fails a test.
//!
//! The vector loader, the ruleset builder, the host configuration and the
//! netlink builders are copied from `surma-nft/tests/common.rs`. Expected
//! values come from the spec, the ADR and `testdata/`, never from the crates
//! under test.

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::process::{Command, Output};
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::fd::OwnedFd;
use rustix::net::netlink::{NETFILTER, SocketAddrNetlink};
use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType, bind, sendto, socket_with};
use surma_ipc::RulesetView;
use surma_ipc::ruleset::{
    DEFAULT_LIMITS, Family, Header, Limits, Prefix, Rule, SetDecl, SetElement, decode,
};
use surma_nft::{
    Address, EventSocket, Host, HostConfig, Kernel, Millis, NetlinkKernel, NftBackend, Observed,
    ObservedChain, Recv, Socket,
};
use surma_nlsock::NetlinkSocket;

// ---------------------------------------------------------------------------
// The namespace guard, the lock and nft
// ---------------------------------------------------------------------------

static LOCK: Mutex<()> = Mutex::new(());

/// Panics unless the only network interface of this process's network
/// namespace is `lo`, so that the tests can never flush a real host's
/// firewall. `/proc/self/net/dev` shows this namespace; `/sys/class/net` would
/// show the mounter's.
pub fn require_private_netns() {
    let dev = std::fs::read_to_string("/proc/self/net/dev").expect("read /proc/self/net/dev");
    let interfaces: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect();
    assert_eq!(
        interfaces,
        ["lo"],
        "refusing to run: Tier 2 tests flush the nftables ruleset and need a private network \
         namespace whose only interface is lo"
    );
}

/// Called first by every test: the guard, then the lock (held for the whole
/// test), then an empty ruleset.
pub fn setup() -> MutexGuard<'static, ()> {
    require_private_netns();
    let lock = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    flush_ruleset();
    lock
}

pub fn nft(args: &[&str]) -> Output {
    Command::new("nft")
        .args(args)
        .output()
        .expect("nft must be installed: Tier 2 uses it as its oracle")
}

/// Runs `nft`, which must succeed, and returns its standard output.
pub fn nft_ok(args: &[&str]) -> Vec<u8> {
    let out = nft(args);
    assert!(
        out.status.success(),
        "nft {args:?} failed: {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

pub fn flush_ruleset() {
    nft_ok(&["flush", "ruleset"]);
}

/// The golden listing of the `reference` ruleset (ADR 0002 D3).
pub const GOLDEN: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/nftables/reference.nft"
));

/// `nft --stateless list table inet surma` (ADR 0002 assumption 47).
pub fn surma_listing() -> Vec<u8> {
    nft_ok(&["--stateless", "list", "table", "inet", "surma"])
}

pub fn surma_listing_text() -> String {
    String::from_utf8(surma_listing()).expect("a UTF-8 listing")
}

pub fn ruleset_listing() -> Vec<u8> {
    nft_ok(&["--stateless", "list", "ruleset"])
}

pub fn table_exists() -> bool {
    nft(&["list", "table", "inet", "surma"]).status.success()
}

/// The listing equals `testdata/nftables/reference.nft` byte for byte.
pub fn assert_golden(context: &str) {
    let got = surma_listing();
    assert!(
        got == GOLDEN.as_bytes(),
        "{context}: the listing differs from testdata/nftables/reference.nft\n\
         --- expected\n{GOLDEN}\n--- got\n{}",
        String::from_utf8_lossy(&got)
    );
}

/// The trimmed lines between `chain <chain> {` and its closing brace.
pub fn chain_lines(listing: &str, chain: &str) -> Vec<String> {
    let head = format!("chain {chain} {{");
    listing
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != head)
        .skip(1)
        .take_while(|line| *line != "}")
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// Sockets, kernels and backends
// ---------------------------------------------------------------------------

/// The limits of every test but the worst-case one.
pub const SMALL: Limits = Limits {
    max_sets: 16,
    max_set_elements: 32,
    max_rules: 32,
    max_icmp_types: 256,
};

/// A receive buffer larger than any datagram these tests expect.
pub const BUF: usize = 65536;

pub type Kern = NetlinkKernel<NetlinkSocket, NetlinkSocket>;
pub type Live = NftBackend<Kern>;

pub fn command_socket(limits: Limits, host: &Host) -> NetlinkSocket {
    let size = surma_nft::max_batch_len(limits, host);
    NetlinkSocket::command(size)
        .unwrap_or_else(|errno| panic!("command socket for {size} bytes: errno {errno}"))
}

pub fn events_socket() -> NetlinkSocket {
    NetlinkSocket::events().unwrap_or_else(|errno| panic!("events socket: errno {errno}"))
}

pub fn kernel_for(limits: Limits, host: &Host) -> Kern {
    NetlinkKernel::new(command_socket(limits, host), events_socket(), limits, host)
}

/// A backend with `SMALL` limits on the given kernel.
pub fn backend_on(kernel: Kern) -> Live {
    NftBackend::new(host(), SMALL, kernel)
        .unwrap_or_else(|e| panic!("NftBackend::new failed: {e:?}"))
}

/// A backend with `SMALL` limits on its own two sockets.
pub fn backend() -> Live {
    backend_on(kernel_for(SMALL, &host()))
}

/// The nftables generation, read on fresh sockets.
pub fn generation_now() -> u32 {
    kernel_for(SMALL, &host()).generation().expect("generation")
}

/// One self-heal pass at `now` milliseconds.
pub fn service<K: Kernel>(backend: &mut NftBackend<K>, now: u64, committed: Option<&Rs>) {
    let view = committed.map(Rs::view);
    backend.service(Millis(now), view.as_ref());
}

/// The command socket of a backend whose next batches can be made to fail:
/// while `armed`, it renames the first `counter` expression of every outgoing
/// datagram to `counteX`, which the kernel refuses (`ENOENT`) and aborts the
/// whole batch for.
pub struct BreakingSocket {
    inner: NetlinkSocket,
    armed: Rc<Cell<bool>>,
}

impl Socket for BreakingSocket {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        if !self.armed.get() {
            return self.inner.send(datagram);
        }
        let name = b"counter\0";
        let mut copy = datagram.to_vec();
        let at = copy
            .windows(name.len())
            .position(|w| w == name)
            .expect("a counter expression to rename");
        copy[at..at + name.len()].copy_from_slice(b"counteX\0");
        self.inner.send(&copy)
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        self.inner.recv(buf, wait)
    }
}

pub type Breaking = NftBackend<NetlinkKernel<BreakingSocket, NetlinkSocket>>;

/// A backend with `SMALL` limits over a [`BreakingSocket`], and the switch that
/// arms it (initially off).
pub fn breaking_backend() -> (Breaking, Rc<Cell<bool>>) {
    let armed = Rc::new(Cell::new(false));
    let command = BreakingSocket {
        inner: command_socket(SMALL, &host()),
        armed: Rc::clone(&armed),
    };
    let kernel = NetlinkKernel::new(command, events_socket(), SMALL, &host());
    let backend = NftBackend::new(host(), SMALL, kernel)
        .unwrap_or_else(|e| panic!("NftBackend::new failed: {e:?}"));
    (backend, armed)
}

/// A command socket that, while `armed`, runs `nft delete table inet surma`
/// once, right after the inner `send` has returned `Ok` and before the replies
/// are read: another process's change inside the window of the helper's own
/// batch (spec §25 The batch, §42 Read after a batch). The batch has been
/// processed by the kernel by then, whatever its outcome, and the event socket
/// is outside the group, so the change raises no event for the helper. The
/// switch is cleared when it fires.
pub struct Interfering<S: Socket> {
    inner: S,
    armed: Rc<Cell<bool>>,
}

impl<S: Socket> Socket for Interfering<S> {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        self.inner.send(datagram)?;
        if self.armed.replace(false) {
            nft_ok(&["delete", "table", "inet", "surma"]);
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        self.inner.recv(buf, wait)
    }
}

pub type Window = NftBackend<NetlinkKernel<Interfering<BreakingSocket>, NetlinkSocket>>;

/// A backend with `SMALL` limits whose command socket is an [`Interfering`]
/// over a [`BreakingSocket`]. Returns the backend, the switch that makes the
/// next batch fail (as in [`breaking_backend`]) and the switch that deletes
/// the table inside the window of the next batch. Both are initially off.
pub fn window_backend() -> (Window, Rc<Cell<bool>>, Rc<Cell<bool>>) {
    let breaking = Rc::new(Cell::new(false));
    let interfering = Rc::new(Cell::new(false));
    let command = Interfering {
        inner: BreakingSocket {
            inner: command_socket(SMALL, &host()),
            armed: Rc::clone(&breaking),
        },
        armed: Rc::clone(&interfering),
    };
    let kernel = NetlinkKernel::new(command, events_socket(), SMALL, &host());
    let backend = NftBackend::new(host(), SMALL, kernel)
        .unwrap_or_else(|e| panic!("NftBackend::new failed: {e:?}"));
    (backend, breaking, interfering)
}

/// An event socket that delegates everything to a real one and counts what the
/// backend receives from it: every datagram, and every receive error (an
/// `ENOBUFS` means events were lost, so it is an event too).
pub struct CountingEvents {
    inner: NetlinkSocket,
    received: Rc<Cell<usize>>,
}

impl Socket for CountingEvents {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        self.inner.send(datagram)
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        let got = self.inner.recv(buf, wait);
        if !matches!(got, Ok(Recv::WouldBlock)) {
            self.received.set(self.received.get() + 1);
        }
        got
    }
}

impl EventSocket for CountingEvents {
    fn leave(&mut self) -> Result<(), u16> {
        self.inner.leave()
    }

    fn join(&mut self) -> Result<(), u16> {
        self.inner.join()
    }
}

pub type Counting = NftBackend<NetlinkKernel<NetlinkSocket, CountingEvents>>;

/// A backend with `SMALL` limits over a [`CountingEvents`], and the count of
/// what its event socket has delivered to it so far.
pub fn counting_backend() -> (Counting, Rc<Cell<usize>>) {
    let received = Rc::new(Cell::new(0));
    let events = CountingEvents {
        inner: events_socket(),
        received: Rc::clone(&received),
    };
    let kernel = NetlinkKernel::new(command_socket(SMALL, &host()), events, SMALL, &host());
    let backend = NftBackend::new(host(), SMALL, kernel)
        .unwrap_or_else(|e| panic!("NftBackend::new failed: {e:?}"));
    (backend, received)
}

/// Receives one whole datagram that must be queued already.
pub fn recv_data(socket: &mut NetlinkSocket) -> Vec<u8> {
    let mut buf = vec![0u8; BUF];
    match socket.recv(&mut buf, false) {
        Ok(Recv::Data {
            len,
            truncated: false,
        }) => buf[..len].to_vec(),
        other => panic!("expected a whole datagram, got {other:?}"),
    }
}

/// Every datagram queued on the socket.
pub fn drain(socket: &mut NetlinkSocket) -> Vec<Vec<u8>> {
    let mut buf = vec![0u8; BUF];
    let mut out = Vec::new();
    loop {
        match socket.recv(&mut buf, false) {
            Ok(Recv::Data { len, truncated }) => {
                assert!(!truncated, "a datagram longer than {BUF} bytes");
                out.push(buf[..len].to_vec());
            }
            Ok(Recv::WouldBlock) => return out,
            Err(errno) => panic!("receive: errno {errno}"),
        }
    }
}

/// A netlink socket of another process, as far as the kernel can tell: its
/// port ID is not 0.
pub struct Foreign(OwnedFd);

impl Foreign {
    pub fn open() -> Foreign {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(NETFILTER),
        )
        .expect("a raw netlink socket");
        bind(&fd, &SocketAddrNetlink::new(0, 0)).expect("bind");
        Foreign(fd)
    }

    /// Sends one datagram to the port `port` and the group mask `groups`.
    pub fn send(&self, datagram: &[u8], port: u32, groups: u32) {
        let sent = sendto(
            &self.0,
            datagram,
            SendFlags::empty(),
            &SocketAddrNetlink::new(port, groups),
        )
        .expect("sendto");
        assert_eq!(sent, datagram.len());
    }
}

/// `inet surma` as a table owned by the returned socket
/// (`NFT_TABLE_F_OWNER`): while it is open, the kernel refuses every other
/// socket's change to the table with `EPERM`, and `nft flush ruleset` does not
/// remove it; closing the socket deletes the table. `exists` says whether
/// `inet surma` exists now (a DELTABLE of a missing table would make the
/// kernel refuse the batch). Create it only after the backend under test, whose
/// startup probe it would refuse.
pub fn own_table(exists: bool) -> Foreign {
    let foreign = Foreign::open();
    let mut batch = nlmsg(BATCH_BEGIN, NLM_F_REQUEST, 1, 0, &[0, 0, 0, 10]);
    let mut seq: u32 = 2;
    let mut payload = vec![INET, 0, 0, 0];
    payload.extend_from_slice(&str_attr(1, "surma"));
    if exists {
        let delete = nlmsg(nft_type(DELTABLE), NLM_F_REQUEST, seq, 0, &payload);
        batch.extend_from_slice(&delete);
        seq += 1;
    }
    payload.extend_from_slice(&attr(2, &2u32.to_be_bytes()));
    let create = nlmsg(
        nft_type(NEWTABLE),
        NLM_F_REQUEST | NLM_F_CREATE,
        seq,
        0,
        &payload,
    );
    batch.extend_from_slice(&create);
    seq += 1;
    batch.extend_from_slice(&nlmsg(BATCH_END, NLM_F_REQUEST, seq, 0, &[0, 0, 0, 10]));
    foreign.send(&batch, 0, 0);
    foreign
}

// ---------------------------------------------------------------------------
// Read-back
// ---------------------------------------------------------------------------

pub fn read<K: Kernel>(backend: &mut NftBackend<K>) -> Observed {
    let mut observed = Observed::new();
    backend
        .kernel_mut()
        .read_table(&mut observed)
        .expect("read_table");
    observed
}

pub fn chain_rules(observed: &Observed) -> BTreeMap<String, u32> {
    let map: BTreeMap<String, u32> = observed
        .chains
        .iter()
        .map(|c| (c.name.clone(), c.rules))
        .collect();
    assert_eq!(map.len(), observed.chains.len(), "a chain name repeats");
    map
}

pub fn chain<'a>(observed: &'a Observed, name: &str) -> &'a ObservedChain {
    observed
        .chains
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no chain {name}"))
}

/// Named sets and their interval counts.
pub fn named_sets(observed: &Observed) -> BTreeMap<String, u32> {
    observed
        .sets
        .iter()
        .filter(|s| !s.anonymous)
        .map(|s| (s.name.clone(), s.elements))
        .collect()
}

pub fn anonymous_sets(observed: &Observed) -> usize {
    observed.sets.iter().filter(|s| s.anonymous).count()
}

pub fn counts(pairs: &[(&str, u32)]) -> BTreeMap<String, u32> {
    pairs
        .iter()
        .map(|(name, n)| ((*name).to_string(), *n))
        .collect()
}

// ---------------------------------------------------------------------------
// Vector file
// ---------------------------------------------------------------------------

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn hex_of(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

fn vector_field(name: &str, field: &str) -> &'static str {
    let head = format!("vector {name}");
    let prefix = format!("{field} ");
    VECTORS
        .lines()
        .skip_while(|l| *l != head)
        .take_while(|l| *l != "end")
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {field} in vector {name}"))
}

pub fn vector_digest(name: &str) -> [u8; 32] {
    hex(vector_field(name, "digest")).try_into().unwrap()
}

// ---------------------------------------------------------------------------
// Decoded rulesets
// ---------------------------------------------------------------------------

pub struct Rs {
    pub header: Header,
    pub sets: Vec<SetDecl>,
    pub elements: Vec<SetElement>,
    pub rules: Vec<Rule>,
    pub digest: [u8; 32],
}

impl Rs {
    pub fn from_bytes(bytes: &[u8]) -> Rs {
        let r = decode(bytes, DEFAULT_LIMITS).unwrap();
        Rs {
            header: r.header,
            sets: r.sets.to_vec(),
            elements: r.elements.to_vec(),
            rules: r.rules.to_vec(),
            digest: r.digest,
        }
    }

    pub fn vector(name: &str) -> Rs {
        let rs = Rs::from_bytes(&hex(vector_field(name, "ruleset")));
        assert_eq!(rs.digest, vector_digest(name), "digest of {name}");
        rs
    }

    pub fn view(&self) -> RulesetView<'_> {
        RulesetView {
            header: self.header,
            sets: &self.sets,
            elements: &self.elements,
            rules: &self.rules,
            digest: self.digest,
        }
    }
}

// ---------------------------------------------------------------------------
// Hand-built rulesets (spec §19 header, §20 records)
// ---------------------------------------------------------------------------

pub const ENFORCE: u8 = 1;
pub const PLATFORM: u8 = 1;
pub const IN: u8 = 1;
pub const ACCEPT: u8 = 1;
pub const LOG_DROP: u8 = 4;
pub const TEAM: u8 = 3;
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const ICMPV6: u8 = 58;

/// A `Match` of spec §20.
#[derive(Clone, Copy)]
pub enum M {
    Any,
    Set(u16),
}

impl M {
    fn bytes(self) -> [u8; 21] {
        let mut b = [0u8; 21];
        match self {
            M::Any => {}
            M::Set(id) => {
                b[0] = 2;
                b[1..3].copy_from_slice(&id.to_le_bytes());
            }
        }
        b
    }
}

/// A `RuleRecord` of spec §20; the index is assigned by `ruleset_bytes`.
#[derive(Clone)]
pub struct R {
    pub rule_id: [u8; 8],
    pub label: String,
    pub layer: u8,
    pub direction: u8,
    pub action: u8,
    pub protocol: u8,
    pub src: M,
    pub dst: M,
    pub src_ports: (u16, u16),
    pub dst_ports: (u16, u16),
    pub types: [u8; 32],
}

impl R {
    pub fn new(id: u8, layer: u8, direction: u8, action: u8, protocol: u8) -> R {
        R {
            rule_id: [id; 8],
            label: format!("r{id}"),
            layer,
            direction,
            action,
            protocol,
            src: M::Any,
            dst: M::Any,
            src_ports: (0, 65535),
            dst_ports: (0, 65535),
            types: [0; 32],
        }
    }

    pub fn with_label(mut self, label: &str) -> R {
        self.label = label.to_string();
        self
    }

    pub fn with_src(mut self, src: M) -> R {
        self.src = src;
        self
    }

    pub fn with_dst(mut self, dst: M) -> R {
        self.dst = dst;
        self
    }

    pub fn dport(mut self, first: u16, last: u16) -> R {
        self.dst_ports = (first, last);
        self
    }

    pub fn icmp(mut self, list: &[u8]) -> R {
        self.types = types(list);
        self
    }
}

/// The ICMP type bitmap of spec §20: type t is bit t%8 of byte t/8.
pub fn types(list: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for t in list {
        out[usize::from(t / 8)] |= 1 << (t % 8);
    }
    out
}

/// The `i`th of 2048 distinct two-type lists: (i / 128, 128 + i % 128).
pub fn pair(i: usize) -> [u8; 2] {
    assert!(i < 2048, "there are 2048 of these lists");
    [
        u8::try_from(i / 128).unwrap(),
        128 + u8::try_from(i % 128).unwrap(),
    ]
}

/// An element of a set: (set_id, family, prefix_len, address).
pub type Elem = (u16, u8, u8, [u8; 16]);

pub fn ruleset_bytes(
    generation: u64,
    mode: u8,
    sets: &[(u8, String)],
    elements: &[Elem],
    rules: &[R],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&[0x11; 16]);
    b.extend_from_slice(&generation.to_le_bytes());
    b.push(mode);
    b.push(1);
    b.extend_from_slice(&u16::try_from(sets.len()).unwrap().to_le_bytes());
    b.extend_from_slice(&u32::try_from(elements.len()).unwrap().to_le_bytes());
    b.extend_from_slice(&u32::try_from(rules.len()).unwrap().to_le_bytes());
    for (i, (family, name)) in sets.iter().enumerate() {
        b.extend_from_slice(&u16::try_from(i).unwrap().to_le_bytes());
        b.push(*family);
        let mut n = [0u8; 32];
        n[..name.len()].copy_from_slice(name.as_bytes());
        b.extend_from_slice(&n);
    }
    for (set_id, family, len, addr) in elements {
        b.extend_from_slice(&set_id.to_le_bytes());
        b.push(*family);
        b.push(*len);
        b.extend_from_slice(addr);
    }
    for (i, r) in rules.iter().enumerate() {
        b.extend_from_slice(&u32::try_from(i).unwrap().to_le_bytes());
        b.extend_from_slice(&r.rule_id);
        let mut l = [0u8; 24];
        l[..r.label.len()].copy_from_slice(r.label.as_bytes());
        b.extend_from_slice(&l);
        b.extend_from_slice(&[r.layer, r.direction, r.action, r.protocol]);
        b.extend_from_slice(&r.src.bytes());
        b.extend_from_slice(&r.dst.bytes());
        for port in [r.src_ports.0, r.src_ports.1, r.dst_ports.0, r.dst_ports.1] {
            b.extend_from_slice(&port.to_le_bytes());
        }
        b.extend_from_slice(&r.types);
    }
    b
}

/// An IPv4 address in the 16-byte form of spec §20.
pub fn a4(a: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a);
    out
}

/// An IPv6 address from its eight groups.
pub fn a6(groups: [u16; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (chunk, g) in out.chunks_mut(2).zip(groups) {
        chunk.copy_from_slice(&g.to_be_bytes());
    }
    out
}

/// A large ruleset of generation 7, see [`heavy_ruleset_at`].
pub fn heavy_ruleset(n_sets: u16, per_set: u8, n_rules: u32) -> Vec<u8> {
    heavy_ruleset_at(7, n_sets, per_set, n_rules)
}

/// A large ruleset: `n_sets` IPv6 sets of `per_set` non-adjacent elements with
/// 31-character names, and `n_rules` PLATFORM LOG_DROP ICMPv6 records with two
/// set matches. The first 2048 records have distinct two-type lists, which is
/// 4096 types, all that `MAX_ICMP_TYPES` allows (spec §20 Limits), and each
/// list is a shared ICMP set of its own (spec §25 Translation); the others
/// have one type, which counts for nothing and needs no set. A record with all
/// 256 types, repeated, no longer decodes at the limits.
pub fn heavy_ruleset_at(generation: u64, n_sets: u16, per_set: u8, n_rules: u32) -> Vec<u8> {
    let sets: Vec<(u8, String)> = (0..n_sets).map(|i| (6, format!("s{i:030}"))).collect();
    let mut elements = Vec::new();
    for s in 0..n_sets {
        for i in 0..per_set {
            let mut addr = a6([0x2001, 0x0db8, s, 0, 0, 0, 0, 0]);
            addr[15] = i * 2;
            elements.push((s, 6, 128, addr));
        }
    }
    let rules: Vec<R> = (0..n_rules)
        .map(|i| {
            let a = u16::try_from(i % u32::from(n_sets)).unwrap();
            let b = u16::try_from((i + 1) % u32::from(n_sets)).unwrap();
            let mut r = R::new(1, PLATFORM, IN, LOG_DROP, ICMPV6)
                .with_label("abcdefghijklmnopqrstuvw")
                .with_src(M::Set(a))
                .with_dst(M::Set(b));
            r.rule_id = u64::from(i + 1).to_be_bytes();
            let n = usize::try_from(i).unwrap();
            r.types = if n < 2048 {
                types(&pair(n))
            } else {
                types(&[128])
            };
            r
        })
        .collect();
    ruleset_bytes(generation, ENFORCE, &sets, &elements, &rules)
}

// ---------------------------------------------------------------------------
// Host configuration
// ---------------------------------------------------------------------------

pub const AGENT_UID: u32 = 64999;

pub fn v4(a: [u8; 4]) -> Address {
    Address {
        family: Family::Ipv4,
        addr: a4(a),
    }
}

pub fn v6(addr: [u8; 16]) -> Address {
    Address {
        family: Family::Ipv6,
        addr,
    }
}

pub fn prefix4(a: [u8; 4], len: u8) -> Prefix {
    Prefix {
        family: Family::Ipv4,
        len,
        addr: a4(a),
    }
}

pub fn prefix6(addr: [u8; 16], len: u8) -> Prefix {
    Prefix {
        family: Family::Ipv6,
        len,
        addr,
    }
}

pub fn controller_v6() -> [u8; 16] {
    a6([0x2001, 0x0db8, 0x0046, 0x0010, 0, 0, 0, 5])
}

/// The failsafe prefixes as configured: unsorted, with duplicates.
pub fn failsafe_unsorted() -> Vec<Prefix> {
    let six = a6([0x2001, 0x0db8, 0x0046, 0x0099, 0, 0, 0, 0]);
    vec![
        prefix6(six, 64),
        prefix4([10, 46, 99, 0], 24),
        prefix4([10, 46, 0, 0], 24),
        prefix4([10, 46, 99, 0], 24),
        prefix4([10, 46, 0, 0], 16),
        prefix6(six, 64),
    ]
}

/// Unsorted addresses with a duplicate, unsorted ports, a failsafe policy.
pub fn host_config() -> HostConfig {
    HostConfig {
        controller_addresses: vec![
            v4([10, 46, 10, 6]),
            v6(controller_v6()),
            v4([10, 46, 10, 5]),
            v4([10, 46, 10, 6]),
        ],
        stream_port: 9444,
        enrollment_port: 9443,
        agent_uid: AGENT_UID,
        failsafe_ssh_from: Some(failsafe_unsorted()),
    }
}

pub fn host() -> Host {
    Host::new(host_config()).unwrap()
}

/// The marker text of spec §25, written by hand.
pub fn marker_text(
    generation: u64,
    schema: u16,
    mode: char,
    failsafe: u8,
    digest: &[u8; 32],
) -> String {
    format!(
        "surma1 g={generation} s={schema} m={mode} f={failsafe} d={}",
        hex_of(digest)
    )
}

// ---------------------------------------------------------------------------
// Netlink (ADR 0002, "Netlink encoding")
// ---------------------------------------------------------------------------

pub const NLMSG_ERROR: u16 = 2;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_CREATE: u16 = 0x400;
pub const BATCH_BEGIN: u16 = 0x10;
pub const BATCH_END: u16 = 0x11;

pub const NEWTABLE: u16 = 0;
pub const DELTABLE: u16 = 2;
pub const NEWRULE: u16 = 6;
pub const NEWSET: u16 = 9;
pub const NEWGEN: u16 = 15;

pub const INET: u8 = 1;
pub const IP: u8 = 2;

/// NFNLGRP_NFTABLES (7) as a netlink group mask.
pub const NFTABLES_GROUP_MASK: u32 = 1 << 6;

/// The nlmsg type of an nf_tables message.
pub fn nft_type(msg: u16) -> u16 {
    (10 << 8) | msg
}

pub fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

pub fn nlmsg(ty: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&u32::try_from(16 + payload.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&pid.to_le_bytes());
    v.extend_from_slice(payload);
    pad4(&mut v);
    v
}

/// An `NLMSG_ERROR`: its own header (`seq`, `outer_pid`, `outer_flags`), the
/// error, the header of the request it answers (`echo_seq`, `echo_pid`), then
/// `tail` (the echoed request body, if any).
pub fn nlreply(
    error: i32,
    seq: u32,
    outer_pid: u32,
    outer_flags: u16,
    echo_seq: u32,
    echo_pid: u32,
    tail: &[u8],
) -> Vec<u8> {
    let mut p = error.to_le_bytes().to_vec();
    p.extend_from_slice(&u32::try_from(16 + tail.len()).unwrap().to_le_bytes());
    p.extend_from_slice(&nft_type(NEWRULE).to_le_bytes());
    p.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_le_bytes());
    p.extend_from_slice(&echo_seq.to_le_bytes());
    p.extend_from_slice(&echo_pid.to_le_bytes());
    p.extend_from_slice(tail);
    nlmsg(NLMSG_ERROR, outer_flags, seq, outer_pid, &p)
}

/// A netlink attribute, padded to 4 bytes.
pub fn attr(ty: u16, value: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(4 + value.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(value);
    pad4(&mut v);
    v
}

/// A string attribute with its NUL.
pub fn str_attr(ty: u16, s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    attr(ty, &v)
}

/// An nf_tables message with no flags: header, `nfgenmsg`, attributes. The
/// kernel ignores a message without `NLM_F_REQUEST`, so this is safe to send
/// as a forged event.
pub fn nft_msg(msg: u16, family: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![family, 0, 0, 0];
    for a in attrs {
        p.extend_from_slice(a);
    }
    nlmsg(nft_type(msg), 0, 1, 0, &p)
}

/// One parsed netlink message; `body` is what follows the 16-byte header.
pub struct Msg<'a> {
    pub ty: u16,
    pub seq: u32,
    pub body: &'a [u8],
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Splits a datagram into its messages.
pub fn messages(buf: &[u8]) -> Vec<Msg<'_>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        assert!(buf.len() - off >= 16, "truncated header at {off}");
        let len = usize::try_from(le32(buf, off)).unwrap();
        assert!((16..=buf.len() - off).contains(&len), "bad length {len}");
        out.push(Msg {
            ty: le16(buf, off + 4),
            seq: le32(buf, off + 8),
            body: &buf[off + 16..off + len],
        });
        off += len.next_multiple_of(4);
    }
    out
}

/// The attributes of an attribute stream, types masked with 0x3fff.
pub fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while !b.is_empty() {
        assert!(b.len() >= 4, "truncated attribute");
        let len = usize::from(le16(b, 0));
        assert!((4..=b.len()).contains(&len), "bad attribute length {len}");
        out.push((le16(b, 2) & 0x3fff, &b[4..len]));
        let step = len.next_multiple_of(4).min(b.len());
        b = &b[step..];
    }
    out
}

pub fn find<'a>(list: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    list.iter().find(|(t, _)| *t == ty).map(|(_, v)| *v)
}

/// The sequence number of the last NEWRULE of a sent batch.
pub fn last_rule_seq(batch: &[u8]) -> u32 {
    messages(batch)
        .iter()
        .rev()
        .find(|m| m.ty == nft_type(NEWRULE))
        .map(|m| m.seq)
        .expect("a batch has a NEWRULE")
}

/// The table names of the NEWTABLE messages of a datagram (attribute 1).
pub fn new_table_names(datagram: &[u8]) -> Vec<String> {
    messages(datagram)
        .iter()
        .filter(|m| m.ty == nft_type(NEWTABLE))
        .filter_map(|m| find(&attrs(&m.body[4..]), 1))
        .map(|v| String::from_utf8_lossy(v.strip_suffix(&[0]).unwrap_or(v)).into_owned())
        .collect()
}
