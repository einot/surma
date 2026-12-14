//! Tier 2: the two netlink sockets of `surma-nlsock` against the real kernel
//! (spec §27; §44 "datagram from a netlink port other than 0, to either socket
//! or to the nf_tables group → never passed on"; ADR 0002 N4, N5,
//! assumptions 26, 43-46, "Public API for tests -> surma-nlsock").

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

mod common;

use std::time::{Duration, Instant};

use common::*;
use surma_ipc::Backend;
use surma_nft::{EventSocket, Events, Kernel, NetlinkKernel, Recv, Socket, classify_events};
use surma_nlsock::NetlinkSocket;

/// An NEWTABLE event naming `forged`, as another process would write it.
fn forged_event() -> Vec<u8> {
    nft_msg(NEWTABLE, IP, &[str_attr(1, "forged")])
}

/// A NEWGEN-shaped reply with a generation no fresh namespace has.
fn forged_newgen(seq: u32, port: u32) -> Vec<u8> {
    let mut payload = vec![0, 0, 0, 0];
    payload.extend_from_slice(&attr(1, &0x7ead_beef_u32.to_be_bytes()));
    nlmsg(nft_type(NEWGEN), 0, seq, port, &payload)
}

fn open_command(size: usize) -> NetlinkSocket {
    NetlinkSocket::command(size).unwrap_or_else(|errno| panic!("command socket: errno {errno}"))
}

fn classify_all(datagrams: &[Vec<u8>]) -> Events {
    let mut events = Events {
        surma_touched: false,
        foreign_chains_touched: false,
        overrun: false,
        generation: None,
    };
    for datagram in datagrams {
        classify_events(datagram, &mut events);
    }
    events
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn both_sockets_open_with_their_own_non_zero_port_ids() {
    let _lock = setup();
    let command = open_command(65536);
    let events = events_socket();

    let command_port = command.port_id().expect("port ID of the command socket");
    let events_port = events.port_id().expect("port ID of the event socket");

    assert_ne!(command_port, 0);
    assert_ne!(events_port, 0);
    assert_ne!(command_port, events_port);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_foreign_datagram_to_the_command_socket_is_not_passed_on() {
    let _lock = setup();
    let mut command = open_command(65536);
    let port = command.port_id().expect("port ID");
    let foreign = Foreign::open();
    let mut buf = vec![0u8; BUF];

    foreign.send(&forged_event(), port, 0);
    assert_eq!(command.recv(&mut buf, false), Ok(Recv::WouldBlock));

    // Queued again, so that the blocking receive has something to discard
    // before it times out.
    foreign.send(&forged_event(), port, 0);
    let start = Instant::now();
    assert_eq!(command.recv(&mut buf, true), Ok(Recv::WouldBlock));
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed <= Duration::from_secs(6),
        "the 2-second receive timeout, not {elapsed:?}"
    );
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_foreign_datagram_to_the_event_socket_is_not_passed_on() {
    let _lock = setup();
    let mut events = events_socket();
    let port = events.port_id().expect("port ID");
    let foreign = Foreign::open();
    let mut buf = vec![0u8; BUF];

    foreign.send(&forged_event(), port, 0);
    assert_eq!(events.recv(&mut buf, false), Ok(Recv::WouldBlock));

    foreign.send(&forged_event(), port, 0);
    nft_ok(&["add", "table", "ip", "t1"]);
    assert_eq!(new_table_names(&recv_data(&mut events)), ["t1"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_foreign_datagram_to_the_nftables_group_is_not_passed_on() {
    let _lock = setup();
    let mut events = events_socket();
    let foreign = Foreign::open();

    foreign.send(&forged_event(), 0, NFTABLES_GROUP_MASK);
    nft_ok(&["add", "table", "ip", "t2"]);

    let first = recv_data(&mut events);
    assert_eq!(new_table_names(&first), ["t2"], "the kernel's event");
    for datagram in drain(&mut events) {
        assert!(!new_table_names(&datagram).contains(&"forged".to_string()));
    }
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn one_receive_stops_after_the_sixty_fourth_foreign_datagram() {
    let _lock = setup();
    let mut events = events_socket();
    let foreign = Foreign::open();
    let mut buf = vec![0u8; BUF];

    for _ in 0..64 {
        foreign.send(&forged_event(), 0, NFTABLES_GROUP_MASK);
    }
    nft_ok(&["add", "table", "ip", "t3"]);

    assert_eq!(
        events.recv(&mut buf, false),
        Ok(Recv::WouldBlock),
        "the call ends right after the 64th discard"
    );
    assert_eq!(new_table_names(&recv_data(&mut events)), ["t3"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn sixty_three_foreign_datagrams_are_skipped_in_one_receive() {
    let _lock = setup();
    let mut events = events_socket();
    let foreign = Foreign::open();

    for _ in 0..63 {
        foreign.send(&forged_event(), 0, NFTABLES_GROUP_MASK);
    }
    nft_ok(&["add", "table", "ip", "t3"]);

    assert_eq!(new_table_names(&recv_data(&mut events)), ["t3"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_datagram_longer_than_the_buffer_is_reported_truncated() {
    let _lock = setup();
    let mut events = events_socket();
    nft_ok(&["add", "table", "ip", "t5"]);

    let mut small = [0u8; 16];
    assert_eq!(
        events.recv(&mut small, false),
        Ok(Recv::Data {
            len: 16,
            truncated: true
        })
    );
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_forged_refusal_on_the_command_socket_is_ignored_by_a_commit() {
    let _lock = setup();
    let host = host();
    let command = command_socket(SMALL, &host);
    let port = command.port_id().expect("port ID");
    let kernel = NetlinkKernel::new(command, events_socket(), SMALL, &host);
    let mut backend = backend_on(kernel);

    // Queued after initialization, so that the commit is what meets it. A
    // negative error is a refusal whatever its sequence number (spec §25
    // Outcome of a batch).
    let foreign = Foreign::open();
    foreign.send(&nlreply(-1, 1, port, 0, 1, 0, &[]), port, 0);

    let reference = Rs::vector("reference");
    assert_eq!(backend.commit(&reference.view()), Ok(()));
    assert_eq!(backend.fatal(), None);
    assert_eq!(
        read(&mut backend).meta_comments,
        vec![marker_text(42, 1, 'e', 0, &vector_digest("reference")).into_bytes()]
    );
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_forged_generation_on_the_command_socket_is_ignored_by_a_read() {
    let _lock = setup();
    let host = host();
    let command = command_socket(SMALL, &host);
    let port = command.port_id().expect("port ID");
    let mut kernel = NetlinkKernel::new(command, events_socket(), SMALL, &host);

    // The request's sequence number is the codec's own, so several are forged.
    let foreign = Foreign::open();
    for seq in 0..8 {
        foreign.send(&forged_newgen(seq, port), port, 0);
    }

    let got = kernel.generation();
    let real = kernel_for(SMALL, &host).generation();
    assert!(real.is_ok(), "{real:?}");
    assert_eq!(got, real);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_kernels_event_for_a_foreign_table_is_classified() {
    let _lock = setup();
    let mut events = events_socket();
    nft_ok(&["add", "table", "ip", "t4"]);

    let datagrams = drain(&mut events);
    assert!(!datagrams.is_empty());
    let got = classify_all(&datagrams);
    assert!(got.foreign_chains_touched, "{got:?}");
    assert!(!got.surma_touched, "{got:?}");
    assert!(!got.overrun, "{got:?}");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_kernels_events_for_a_commit_are_classified_as_surmas() {
    let _lock = setup();
    let mut backend = backend();
    let mut events = events_socket();
    let reference = Rs::vector("reference");
    assert_eq!(backend.commit(&reference.view()), Ok(()));

    let datagrams = drain(&mut events);
    assert!(!datagrams.is_empty());
    let got = classify_all(&datagrams);
    assert!(got.surma_touched, "{got:?}");
    assert!(!got.overrun, "{got:?}");
}

/// The table names of every NEWTABLE event on the socket, in order.
fn queued_table_names(events: &mut NetlinkSocket) -> Vec<String> {
    drain(events)
        .iter()
        .flat_map(|datagram| new_table_names(datagram))
        .collect()
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn after_leave_a_change_made_by_nft_gives_no_datagram() {
    let _lock = setup();
    let mut events = events_socket();
    let mut buf = vec![0u8; BUF];

    assert_eq!(events.leave(), Ok(()));
    nft_ok(&["add", "table", "ip", "l1"]);
    nft_ok(&["add", "table", "ip", "l2"]);

    assert_eq!(events.recv(&mut buf, false), Ok(Recv::WouldBlock));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_datagram_queued_before_leave_is_still_received_after_it() {
    let _lock = setup();
    let mut events = events_socket();
    nft_ok(&["add", "table", "ip", "q1"]);

    assert_eq!(events.leave(), Ok(()));
    nft_ok(&["add", "table", "ip", "q2"]);

    assert_eq!(queued_table_names(&mut events), ["q1"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn after_join_the_next_change_is_received() {
    let _lock = setup();
    let mut events = events_socket();

    assert_eq!(events.leave(), Ok(()));
    nft_ok(&["add", "table", "ip", "j1"]);
    assert_eq!(events.join(), Ok(()));
    nft_ok(&["add", "table", "ip", "j2"]);

    assert_eq!(queued_table_names(&mut events), ["j2"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_port_id_is_the_same_before_between_and_after_leave_and_join() {
    let _lock = setup();
    let mut events = events_socket();

    let before = events.port_id().expect("port ID before");
    assert_ne!(before, 0);
    assert_eq!(events.leave(), Ok(()));
    let between = events.port_id().expect("port ID between");
    assert_eq!(events.join(), Ok(()));
    let after = events.port_id().expect("port ID after");

    assert_eq!(between, before);
    assert_eq!(after, before);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn leave_and_join_twice_are_ok_and_change_nothing() {
    let _lock = setup();
    let mut events = events_socket();

    assert_eq!(events.join(), Ok(()), "join while in the group");
    assert_eq!(events.leave(), Ok(()));
    assert_eq!(events.leave(), Ok(()), "leave while out of the group");
    nft_ok(&["add", "table", "ip", "d1"]);
    assert_eq!(events.join(), Ok(()));
    assert_eq!(events.join(), Ok(()), "join while in the group again");
    nft_ok(&["add", "table", "ip", "d2"]);

    assert_eq!(queued_table_names(&mut events), ["d2"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn leave_and_join_on_a_command_socket_return_95_and_do_nothing() {
    let _lock = setup();
    let mut command = open_command(65536);
    let port = command.port_id().expect("port ID");

    assert_eq!(command.leave(), Err(95));
    assert_eq!(command.join(), Err(95));

    assert_eq!(command.port_id(), Ok(port));
    let mut buf = vec![0u8; BUF];
    assert_eq!(command.recv(&mut buf, false), Ok(Recv::WouldBlock));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_send_buffer_the_kernel_cannot_give_fails_with_enobufs() {
    let _lock = setup();
    // The kernel caps the buffer at 2,147,483,646 bytes, which is less than the
    // requested size plus 32 (ADR 0002 N4). Nothing is allocated.
    assert_eq!(NetlinkSocket::command(2_147_483_647).err(), Some(105));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_datagram_of_exactly_the_requested_size_is_accepted_and_a_larger_one_is_not() {
    let _lock = setup();
    let mut command = open_command(100_000);
    let mut buf = vec![0u8; BUF];

    // Type 1 is NLMSG_NOOP, which the kernel ignores without a reply.
    let fits = nlmsg(1, 0, 1, 0, &vec![0u8; 99_984]);
    assert_eq!(fits.len(), 100_000);
    assert_eq!(command.send(&fits), Ok(()));
    assert_eq!(command.recv(&mut buf, false), Ok(Recv::WouldBlock));

    let too_long = nlmsg(1, 0, 1, 0, &vec![0u8; 399_984]);
    assert_eq!(too_long.len(), 400_000);
    assert_eq!(command.send(&too_long), Err(90));
}
