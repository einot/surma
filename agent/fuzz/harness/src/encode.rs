//! The canonical encoder (spec §20): typed values to bytes, with every
//! enum written by an explicit `match`.

use surma_ruleset::{
    Action, Direction, Family, Header, Layer, Match, Mode, Prefix, Protocol, Rule, SetDecl,
    SetElement,
};

fn family(f: Family) -> u8 {
    match f {
        Family::Ipv4 => 4,
        Family::Ipv6 => 6,
    }
}

fn mode(m: Mode) -> u8 {
    match m {
        Mode::Enforce => 1,
        Mode::Audit => 2,
    }
}

fn layer(l: Layer) -> u8 {
    match l {
        Layer::Platform => 1,
        Layer::Tenant => 2,
        Layer::Team => 3,
    }
}

fn direction(d: Direction) -> u8 {
    match d {
        Direction::Inbound => 1,
        Direction::Outbound => 2,
    }
}

fn action(a: Action) -> u8 {
    match a {
        Action::Accept => 1,
        Action::Drop => 2,
        Action::Reject => 3,
        Action::LogDrop => 4,
    }
}

fn protocol(p: Protocol) -> u8 {
    match p {
        Protocol::Any => 0,
        Protocol::Icmp => 1,
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
        Protocol::Icmpv6 => 58,
        Protocol::Sctp => 132,
    }
}

fn padded(out: &mut Vec<u8>, text: &str, size: usize) {
    let b = text.as_bytes();
    out.extend_from_slice(b);
    out.resize(out.len() + size.saturating_sub(b.len()), 0);
}

fn put_prefix(out: &mut Vec<u8>, p: &Prefix) {
    out.push(family(p.family));
    out.push(p.len);
    out.extend_from_slice(&p.addr);
}

fn put_match(out: &mut Vec<u8>, m: &Match) {
    match m {
        Match::Any => out.extend_from_slice(&[0; 21]),
        Match::Prefix(p) => {
            out.push(1);
            out.extend_from_slice(&0u16.to_le_bytes());
            put_prefix(out, p);
        }
        Match::Set(id) => {
            out.push(2);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&[0; 18]);
        }
    }
}

pub fn encode_header(h: &Header) -> Vec<u8> {
    let mut o = Vec::with_capacity(46);
    o.extend_from_slice(&h.format_version.to_le_bytes());
    o.extend_from_slice(&h.required_features.to_le_bytes());
    o.extend_from_slice(&h.host_id);
    o.extend_from_slice(&h.generation.to_le_bytes());
    o.push(mode(h.mode));
    o.push(h.signing_key_id);
    o.extend_from_slice(&h.n_sets.to_le_bytes());
    o.extend_from_slice(&h.n_elements.to_le_bytes());
    o.extend_from_slice(&h.n_rules.to_le_bytes());
    o
}

fn put_set(o: &mut Vec<u8>, s: &SetDecl) {
    o.extend_from_slice(&s.id.to_le_bytes());
    o.push(family(s.family));
    padded(o, s.name(), 32);
}

fn put_element(o: &mut Vec<u8>, e: &SetElement) {
    o.extend_from_slice(&e.set_id.to_le_bytes());
    put_prefix(o, &e.prefix);
}

fn put_rule(o: &mut Vec<u8>, r: &Rule) {
    o.extend_from_slice(&r.index.to_le_bytes());
    o.extend_from_slice(&r.rule_id);
    padded(o, r.label(), 24);
    o.push(layer(r.layer));
    o.push(direction(r.direction));
    o.push(action(r.action));
    o.push(protocol(r.protocol));
    put_match(o, &r.src);
    put_match(o, &r.dst);
    o.extend_from_slice(&r.src_ports.first.to_le_bytes());
    o.extend_from_slice(&r.src_ports.last.to_le_bytes());
    o.extend_from_slice(&r.dst_ports.first.to_le_bytes());
    o.extend_from_slice(&r.dst_ports.last.to_le_bytes());
    o.extend_from_slice(&r.icmp_types);
}

/// `RulesetHeader || SetDecl* || SetElement* || RuleRecord*`.
pub fn encode(
    header: &Header,
    sets: &[SetDecl],
    elements: &[SetElement],
    rules: &[Rule],
) -> Vec<u8> {
    let mut o = encode_header(header);
    for s in sets {
        put_set(&mut o, s);
    }
    for e in elements {
        put_element(&mut o, e);
    }
    for r in rules {
        put_rule(&mut o, r);
    }
    o
}
