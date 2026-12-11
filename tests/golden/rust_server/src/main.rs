//! Local test DNS server for tigr-dns built on hickory-proto (MIT OR Apache-2.0).
//!
//! `dnsrustserver ADDR` serves a fixed zone over UDP and TCP on ADDR (a loopback
//! address and port). It answers like a small recursive resolver: CNAME chains are
//! followed, NXDOMAIN and NODATA carry an SOA record, EDNS is echoed, and UDP replies
//! that exceed the client's payload size (512 without EDNS) are truncated with TC set.
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, PTR, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::env;
use std::io::{Read, Write};
use std::net::{Ipv6Addr, TcpListener, UdpSocket};
use std::str::FromStr;
use std::thread;

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn zone() -> Vec<Record> {
    let mut z = Vec::new();
    let mut add = |name: &str, ttl: u32, data: RData| z.push(Record::from_rdata(n(name), ttl, data));
    add("host.corp.example.", 300, RData::A(A::new(10, 0, 0, 1)));
    add("intranet.lab.example.", 300, RData::A(A::new(10, 0, 0, 2)));
    add("www.example.com.", 300, RData::A(A::new(192, 0, 2, 1)));
    add("www.example.com.", 300, RData::A(A::new(192, 0, 2, 2)));
    add("www.example.com.", 300, RData::AAAA(AAAA::from(Ipv6Addr::from_str("2001:db8::1").unwrap())));
    add("alias.example.com.", 300, RData::CNAME(CNAME(n("www.example.com."))));
    add("chain1.example.com.", 300, RData::CNAME(CNAME(n("chain2.example.com."))));
    add("chain2.example.com.", 300, RData::CNAME(CNAME(n("www.example.com."))));
    add("only6.example.com.", 300, RData::AAAA(AAAA::from(Ipv6Addr::from_str("2001:db8::6").unwrap())));
    add("mx.example.com.", 300, RData::MX(MX::new(10, n("mail.example.com."))));
    add("mx.example.com.", 300, RData::MX(MX::new(20, n("mail2.example.com."))));
    add("4.3.2.1.in-addr.arpa.", 300, RData::PTR(PTR(n("host.example.com."))));
    add("txt.example.com.", 300, RData::TXT(TXT::new(vec!["hello world".to_string(), "second string".to_string()])));
    for i in 0..12u8 {
        let s: String = std::iter::repeat((b'a' + i) as char).take(250).collect();
        add("big.example.com.", 60, RData::TXT(TXT::new(vec![s])));
    }
    z
}

fn soa() -> Record {
    Record::from_rdata(
        n("example."),
        900,
        RData::SOA(SOA::new(n("ns.example."), n("hostmaster.example."), 1, 7200, 3600, 1209600, 60)),
    )
}

fn answer(zone: &[Record], req: &Message) -> Message {
    let mut m = Message::response(req.metadata.id, OpCode::Query);
    m.metadata.recursion_desired = req.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    let q: &Query = &req.queries[0];
    m.add_query(q.clone());
    let mut cur = q.name().clone();
    for _ in 0..8 {
        if q.query_type() != RecordType::CNAME {
            if let Some(c) = zone.iter().find(|r| r.name == cur && r.record_type() == RecordType::CNAME) {
                m.add_answer(c.clone());
                if let RData::CNAME(t) = &c.data {
                    cur = t.0.clone();
                    continue;
                }
            }
        }
        break;
    }
    for r in zone.iter().filter(|r| r.name == cur && r.record_type() == q.query_type()) {
        m.add_answer(r.clone());
    }
    if m.answers.is_empty() {
        if !zone.iter().any(|r| r.name == cur) {
            m.metadata.response_code = ResponseCode::NXDomain;
        }
        m.add_authority(soa());
    }
    if let Some(e) = &req.edns {
        let mut re = Edns::new();
        re.set_max_payload(1232);
        re.set_dnssec_ok(e.flags().dnssec_ok);
        m.set_edns(re);
    }
    m
}

fn encode_udp(m: Message, limit: usize) -> Vec<u8> {
    let full = m.to_vec().unwrap();
    if full.len() <= limit {
        return full;
    }
    let mut t = m.truncate();
    t.metadata.truncation = true;
    t.to_vec().unwrap()
}

fn main() {
    let addr = env::args().nth(1).unwrap();
    let zone = zone();
    let udp = UdpSocket::bind(&addr).unwrap();
    let tcp = TcpListener::bind(&addr).unwrap();
    println!("listening {}", addr);
    let z2 = zone.clone();
    thread::spawn(move || {
        for stream in tcp.incoming() {
            let mut s = stream.unwrap();
            let mut lenb = [0u8; 2];
            while s.read_exact(&mut lenb).is_ok() {
                let len = u16::from_be_bytes(lenb) as usize;
                let mut buf = vec![0u8; len];
                s.read_exact(&mut buf).unwrap();
                let req = match Message::from_vec(&buf) { Ok(m) => m, Err(_) => break };
                let resp = answer(&z2, &req).to_vec().unwrap();
                s.write_all(&(resp.len() as u16).to_be_bytes()).unwrap();
                s.write_all(&resp).unwrap();
            }
        }
    });
    let mut buf = [0u8; 4096];
    loop {
        let (len, peer) = udp.recv_from(&mut buf).unwrap();
        let req = match Message::from_vec(&buf[..len]) { Ok(m) => m, Err(_) => continue };
        if req.metadata.message_type == MessageType::Response || req.queries.is_empty() { continue; }
        let limit = req.edns.as_ref().map(|e| e.max_payload() as usize).unwrap_or(512).max(512);
        let resp = encode_udp(answer(&zone, &req), limit);
        udp.send_to(&resp, peer).unwrap();
    }
}