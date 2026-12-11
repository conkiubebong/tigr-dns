//! Golden decoder for tigr-dns using hickory-proto (MIT OR Apache-2.0).
//!
//! `dnsgolden cases FILE` reads `case NAME` / `hex HEX` pairs (the Go corpus),
//! decodes each with hickory-proto, prints the decoded fields and hickory's own
//! re-encoding of the message. `dnsgolden malformed FILE` reads `mal NAME
//! VERDICT HEX` lines and prints hickory's accept/reject decision for each.
//! `dnsgolden ip FILE` prints the canonical std::net text of every address line.
use hickory_proto::op::Message;
use hickory_proto::rr::Record;
use std::env;
use std::fs;

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn rr_line(sec: &str, r: &Record) -> String {
    format!(
        "{} {}\t{}\t{}\t{}\t{}",
        sec,
        r.name,
        r.ttl,
        r.dns_class,
        r.record_type(),
        r.data
    )
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = &args[1];
    let text = fs::read_to_string(&args[2]).unwrap();
    if mode == "ip" {
        for line in text.lines() {
            match line.parse::<std::net::IpAddr>() {
                Ok(a) => println!("ip \"{}\" {}", line, a),
                Err(_) => println!("ip \"{}\" -", line),
            }
        }
        return;
    }
    if mode == "malformed" {
        for line in text.lines() {
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() < 3 || parts[0] != "mal" {
                continue;
            }
            let bytes = hex_decode(parts.get(3).copied().unwrap_or(""));
            let verdict = match Message::from_vec(&bytes) {
                Ok(_) => "ok",
                Err(_) => "err",
            };
            println!("mal {} {}", parts[1], verdict);
        }
        return;
    }
    let mut name = String::new();
    for line in text.lines() {
        if let Some(n) = line.strip_prefix("case ") {
            name = n.to_string();
        } else if let Some(h) = line.strip_prefix("hex ") {
            let bytes = hex_decode(h);
            println!("case {}", name);
            match Message::from_vec(&bytes) {
                Err(e) => println!("decode-error {}", e),
                Ok(m) => {
                    let md = &m.metadata;
                    let ext = m.edns.as_ref();
                    println!(
                        "hdr id={} qr={} opcode={} aa={} tc={} rd={} ra={} ad={} cd={} rcode={} edns={}",
                        md.id,
                        (md.message_type == hickory_proto::op::MessageType::Response) as u8,
                        u8::from(md.op_code),
                        md.authoritative as u8,
                        md.truncation as u8,
                        md.recursion_desired as u8,
                        md.recursion_available as u8,
                        md.authentic_data as u8,
                        md.checking_disabled as u8,
                        u16::from(md.response_code),
                        match ext {
                            Some(e) => format!("{},{},{}", e.max_payload(), e.flags().dnssec_ok as u8, e.version()),
                            None => "none".to_string(),
                        }
                    );
                    for q in &m.queries {
                        println!("q {}\t{}\t{}", q.name(), u16::from(q.query_type()), u16::from(q.query_class()));
                    }
                    for r in &m.answers { println!("{}", rr_line("an", r)); }
                    for r in &m.authorities { println!("{}", rr_line("ns", r)); }
                    for r in &m.additionals { println!("{}", rr_line("ar", r)); }
                    match m.to_vec() {
                        Ok(v) => println!("rhex {}", hex_encode(&v)),
                        Err(e) => println!("encode-error {}", e),
                    }
                }
            }
            println!("end");
        }
    }
}
