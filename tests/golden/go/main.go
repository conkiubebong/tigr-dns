// Golden corpus generator for tigr_dns using github.com/miekg/dns (BSD-3-Clause).
//
// It builds a fixed set of messages with the Go library, packs them (with
// compression), and prints for each: the wire bytes in hex, header fields and
// the library's own text form of every record. The Tigr tests decode the hex
// and must reproduce the same fields and text, and re-pack to the same bytes.
//
// It also prints a malformed-packet table with the Go library's accept/reject
// decision for each packet.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"strings"

	"github.com/miekg/dns"
)

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", s, err))
	}
	return r
}

type tcase struct {
	name string
	msg  *dns.Msg
}

func resp(id uint16, name string, qt uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qt)
	m.Id = id
	m.Response = true
	m.RecursionAvailable = true
	return m
}

func corpus() []tcase {
	var cs []tcase

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Id = 0x1234
	cs = append(cs, tcase{"query_a", q})

	q2 := new(dns.Msg)
	q2.SetQuestion("Mixed.Case.Example.ORG.", dns.TypeAAAA)
	q2.Id = 0xBEEF
	q2.SetEdns0(1232, true)
	opt := q2.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
	cs = append(cs, tcase{"query_edns_do_cookie", q2})

	q3 := new(dns.Msg)
	q3.SetQuestion(".", dns.TypeNS)
	q3.Id = 1
	q3.RecursionDesired = false
	cs = append(cs, tcase{"query_root_ns_norecurse", q3})

	r1 := resp(0x0001, "www.example.com.", dns.TypeA)
	r1.Answer = append(r1.Answer, rr("www.example.com. 300 IN A 93.184.216.34"), rr("www.example.com. 300 IN A 93.184.216.35"))
	cs = append(cs, tcase{"resp_a_two", r1})

	r2 := resp(0x0002, "alias.example.com.", dns.TypeA)
	r2.Answer = append(r2.Answer,
		rr("alias.example.com. 60 IN CNAME mid.example.net."),
		rr("mid.example.net. 120 IN CNAME target.example.org."),
		rr("target.example.org. 30 IN A 192.0.2.7"))
	cs = append(cs, tcase{"resp_cname_chain", r2})

	r3 := resp(0x0003, "v6.example.com.", dns.TypeAAAA)
	r3.Answer = append(r3.Answer,
		rr("v6.example.com. 3600 IN AAAA 2001:db8::1"),
		rr("v6.example.com. 3600 IN AAAA ::1"),
		rr("v6.example.com. 3600 IN AAAA 2001:db8:0:0:1:0:0:1"),
		rr("v6.example.com. 3600 IN AAAA ::ffff:192.0.2.128"),
		rr("v6.example.com. 3600 IN AAAA fe80::1:2:3:4"))
	cs = append(cs, tcase{"resp_aaaa_forms", r3})

	r4 := resp(0x0004, "example.com.", dns.TypeMX)
	r4.Answer = append(r4.Answer, rr("example.com. 3600 IN MX 10 mail.example.com."), rr("example.com. 3600 IN MX 20 mail2.example.com."), rr("example.com. 3600 IN MX 0 ."))
	r4.Extra = append(r4.Extra, rr("mail.example.com. 3600 IN A 192.0.2.25"), rr("mail2.example.com. 3600 IN AAAA 2001:db8::25"))
	cs = append(cs, tcase{"resp_mx_glue", r4})

	r5 := resp(0x0005, "example.com.", dns.TypeNS)
	r5.Answer = append(r5.Answer, rr("example.com. 86400 IN NS a.iana-servers.net."), rr("example.com. 86400 IN NS b.iana-servers.net."))
	r5.Ns = append(r5.Ns, rr("example.com. 86400 IN NS a.iana-servers.net."))
	r5.Extra = append(r5.Extra, rr("a.iana-servers.net. 1800 IN A 199.43.135.53"))
	r5.SetEdns0(4096, false)
	cs = append(cs, tcase{"resp_ns_edns", r5})

	r6 := resp(0x0006, "txt.example.com.", dns.TypeTXT)
	r6.Answer = append(r6.Answer,
		rr(`txt.example.com. 10 IN TXT "v=spf1 -all"`),
		rr(`txt.example.com. 10 IN TXT "part one" "part two" "q\"uote" "back\\slash"`),
		rr(`txt.example.com. 10 IN TXT "bin\000\200\255end"`),
		rr(`txt.example.com. 10 IN TXT ""`))
	cs = append(cs, tcase{"resp_txt_forms", r6})

	long := strings.Repeat("x", 255)
	r6b := resp(0x0066, "long.example.com.", dns.TypeTXT)
	r6b.Answer = append(r6b.Answer, rr(`long.example.com. 10 IN TXT "`+long+`" "`+long+`"`))
	cs = append(cs, tcase{"resp_txt_max_strings", r6b})

	r7 := resp(0x0007, "_sip._tcp.example.com.", dns.TypeSRV)
	r7.Answer = append(r7.Answer,
		rr("_sip._tcp.example.com. 600 IN SRV 10 60 5060 sip1.example.com."),
		rr("_sip._tcp.example.com. 600 IN SRV 10 40 5060 sip2.example.com."),
		rr("_sip._tcp.example.com. 600 IN SRV 0 0 0 ."))
	r7.Extra = append(r7.Extra, rr("sip1.example.com. 600 IN A 192.0.2.1"))
	cs = append(cs, tcase{"resp_srv", r7})

	r8 := resp(0x0008, "nope.example.com.", dns.TypeA)
	r8.Rcode = dns.RcodeNameError
	r8.Authoritative = true
	r8.Ns = append(r8.Ns, rr("example.com. 900 IN SOA ns.icann.org. noc.dns.icann.org. 2024010101 7200 3600 1209600 3600"))
	r8.SetEdns0(1232, false)
	cs = append(cs, tcase{"resp_nxdomain_soa", r8})

	r9 := resp(0x0009, "4.3.2.1.in-addr.arpa.", dns.TypePTR)
	r9.Answer = append(r9.Answer, rr("4.3.2.1.in-addr.arpa. 3600 IN PTR host.example.com."))
	r9.AuthenticatedData = true
	r9.CheckingDisabled = true
	cs = append(cs, tcase{"resp_ptr_ad_cd", r9})

	r10 := resp(0x000A, "weird.example.com.", dns.TypeA)
	r10.Answer = append(r10.Answer,
		rr(`dot\.label.example.com. 5 IN A 10.0.0.1`),
		rr(`caf\233.example.com. 5 IN A 10.0.0.2`),
		rr(`UPPER.Example.COM. 5 IN A 10.0.0.3`))
	cs = append(cs, tcase{"resp_name_escapes", r10})

	r11 := resp(0x000B, "unknown.example.com.", dns.TypeANY)
	r11.Answer = append(r11.Answer, rr(`unknown.example.com. 7 IN TYPE65280 \# 4 0A000001`), rr(`unknown.example.com. 7 IN TYPE65281 \# 0`))
	cs = append(cs, tcase{"resp_unknown_types", r11})

	r12 := resp(0x000C, "big.example.com.", dns.TypeA)
	r12.Truncated = true
	for i := 0; i < 20; i++ {
		r12.Answer = append(r12.Answer, rr(fmt.Sprintf("big.example.com. 1 IN A 10.1.%d.%d", i, 200+i)))
	}
	cs = append(cs, tcase{"resp_tc_many_a", r12})

	// longest legal name: 63+63+63+61 chars + dots = 253 presentation, 255 on the wire
	l63 := strings.Repeat("a", 63)
	l61 := strings.Repeat("b", 61)
	maxname := l63 + "." + l63 + "." + l63 + "." + l61 + "."
	r13 := resp(0x000D, maxname, dns.TypeA)
	r13.Answer = append(r13.Answer, rr(maxname+" 9 IN A 1.1.1.1"))
	cs = append(cs, tcase{"resp_max_name", r13})

	n := new(dns.Msg)
	n.Id = 0x7777
	n.Opcode = dns.OpcodeNotify
	n.Authoritative = true
	n.SetQuestion("example.com.", dns.TypeSOA)
	n.Opcode = dns.OpcodeNotify
	cs = append(cs, tcase{"notify_opcode", n})

	// TTL edge values and the root as owner name
	r14 := resp(0x000E, ".", dns.TypeNS)
	r14.Answer = append(r14.Answer, rr(". 4294967295 IN NS a.root-servers.net."), rr(". 0 IN NS b.root-servers.net."))
	cs = append(cs, tcase{"resp_ttl_edges_root", r14})

	// repeated names that exercise deep compression chains
	r15 := resp(0x000F, "a.b.c.d.example.com.", dns.TypeA)
	r15.Answer = append(r15.Answer,
		rr("a.b.c.d.example.com. 1 IN CNAME b.c.d.example.com."),
		rr("b.c.d.example.com. 1 IN CNAME c.d.example.com."),
		rr("c.d.example.com. 1 IN CNAME d.example.com."),
		rr("d.example.com. 1 IN A 203.0.113.9"))
	cs = append(cs, tcase{"resp_compression_chain", r15})

	return cs
}

func yn(b bool) int {
	if b {
		return 1
	}
	return 0
}

func dump(name string, wire []byte, plain []byte, m *dns.Msg) {
	fmt.Printf("case %s\n", name)
	fmt.Printf("hex %s\n", hex.EncodeToString(wire))
	fmt.Printf("uhex %s\n", hex.EncodeToString(plain))
	rc := m.Rcode
	var edns string
	if o := m.IsEdns0(); o != nil {
		rc = m.Rcode // Go merges the extended rcode into Msg.Rcode on unpack
		edns = fmt.Sprintf("%d,%d,%d", o.UDPSize(), yn(o.Do()), o.Version())
	} else {
		edns = "none"
	}
	fmt.Printf("hdr id=%d qr=%d opcode=%d aa=%d tc=%d rd=%d ra=%d ad=%d cd=%d rcode=%d edns=%s\n",
		m.Id, yn(m.Response), m.Opcode, yn(m.Authoritative), yn(m.Truncated), yn(m.RecursionDesired),
		yn(m.RecursionAvailable), yn(m.AuthenticatedData), yn(m.CheckingDisabled), rc, edns)
	for _, q := range m.Question {
		fmt.Printf("q %s\t%d\t%d\n", q.Name, q.Qtype, q.Qclass)
	}
	for _, r := range m.Answer {
		fmt.Printf("an %s\n", r.String())
	}
	for _, r := range m.Ns {
		fmt.Printf("ns %s\n", r.String())
	}
	for _, r := range m.Extra {
		if r.Header().Rrtype == dns.TypeOPT {
			continue
		}
		fmt.Printf("ar %s\n", r.String())
	}
	fmt.Printf("end\n")
}

func malformed() {
	h := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			panic(err)
		}
		return b
	}
	hdr := func(qd, an, ns, ar int) string {
		return fmt.Sprintf("0001 8180 %04x %04x %04x %04x ", qd, an, ns, ar)
	}
	cases := []struct {
		name string
		hex  string
	}{
		{"empty", ""},
		{"short_header", "0001 8180 0001"},
		{"header_only_zero_counts", hdr(0, 0, 0, 0)},
		{"qdcount_but_no_data", hdr(1, 0, 0, 0)},
		{"truncated_question_tail", hdr(1, 0, 0, 0) + "03 777777 00 0001"},
		{"huge_counts", hdr(65535, 65535, 65535, 65535)},
		{"pointer_self_loop", hdr(1, 0, 0, 0) + "c00c 0001 0001"},
		{"pointer_forward", hdr(1, 0, 0, 0) + "c010 0001 0001 03777777 00"},
		{"pointer_two_cycle", hdr(1, 1, 0, 0) + "03 777777 c012 0001 0001 c00f 0001 0001 00000000 0000"},
		{"pointer_past_end", hdr(1, 0, 0, 0) + "c0ff 0001 0001"},
		{"truncated_pointer", hdr(1, 0, 0, 0) + "c0"},
		{"label_type_01", hdr(1, 0, 0, 0) + "40 00 0001 0001"},
		{"label_type_10", hdr(1, 0, 0, 0) + "80 00 0001 0001"},
		{"label_runs_past_end", hdr(1, 0, 0, 0) + "3f 6161 0001 0001"},
		{"name_over_255", hdr(1, 0, 0, 0) + strings.Repeat("3f"+strings.Repeat("61", 63), 5) + "00 0001 0001"},
		{"a_rdata_length_3", hdr(0, 1, 0, 0) + "00 0001 0001 00000000 0003 010203"},
		{"a_rdata_length_5", hdr(0, 1, 0, 0) + "00 0001 0001 00000000 0005 0102030405"},
		{"aaaa_rdata_length_4", hdr(0, 1, 0, 0) + "00 001c 0001 00000000 0004 01020304"},
		{"rdlength_past_end", hdr(0, 1, 0, 0) + "00 0001 0001 00000000 0004 010203"},
		{"txt_string_past_rdata", hdr(0, 1, 0, 0) + "00 0010 0001 00000000 0003 05 6162"},
		{"txt_empty_rdata", hdr(0, 1, 0, 0) + "00 0010 0001 00000000 0000"},
		{"mx_short", hdr(0, 1, 0, 0) + "00 000f 0001 00000000 0002 000a"},
		{"cname_name_short_of_rdlength", hdr(0, 1, 0, 0) + "00 0005 0001 00000000 0004 00 000000"},
		{"cname_name_past_rdlength", hdr(0, 1, 0, 0) + "00 0005 0001 00000000 0002 03 777777 00"},
		{"soa_short_tail", hdr(0, 1, 0, 0) + "00 0006 0001 00000000 0006 00 00 00000000"},
		{"srv_short", hdr(0, 1, 0, 0) + "00 0021 0001 00000000 0003 000100"},
		{"two_opt", hdr(0, 0, 0, 2) + "00 0029 04d0 00000000 0000 00 0029 04d0 00000000 0000"},
		{"opt_in_answer", hdr(0, 1, 0, 0) + "00 0029 04d0 00000000 0000"},
		{"opt_nonroot_owner", hdr(0, 0, 0, 1) + "03 777777 00 0029 04d0 00000000 0000"},
		{"opt_option_truncated", hdr(0, 0, 0, 1) + "00 0029 04d0 00000000 0003 000a00"},
		{"opt_option_past_rdata", hdr(0, 0, 0, 1) + "00 0029 04d0 00000000 0006 000a0005 0102"},
		{"trailing_garbage", hdr(1, 0, 0, 0) + "03777777 00 0001 0001 deadbeef"},
		{"valid_minimal_query", hdr(1, 0, 0, 0) + "03777777 00 0001 0001"},
		{"valid_two_pointer_hops", hdr(1, 1, 0, 0) + "03777777 00 0001 0001 c00c 0001 0001 00000000 0000"},
		{"valid_pointer_to_pointer", hdr(2, 0, 0, 0) + "03777777 00 0001 0001 c00c 0001 0001"},
		{"rdata_pointer_into_header", hdr(0, 1, 0, 0) + "00 0005 0001 00000000 0002 c002"},
		{"unknown_type_empty", hdr(0, 1, 0, 0) + "00 ff00 0001 00000000 0000"},
		{"class_unknown", hdr(1, 0, 0, 0) + "03777777 00 0001 0abc"},
	}
	for _, c := range cases {
		b := h(c.hex)
		var m dns.Msg
		err := m.Unpack(b)
		verdict := "ok"
		if err != nil {
			verdict = "err"
		}
		fmt.Printf("mal %s %s %s\n", c.name, verdict, hex.EncodeToString(b))
	}
}

// ipInputs writes the fixed and pseudo-random address texts shared by the Go and Rust checks.
func ipInputs() {
	fixed := []string{
		"0.0.0.0", "1.2.3.4", "255.255.255.255", "256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", "1..3.4", " 1.2.3.4",
		"1.2.3.4 ", "a.b.c.d", "1.2.3.-4", "+1.2.3.4", "::", "::1", "1::", "1::2", "::ffff:1.2.3.4", "::ffff:0102:0304", "::1.2.3.4",
		"2001:db8::", "2001:DB8::A", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8:0:0:1:0:0:1", "2001:db8:0:1:1:1:1:1",
		"1:0:0:2:0:0:0:3", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "1::2::3",
		":::", ":1", "1:", "1::2:", ":1::2", "12345::", "g::1", "::1.2.3", "::1.2.3.4.5", "1.2.3.4::", "::ffff:1.2.3.256", "fe80::1%eth0",
		"0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1", "0:0:0:0:0:ffff:1.2.3.4", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "::0:0:1", "1:0:0:0:2:0:0:3",
		"64:ff9b::192.0.2.33", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:ffff", "1::8", "1:2:3:4:5:6::8", "1:2:3:4:5:6:7::8",
		"", ".", ":", "localhost", "1.2.3.4/24",
	}
	rnd := rand.New(rand.NewSource(20261212))
	out := append([]string{}, fixed...)
	for i := 0; i < 400; i++ {
		var g [8]uint16
		for j := range g {
			switch rnd.Intn(4) {
			case 0:
				g[j] = 0
			case 1:
				g[j] = uint16(rnd.Intn(16))
			default:
				g[j] = uint16(rnd.Intn(65536))
			}
		}
		parts := make([]string, 8)
		for j := range g {
			s := fmt.Sprintf("%x", g[j])
			switch rnd.Intn(3) {
			case 0:
				s = fmt.Sprintf("%04x", g[j])
			case 1:
				s = strings.ToUpper(s)
			}
			parts[j] = s
		}
		switch rnd.Intn(3) {
		case 0:
			out = append(out, strings.Join(parts, ":"))
		default:
			// build a form with one "::" over a random run of zero groups
			a := rnd.Intn(8)
			b := a + 1 + rnd.Intn(8-a)
			for j := a; j < b; j++ {
				parts[j] = ""
			}
			s := strings.Join(parts[:a], ":") + "::" + strings.Join(parts[b:], ":")
			out = append(out, s)
		}
	}
	for i := 0; i < 100; i++ {
		out = append(out, fmt.Sprintf("%d.%d.%d.%d", rnd.Intn(256), rnd.Intn(256), rnd.Intn(256), rnd.Intn(256)))
	}
	w := bufio.NewWriter(os.Stdout)
	for _, s := range out {
		fmt.Fprintf(w, "%s\n", s)
	}
	w.Flush()
}

// ipVerdicts prints the canonical text net/netip gives for every input line, or "-".
func ipVerdicts(path string) {
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		s := sc.Text()
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			fmt.Printf("ip %q -\n", s)
			continue
		}
		fmt.Printf("ip %q %s\n", s, a.String())
	}
}

// mutants prints deterministic corrupted variants of the corpus messages with Go's accept/reject
// verdict, in the same `mal NAME VERDICT HEX` form as the hand-made malformed table.
func mutants(perCase int) {
	rnd := rand.New(rand.NewSource(7777))
	n := 0
	for _, c := range corpus() {
		c.msg.Compress = true
		wire, err := c.msg.Pack()
		if err != nil {
			panic(err)
		}
		for k := 0; k < perCase; k++ {
			b := append([]byte{}, wire...)
			switch rnd.Intn(6) {
			case 0: // flip 1-3 random bytes
				for j := 0; j <= rnd.Intn(3); j++ {
					b[rnd.Intn(len(b))] = byte(rnd.Intn(256))
				}
			case 1: // truncate
				b = b[:rnd.Intn(len(b))]
			case 2: // delete a few bytes
				p := rnd.Intn(len(b))
				q := p + 1 + rnd.Intn(4)
				if q > len(b) {
					q = len(b)
				}
				b = append(b[:p], b[q:]...)
			case 3: // insert random bytes
				p := rnd.Intn(len(b) + 1)
				ins := make([]byte, 1+rnd.Intn(4))
				rnd.Read(ins)
				b = append(b[:p], append(ins, b[p:]...)...)
			case 4: // plant a compression pointer somewhere
				p := 12 + rnd.Intn(len(b)-12)
				if p+1 < len(b) {
					b[p] = 0xC0 | byte(rnd.Intn(4))
					b[p+1] = byte(rnd.Intn(256))
				}
			case 5: // change a header count
				if len(b) >= 12 {
					b[4+rnd.Intn(8)] = byte(rnd.Intn(256))
				}
			}
			var m dns.Msg
			verdict := "ok"
			if m.Unpack(b) != nil {
				verdict = "err"
			}
			fmt.Printf("mal m%d %s %s\n", n, verdict, hex.EncodeToString(b))
			n++
		}
	}
}

func main() {
	if len(os.Args) > 2 && os.Args[1] == "mutants" {
		var per int
		fmt.Sscanf(os.Args[2], "%d", &per)
		mutants(per)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "malformed" {
		malformed()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ipinputs" {
		ipInputs()
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "ip" {
		ipVerdicts(os.Args[2])
		return
	}
	for _, c := range corpus() {
		c.msg.Compress = true
		wire, err := c.msg.Pack()
		if err != nil {
			panic(fmt.Sprintf("%s: %v", c.name, err))
		}
		c.msg.Compress = false
		plain, err := c.msg.Pack()
		if err != nil {
			panic(fmt.Sprintf("%s: %v", c.name, err))
		}
		var back dns.Msg
		if err := back.Unpack(wire); err != nil {
			panic(fmt.Sprintf("%s unpack: %v", c.name, err))
		}
		dump(c.name, wire, plain, &back)
	}
}

