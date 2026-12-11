// Scenario recorder for tigr-dns: a miekg/dns (BSD-3-Clause) test server plus the Go
// standard library resolver as the client.
//
// For every scenario it writes the resolv.conf and hosts file the Go resolver will read
// (`prep`), then (`run`, executed inside a private user, mount and network namespace by
// run_scenarios.sh so that nothing leaves the machine and nothing on the host changes)
// starts DNS servers on 127.0.0.1..3:53, performs the scenario's lookups with
// net.Resolver{PreferGo: true} and prints a transcript:
//
//	scenario NAME
//	rc LINE            (each line of the resolv.conf the Go resolver read)
//	hs LINE            (each line of the hosts file)
//	call KIND ARG
//	q SERVER PROTO QNAME QTYPE BEHAVIOR QHEX RHEX      (RHEX is "-" when the server stayed silent)
//	r ok|err TEXT
//	end
//
// The Tigr tests replay the recorded server replies to the tigr-dns state machine and
// require the same sequence of queries and the same outcome as the Go resolver.
package main

import (
	"context"
	"encoding/binary"
	"io"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const zoneText = `
host.corp.example.        300 IN A     10.0.0.1
intranet.lab.example.     300 IN A     10.0.0.2
www.example.com.          300 IN A     192.0.2.1
www.example.com.          300 IN A     192.0.2.2
www.example.com.          300 IN AAAA  2001:db8::1
alias.example.com.        300 IN CNAME www.example.com.
chain1.example.com.       300 IN CNAME chain2.example.com.
chain2.example.com.       300 IN CNAME www.example.com.
only6.example.com.        300 IN AAAA  2001:db8::6
mx.example.com.           300 IN MX    10 mail.example.com.
mx.example.com.           300 IN MX    20 mail2.example.com.
4.3.2.1.in-addr.arpa.     300 IN PTR   host.example.com.
txt.example.com.          300 IN TXT   "hello world" "second string"
www.www.example.com.      300 IN A     192.0.2.99
www.example.com.corp.example. 300 IN A 192.0.2.77
`

var soa = mustRR("example. 900 IN SOA ns.example. hostmaster.example. 1 7200 3600 1209600 60")

func mustRR(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(fmt.Sprintf("%s: %v", s, err))
	}
	return r
}

type zone struct {
	names map[string]bool
	byKey map[string][]dns.RR
}

func loadZone() *zone {
	z := &zone{names: map[string]bool{}, byKey: map[string][]dns.RR{}}
	for _, line := range strings.Split(zoneText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		r := mustRR(line)
		n := strings.ToLower(r.Header().Name)
		z.names[n] = true
		k := fmt.Sprintf("%s/%d", n, r.Header().Rrtype)
		z.byKey[k] = append(z.byKey[k], r)
	}
	// a long TXT set that cannot fit a 1232 byte UDP reply
	for i := 0; i < 12; i++ {
		r := mustRR(fmt.Sprintf(`big.example.com. 60 IN TXT "%s"`, strings.Repeat(string(rune('a'+i)), 250)))
		z.names["big.example.com."] = true
		z.byKey["big.example.com./16"] = append(z.byKey["big.example.com./16"], r)
	}
	return z
}

// answer builds the reply an ordinary recursive server would give.
func (z *zone) answer(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	// follow CNAMEs like a recursive resolver
	cur := name
	for i := 0; i < 8; i++ {
		if c, ok := z.byKey[fmt.Sprintf("%s/%d", cur, dns.TypeCNAME)]; ok && q.Qtype != dns.TypeCNAME {
			m.Answer = append(m.Answer, dns.Copy(c[0]))
			cur = strings.ToLower(c[0].(*dns.CNAME).Target)
			continue
		}
		break
	}
	for _, r := range z.byKey[fmt.Sprintf("%s/%d", cur, q.Qtype)] {
		m.Answer = append(m.Answer, dns.Copy(r))
	}
	if len(m.Answer) == 0 {
		if !z.names[cur] && len(m.Answer) == 0 {
			m.Rcode = dns.RcodeNameError
		}
		m.Ns = append(m.Ns, dns.Copy(soa))
	}
	if o := req.IsEdns0(); o != nil {
		m.SetEdns0(1232, o.Do())
	}
	return m
}

type behavior string

const (
	bAnswer   behavior = "answer"
	bServfail behavior = "servfail"
	bRefused  behavior = "refused"
	bDrop     behavior = "drop"
	bLame     behavior = "lame"
)

type scenario struct {
	name     string
	resolv   string
	hosts    string
	servers  map[string]behavior // ip -> default behavior
	override map[string]behavior // "ip/name" -> behavior for that name
	calls    [][2]string
}

var scenarios = []scenario{
	{
		name:    "search_ndots1",
		resolv:  "nameserver 127.0.0.1\nsearch corp.example. lab.example.\noptions single-request\n",
		hosts:   "127.0.0.1 localhost\n",
		servers: map[string]behavior{"127.0.0.1": bAnswer},
		calls: [][2]string{
			{"host", "host"}, {"host", "intranet"}, {"host", "www.example.com"}, {"host", "nothere"},
			{"host", "www.example.com."}, {"host", "bad name"}, {"host", "x.onion"}, {"host", "1.2.3.4"},
			{"host", "only6.example.com"}, {"host", "alias.example.com"}, {"host", "chain1.example.com"},
			{"txt", "txt.example.com"}, {"mx", "mx.example.com"}, {"addr", "1.2.3.4"}, {"addr", "10.9.9.9"},
		},
	},
	{
		name:    "ndots3",
		resolv:  "nameserver 127.0.0.1\nsearch corp.example.\noptions ndots:3 single-request\n",
		hosts:   "",
		servers: map[string]behavior{"127.0.0.1": bAnswer},
		calls:   [][2]string{{"host", "www.example.com"}, {"host", "www"}, {"host", "a.b.c.d"}},
	},
	{
		name:    "ndots0",
		resolv:  "nameserver 127.0.0.1\nsearch corp.example.\noptions ndots:0 single-request\n",
		hosts:   "",
		servers: map[string]behavior{"127.0.0.1": bAnswer},
		calls:   [][2]string{{"host", "www.example.com"}, {"host", "host"}},
	},
	{
		name:   "failover",
		resolv: "nameserver 127.0.0.1\nnameserver 127.0.0.2\nnameserver 127.0.0.3\noptions single-request timeout:1 attempts:2\n",
		hosts:  "",
		servers: map[string]behavior{
			"127.0.0.1": bServfail, "127.0.0.2": bDrop, "127.0.0.3": bAnswer,
		},
		calls: [][2]string{{"host", "www.example.com"}},
	},
	{
		name:   "all_fail",
		resolv: "nameserver 127.0.0.1\nnameserver 127.0.0.2\noptions single-request timeout:1 attempts:2\n",
		hosts:  "",
		servers: map[string]behavior{
			"127.0.0.1": bRefused, "127.0.0.2": bLame,
		},
		calls: [][2]string{{"host", "www.example.com"}},
	},
	{
		name:   "second_round",
		resolv: "nameserver 127.0.0.1\nnameserver 127.0.0.2\noptions single-request timeout:1 attempts:3\n",
		hosts:  "",
		servers: map[string]behavior{
			"127.0.0.1": bDrop, "127.0.0.2": bServfail,
		},
		calls: [][2]string{{"host", "www.example.com"}},
	},
	{
		name:   "lame_then_answer",
		resolv: "nameserver 127.0.0.1\nnameserver 127.0.0.2\noptions single-request timeout:1\n",
		hosts:  "",
		servers: map[string]behavior{
			"127.0.0.1": bLame, "127.0.0.2": bAnswer,
		},
		calls: [][2]string{{"host", "www.example.com"}, {"host", "only6.example.com"}},
	},
	{
		name:    "truncation_tcp",
		resolv:  "nameserver 127.0.0.1\noptions single-request\n",
		hosts:   "",
		servers: map[string]behavior{"127.0.0.1": bAnswer},
		calls:   [][2]string{{"txt", "big.example.com"}, {"txt", "txt.example.com"}},
	},
	{
		name:    "use_vc",
		resolv:  "nameserver 127.0.0.1\noptions single-request use-vc\n",
		hosts:   "",
		servers: map[string]behavior{"127.0.0.1": bAnswer},
		calls:   [][2]string{{"host", "www.example.com"}, {"txt", "big.example.com"}},
	},
	{
		name:    "hosts_file",
		resolv:  "nameserver 127.0.0.1\nsearch corp.example.\noptions single-request\n",
		hosts:   "# comment line\n127.0.0.1 localhost loopback.local # trailing comment\n::1 localhost ip6-localhost\n10.0.0.5 box.local BOX2.Local\n10.0.0.6 box.local\nfe80::1%lo fe80host\n192.0.2.200   Mixed.Case.Host   short\n::ffff:10.1.1.1 mapped.local\n not-an-ip junk\n10.0.0.9\n",
		servers: map[string]behavior{"127.0.0.1": bAnswer},
		calls: [][2]string{
			{"host", "localhost"}, {"host", "LOCALHOST"}, {"host", "box.local"}, {"host", "box2.local"}, {"host", "box.local."},
			{"host", "fe80host"}, {"host", "mixed.case.host"}, {"host", "short"}, {"host", "mapped.local"}, {"host", "junk"},
			{"addr", "10.0.0.5"}, {"addr", "127.0.0.1"}, {"addr", "::1"}, {"addr", "192.0.2.200"},
			{"host", "www.example.com"},
		},
	},
	{
		name:    "rotate",
		resolv:  "nameserver 127.0.0.1\nnameserver 127.0.0.2\noptions single-request rotate\n",
		hosts:   "",
		servers: map[string]behavior{"127.0.0.1": bAnswer, "127.0.0.2": bAnswer},
		calls:   [][2]string{{"host", "www.example.com"}, {"host", "only6.example.com"}, {"host", "host.corp.example"}},
	},
}

// ---------------------------------------------------------------- recording

type event struct {
	server, proto, qname string
	qtype                uint16
	behavior             string
	qhex, rhex           string
}

var (
	mu     sync.Mutex
	events []event
)

func record(e event) {
	mu.Lock()
	events = append(events, e)
	mu.Unlock()
}

func takeEvents() []event {
	mu.Lock()
	defer mu.Unlock()
	out := events
	events = nil
	return out
}

var servePort = "53"

func serve(z *zone, sc *scenario, ip string) []*dns.Server {
	var servers []*dns.Server
	handler := func(proto string) dns.HandlerFunc {
		return func(w dns.ResponseWriter, req *dns.Msg) {
			qwire, _ := req.Pack()
			q := req.Question[0]
			b := sc.servers[ip]
			if o, ok := sc.override[ip+"/"+strings.ToLower(q.Name)]; ok {
				b = o
			}
			var reply *dns.Msg
			switch b {
			case bDrop:
				record(event{ip, proto, q.Name, q.Qtype, string(b), hex.EncodeToString(qwire), "-"})
				return
			case bServfail:
				reply = new(dns.Msg)
				reply.SetRcode(req, dns.RcodeServerFailure)
			case bRefused:
				reply = new(dns.Msg)
				reply.SetRcode(req, dns.RcodeRefused)
			case bLame:
				reply = new(dns.Msg)
				reply.SetReply(req)
			default:
				reply = z.answer(req)
			}
			if proto == "udp" {
				size := 512
				if o := req.IsEdns0(); o != nil {
					size = int(o.UDPSize())
				}
				reply.Truncate(size)
			}
			rwire, err := reply.Pack()
			if err != nil {
				panic(err)
			}
			record(event{ip, proto, q.Name, q.Qtype, string(b), hex.EncodeToString(qwire), hex.EncodeToString(rwire)})
			w.WriteMsg(reply)
		}
	}
	for _, proto := range []string{"udp", "tcp"} {
		started := make(chan struct{})
		srv := &dns.Server{Addr: ip + ":" + servePort, Net: proto, Handler: handler(proto), NotifyStartedFunc: func() { close(started) }}
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				fmt.Fprintln(os.Stderr, "server:", err)
				os.Exit(2)
			}
		}()
		<-started
		servers = append(servers, srv)
	}
	return servers
}

func run(name string) {
	var sc *scenario
	for i := range scenarios {
		if scenarios[i].name == name {
			sc = &scenarios[i]
		}
	}
	if sc == nil {
		fmt.Fprintln(os.Stderr, "unknown scenario", name)
		os.Exit(1)
	}
	z := loadZone()
	var all []*dns.Server
	for ip := range sc.servers {
		all = append(all, serve(z, sc, ip)...)
	}
	r := &net.Resolver{PreferGo: true}
	fmt.Printf("scenario %s\n", sc.name)
	for _, l := range strings.Split(strings.TrimSuffix(sc.resolv, "\n"), "\n") {
		fmt.Printf("rc %s\n", l)
	}
	if sc.hosts != "" {
		for _, l := range strings.Split(strings.TrimSuffix(sc.hosts, "\n"), "\n") {
			fmt.Printf("hs %s\n", l)
		}
	}
	for _, c := range sc.calls {
		fmt.Printf("call %s %s\n", c[0], c[1])
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		var res string
		var err error
		switch c[0] {
		case "host":
			var a []string
			a, err = r.LookupHost(ctx, c[1])
			sort.Strings(a)
			res = strings.Join(a, ",")
		case "txt":
			var a []string
			a, err = r.LookupTXT(ctx, c[1])
			res = strings.Join(a, "|")
			if len(res) > 40 {
				res = fmt.Sprintf("%d strings, %d bytes", len(a), len(res))
			}
		case "mx":
			var a []*net.MX
			a, err = r.LookupMX(ctx, c[1])
			var parts []string
			for _, m := range a {
				parts = append(parts, fmt.Sprintf("%d %s", m.Pref, m.Host))
			}
			res = strings.Join(parts, ",")
		case "addr":
			var a []string
			a, err = r.LookupAddr(ctx, c[1])
			res = strings.Join(a, ",")
		}
		cancel()
		for _, e := range takeEvents() {
			fmt.Printf("q %s %s %s %d %s %s %s\n", e.server, e.proto, e.qname, e.qtype, e.behavior, e.qhex, e.rhex)
		}
		if err != nil {
			fmt.Printf("r err %s\n", err)
		} else {
			fmt.Printf("r ok %s\n", res)
		}
	}
	fmt.Println("end")
	for _, s := range all {
		s.Shutdown()
	}
}

func prep(name, dir string) {
	for _, sc := range scenarios {
		if sc.name != name {
			continue
		}
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "resolv.conf"), []byte(sc.resolv), 0o644)
		os.WriteFile(filepath.Join(dir, "hosts"), []byte(sc.hosts), 0o644)
		var ips []string
		for ip := range sc.servers {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		os.WriteFile(filepath.Join(dir, "ips"), []byte(strings.Join(ips, "\n")+"\n"), 0o644)
		return
	}
	os.Exit(1)
}

// rawExchange sends one query over a fresh UDP socket or TCP connection and returns the
// reply bytes exactly as the server produced them (nil when nothing arrived).
func rawExchange(proto, addr string, wire []byte) []byte {
	c, err := net.DialTimeout(proto, addr, 2*time.Second)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if proto == "udp" {
		c.Write(wire)
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
	framed := append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
	c.Write(framed)
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil
	}
	buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil
	}
	return buf
}

// capture sends a fixed list of queries to ADDR (a loopback address of a DNS server, the Go
// miekg/dns one started here when SELF is "self", or the Rust hickory one) and prints the
// replies in transcript form with label LABEL. Only loopback addresses are accepted.
func capture(addr, label, self string) {
	host, port, _ := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		fmt.Fprintln(os.Stderr, "capture only talks to loopback addresses")
		os.Exit(1)
	}
	if self == "self" {
		servePort = port
		sc := &scenario{servers: map[string]behavior{host: bAnswer}}
		serve(loadZone(), sc, host)
	}
	type q struct {
		name  string
		qtype uint16
	}
	queries := []q{
		{"www.example.com.", dns.TypeA}, {"www.example.com.", dns.TypeAAAA}, {"WWW.Example.COM.", dns.TypeA}, {"WWW.Example.COM.", dns.TypeAAAA},
		{"alias.example.com.", dns.TypeA}, {"alias.example.com.", dns.TypeAAAA}, {"chain1.example.com.", dns.TypeA}, {"chain1.example.com.", dns.TypeAAAA},
		{"only6.example.com.", dns.TypeA}, {"only6.example.com.", dns.TypeAAAA}, {"nothere.example.com.", dns.TypeA},
		{"nothere.example.com.", dns.TypeAAAA}, {"mx.example.com.", dns.TypeMX}, {"txt.example.com.", dns.TypeTXT},
		{"big.example.com.", dns.TypeTXT}, {"4.3.2.1.in-addr.arpa.", dns.TypePTR}, {"9.9.9.10.in-addr.arpa.", dns.TypePTR},
		{"host.corp.example.", dns.TypeA}, {"intranet.lab.example.", dns.TypeA},
	}
	fmt.Printf("scenario %s\n", label)
	fmt.Printf("call capture %s\n", addr)
	var id uint16 = 0x4000
	for _, qq := range queries {
		for _, v := range []struct {
			proto string
			edns  bool
		}{{"udp", true}, {"udp", false}, {"tcp", true}} {
			id++
			m := new(dns.Msg)
			m.Id = id
			m.RecursionDesired = true
			m.SetQuestion(qq.name, qq.qtype)
			m.Id = id
			if v.edns {
				m.SetEdns0(1232, false)
			}
			wire, _ := m.Pack()
			reply := rawExchange(v.proto, addr, wire)
			rh := "-"
			if reply != nil {
				rh = hex.EncodeToString(reply)
			}
			fmt.Printf("q %s %s %s %d capture %s %s\n", host, v.proto, qq.name, qq.qtype, hex.EncodeToString(wire), rh)
		}
	}
	fmt.Println("r ok captured")
	fmt.Println("end")
}

func main() {
	switch os.Args[1] {
	case "capture":
		self := ""
		if len(os.Args) > 4 {
			self = os.Args[4]
		}
		capture(os.Args[2], os.Args[3], self)
	case "list":
		for _, sc := range scenarios {
			fmt.Println(sc.name)
		}
	case "prep":
		prep(os.Args[2], os.Args[3])
	case "run":
		run(os.Args[2])
	case "config":
		// the configuration files of a scenario, for the transcript header
		for _, sc := range scenarios {
			if sc.name == os.Args[2] {
				fmt.Printf("resolv.conf:\n%s", sc.resolv)
			}
		}
	}
}
