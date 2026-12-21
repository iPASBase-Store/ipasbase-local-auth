package hosting

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNormalizeMdnsHost(t *testing.T) {
	for _, test := range []struct {
		input    string
		wantHost string
		wantWire string
		wantErr  bool
	}{
		{input: "appleseum.local", wantHost: "appleseum.local", wantWire: "appleseum.local."},
		{input: "Appleseum.LOCAL.", wantHost: "appleseum.local", wantWire: "appleseum.local."},
		{input: "sub.appleseum.local", wantErr: true},
		{input: "appleseum.example", wantErr: true},
		{input: "192.168.1.10", wantErr: true},
		{input: "", wantErr: true},
		{input: ".local", wantErr: true},
	} {
		host, wire, err := normalizeMdnsHost(test.input)
		if (err != nil) != test.wantErr {
			t.Fatalf("normalizeMdnsHost(%q) err=%v, wantErr=%t", test.input, err, test.wantErr)
		}
		if host != test.wantHost || wire != test.wantWire {
			t.Fatalf("normalizeMdnsHost(%q) = (%q, %q), want (%q, %q)", test.input, host, wire, test.wantHost, test.wantWire)
		}
	}
}

func TestParseMdnsQuery(t *testing.T) {
	const wire = "appleseum.local."
	name := dnsmessage.MustNewName(wire)
	other := dnsmessage.MustNewName("other.local.")

	packQuery := func(id uint16, response bool, qName dnsmessage.Name, qType dnsmessage.Type, class dnsmessage.Class) []byte {
		t.Helper()
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, Response: response},
			Questions: []dnsmessage.Question{{Name: qName, Type: qType, Class: class}},
		}
		data, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	q, ok := parseMdnsQuery(packQuery(0x1234, false, dnsmessage.MustNewName("Appleseum.LOCAL."), dnsmessage.TypeA, dnsmessage.ClassINET|dnsmessage.Class(mdnsCacheFlushMask)), wire)
	if !ok || !q.wantA || q.wantAaaa || q.id != 0x1234 || len(q.questions) != 1 || q.questions[0].Class != dnsmessage.ClassINET {
		t.Fatalf("TypeA: got (%+v, %t)", q, ok)
	}
	if q, ok := parseMdnsQuery(packQuery(1, false, name, dnsmessage.TypeAAAA, dnsmessage.ClassINET), wire); !ok || q.wantA || !q.wantAaaa {
		t.Fatalf("TypeAAAA: got (%+v, %t), want (wantAaaa=true)", q, ok)
	}
	if q, ok := parseMdnsQuery(packQuery(2, false, name, dnsmessage.TypeALL, dnsmessage.ClassINET), wire); !ok || !q.wantA || !q.wantAaaa || !q.wantAny {
		t.Fatalf("TypeALL: got (%+v, %t), want all true", q, ok)
	}
	if q, ok := parseMdnsQuery(packQuery(5, false, name, dnsmessage.TypeHTTPS, dnsmessage.ClassINET|dnsmessage.Class(mdnsCacheFlushMask)), wire); !ok || !q.wantOther || q.wantA || q.wantAaaa || len(q.questions) != 1 || q.questions[0].Class != dnsmessage.ClassINET {
		t.Fatalf("TypeHTTPS: got (%+v, %t), want wantOther=true with QU cleared", q, ok)
	}
	if q, ok := parseMdnsQuery(packQuery(6, false, name, dnsmessage.TypeTXT, dnsmessage.ClassANY), wire); !ok || !q.wantOther || len(q.questions) != 1 || q.questions[0].Type != dnsmessage.TypeTXT {
		t.Fatalf("TypeTXT: got (%+v, %t), want wantOther=true", q, ok)
	}
	if _, ok := parseMdnsQuery(packQuery(7, false, name, mdnsTypeNsec, dnsmessage.ClassINET), wire); ok {
		t.Fatal("TypeNSEC query should be ignored")
	}
	if _, ok := parseMdnsQuery(packQuery(8, false, name, dnsmessage.TypeA, dnsmessage.ClassCHAOS), wire); ok {
		t.Fatal("Non-IN/ANY class should be ignored")
	}
	if _, ok := parseMdnsQuery(packQuery(3, true, name, dnsmessage.TypeA, dnsmessage.ClassINET), wire); ok {
		t.Fatal("Response packet should be ignored")
	}
	if _, ok := parseMdnsQuery(packQuery(4, false, other, dnsmessage.TypeA, dnsmessage.ClassINET), wire); ok {
		t.Fatal("Unrelated host should be ignored")
	}
	if _, ok := parseMdnsQuery([]byte{1, 2, 3}, wire); ok {
		t.Fatal("Malformed packet should be ignored")
	}
}

func TestBuildMdnsLegacyUnicastResponse(t *testing.T) {
	const wire = "appleseum.local."
	name := dnsmessage.MustNewName(wire)
	query := mdnsQuery{
		id:        0x4242,
		questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		wantA:     true,
	}
	encoded, err := buildMdnsLegacyUnicastResponse(query, wire, []netip.Addr{netip.MustParseAddr("192.168.1.42")})
	if err != nil {
		t.Fatal(err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(encoded); err != nil {
		t.Fatal(err)
	}
	if resp.ID != query.id || !resp.Response || !resp.Authoritative || resp.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("unexpected header: %+v", resp.Header)
	}
	if len(resp.Questions) != 1 || resp.Questions[0].Type != dnsmessage.TypeA {
		t.Fatalf("unexpected echoed questions: %+v", resp.Questions)
	}
	if len(resp.Answers) != 1 || resp.Answers[0].Header.Class != dnsmessage.ClassINET || resp.Answers[0].Header.TTL != mdnsLegacyUnicastTtl {
		t.Fatalf("unexpected legacy unicast answers: %+v", resp.Answers)
	}

	nodataQuery := mdnsQuery{
		id:        0x5151,
		questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
		wantAaaa:  true,
	}
	nodataEncoded, err := buildMdnsLegacyUnicastResponse(nodataQuery, wire, nil)
	if err != nil {
		t.Fatal(err)
	}
	var nodata dnsmessage.Message
	if err := nodata.Unpack(nodataEncoded); err != nil {
		t.Fatal(err)
	}
	if nodata.ID != nodataQuery.id || !nodata.Response || nodata.RCode != dnsmessage.RCodeSuccess || len(nodata.Answers) != 0 || len(nodata.Questions) != 1 {
		t.Fatalf("unexpected NODATA reply: %+v", nodata)
	}
}

func TestBuildMdnsProbeAndResponse(t *testing.T) {
	const wire = "appleseum.local."
	probe, err := buildMdnsProbe(wire)
	if err != nil {
		t.Fatal(err)
	}
	var probeMsg dnsmessage.Message
	if err := probeMsg.Unpack(probe); err != nil {
		t.Fatal(err)
	}
	if probeMsg.Response || len(probeMsg.Questions) != 1 || probeMsg.Questions[0].Type != dnsmessage.TypeALL {
		t.Fatalf("unexpected probe message: %+v", probeMsg)
	}

	ips := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("192.168.1.42"),
		netip.MustParseAddr("fd00::42"),
	}
	encoded, err := buildMdnsResponse(wire, ips, mdnsRecordTtl, true)
	if err != nil {
		t.Fatal(err)
	}
	var resp dnsmessage.Message
	if err := resp.Unpack(encoded); err != nil {
		t.Fatal(err)
	}
	if !resp.Response || !resp.Authoritative || len(resp.Questions) != 0 {
		t.Fatalf("unexpected response header/questions: %+v", resp)
	}
	if len(resp.Answers) != 2 {
		t.Fatalf("got %d answers, want 2 (loopback and link-local filtered)", len(resp.Answers))
	}
	wantClass := dnsmessage.ClassINET | dnsmessage.Class(mdnsCacheFlushMask)
	for _, ans := range resp.Answers {
		if ans.Header.Class != wantClass || ans.Header.TTL != mdnsRecordTtl {
			t.Fatalf("unexpected answer header: %+v", ans.Header)
		}
	}
	wantNextName := []byte{
		9, 'a', 'p', 'p', 'l', 'e', 's', 'e', 'u', 'm',
		5, 'l', 'o', 'c', 'a', 'l',
		0,
	}
	assertNsecResource := func(t *testing.T, res dnsmessage.Resource, wantTtl uint32, wantBitmap []byte) {
		t.Helper()
		if res.Header.Name.String() != wire || res.Header.Type != mdnsTypeNsec || res.Header.Class != wantClass || res.Header.TTL != wantTtl {
			t.Fatalf("unexpected NSEC header: %+v", res.Header)
		}
		unknown, ok := res.Body.(*dnsmessage.UnknownResource)
		if !ok || unknown.Type != mdnsTypeNsec {
			t.Fatalf("unexpected NSEC body: %T (%+v)", res.Body, res.Body)
		}
		wantData := append(append([]byte(nil), wantNextName...), wantBitmap...)
		if !bytes.Equal(unknown.Data, wantData) {
			t.Fatalf("NSEC RDATA = %x, want %x", unknown.Data, wantData)
		}
	}
	if len(resp.Additionals) != 1 {
		t.Fatalf("got %d additionals, want 1 NSEC", len(resp.Additionals))
	}
	assertNsecResource(t, resp.Additionals[0], mdnsRecordTtl, []byte{0x00, 0x04, 0x40, 0x00, 0x00, 0x08})

	goodbye, err := buildMdnsResponse(wire, []netip.Addr{netip.MustParseAddr("192.168.1.42")}, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	var goodbyeMsg dnsmessage.Message
	if err := goodbyeMsg.Unpack(goodbye); err != nil {
		t.Fatal(err)
	}
	if len(goodbyeMsg.Answers) != 1 || goodbyeMsg.Answers[0].Header.TTL != 0 {
		t.Fatalf("unexpected goodbye answers: %+v", goodbyeMsg.Answers)
	}
	if len(goodbyeMsg.Additionals) != 1 {
		t.Fatalf("goodbye missing NSEC additional: %+v", goodbyeMsg.Additionals)
	}
	assertNsecResource(t, goodbyeMsg.Additionals[0], 0, []byte{0x00, 0x01, 0x40})

	if _, err := buildMdnsResponse(wire, []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1")}, mdnsRecordTtl, true); err == nil {
		t.Fatal("expected error when no routable IPs are supplied")
	}
}

func TestBuildMdnsQueryReply(t *testing.T) {
	const wire = "appleseum.local."
	name := dnsmessage.MustNewName(wire)
	wantClass := dnsmessage.ClassINET | dnsmessage.Class(mdnsCacheFlushMask)
	wantNextName := []byte{
		9, 'a', 'p', 'p', 'l', 'e', 's', 'e', 'u', 'm',
		5, 'l', 'o', 'c', 'a', 'l',
		0,
	}

	packPacket := func(id uint16, types ...dnsmessage.Type) []byte {
		t.Helper()
		questions := make([]dnsmessage.Question, 0, len(types))
		for _, typ := range types {
			questions = append(questions, dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET})
		}
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: questions}
		pkt, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	unpackReply := func(t *testing.T, targetIps []netip.Addr, legacyUnicast bool, id uint16, types ...dnsmessage.Type) dnsmessage.Message {
		t.Helper()
		query, ok := parseMdnsQuery(packPacket(id, types...), wire)
		if !ok {
			t.Fatalf("parseMdnsQuery(%v) returned false", types)
		}
		pkt, ok := buildMdnsQueryReply(query, wire, targetIps, legacyUnicast)
		if !ok {
			t.Fatalf("buildMdnsQueryReply(%v, legacy=%t) returned false", types, legacyUnicast)
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(pkt); err != nil {
			t.Fatal(err)
		}
		return msg
	}
	assertNsec := func(t *testing.T, res dnsmessage.Resource, wantBitmap []byte) {
		t.Helper()
		if res.Header.Name.String() != wire || res.Header.Type != mdnsTypeNsec || res.Header.Class != wantClass || res.Header.TTL != mdnsRecordTtl {
			t.Fatalf("unexpected NSEC header: %+v", res.Header)
		}
		unknown, ok := res.Body.(*dnsmessage.UnknownResource)
		if !ok {
			t.Fatalf("unexpected NSEC body: %T", res.Body)
		}
		wantData := append(append([]byte(nil), wantNextName...), wantBitmap...)
		if !bytes.Equal(unknown.Data, wantData) {
			t.Fatalf("NSEC RDATA = %x, want %x", unknown.Data, wantData)
		}
	}

	v4Only := []netip.Addr{netip.MustParseAddr("192.168.1.42"), netip.MustParseAddr("fe80::1")}
	v4Bitmap := []byte{0x00, 0x01, 0x40}
	v6Only := []netip.Addr{netip.MustParseAddr("fd00::42")}
	v6Bitmap := []byte{0x00, 0x04, 0x00, 0x00, 0x00, 0x08}
	dualStack := []netip.Addr{netip.MustParseAddr("192.168.1.42"), netip.MustParseAddr("fd00::42")}
	dualBitmap := []byte{0x00, 0x04, 0x40, 0x00, 0x00, 0x08}

	// IPv4-only target.
	msg := unpackReply(t, v4Only, false, 0, dnsmessage.TypeA)
	if len(msg.Answers) != 1 || msg.Answers[0].Header.Type != dnsmessage.TypeA || len(msg.Additionals) != 1 {
		t.Fatalf("v4 A reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Additionals[0], v4Bitmap)

	msg = unpackReply(t, v4Only, false, 0, dnsmessage.TypeAAAA)
	if len(msg.Answers) != 1 || len(msg.Additionals) != 0 {
		t.Fatalf("v4 AAAA reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Answers[0], v4Bitmap)

	msg = unpackReply(t, v4Only, false, 0, dnsmessage.TypeHTTPS)
	if len(msg.Answers) != 1 || len(msg.Additionals) != 0 {
		t.Fatalf("v4 HTTPS reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Answers[0], v4Bitmap)

	msg = unpackReply(t, v4Only, false, 0, dnsmessage.TypeA, dnsmessage.TypeAAAA)
	if len(msg.Answers) != 2 || msg.Answers[0].Header.Type != dnsmessage.TypeA || len(msg.Additionals) != 0 {
		t.Fatalf("v4 A+AAAA reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Answers[1], v4Bitmap)

	msg = unpackReply(t, v4Only, false, 0, dnsmessage.TypeALL)
	if len(msg.Answers) != 1 || msg.Answers[0].Header.Type != dnsmessage.TypeA || len(msg.Additionals) != 1 {
		t.Fatalf("v4 ANY reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Additionals[0], v4Bitmap)

	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS} {
		msg = unpackReply(t, v4Only, true, 0x2233, typ)
		if msg.ID != 0x2233 || !msg.Response || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 0 || len(msg.Additionals) != 0 || len(msg.Questions) != 1 || msg.Questions[0].Type != typ {
			t.Fatalf("legacy unicast %v reply = %+v", typ, msg)
		}
	}

	// IPv6-only target.
	msg = unpackReply(t, v6Only, false, 0, dnsmessage.TypeA)
	if len(msg.Answers) != 1 || len(msg.Additionals) != 0 {
		t.Fatalf("v6 A reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Answers[0], v6Bitmap)

	// Dual-stack target.
	msg = unpackReply(t, dualStack, false, 0, dnsmessage.TypeA)
	if len(msg.Answers) != 1 || msg.Answers[0].Header.Type != dnsmessage.TypeA || len(msg.Additionals) != 1 {
		t.Fatalf("dual-stack A reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Additionals[0], dualBitmap)

	msg = unpackReply(t, dualStack, false, 0, dnsmessage.TypeHTTPS)
	if len(msg.Answers) != 1 || len(msg.Additionals) != 0 {
		t.Fatalf("dual-stack HTTPS reply = (%+v, %+v)", msg.Answers, msg.Additionals)
	}
	assertNsec(t, msg.Answers[0], dualBitmap)
}

func TestMdnsResponseConflict(t *testing.T) {
	const wire = "appleseum.local."
	own := []netip.Addr{netip.MustParseAddr("192.168.1.42"), netip.MustParseAddr("fd00::42")}

	ownV4, err := buildMdnsResponse(wire, []netip.Addr{own[0]}, mdnsRecordTtl, true)
	if err != nil {
		t.Fatal(err)
	}
	foreignV4, err := buildMdnsResponse(wire, []netip.Addr{netip.MustParseAddr("192.168.1.99")}, mdnsRecordTtl, true)
	if err != nil {
		t.Fatal(err)
	}
	foreignV6, err := buildMdnsResponse(wire, []netip.Addr{netip.MustParseAddr("fd00::99")}, mdnsRecordTtl, true)
	if err != nil {
		t.Fatal(err)
	}
	goodbye, err := buildMdnsResponse(wire, []netip.Addr{netip.MustParseAddr("192.168.1.99")}, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	nsecQuery, ok := parseMdnsQuery(func() []byte {
		msg := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(wire), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}}}
		pkt, _ := msg.Pack()
		return pkt
	}(), wire)
	if !ok {
		t.Fatal("expected valid AAAA query")
	}
	nsecOnly, ok := buildMdnsQueryReply(nsecQuery, wire, []netip.Addr{netip.MustParseAddr("192.168.1.99")}, false)
	if !ok {
		t.Fatal("expected NSEC-only negative reply")
	}

	if !mdnsResponseConflict(ownV4, wire, nil, true) {
		t.Fatal("probe mode should treat any positive-TTL answer as a conflict")
	}
	if mdnsResponseConflict(nsecOnly, wire, nil, true) {
		t.Fatal("NSEC-only negative response should not trigger probe conflict")
	}
	if mdnsResponseConflict(nsecOnly, wire, own, false) {
		t.Fatal("NSEC-only negative response should not trigger runtime conflict")
	}
	if mdnsResponseConflict(goodbye, wire, nil, true) {
		t.Fatal("goodbye (TTL=0) should not trigger conflict")
	}
	if mdnsResponseConflict(ownV4, wire, nil, false) {
		t.Fatal("empty ownIps during serving should not trigger self-conflict")
	}
	if mdnsResponseConflict(ownV4, wire, own, false) {
		t.Fatal("own IP echo should not trigger runtime conflict")
	}
	if !mdnsResponseConflict(foreignV4, wire, own, false) {
		t.Fatal("foreign IPv4 answer should trigger runtime conflict")
	}
	if !mdnsResponseConflict(foreignV6, wire, own, false) {
		t.Fatal("foreign IPv6 answer should trigger runtime conflict")
	}
}

func TestMatchInterfaceForSource(t *testing.T) {
	ifaces := []mdnsInterface{
		{
			index: 2,
			name:  "en0",
			ips:   []netip.Addr{netip.MustParseAddr("192.168.1.10")},
			cidrs: []netip.Prefix{netip.MustParsePrefix("192.168.1.10/24")},
		},
		{
			index: 5,
			name:  "utun0",
			ips:   []netip.Addr{netip.MustParseAddr("10.8.0.2")},
			cidrs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")},
		},
	}

	if got, ok := matchInterfaceForSource(ifaces, 5, netip.MustParseAddr("192.168.1.50")); !ok || got.name != "utun0" {
		t.Fatalf("explicit ifIndex match = (%v, %t), want utun0", got.name, ok)
	}
	if got, ok := matchInterfaceForSource(ifaces, 0, netip.MustParseAddr("192.168.1.50")); !ok || got.name != "en0" {
		t.Fatalf("subnet fallback match = (%v, %t), want en0", got.name, ok)
	}
	if got, ok := matchInterfaceForSource(ifaces, 0, netip.MustParseAddr("fe80::1234%en0")); !ok || got.name != "en0" {
		t.Fatalf("zone fallback match = (%v, %t), want en0", got.name, ok)
	}
	if _, ok := matchInterfaceForSource(ifaces, 0, netip.MustParseAddr("203.0.113.5")); ok {
		t.Fatal("unknown source should not match any interface")
	}
}

func TestStartMdnsRejectsInvalidAndLoopback(t *testing.T) {
	if _, err := StartMdns(context.Background(), MdnsConfig{Host: "invalid.example"}); err == nil {
		t.Fatal("expected error for non-.local host")
	}
	_, err := StartMdns(context.Background(), MdnsConfig{
		Host:   "appleseum.local",
		BindIp: netip.MustParseAddr("127.0.0.1"),
	})
	if !errors.Is(err, ErrMdnsUnavailable) {
		t.Fatalf("loopback bind err = %v, want ErrMdnsUnavailable", err)
	}
}
