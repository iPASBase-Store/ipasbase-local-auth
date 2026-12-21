package hosting

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	mdnsProbeReadGrace  = 150 * time.Millisecond
	mdnsGoodbyeDeadline = 200 * time.Millisecond
)

// MdnsConfig configures a local .local mDNS responder.
type MdnsConfig struct {
	Host       string
	BindIp     netip.Addr
	Ipv4, Ipv6 bool
	OnConflict func(error)
}

// MdnsResponder answers local mDNS queries for a single .local hostname.
type MdnsResponder struct {
	host       string
	wireName   string
	bindIp     netip.Addr
	allowIpv4  bool
	allowIpv6  bool
	onConflict func(error)

	v4Raw  net.PacketConn
	v4     *ipv4.PacketConn
	v6Raw  net.PacketConn
	v6     *ipv6.PacketConn
	sendMu sync.Mutex

	conflicted   atomic.Bool
	closing      atomic.Bool
	conflictOnce sync.Once
	closeOnce    sync.Once
	wg           sync.WaitGroup
}

type mdnsInterface struct {
	iface *net.Interface
	index int
	name  string
	ips   []netip.Addr
	cidrs []netip.Prefix
}

// Host returns the normalized .local hostname owned by the responder.
func (r *MdnsResponder) Host() string {
	return r.host
}

// StartMdns probes for hostname availability on local multicast interfaces and
// starts answering mDNS queries until Close is called or a conflict is detected.
func StartMdns(ctx context.Context, config MdnsConfig) (*MdnsResponder, error) {
	if runtime.GOOS == "android" {
		return nil, ErrMdnsUnavailable
	}
	host, wireName, err := normalizeMdnsHost(config.Host)
	if err != nil {
		return nil, err
	}
	bindIp := config.BindIp
	if bindIp.IsValid() {
		bindIp = bindIp.Unmap()
		if bindIp.IsLoopback() {
			return nil, ErrMdnsUnavailable
		}
		if bindIp.IsUnspecified() {
			bindIp = netip.Addr{}
		}
	}
	allowIpv4, allowIpv6 := config.Ipv4, config.Ipv6
	if !allowIpv4 && !allowIpv6 {
		if bindIp.IsValid() {
			allowIpv4, allowIpv6 = bindIp.Is4(), bindIp.Is6()
		} else {
			allowIpv4 = true
		}
	}
	ifaces := mdnsInterfaces(bindIp, allowIpv4, allowIpv6)
	if len(ifaces) == 0 {
		return nil, ErrMdnsUnavailable
	}

	r := &MdnsResponder{
		host:       host,
		wireName:   wireName,
		bindIp:     bindIp,
		allowIpv4:  allowIpv4,
		allowIpv6:  allowIpv6,
		onConflict: config.OnConflict,
	}
	if err := r.openSockets(ctx, ifaces); err != nil {
		r.closeSockets()
		return nil, err
	}
	if err := r.probe(ctx, ifaces); err != nil {
		r.closeSockets()
		return nil, err
	}
	r.announce(ifaces)
	r.startServe()
	return r, nil
}

// Close sends a goodbye record (unless stopped by conflict) and shuts down the responder.
func (r *MdnsResponder) Close() error {
	r.closeOnce.Do(func() {
		r.closing.Store(true)
		if !r.conflicted.Load() {
			r.sendGoodbye()
		}
		r.closeSockets()
		r.wg.Wait()
	})
	return nil
}

func (r *MdnsResponder) openSockets(ctx context.Context, ifaces []mdnsInterface) error {
	var failures []error
	hasV4, hasV6 := false, false
	for _, item := range ifaces {
		hasV4 = hasV4 || hasIpv4(item.ips)
		hasV6 = hasV6 || hasIpv6(item.ips)
	}
	if r.allowIpv4 && hasV4 {
		raw, p4, err := openMdnsIpv4Socket(ctx, ifaces)
		if err != nil {
			failures = append(failures, err)
		} else {
			r.v4Raw, r.v4 = raw, p4
		}
	}
	if r.allowIpv6 && hasV6 {
		raw, p6, err := openMdnsIpv6Socket(ctx, ifaces)
		if err != nil {
			failures = append(failures, err)
		} else {
			r.v6Raw, r.v6 = raw, p6
		}
	}
	if r.v4 == nil && r.v6 == nil {
		if len(failures) == 0 {
			return ErrMdnsUnavailable
		}
		return fmt.Errorf("%w: %w", ErrMdnsUnavailable, errors.Join(failures...))
	}
	return nil
}

func (r *MdnsResponder) probe(ctx context.Context, ifaces []mdnsInterface) error {
	probePacket, err := buildMdnsProbe(r.wireName)
	if err != nil {
		return err
	}
	window := time.Duration(mdnsProbeCount)*mdnsProbeInterval + mdnsProbeReadGrace
	deadline := time.Now().Add(window)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if !time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}

	packets := make(chan []byte, 32)
	var readWg sync.WaitGroup
	readProbe := func(raw net.PacketConn, read func([]byte) (int, error)) {
		if raw == nil {
			return
		}
		_ = raw.SetReadDeadline(deadline)
		readWg.Add(1)
		go func() {
			defer readWg.Done()
			buf := make([]byte, mdnsPacketBytes)
			for {
				n, err := read(buf)
				if err != nil {
					return
				}
				pkt := make([]byte, n)
				copy(pkt, buf[:n])
				select {
				case packets <- pkt:
				default:
				}
			}
		}()
	}
	if r.v4 != nil {
		readProbe(r.v4Raw, func(b []byte) (int, error) {
			n, _, _, err := r.v4.ReadFrom(b)
			return n, err
		})
	}
	if r.v6 != nil {
		readProbe(r.v6Raw, func(b []byte) (int, error) {
			n, _, _, err := r.v6.ReadFrom(b)
			return n, err
		})
	}
	defer func() {
		past := time.Unix(1, 0)
		if r.v4Raw != nil {
			_ = r.v4Raw.SetReadDeadline(past)
		}
		if r.v6Raw != nil {
			_ = r.v6Raw.SetReadDeadline(past)
		}
		readWg.Wait()
		if r.v4Raw != nil {
			_ = r.v4Raw.SetReadDeadline(time.Time{})
		}
		if r.v6Raw != nil {
			_ = r.v6Raw.SetReadDeadline(time.Time{})
		}
	}()

	for i := range mdnsProbeCount {
		if i > 0 {
			timer := time.NewTimer(mdnsProbeInterval)
		waitInterval:
			for {
				select {
				case pkt := <-packets:
					if mdnsResponseConflict(pkt, r.wireName, nil, true) {
						timer.Stop()
						r.conflicted.Store(true)
						return ErrMdnsNameInUse
					}
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
					break waitInterval
				}
			}
		}
		for _, item := range ifaces {
			r.sendOnInterface(item, probePacket, hasIpv4(item.ips), hasIpv6(item.ips))
		}
	}

	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		select {
		case pkt := <-packets:
			if mdnsResponseConflict(pkt, r.wireName, nil, true) {
				r.conflicted.Store(true)
				return ErrMdnsNameInUse
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
}

func (r *MdnsResponder) announce(ifaces []mdnsInterface) {
	r.broadcastRecords(ifaces, mdnsRecordTtl)
}

func (r *MdnsResponder) sendGoodbye() {
	ifaces := mdnsInterfaces(r.bindIp, r.allowIpv4, r.allowIpv6)
	deadline := time.Now().Add(mdnsGoodbyeDeadline)
	if r.v4Raw != nil {
		_ = r.v4Raw.SetWriteDeadline(deadline)
	}
	if r.v6Raw != nil {
		_ = r.v6Raw.SetWriteDeadline(deadline)
	}
	r.broadcastRecords(ifaces, 0)
}

func (r *MdnsResponder) broadcastRecords(ifaces []mdnsInterface, ttl uint32) {
	for _, item := range ifaces {
		pkt, err := buildMdnsResponse(r.wireName, item.ips, ttl, true)
		if err != nil {
			continue
		}
		r.sendOnInterface(item, pkt, hasIpv4(item.ips), hasIpv6(item.ips))
	}
}

func (r *MdnsResponder) startServe() {
	serve := func(viaIpv4 bool, read func([]byte) (int, int, net.Addr, error)) {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			buf := make([]byte, mdnsPacketBytes)
			for {
				n, ifIndex, src, err := read(buf)
				if err != nil {
					return
				}
				udpSrc, _ := src.(*net.UDPAddr)
				r.handlePacket(buf[:n], ifIndex, udpSrc, viaIpv4)
			}
		}()
	}
	if r.v4 != nil {
		serve(true, func(b []byte) (int, int, net.Addr, error) {
			n, cm, src, err := r.v4.ReadFrom(b)
			if cm == nil {
				return n, 0, src, err
			}
			return n, cm.IfIndex, src, err
		})
	}
	if r.v6 != nil {
		serve(false, func(b []byte) (int, int, net.Addr, error) {
			n, cm, src, err := r.v6.ReadFrom(b)
			if cm == nil {
				return n, 0, src, err
			}
			return n, cm.IfIndex, src, err
		})
	}
}

func (r *MdnsResponder) handlePacket(packet []byte, ifIndex int, srcAddr *net.UDPAddr, viaIpv4 bool) {
	if r.closing.Load() || r.conflicted.Load() {
		return
	}
	if mdnsResponseConflict(packet, r.wireName, nil, true) {
		ifaces := mdnsInterfaces(r.bindIp, r.allowIpv4, r.allowIpv6)
		var ownIps []netip.Addr
		for _, item := range ifaces {
			ownIps = append(ownIps, item.ips...)
		}
		if mdnsResponseConflict(packet, r.wireName, ownIps, false) {
			r.handleConflict()
		}
		return
	}
	query, ok := parseMdnsQuery(packet, r.wireName)
	if !ok {
		return
	}
	ifaces := mdnsInterfaces(r.bindIp, r.allowIpv4, r.allowIpv6)
	target, ok := matchInterfaceForSource(ifaces, ifIndex, udpSourceIp(srcAddr))
	if !ok {
		return
	}
	legacyUnicast := srcAddr != nil && srcAddr.Port != 0 && srcAddr.Port != mdnsPort
	response, ok := buildMdnsQueryReply(query, r.wireName, target.ips, legacyUnicast)
	if !ok {
		return
	}
	if legacyUnicast {
		r.sendUnicast(srcAddr, response, viaIpv4)
		return
	}
	r.sendOnInterface(target, response, viaIpv4, !viaIpv4)
}

func (r *MdnsResponder) sendUnicast(dst *net.UDPAddr, packet []byte, viaIpv4 bool) {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	if viaIpv4 && r.v4Raw != nil {
		_, _ = r.v4Raw.WriteTo(packet, dst)
		return
	}
	if !viaIpv4 && r.v6Raw != nil {
		_, _ = r.v6Raw.WriteTo(packet, dst)
	}
}

func (r *MdnsResponder) handleConflict() {
	r.conflictOnce.Do(func() {
		r.conflicted.Store(true)
		r.closing.Store(true)
		r.closeSockets()
		if r.onConflict != nil {
			go r.onConflict(ErrMdnsNameInUse)
		}
	})
}

func (r *MdnsResponder) sendOnInterface(item mdnsInterface, packet []byte, sendV4, sendV6 bool) {
	if sendV4 && r.v4 != nil {
		r.sendV4(item, packet)
	}
	if sendV6 && r.v6 != nil {
		r.sendV6(item, packet)
	}
}

func (r *MdnsResponder) sendV4(item mdnsInterface, packet []byte) {
	dst := &net.UDPAddr{IP: net.ParseIP(mdnsIpv4Group), Port: mdnsPort}
	var cm *ipv4.ControlMessage
	if runtime.GOOS != "windows" {
		cm = &ipv4.ControlMessage{IfIndex: item.index}
	}
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	_ = r.v4.SetMulticastInterface(item.iface)
	_, _ = r.v4.WriteTo(packet, cm, dst)
}

func (r *MdnsResponder) sendV6(item mdnsInterface, packet []byte) {
	dst := &net.UDPAddr{IP: net.ParseIP(mdnsIpv6Group), Port: mdnsPort}
	var cm *ipv6.ControlMessage
	if runtime.GOOS != "windows" {
		cm = &ipv6.ControlMessage{IfIndex: item.index}
	}
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	_ = r.v6.SetMulticastInterface(item.iface)
	_, _ = r.v6.WriteTo(packet, cm, dst)
}

func (r *MdnsResponder) closeSockets() {
	if r.v4Raw != nil {
		_ = r.v4Raw.Close()
	}
	if r.v6Raw != nil {
		_ = r.v6Raw.Close()
	}
}

func openMdnsIpv4Socket(ctx context.Context, ifaces []mdnsInterface) (net.PacketConn, *ipv4.PacketConn, error) {
	lc := mdnsListenConfig()
	raw, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(mdnsPort)))
	if err != nil {
		return nil, nil, err
	}
	p4 := ipv4.NewPacketConn(raw)
	_ = p4.SetControlMessage(ipv4.FlagInterface, true)
	_ = p4.SetMulticastLoopback(true)
	_ = p4.SetMulticastTTL(mdnsMulticastTtl)
	group := &net.UDPAddr{IP: net.ParseIP(mdnsIpv4Group)}
	joined := 0
	var lastErr error
	for _, item := range ifaces {
		if !hasIpv4(item.ips) {
			continue
		}
		if err := p4.JoinGroup(item.iface, group); err != nil {
			lastErr = err
			continue
		}
		joined++
	}
	if joined == 0 {
		_ = raw.Close()
		if lastErr == nil {
			lastErr = ErrMdnsUnavailable
		}
		return nil, nil, lastErr
	}
	return raw, p4, nil
}

func openMdnsIpv6Socket(ctx context.Context, ifaces []mdnsInterface) (net.PacketConn, *ipv6.PacketConn, error) {
	lc := mdnsListenConfig()
	raw, err := lc.ListenPacket(ctx, "udp6", net.JoinHostPort("::", strconv.Itoa(mdnsPort)))
	if err != nil {
		return nil, nil, err
	}
	p6 := ipv6.NewPacketConn(raw)
	_ = p6.SetControlMessage(ipv6.FlagInterface, true)
	_ = p6.SetMulticastLoopback(true)
	_ = p6.SetMulticastHopLimit(mdnsMulticastTtl)
	group := &net.UDPAddr{IP: net.ParseIP(mdnsIpv6Group)}
	joined := 0
	var lastErr error
	for _, item := range ifaces {
		if !hasIpv6(item.ips) {
			continue
		}
		if err := p6.JoinGroup(item.iface, group); err != nil {
			lastErr = err
			continue
		}
		joined++
	}
	if joined == 0 {
		_ = raw.Close()
		if lastErr == nil {
			lastErr = ErrMdnsUnavailable
		}
		return nil, nil, lastErr
	}
	return raw, p6, nil
}

func mdnsListenConfig() net.ListenConfig {
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = setMdnsSockopts(fd)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}

func mdnsInterfaces(bindIp netip.Addr, allowIpv4, allowIpv6 bool) []mdnsInterface {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var result []mdnsInterface
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !bindIp.IsValid() && dockerBridge(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ips []netip.Addr
		var cidrs []netip.Prefix
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			parsed, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			parsed = parsed.Unmap()
			if !parsed.IsValid() || parsed.IsLoopback() || parsed.IsUnspecified() || parsed.IsMulticast() {
				continue
			}
			if ones, bits := ipNet.Mask.Size(); bits > 0 {
				if (parsed.Is4() && bits == 32) || (parsed.Is6() && bits == 128) {
					cidrs = append(cidrs, netip.PrefixFrom(parsed, ones))
				}
			}
			if !usableMdnsIp(parsed) || (parsed.Is4() && !allowIpv4) || (parsed.Is6() && !allowIpv6) {
				continue
			}
			if bindIp.IsValid() && parsed != bindIp {
				continue
			}
			ips = append(ips, parsed)
		}
		if len(ips) == 0 {
			continue
		}
		current := iface
		result = append(result, mdnsInterface{
			iface: &current,
			index: iface.Index,
			name:  iface.Name,
			ips:   ips,
			cidrs: cidrs,
		})
	}
	return result
}

func matchInterfaceForSource(ifaces []mdnsInterface, ifIndex int, src netip.Addr) (mdnsInterface, bool) {
	if ifIndex > 0 {
		for _, item := range ifaces {
			if item.index == ifIndex {
				return item, true
			}
		}
	}
	if !src.IsValid() {
		return mdnsInterface{}, false
	}
	if zone := src.Zone(); zone != "" {
		for _, item := range ifaces {
			if item.name == zone || strconv.Itoa(item.index) == zone {
				return item, true
			}
		}
	}
	unmapped := src.Unmap().WithZone("")
	for _, item := range ifaces {
		for _, prefix := range item.cidrs {
			if prefix.Contains(unmapped) {
				return item, true
			}
		}
	}
	return mdnsInterface{}, false
}

func udpSourceIp(addr net.Addr) netip.Addr {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp == nil {
		return netip.Addr{}
	}
	parsed, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return netip.Addr{}
	}
	parsed = parsed.Unmap()
	if udp.Zone != "" {
		parsed = parsed.WithZone(udp.Zone)
	}
	return parsed
}

func hasIpv4(ips []netip.Addr) bool {
	for _, ip := range ips {
		if ip.Is4() {
			return true
		}
	}
	return false
}

func hasIpv6(ips []netip.Addr) bool {
	for _, ip := range ips {
		if ip.Is6() {
			return true
		}
	}
	return false
}
