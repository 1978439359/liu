package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

type ipStack struct {
	tnet *netstack.Net
}

func newIPStack(local []netip.Addr, mtu int) (tun.Device, *ipStack, error) {
	tunDev, tnet, err := netstack.CreateNetTUN(local, []netip.Addr{netip.MustParseAddr(tunnelDNS)}, mtu)
	if err != nil {
		return nil, nil, err
	}
	return tunDev, &ipStack{tnet: tnet}, nil
}

type tunnel interface {
	handshake(ctx context.Context, endpoint string, timeout time.Duration) bool
	ports() []int
	attempts() int
	stack() *ipStack
	Close()
}

func newTunnel(run protoRun) (tunnel, error) {
	if run.isMASQUE() {
		return newMasqueTunnel(run.isH2())
	}
	return newWGTunnel(run.isAWG())
}

type wgTunnel struct {
	*ipStack
	dev *device.Device
}

func newWGTunnel(awg bool) (*wgTunnel, error) {
	base, err := baseUAPI(awg)
	if err != nil {
		return nil, err
	}

	mtu := tunnelMTU
	if outer != nil {
		mtu = tunnelMTU - nestedOverhead
	}
	// Addresses come from the account. IPv6 is optional: an account registered
	// without one (or a build with no built-in identity at all) simply runs v4
	// instead of borrowing another device's address.
	addrs := make([]netip.Addr, 0, 2)
	if warpAddress != "" {
		if a, aerr := netip.ParseAddr(warpAddress); aerr == nil {
			addrs = append(addrs, a)
		}
	}
	if warpAddressV6 != "" {
		if a, aerr := netip.ParseAddr(warpAddressV6); aerr == nil {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("账号没有可用的隧道地址：请重新注册 WARP 账号")
	}
	tunDev, stack, err := newIPStack(addrs, mtu)
	if err != nil {
		return nil, err
	}
	// Not conn.NewDefaultBind(): its BatchSize is 128 on Linux, so wireguard-go
	// holds a batch of MaxMessageSize buffers per receive routine per tunnel -
	// measured as 96% of the live heap, and the whole reason the memory limit
	// costs CPU. A scan pushes a trickle of packets, so the batch buys nothing.
	bind := conn.Bind(newDeviceBind(scanInterface))
	if outer != nil {
		bind = newTunnelBind(outer)
	}
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	if err := dev.IpcSet(base); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return &wgTunnel{ipStack: stack, dev: dev}, nil
}

func (t *wgTunnel) Close()          { t.dev.Close() }
func (t *wgTunnel) ports() []int    { return warpPorts }
func (t *wgTunnel) attempts() int   { return 1 }
func (t *wgTunnel) stack() *ipStack { return t.ipStack }

func (t *wgTunnel) handshake(ctx context.Context, endpoint string, timeout time.Duration) bool {
	peer, err := peerUAPI(endpoint)
	if err != nil {
		return false
	}
	if err := t.dev.IpcSet(peer); err != nil {
		return false
	}
	return waitHandshake(ctx, t.dev, timeout)
}

type probeTarget struct {
	ip   netip.Addr
	port int // 0 means "try the tunnel's whole port list"
}

func probeTargets(run protoRun, perPort bool, ips []netip.Addr, ports []int) []probeTarget {
	if !run.isMASQUE() && !perPort {
		targets := make([]probeTarget, len(ips))
		for i, ip := range ips {
			targets[i] = probeTarget{ip: ip}
		}
		return targets
	}
	targets := make([]probeTarget, 0, len(ips)*len(ports))
	if run.isMASQUE() {
		// Port-major for MASQUE so standard port 443 across all pool IPs runs
		// before alternate/throttled UDP ports when earlyStop stops the scan.
		for _, port := range ports {
			for _, ip := range ips {
				targets = append(targets, probeTarget{ip: ip, port: port})
			}
		}
		return targets
	}
	for _, ip := range ips {
		for _, port := range ports {
			targets = append(targets, probeTarget{ip: ip, port: port})
		}
	}
	return targets
}

func tunnelProbe(ctx context.Context, t tunnel, target probeTarget, timeout time.Duration, pings int, wantMeta bool) (tr metaResult, endpoint string, ok bool, rtt time.Duration, loss float32, torn bool) {
	ports := t.ports()
	if target.port != 0 {
		ports = []int{target.port}
	}
	for _, port := range ports {
		endpoint = net.JoinHostPort(target.ip.String(), strconv.Itoa(port))
		for attempt := 0; attempt < max(t.attempts(), 1); attempt++ {
			if ctx.Err() != nil {
				return metaResult{}, endpoint, false, 0, 0, false
			}
			if tr, rtt, loss, torn, ok = probeEndpoint(ctx, t, endpoint, timeout, pings, wantMeta); ok {
				return tr, endpoint, true, rtt, loss, torn
			}
		}
	}
	return metaResult{}, endpoint, false, 0, 0, false
}

func tunnelConnect(ctx context.Context, t tunnel, ip netip.Addr, timeout time.Duration) bool {
	for _, port := range t.ports() {
		if t.handshake(ctx, net.JoinHostPort(ip.String(), strconv.Itoa(port)), timeout) {
			return true
		}
	}
	return false
}

func probeEndpoint(ctx context.Context, t tunnel, endpoint string, timeout time.Duration, _ int, _ bool) (tr metaResult, rtt time.Duration, loss float32, torn, ok bool) {
	if !t.handshake(ctx, endpoint, timeout) {
		return metaResult{}, 0, 0, false, false
	}
	return metaResult{}, 0, 0, false, true
}

func mbits(bytes int64, d time.Duration) float64 {
	if d <= 0 || bytes <= 0 {
		return 0
	}
	return float64(bytes) * 8 / 1e6 / d.Seconds()
}

func waitHandshake(ctx context.Context, dev *device.Device, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	wait := handshakePollStart
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		conf, err := dev.IpcGet()
		if err == nil && handshakeDone(conf) {
			return true
		}
		time.Sleep(wait)
		if wait < handshakePollMax {
			wait *= 2
		}
	}
	return false
}

const (
	handshakeKey       = "last_handshake_time_sec="
	handshakePollStart = 2 * time.Millisecond
	handshakePollMax   = 50 * time.Millisecond
)

func handshakeDone(conf string) bool {
	i := strings.Index(conf, handshakeKey)
	if i < 0 {
		return false
	}
	v := i + len(handshakeKey)
	return v < len(conf) && conf[v] != '0'
}

// tunnelDNS is used only by the local userspace IP stack.
const tunnelDNS = "1.1.1.1"

// TUN PING columns are retained for output compatibility but no longer trigger
// independent external probes.
var pingTarget = tunnelDNS

const (
	pingInterval       = 200 * time.Millisecond
	durabilityPings    = 10
	minDurabilityPings = 5
)

func pingTargetLabel() string { return pingTarget }
