package warp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	netstack "github.com/xhwarp/android-engine/warp/netstackx"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type ipStack struct {
	tnet   *netstack.Net
	client *http.Client
	// lastDialed 记录最近一次出口验证里「TCP 有没有真的建起来」。
	// 上层（probe.go）拿它判断要不要用并发流量再复判一次，见
	// egressProbeReasonStrict 里 0.2.108 的那段说明。
	lastDialed atomic.Bool
	// lastLiteralErr 记录最近一次 fetchLiteral 里的真实底层错误（超时/TLS/EOF 等），
	// 让上层不再只看到笼统的「HTTPS 没有任何响应」。
	lastLiteralErr atomic.Value // string
}

// 外层 gVisor TCP 的收/发缓冲上限。
//
// 吞吐 ≈ 窗口/RTT。2026-11-09 之前一直是 2 MiB，而 gVisor 的「接收缓冲自适应」
// 默认是**关**的（见 netstackx/tun.go 的说明）：不打开它，Max 设多大都没用，
// 窗口永远停在 Default（1 MiB）。1 MiB / 300~400ms RTT ≈ 20~27 Mbps —— 正好是
// 用户反复反馈的「几兆到十几兆」。
//
// 现在两件事一起改：
//  1. 打开 TCPModerateReceiveBufferOption，让窗口按实测 BDP 往上长到 Max；
//  2. 正式会话给 8 MiB（8MiB / 0.3s ≈ 213 Mbps），测速用的临时栈给 4 MiB。
//
// 那次「开到 8MB 之后数据面不通」的真正原因是出口验证的 DialContext 丢掉了请求
// 地址（见 pitfalls 第 19 节），跟缓冲大小无关。
const (
	// netstackProbeBufferMax 给「测速用的临时 netstack」：一次探测最多 4 个节点
	// × 4 条流在跑，每条都给 8 MiB 会把这台手机的堆打满。
	netstackProbeBufferMax = 4 << 20
	// netstackSessionBufferMax 给正式会话的外层（OpenVPN / Psiphon 的上游）：
	// 整条带宽都压在这**一条**外层连接上，窗口必须按 BDP 给足。
	netstackSessionBufferMax = 8 << 20
)

// netstackTCPBufferMax 保留旧名字（测速路径默认值），避免调用方散落常量。
const netstackTCPBufferMax = netstackProbeBufferMax

func newIPStack(local []netip.Addr, mtu int) (tun.Device, *ipStack, error) {
	return newIPStackBuffered(local, mtu, netstackProbeBufferMax)
}

// newIPStackBuffered 用指定的 TCP 收/发缓冲上限建一个 gVisor netstack。
func newIPStackBuffered(local []netip.Addr, mtu, maxBuffer int) (tun.Device, *ipStack, error) {
	// MTU 为 0 时 gVisor 连一个 IP 包都发不出去，表现正是「隧道握手成功、
	// 数据面全不通」——而调用方完全看不出原因。这里兜底成标准值。
	if mtu < 576 {
		mtu = 1280
	}
	tunDev, tnet, err := netstack.CreateNetTUNBuffered(
		local, []netip.Addr{netip.MustParseAddr(tunnelDNS)}, mtu, maxBuffer)
	if err != nil {
		return nil, nil, err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Use the requested tunnel-side destination unchanged; no metadata host override.
			return tnet.DialContext(ctx, network, addr)
		},
	}
	return tunDev, &ipStack{tnet: tnet, client: &http.Client{Transport: transport}}, nil
}

type tunnel interface {
	handshake(ctx context.Context, endpoint string, timeout time.Duration) bool
	ports() []int
	attempts() int
	// stack is nil when the data plane is the OS tun device (fd mode).
	stack() *ipStack
	// counters reports cumulative tx/rx bytes, or zeros without an OS device.
	counters() (tx, rx uint64)
	Close()
}

// newTunnel 建 WG/AWG（及嵌套模式的 WG/AWG）隧道。MASQUE 不走这里：
// Dial 在更早的一层就把 masque/masque-h2 分派给了 dialMasque → newMasqueTunnel，
// 所以 MASQUE 落到这里只可能是一个没被拦截的 bug —— 明确报错而不是悄悄退化。
// WARP-in-WARP（wwarp）也走这里：内层隧道用同一套 WG/AWG 设备，只是把 bind
// 换成跑在外层隧道 netstack 里的 tunnelBind（见 nest.go）。
func newTunnel(run protoRun) (tunnel, error) {
	if run.isMASQUE() {
		return nil, fmt.Errorf("MASQUE 必须经 newMasqueTunnel 创建，不应进入 newTunnel")
	}
	return newWGTunnel(run.isAWG())
}

type wgTunnel struct { // ipStack is nil in fd mode: there is no userspace netstack because the
	// packets come from the OS tun device instead.
	*ipStack
	dev *device.Device
	// byteCounter is the tun device's byte counter (nil in netstack mode).
	byteCounter tunCounter
}

// tunnelMTUFor 计算一条隧道该用多大 MTU。
//
// **嵌套时必须减掉 nestedOverhead**（0.2.101）：内层的每个 IP 包还要再套一层
// 封装，而外层 netstack 的 MTU 就是 tunMTU —— 内层密文包一旦超过它就被整包丢掉。
//
// 旧写法是 `mtu := tunnelMTU; if outer != nil { mtu -= 60 } else if tunMTU > 0 { mtu = tunMTU }`，
// 嵌套时完全忽略 tunMTU：内层永远是 1280-60，而外层用的是 tunMTU。
// 默认值下两者刚好对得上，用户一改 MTU 就错位。
//
// 真机（xhwarp-log-20261202-172949）：wwarp 外层已上线、内层 13 个端点全部
// 「握手成功、数据面不通」—— 握手包 ~150 字节能过，TLS 证书包是满尺寸，
// 全被外层丢掉。同一条链路在桌面 netstack 模式下是通的。
func tunnelMTUFor(nested bool, tunMTU int) int {
	mtu := tunnelMTU
	if tunMTU > 0 {
		mtu = tunMTU
	}
	if nested {
		mtu -= nestedOverhead
	}
	return mtu
}

// FrontMTUFor 返回「用户选定的前置协议」这条隧道给对方留出的 IP MTU。
//
// 出口（OpenVPN 的 tun-mtu）必须按它算，不能用常量：wwarp 是唯一会吃掉封装
// 开销的前置（内层 1280 → 1200），其余协议本身就是最外层。
//
// 这是引擎里唯一需要导出 MTU 的地方 —— egress_native_openvpn*.go 在渲染出口时
// 要把这个值减掉 OpenVPN 自己的封装预算。
func FrontMTUFor(proto string, tunMTU int) int {
	return tunnelMTUFor(proto == protoWWARP, tunMTU)
}

func newWGTunnel(awg bool) (*wgTunnel, error) {
	base, err := baseUAPI(awg)
	if err != nil {
		return nil, err
	}

	// 内层隧道（WARP-in-WARP）要给外层封装留 MTU；外层本身用满 MTU。
	mtu := tunnelMTUFor(outer != nil, tunMTU)

	// Two data planes, chosen by whether the platform gave us a tun device:
	//
	//   fd >= 1  → the Android system VPN. VpnService built the interface and
	//              handed over its fd, so the OS does routing and TCP/IP and our
	//              job is only to encrypt what appears in the device.
	//   fd == 0  → the gVisor netstack. No interface exists, nothing outside
	//              this process sees the tunnel; used by the desktop live test
	//              and by the "just prove it can connect" path.
	var tunDev tun.Device
	var stack *ipStack
	var counters tunCounter
	if tunFD > 0 {
		tunDev, counters, err = newFdTunDevice(tunFD, mtu)
	} else {
		// 这里是「外层数据面」：OpenVPN 出口与 Psiphon 出口的外层连接都跑在这条
		// netstack 上，整条带宽压在一条 TCP 上，所以用会话级的窗口上限。
		tunDev, stack, err = newIPStackBuffered([]netip.Addr{
			netip.MustParseAddr(warpAddress),
			netip.MustParseAddr(warpAddressV6),
		}, mtu, netstackSessionBufferMax)
	}
	if err != nil {
		return nil, err
	}
	// Not conn.NewDefaultBind(): its BatchSize is 128 on Linux, so each receive
	// routine would pre-allocate 128 MaxMessageSize buffers during multi-tunnel scans.
	// deviceBind uses a balanced BatchSize=16 (recvmmsg/sendmmsg on Android/Linux)
	// plus SO_BINDTODEVICE + VpnService.protect, cutting syscall overhead in bursts
	// without inflating heap memory.
	// 默认直连主机：socket 绑到系统接口（SO_BINDTODEVICE + protect）。内层
	// 隧道（outer != nil）则把 UDP 包送进外层隧道的 netstack，而不是主机栈。
	var bind conn.Bind = conn.Bind(newDeviceBind(scanInterface))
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
	return &wgTunnel{ipStack: stack, dev: dev, byteCounter: counters}, nil
}

func (t *wgTunnel) Close()          { t.dev.Close() }
func (t *wgTunnel) ports() []int    { return warpPorts }
func (t *wgTunnel) attempts() int   { return 1 }
func (t *wgTunnel) stack() *ipStack { return t.ipStack }

func (t *wgTunnel) counters() (uint64, uint64) {
	if t.byteCounter == nil {
		return 0, 0
	}
	return t.byteCounter.Counters()
}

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

// tunnelConnect checks candidate endpoint handshakes for registration-through-tunnel.
func tunnelConnect(ctx context.Context, t tunnel, ip netip.Addr, timeout time.Duration) bool {
	for _, port := range t.ports() {
		if t.handshake(ctx, net.JoinHostPort(ip.String(), strconv.Itoa(port)), timeout) {
			return true
		}
	}
	return false
}

func measureUnderlayBps(ctx context.Context, tn tunnel, streams int, timeout time.Duration) int64 {
	bps, _ := measureUnderlayBpsReason(ctx, tn, streams, timeout)
	return bps
}

func measureUnderlayBpsReason(ctx context.Context, tn tunnel, streams int, timeout time.Duration) (int64, string) {
	if tn == nil {
		return 0, "隧道未建立"
	}
	st := tn.stack()
	if st == nil || st.tnet == nil {
		return 0, "测速网络栈未就绪"
	}
	if streams <= 0 {
		streams = 4
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	ip := resolveProbeSpeedIP(ctx, st)
	open := func(dctx context.Context) (net.Conn, error) {
		addr := net.JoinHostPort(ip, "443")
		return st.tnet.DialContext(dctx, "tcp", addr)
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	bps, why := speedProbeVia(dctx, open, probeSpeedHost, streams,
		500*time.Millisecond, 1200*time.Millisecond)
	return bps, why
}

// preferV4 selects an IPv4 address when available for tunnel-side DNS lookups.
func preferV4(ips []string) string {
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
			return ip
		}
	}
	return ips[0]
}

const tunnelDNS = "1.1.1.1"

// pingTarget is set from -ping-target (flags.go) before any tunnel runs and may be
// a hostname, which pingDst resolves inside the tunnel for the reason
// resolveMetaAddr resolves metaHost: a host resolver can answer with an address
// that only routes outside the tunnel.
var (
	pingTarget = tunnelDNS
	pingAddr   atomic.Pointer[netip.Addr]
)

func pingDst(tnet *netstack.Net, timeout time.Duration) (netip.Addr, bool) {
	if a := pingAddr.Load(); a != nil {
		return *a, true
	}
	if a, err := netip.ParseAddr(pingTarget); err == nil {
		pingAddr.CompareAndSwap(nil, &a)
		return a, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ips, err := tnet.LookupContextHost(ctx, pingTarget)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(preferV4(ips))
	if err != nil {
		return netip.Addr{}, false
	}
	pingAddr.CompareAndSwap(nil, &a)
	return a, true
}

// The name plus what it resolved to: only the address explains the number next to
// it, and an unresolved name explains a whole column of 100% loss.
func pingTargetLabel() string {
	if a := pingAddr.Load(); a != nil && a.String() != pingTarget {
		return fmt.Sprintf("%s (%s)", pingTarget, a)
	}
	if _, err := netip.ParseAddr(pingTarget); err != nil {
		return pingTarget + " (unresolved)"
	}
	return pingTarget
}

const (
	pingInterval    = 200 * time.Millisecond
	durabilityPings = 10
	// torn down = the tunnel passes data and is then cut mid-stream, never recovering,
	// i.e. a trailing run of dropped pings. Sporadic single drops are loss, not a teardown, so we
	// key off a run of consecutive tail failures rather than a loss percentage.
	tornTailFails = 3
	// A burst of tornTailFails echoes technically fits a tail run, but with no
	// margin at all for a single stray drop:
	// measured 13 of 70 dead wg peers reported as working at 3 echoes, none at 10.
	minDurabilityPings = 5
)

// Echoes are spread over time to give DPI traffic to react to, but replies are
// matched by sequence in a shared window: a reply merely delayed by a contended
// netstack (many userspace tunnels at once) still counts instead of scoring as
// a loss.
func (s *ipStack) tunnelPing(count int, timeout time.Duration) (time.Duration, float32, bool) {
	dst, ok := pingDst(s.tnet, timeout)
	if !ok {
		return 0, 1, false
	}
	pc, err := s.tnet.DialPingAddr(netip.Addr{}, dst)
	if err != nil {
		return 0, 1, false
	}
	defer pc.Close()

	sent := make([]time.Time, count)
	got := make([]bool, count)
	buf := make([]byte, 1500)
	n := 0
	var total time.Duration

	drain := func(deadline time.Time) {
		for n < count {
			pc.SetReadDeadline(deadline)
			m, err := pc.Read(buf)
			if err != nil {
				return
			}
			seq, ok := parseEchoSeq(buf[:m])
			if !ok || seq < 0 || seq >= count || got[seq] || sent[seq].IsZero() {
				continue
			}
			got[seq] = true
			total += time.Since(sent[seq])
			n++
		}
	}

	for seq := 0; seq < count; seq++ {
		if s.sendEcho(pc, seq) {
			sent[seq] = time.Now()
		}
		drain(time.Now().Add(pingInterval))
	}
	drain(time.Now().Add(timeout)) // final window for stragglers before scoring loss

	return pingSummary(total, n), lossFraction(n, count), teardown(got)
}

func (s *ipStack) sendEcho(pc *netstack.PingConn, seq int) bool {
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: 0xbeef, Seq: seq, Data: []byte("warpscout")},
	}
	wire, err := msg.Marshal(nil)
	if err != nil {
		return false
	}
	_, err = pc.Write(wire)
	return err == nil
}

func parseEchoSeq(b []byte) (int, bool) {
	m, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), b)
	if err != nil {
		return 0, false
	}
	echo, ok := m.Body.(*icmp.Echo)
	if !ok || m.Type != ipv4.ICMPTypeEchoReply {
		return 0, false
	}
	return echo.Seq, true
}

func pingSummary(total time.Duration, got int) time.Duration {
	if got == 0 {
		return 0
	}
	return total / time.Duration(got)
}

func lossFraction(got, count int) float32 {
	if count == 0 {
		return 0
	}
	return float32(count-got) / float32(count)
}

// A trailing run of at least tornTailFails unanswered echoes means the tunnel
// stopped passing traffic and did not come back.
func teardown(results []bool) bool {
	if len(results) < tornTailFails {
		return false
	}
	for _, ok := range results[len(results)-tornTailFails:] {
		if ok {
			return false
		}
	}
	return true
}

// A live endpoint answers in one RTT, so a flat 50ms poll spent most of its wait
// on an already-finished handshake. The poll starts short and backs off: an
// IpcGet is 2.9us (measured), so the extra early polls cost nothing, while a
// dead endpoint still ends up polling rarely until -timeout.
const (
	handshakePollStart = 2 * time.Millisecond
	handshakePollMax   = 50 * time.Millisecond
)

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

const handshakeKey = "last_handshake_time_sec="

func handshakeDone(conf string) bool {
	i := strings.Index(conf, handshakeKey)
	if i < 0 {
		return false
	}
	v := i + len(handshakeKey)
	return v < len(conf) && conf[v] != '0'
}
