package warp

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// HostInSystemTunnel reports whether ordinary sockets route through the installed system VPN.
// It is used to decide whether connection setup can reuse the active tunnel.
func HostInSystemTunnel() bool {
	return hostStackInTun(netip.MustParseAddr(warpTunLocalV4))
}

// egressProbe is the readiness wrapper used by nested tunnel setup.
func egressProbe(ctx context.Context, tn tunnel, timeout time.Duration) (string, bool) {
	_, why, ok := egressProbeReasonStrict(ctx, tn, timeout, false)
	return why, ok
}

func egressProbeReason(ctx context.Context, tn tunnel, timeout time.Duration) (string, string, bool) {
	return egressProbeReasonStrict(ctx, tn, timeout, false)
}

// egressProbeReasonStrict performs core endpoint readiness only: a fresh TCP
// connection through the candidate tunnel must complete. It deliberately does
// not query public-IP, country, ASN, or other exit metadata services.
func egressProbeReasonStrict(ctx context.Context, tn tunnel, timeout time.Duration, _ bool) (string, string, bool) {
	if tn == nil {
		return "", "隧道未建立", false
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if st := tn.stack(); st != nil && st.tnet != nil {
		conn, err = st.tnet.DialContext(probeCtx, "tcp", "1.1.1.1:443")
	} else {
		if !hostStackInTun(netip.MustParseAddr(warpTunLocalV4)) {
			return "", "宿主栈未路由进系统 VPN", false
		}
		conn, err = (&net.Dialer{}).DialContext(probeCtx, "tcp", "1.1.1.1:443")
	}
	if err != nil {
		return "", "隧道内 TCP readiness 失败：" + err.Error(), false
	}
	_ = conn.Close()
	if st := tn.stack(); st != nil {
		st.lastDialed.Store(true)
	}
	return "", "", true
}
