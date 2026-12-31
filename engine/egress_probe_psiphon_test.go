package engine

import "testing"

func TestCountersTrustworthyWithMihomoSubPorts(t *testing.T) {
	e := NewEngine(t.TempDir())
	wb := e.warpBackendOf()
	if wb == nil {
		t.Fatalf("expected warpBackend on NewEngine")
	}
	wb.mu.Lock()
	wb.subPorts = &subPorts{api: 19090, mixed: 17890, group: "订阅出口"}
	wb.subEgressKind = "psiphon"
	wb.mu.Unlock()
	if !wb.CountersTrustworthy() {
		t.Fatalf("订阅模式下 mihomo 接管 tun 时 CountersTrustworthy 必须为 true")
	}
}
