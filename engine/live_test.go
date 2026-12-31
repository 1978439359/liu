package engine

import (
	"context"
	"os"
	"testing"
	"time"
)

// 真实联网冒烟测试：默认跳过，WARP_LIVE=1 才跑。
//
//	$env:WARP_LIVE='1'; go test -run TestLiveDial -v .
//
// 它验证的是「搬进来的引擎能不能真的建隧道、真的出数据」：桌面版这一步由
// mihomo.exe 子进程承担，安卓上没有子进程可用，所以必须由 Go 自己跑通。
// 账号优先取 WARP_ACCOUNT_JSON，其次读桌面版已注册的那份，最后才现注册。
func TestLiveDial(t *testing.T) {
	if os.Getenv("WARP_LIVE") != "1" {
		t.Skip("设置 WARP_LIVE=1 才跑真实连接测试")
	}

	account := os.Getenv("WARP_ACCOUNT_JSON")
	if account == "" {
		for _, p := range []string{
			`d:\xhwarp\warp-client\warpscout-account.json`,
		} {
			if b, err := os.ReadFile(p); err == nil {
				account = string(b)
				t.Logf("使用桌面版账号文件作为输入: %s", p)
				break
			}
		}
	}

	proto := os.Getenv("WARP_LIVE_PROTO")
	if proto == "" {
		proto = "awg"
	}

	b := newWarpBackend(t.TempDir())
	if account != "" {
		b.SetAccountJSON(account)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	start := time.Now()
	res, err := b.Connect(ctx, Request{Proto: proto, MTU: 1280}, func(m string) { t.Logf("  | %s", m) })
	if err != nil {
		t.Fatalf("连接失败: %v", err)
	}
	t.Logf("==> 连接成功 用时=%s endpoint=%s socks=%s",
		time.Since(start).Round(time.Millisecond), res.Endpoint, b.SocksAddr())
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
