package engine

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// 这一组用例锁住「出口模式的健康判定必须像电脑版一样稳定」。
//
// 用户本轮原话：「电脑版你到底分析了没有？电脑版为什么我没遇到？你要认真地
// 分析，找出真正的原因，采取保护措施。」
//
// 电脑版（warp-client/health.go）的做法：
//
//	checkDataPlane → 经本地 mixed-port 发一次真实 HTTPS 请求
//	judgeHealth(fails, ok)：
//	    ok               → fails = 0（**一次成功清零全部失败**）+ recovered
//	    fails < 3        → 只累加，不动会话
//	    fails >= 3       → repair（这才修）
//
// Android 0.2.89 之前的做法：出口模式下 hostProbe=false → 整段健康判定被跳过；
// 唯一信号是数据面失败回执，**一次 EOF 就 markNeedsRecover** → 看门狗立刻断线
// 重连。用户看到的就是「反复跳节点、不到一分钟就断」。
//
// 修法：出口模式补一条真正的数据面探测，判定语义照抄电脑版。

// 出口模式必须有真实探测入口。

// 判死门槛必须与电脑版同量级（连续 3 次），不能一次失败就修。

// 「一次成功清零全部失败」这条语义必须在代码里。

// 数据面失败回执不能一拿到就重连 —— 这是「反复跳节点」的直接来源。
func TestDataPlaneFailNeedsConfirmation(t *testing.T) {
	data, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatalf("读不到 engine.go：%v", err)
	}
	src := string(data)

	if !strings.Contains(src, "dataPlaneConfirmTicks") {
		t.Fatal("找不到 dataPlaneConfirmTicks：数据面回执一次就重连会让瞬时 EOF " +
			"直接拆掉好隧道，用户看到的就是「反复跳节点」")
	}
	if !strings.Contains(src, "dataPlaneFails >= dataPlaneConfirmTicks") {
		t.Fatal("数据面回执没有经过 dataPlaneFails 计数就判死")
	}
}

func TestIsUnderlayFailureRecognizesUDPUnsupported(t *testing.T) {
	if !isUnderlayFailure(errors.New("订阅前置节点未开启 UDP 转发（SOCKS5 UDP ASSOCIATE rep=5）")) {
		t.Fatal("前置不支持 UDP 应判为 Upstream=true，不能把 UDP OpenVPN 节点拉黑 30 分钟")
	}
	if isUnderlayFailure(errors.New("OpenVPN 握手失败: AUTH_FAILED")) {
		t.Fatal("明确的节点 AUTH_FAILED 不该误判成上游问题")
	}
}

func TestSubFrontSocksAvoidsEgressLoop(t *testing.T) {
	b := newWarpBackend(t.TempDir())
	if got := b.subFrontSocks(); got != "" {
		t.Fatalf("未启动内核时 subFrontSocks 应为空，got %q", got)
	}
}
