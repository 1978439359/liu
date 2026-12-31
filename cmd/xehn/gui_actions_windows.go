//go:build windows

package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/xhwarp/warp-client/internal/core"
)

// actionPages routes every id that is not part of the connect pipeline (which
// action() handles). The prefixes are the contract between a paint function and
// this file: nav:, theme:, lang:, ruletab:, settab:, logtab:, mode:, node
// filter/sort, star:, set:, about:, go:.
func (u *natUI) actionPages(id string) {
	m := u.m
	switch {
	case strings.HasPrefix(id, "nav:"):
		u.gotoPage(strings.TrimPrefix(id, "nav:"))

	case strings.HasPrefix(id, "go:"):
		u.gotoPage(strings.TrimPrefix(id, "go:"))

	case id == "theme:cycle":
		u.cycleTheme()
	case strings.HasPrefix(id, "theme:"):
		v := strings.TrimPrefix(id, "theme:")
		u.mutateSettings(func(s *clientSettings) { s.Theme = v })
		u.applyTheme()

	case id == "lang:cycle":
		next := langEN
		if m.set.Lang == langEN {
			next = langZH
		}
		u.mutateSettings(func(s *clientSettings) { s.Lang = next })
		u.applyLang()

	case strings.HasPrefix(id, "lang:"):
		v := strings.TrimPrefix(id, "lang:")
		u.mutateSettings(func(s *clientSettings) { s.Lang = v })
		u.applyLang()

	case strings.HasPrefix(id, "fontscale:"):
		// The 界面字号 rung. Rebuild the ramp in place: every painter reads its
		// face through u.f, so one rebuild resizes the whole UI on this frame.
		v := strings.TrimPrefix(id, "fontscale:")
		m.dropOpen = ""
		switch v {
		case fontSmall, fontMedium, fontLarge:
		default:
			return
		}
		if v == m.set.FontScale {
			u.invalidate()
			return
		}
		u.mutateSettings(func(s *clientSettings) { s.FontScale = v })
		u.fontK = 0
		u.scaleFonts(1)
		u.invalidate()

	case strings.HasPrefix(id, "pickpreset:"):
		v := strings.TrimPrefix(id, "pickpreset:")
		m.dropOpen = ""
		switch v {
		case modeBypass, modeBlacklist, modeGlobal, modeDirect, modeCustom:
		default:
			u.invalidate()
			return
		}
		u.mutateSettings(func(s *clientSettings) { s.ProxyMode = v })
		u.addLog(trf("规则预设已切换为「%s」", presetLabel(v)), false)
		// A preset only reaches the core when the config is rendered, which
		// happens on connect. Offer the reconnect here instead of leaving the
		// user with a saved setting that the running session never uses.
		if u.m.connected && !u.m.working && !u.m.connecting {
			if u.confirm(tr("分流预设已更改"), tr("需要重新连接才能生效。现在重连？")) {
				u.reconnectForPreset()
			}
		}

	case strings.HasPrefix(id, "logtab:"):
		m.logTab = strings.TrimPrefix(id, "logtab:")
		u.invalidate()

	case id == "map:view:map", id == "map:view:list":
		// Each half names the view it selects, so clicking the half already
		// showing is a no-op rather than a flip.
		m.mapList = id == "map:view:list"
		u.invalidate()
	case id == "map:zoomin":
		if m.mapZoom < 2 {
			m.mapZoom++
		}
		u.invalidate()
	case id == "map:zoomout":
		if m.mapZoom > 0 {
			m.mapZoom--
		}
		u.invalidate()
	case id == "map:locate":
		// 定位 = "show me where I am". The map already follows the exit, so this
		// is the toggle between the framed view and the whole world.
		m.mapWorld = !m.mapWorld
		m.mapList = false
		u.invalidate()

	case strings.HasPrefix(id, "nodefilter:"):
		v := strings.TrimPrefix(id, "nodefilter:")
		// The two quick toggles are independent of the region chip, so they flip
		// instead of replacing the filter: "亚洲 + 只看可用" is a real question.
		switch v {
		case "working":
			m.nodeOnlyUp = !m.nodeOnlyUp
		case "starred":
			m.nodeOnlyStar = !m.nodeOnlyStar
		default:
			m.nodeFilter = v
		}
		m.scroll = 0
		u.invalidate()
	case strings.HasPrefix(id, "nodesort:"):
		if v := strings.TrimPrefix(id, "nodesort:"); v == "toggle" {
			// One chip, two keys: the mock's "按延迟排序 ⌄" without a second
			// popup for a two-item choice.
			if m.nodeSort == "name" {
				m.nodeSort = "latency"
			} else {
				m.nodeSort = "name"
			}
		} else {
			m.nodeSort = v
		}
		m.scroll = 0
		u.invalidate()
	case id == "nodesearch":
		if v, ok := u.promptText(tr("搜索节点"), tr("名称、国家、城市或 IP"), m.nodeSearch); ok {
			m.nodeSearch = strings.TrimSpace(v)
			m.scroll = 0
			u.invalidate()
		}
	case id == "nodesearch:clear":
		m.nodeSearch = ""
		m.scroll = 0
		u.invalidate()

	case strings.HasPrefix(id, "star:"):
		ep := strings.TrimPrefix(id, "star:")
		u.mutateSettings(func(s *clientSettings) { s.Starred = toggleStar(s.Starred, ep) })

	case strings.HasPrefix(id, "set:"), strings.HasPrefix(id, "pickcapture:"):
		u.actionSetting(id)
	case strings.HasPrefix(id, "about:"):
		u.actionAbout(id)
	}
}

// gotoPage switches pages. The start page is always Home, so nothing about the
// current page is persisted.
func (u *natUI) gotoPage(page string) {
	switch page {
	case pageHome, pageNodes, pageRules, pageSettings, pageAbout, pageLogs:
	default:
		return
	}
	// Stamp a real page change so the shell slides the new page in; re-selecting
	// the current page is a no-op and must not replay the transition.
	if page != u.m.page {
		u.pageAnimAt = time.Now()
	}
	u.m.page = page
	u.m.scroll = 0
	u.m.dropOpen = ""
	if page != pageSettings {
		u.m.setScroll = 0
	}
	u.invalidate()
}

func (u *natUI) cycleTheme() {
	next := themeDark
	switch u.m.set.Theme {
	case themeLight:
		next = themeDark
	case themeDark:
		next = themeAuto
	default:
		next = themeLight
	}
	u.mutateSettings(func(s *clientSettings) { s.Theme = next })
	u.applyTheme()
}

// ---------------------------------------------------------------------------
// Preferences
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TUN elevation
// ---------------------------------------------------------------------------

// offerTunElevation is the one path to "this process needs admin". Both the
// settings picker and the connect button reach it: choosing TUN in settings
// used to be the only place that offered a relaunch, so a user who had TUN
// stored in settings but launched without admin got nothing but a red
// "TUN 模式需要管理员权限" line on every connect, with no way to act on it.
//
// Returns true when the relaunch was actually started — the caller must then
// stop touching the session, because this process is about to exit. False
// means "stay alive and keep the current mode", which is the only safe answer
// when UAC was declined or the successor died on startup.
func (u *natUI) offerTunElevation() bool {
	if u.confirm(tr("TUN 模式需要管理员权限"),
		tr("现在以管理员身份重启程序？重启后 TUN 模式即可生效。")) {
		if err := relaunchElevated(); err != nil {
			// The successor never started: quitting here would leave the user
			// with no window, so the failure is reported and this process
			// carries on in system-proxy mode.
			u.addLog(tr("以管理员身份重启失败: ")+err.Error(), true)
			u.addLog(tr("请手动关闭程序，右键 xehn.exe 选择「以管理员身份运行」"), true)
			return false
		}
		u.quitNow()
		return true
	}
	u.addLog(tr("TUN 模式需要管理员权限：设置已保存，以管理员身份重新运行后生效"), true)
	return false
}

func (u *natUI) actionSetting(id string) {
	// Toggles first: one line each, and they all behave the same way.
	toggle := func(fn func(*clientSettings)) {
		u.mutateSettings(fn)
	}
	switch id {
	case "set:allowlan":
		toggle(func(s *clientSettings) { s.AllowLan = !s.AllowLan })
		// Widen the firewall the moment sharing is switched on, not at connect
		// time: Windows prompts for any non-loopback listener, and that prompt
		// arriving mid-connect is what made the core look like it was asking for
		// network permission out of nowhere. Doing it here also means the user
		// sees the one UAC consent while they are already in a settings dialog.
		if u.m.set.AllowLan {
			port := u.m.set.MixedPort
			coreBin := coreBinaryPath(options{})
			go func() {
				err := core.EnsureLanFirewall(port, coreBin)
				u.sync(func() {
					if err != nil {
						u.addLog(trf("局域网共享：未能自动放行端口 %d（%v）。若其它设备连不上，请在 Windows 防火墙里允许 mihomo.exe", port, err), true)
					} else {
						u.addLog(trf("局域网共享已开启：端口 %d 与内核已放行，其它设备填 %s:%d", port, u.m.localLan, port), false)
					}
					u.invalidate()
				})
			}()
		} else {
			u.addLog(tr("局域网共享已关闭：监听回到 127.0.0.1"), false)
		}
		return
	case "set:autostart":
		next := !u.m.set.AutoStart
		if err := setAutoStart(next); err != nil {
			u.addLog(tr("写入启动项失败")+": "+err.Error(), true)
			return
		}
		u.mutateSettings(func(s *clientSettings) { s.AutoStart = next })
		return
	case "set:autoconnect":
		toggle(func(s *clientSettings) { s.AutoConnect = !s.AutoConnect })
		return
	case "set:closetotray":
		next := !u.m.set.CloseToTray
		toggle(func(s *clientSettings) { s.CloseToTray = next })
		if next {
			u.addLog(tr("关闭窗口将最小化到托盘，连接保持"), false)
		} else {
			u.addLog(tr("关闭窗口将直接退出程序"), false)
		}
		return
	case "set:capturetun":
		// One switch for the capture mode, which the old page expressed as a
		// two-item dropdown. TUN needs elevation; without it the request is
		// refused with the reason rather than saved into a mode that cannot run.
		next := captureTun
		if u.m.set.CaptureMode == captureTun {
			next = captureProxy
		}
		if next == captureTun && !core.IsElevated() {
			u.addLog(tr("TUN 模式需要管理员权限：请以管理员身份重新运行"), true)
			u.confirm(tr("TUN 模式需要管理员权限"),
				tr("TUN 会创建虚拟网卡接管全机流量，Windows 要求管理员权限。请关闭程序后以管理员身份重新运行。"))
			return
		}
		toggle(func(s *clientSettings) {
			s.CaptureMode = next
		})
		if next == captureTun {
			u.addLog(tr("连接方式已切换为 TUN 虚拟网卡（全机接管）"), false)
		} else {
			u.addLog(tr("连接方式已切换为系统代理"), false)
		}
		if u.m.connected && !u.m.working && !u.m.connecting {
			if u.confirm(tr("连接方式已更改"), tr("需要重新连接才能生效。现在重连？")) {
				u.reconnectForPreset()
			}
		}
		return
	case "set:rank":
		next := rankSpeed
		if u.m.set.EndpointRank == rankSpeed {
			next = rankPing
		}
		toggle(func(s *clientSettings) { s.EndpointRank = next })
		label := tr("延迟优先")
		if next == rankSpeed {
			label = tr("速度优先")
		}
		u.addLog(trf("节点排序已切换为「%s」", label), false)
		if u.m.connected && !u.m.working && !u.m.connecting {
			if u.confirm(tr("节点排序已更改"), tr("需要重新连接才能生效。现在重连？")) {
				u.reconnectForPreset()
			}
		}
		return
	}
	if v, ok := strings.CutPrefix(id, "pickrank:"); ok {
		// 设置页的「端点选择模式」直接指定模式，不再靠一枚语义含糊的开关来
		// 猜当前是哪一档。写入仍是同一个 EndpointRank 字段，连接逻辑一字未改。
		u.m.dropOpen = ""
		next := normalizeRank(v)
		if next == u.m.set.EndpointRank {
			u.invalidate()
			return
		}
		toggle(func(s *clientSettings) { s.EndpointRank = next })
		label := tr("延迟优先")
		if next == rankSpeed {
			label = tr("速度优先")
		}
		u.addLog(trf("端点选择模式已切换为「%s」", label), false)
		if next == rankSpeed {
			u.addLog(tr("速度优先会在扫描端点后额外测速，首次连接约多花几秒"), false)
		}
		if u.m.connected && !u.m.working && !u.m.connecting {
			if u.confirm(tr("端点选择模式已更改"), tr("需要重新连接才能生效。现在重连？")) {
				u.reconnectForPreset()
			}
		}
		return
	}

	if v, ok := strings.CutPrefix(id, "pickcapture:"); ok {
		u.m.dropOpen = ""
		if v != captureProxy && v != captureTun {
			return
		}
		if v == captureTun && !core.IsElevated() {
			// Stored first: the choice survives either answer, so a user who
			// relaunches later gets the mode they picked.
			toggle(func(s *clientSettings) { s.CaptureMode = v })
			u.offerTunElevation()
			return
		}
		toggle(func(s *clientSettings) { s.CaptureMode = v })
		return
	}

	// Text fields: the canvas has no edit control, so every one of them opens
	// the same modal input box. Each setter validates its own input and returns
	// an error instead of silently keeping the old value.
	type field struct {
		hint  string
		value string
		set   func(*clientSettings, string) error
	}
	port := func(n int, other int, label string) error {
		if n < 1 || n > 65535 {
			return fmt.Errorf("%s", trf("%s 必须在 1-65535 之间", label))
		}
		if n == other {
			return fmt.Errorf("%s", trf("%s 不能与另一个端口相同", label))
		}
		return nil
	}
	fields := map[string]field{
		"set:lanuser": {tr("局域网共享的登录用户名；与密码同时填写才生效，留空表示不验证"),
			u.m.set.LanUser, func(s *clientSettings, v string) error {
				s.LanUser = strings.TrimSpace(v)
				return nil
			}},
		"set:lanpass": {tr("局域网共享的登录密码；与用户名同时填写才生效，留空表示不验证"),
			u.m.set.LanPass, func(s *clientSettings, v string) error {
				s.LanPass = strings.TrimSpace(v)
				return nil
			}},
		"set:mixedport": {tr("请输入 1-65535 之间的端口号"), itoa(int64(u.m.set.MixedPort)), func(s *clientSettings, v string) error {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("%s", tr("端口必须是数字"))
			}
			if err := port(n, s.APIPort, tr("本地代理端口")); err != nil {
				return err
			}
			s.MixedPort = n
			return nil
		}},
		"set:domdirect": {tr("逗号分隔的域名后缀，如 example.com；留空不启用"), u.m.set.DomainDirect, func(s *clientSettings, v string) error {
			s.DomainDirect = strings.TrimSpace(v)
			return nil
		}},
		"set:domproxy": {tr("逗号分隔的域名后缀，如 example.com；留空不启用"), u.m.set.DomainProxy, func(s *clientSettings, v string) error {
			s.DomainProxy = strings.TrimSpace(v)
			return nil
		}},
		"set:picknode": {tr("端点，如 188.114.97.198:4500（留空 = 自动）"), u.m.pin, func(s *clientSettings, v string) error {
			v = strings.TrimSpace(v)
			if v != "" && !validPinEndpoint(v) {
				return fmt.Errorf("%s", tr("节点格式应为 IP 或 IP:端口"))
			}
			s.Pin = v
			return nil
		}},
	}
	f, ok := fields[id]
	if !ok {
		return
	}
	v, ok := u.promptTextCheck(tr(fieldTitle(id)), f.hint, f.value, func(raw string) error {
		// Validate against a copy: a rejected value must leave the live
		// settings untouched while the dialog stays open.
		tmp := u.m.set
		return f.set(&tmp, strings.TrimSpace(raw))
	})
	if !ok {
		return
	}
	label, val := fieldTitle(id), strings.TrimSpace(v)
	if err := f.set(&u.m.set, val); err != nil {
		u.addLog(err.Error(), true)
		return
	}
	if err := saveSettings(u.m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
		return
	}
	if u.m.connected {
		u.m.setDirty = true
	}
	u.addLog(tr("已保存：")+label+" = "+val, false)
	u.invalidate()
	if id == "set:picknode" {
		// normalize may have cleared a pin that does not match the family.
		if trimmed := strings.TrimSpace(v); trimmed != "" && u.m.set.Pin == "" {
			u.addLog(tr("该节点与当前地址族不匹配，已清除"), true)
		}
		u.m.pin = u.m.set.Pin
	}
	u.invalidate()
}

// validPinEndpoint accepts a bare IP or an IP:port endpoint.
func validPinEndpoint(v string) bool {
	if _, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
		return true
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func fieldTitle(id string) string {
	switch id {
	case "set:mixedport":
		return "本地代理端口"
	case "set:domdirect":
		return "直连域名"
	case "set:domproxy":
		return "代理域名"
	case "set:lanuser":
		return "共享认证用户名"
	case "set:lanpass":
		return "共享认证密码"
	default:
		return "默认节点"
	}
}

// syncSessionFromSettings pulls the session-shaped fields back out of the
// preference file (after a reset, or after loading a different language).
func (u *natUI) syncSessionFromSettings() {
	s := u.m.set
	u.m.proto = s.Proto
	u.m.pin = s.Pin
	u.m.psiphon = s.Psiphon
	u.m.openvpn = s.OpenVPN
	u.m.outerProto = s.OuterProto
	u.m.innerProto = s.InnerProto
	u.invalidate()
}

// ---------------------------------------------------------------------------
// About / update
// ---------------------------------------------------------------------------

func (u *natUI) actionAbout(id string) {
	switch id {
	case "about:copydiag":
		if err := setClipboardText(u.diagText()); err != nil {
			u.addLog(tr("复制失败")+": "+err.Error(), true)
		} else {
			u.addLog(tr("诊断信息已复制到剪贴板"), false)
		}
	case "about:opendata":
		u.openDataDir()
	}
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
