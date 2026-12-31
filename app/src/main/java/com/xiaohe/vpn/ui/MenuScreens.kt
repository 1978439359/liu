package com.xiaohe.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.xiaohe.vpn.AppSettings
import com.xiaohe.vpn.BuildConfig
import com.xiaohe.vpn.EngineBridge
import com.xiaohe.vpn.LocalNetwork
import com.xiaohe.vpn.VpnState
import com.xiaohe.vpn.tr
import kotlinx.coroutines.delay

/** 抽屉 / 菜单里的目的地。 */
enum class Page(val title: String, val titleEn: String, val icon: ImageVector) {
    Mode("模式", "Mode", Icons.Filled.SwapHoriz),
    Settings("设置", "Settings", Icons.Filled.Settings),
    LanShare("局域网共享", "LAN sharing", Icons.Filled.Share),
    About("关于", "About", Icons.Filled.Info),
}

/** 极简抽屉菜单：功能入口与信息入口分组分隔，带选中态平滑配色。 */
@Composable
fun MenuDrawer(
    current: Page?,
    lang: String,
    onSelect: (Page) -> Unit,
) {
    val primaryPages = listOf(Page.Mode, Page.Settings)
    val secondaryPages = listOf(Page.About)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(horizontal = 14.dp, vertical = 14.dp)
            .verticalScroll(rememberScrollState()),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                "Xehn",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.width(8.dp))
            StatusPill(
                text = "v${BuildConfig.VERSION_NAME}",
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(10.dp))

        primaryPages.forEach { page ->
            DrawerItem(page = page, active = page == current, lang = lang) { onSelect(page) }
        }

        RowDivider(indent = 8.dp)
        Spacer(Modifier.height(8.dp))

        secondaryPages.forEach { page ->
            DrawerItem(page = page, active = page == current, lang = lang) { onSelect(page) }
        }
    }
}

@Composable
private fun DrawerItem(
    page: Page,
    active: Boolean,
    lang: String,
    onClick: () -> Unit,
) {
    val bg by animateColorAsState(
        targetValue = if (active) MaterialTheme.colorScheme.primaryContainer
        else MaterialTheme.colorScheme.surface,
        animationSpec = tween(180),
        label = "drawerItemBg",
    )
    val contentColor by animateColorAsState(
        targetValue = if (active) MaterialTheme.colorScheme.onPrimaryContainer
        else MaterialTheme.colorScheme.onSurface,
        animationSpec = tween(180),
        label = "drawerItemFg",
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp)
            .clip(RoundedCornerShape(AppRadius.Control))
            .background(bg)
            .bouncyClickable(pressedScale = 0.98f, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            page.icon,
            contentDescription = null,
            tint = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp),
        )
        Spacer(Modifier.width(14.dp))
        Text(
            tr(lang, page.title, page.titleEn),
            style = MaterialTheme.typography.bodyLarge,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
            color = contentColor,
        )
    }
}

/** 统一子页面骨架：顶栏 + 可滚动内容区。 */
@Composable
fun PageScaffold(
    title: String,
    onBack: () -> Unit,
    backLabel: String = "返回",
    actions: @Composable androidx.compose.foundation.layout.RowScope.() -> Unit = {},
    content: @Composable () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding()
            .navigationBarsPadding(),
    ) {
        MinimalTopBar(
            title = title,
            backLabel = backLabel,
            onBack = onBack,
            actions = actions,
        )
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        ) {
            content()
            Spacer(Modifier.height(28.dp))
        }
    }
}

@Composable
fun AboutScreen(state: VpnState, lang: String = "zh", onBack: () -> Unit) {
    val ctx = LocalContext.current
    var diagExpanded by remember { mutableStateOf(false) }

    PageScaffold(
        title = tr(lang, "关于", "About"),
        backLabel = tr(lang, "返回", "Back"),
        onBack = onBack,
    ) {
        GroupHeader(tr(lang, "版本", "Version"))
        GroupedCard {
            ValueSettingRow(tr(lang, "应用版本", "App"), "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
            RowDivider()
            ValueSettingRow(tr(lang, "内核版本", "Engine"), state.version.ifBlank { "—" })
            RowDivider()
            ValueSettingRow(tr(lang, "包名", "Package"), BuildConfig.APPLICATION_ID)
        }

        Spacer(Modifier.height(12.dp))
        AccordionCard(
            title = tr(lang, "运行环境与路径", "Runtime & paths"),
            summary = if (state.vpnUp) tr(lang, "VPN 运行中", "VPN active") else tr(lang, "空闲", "Idle"),
            expanded = diagExpanded,
            onToggle = { diagExpanded = !diagExpanded },
        ) {
            ValueSettingRow(
                tr(lang, "系统 VPN", "System VPN"),
                if (state.vpnUp) tr(lang, "已启用", "Active") else tr(lang, "未启用", "Inactive"),
            )
            RowDivider()
            ValueSettingRow(
                tr(lang, "WARP 账号", "WARP account"),
                tr(lang, "本机自动注册", "Auto-registered"),
            )
            RowDivider()
            PathRow(tr(lang, "数据目录", "Data dir"), ctx.filesDir.absolutePath + "/engine")
            RowDivider()
            PathRow(tr(lang, "日志文件", "Log file"), EngineBridge.logPath(ctx))
        }

    }
}

@Composable
private fun PathRow(label: String, path: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 11.dp),
    ) {
        Text(
            label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(3.dp))
        Text(
            path,
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

/**
 * 局域网共享：精简卡片 + 一键复制地址 + 按需帮助提示。
 */
@Composable
fun LanShareScreen(
    settings: AppSettings,
    state: VpnState,
    onChange: (AppSettings) -> Unit,
    onBack: () -> Unit,
) {
    val ctx = LocalContext.current
    val lang = settings.lang
    val lanIp = LocalNetwork.ipv4(ctx)
    val port = if (settings.proxyPort in 1..65535) settings.proxyPort else 1080
    val host = if (settings.proxyLan) lanIp.ifBlank { "0.0.0.0" } else "127.0.0.1"
    val addr = "$host:$port"
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1800)
            copied = false
        }
    }

    PageScaffold(
        title = tr(lang, "局域网共享", "LAN sharing"),
        backLabel = tr(lang, "返回", "Back"),
        onBack = onBack,
        actions = {
            HelpTipButton(
                title = tr(lang, "局域网共享说明", "LAN sharing tips"),
                message = tr(
                    lang,
                    "同一 Wi-Fi 下的设备填写下方 SOCKS5 地址即可共享网络。SOCKS5 无认证，请勿在公共 Wi-Fi 开启局域网访问。",
                    "Devices on the same Wi-Fi can use the SOCKS5 address below. SOCKS5 has no auth; avoid enabling LAN access on public Wi-Fi.",
                ),
                closeLabel = tr(lang, "知道了", "Got it"),
            )
        },
    ) {
        Spacer(Modifier.height(8.dp))
        GroupedCard {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("socks5", addr))
                        copied = true
                    }
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        tr(lang, "共享地址 (SOCKS5)", "SOCKS5 address"),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        addr,
                        style = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                IconButton(
                    onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("socks5", addr))
                        copied = true
                    },
                    modifier = Modifier.size(36.dp),
                ) {
                    Icon(
                        if (copied) Icons.Filled.Check else Icons.Filled.ContentCopy,
                        contentDescription = tr(lang, "复制", "Copy"),
                        tint = if (copied) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            RowDivider()
            ValueSettingRow(
                tr(lang, "实际监听", "Listening"),
                state.socks.ifBlank { tr(lang, "未开启", "Off") },
            )
            RowDivider()
            ValueSettingRow(
                tr(lang, "本机局域网 IP", "Phone LAN IP"),
                lanIp.ifBlank { "—" },
            )
        }

        GroupHeader(tr(lang, "配置", "Configuration"))
        GroupedCard {
            SwitchSettingRow(
                title = tr(lang, "本地代理", "Local proxy"),
                subtitle = tr(lang, "开启本地 SOCKS5 端口", "Enable local SOCKS5 listener"),
                checked = settings.mode == "proxy" || settings.localProxy || settings.proxyLan,
                enabled = settings.mode != "proxy",
                onChange = { on -> onChange(settings.copy(localProxy = on)) },
            )
            RowDivider()
            SwitchSettingRow(
                title = tr(lang, "允许局域网访问", "Allow LAN access"),
                subtitle = tr(lang, "监听 0.0.0.0（无认证）", "Listen on 0.0.0.0 (no auth)"),
                checked = settings.proxyLan,
                onChange = { on ->
                    onChange(settings.copy(proxyLan = on, localProxy = settings.localProxy || on))
                },
            )
            RowDivider()
            InputSettingRow(
                title = tr(lang, "代理端口", "Proxy port"),
                subtitle = tr(lang, "修改后需重连生效", "Reconnect to apply"),
                value = settings.proxyPort.toString(),
                onChange = { v ->
                    val n = v.filter { it.isDigit() }.take(5).toIntOrNull() ?: 0
                    onChange(settings.copy(proxyPort = n.coerceIn(0, 65535)))
                },
            )
        }
    }
}
