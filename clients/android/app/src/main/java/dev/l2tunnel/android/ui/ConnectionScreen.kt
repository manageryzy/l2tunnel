package dev.l2tunnel.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import dev.l2tunnel.android.AndroidVpnProfile
import dev.l2tunnel.android.LIVE_RATE_RANGE
import dev.l2tunnel.android.TuningSettingSnapshot
import dev.l2tunnel.android.VpnUiState

@Composable
fun ConnectionScreen(
    state: VpnUiState,
    isWideLayout: Boolean,
    onSwitchCover: (String) -> Unit,
    onTuningSwitch: (TuningSettingSnapshot) -> Unit,
    onRateBudgetSet: (Long, Long) -> Unit,
    onTestPing: (Int) -> Unit,
    onTestSpeed: (String, Int, Int) -> Unit,
    onTestCancel: (Long) -> Unit,
) {
    val scroll = rememberScrollState()
    val connected = state.running && state.phase == "connected"
    val protocol: @Composable () -> Unit = {
        UdpCoverSwitchCard(state, connected, onSwitchCover)
        LiveTuningCard(state, connected, onTuningSwitch)
    }
    val speed: @Composable () -> Unit = {
        SpeedBudgetCard(state, connected, onRateBudgetSet)
        TunnelTestCard(state, connected, onTestPing, onTestSpeed, onTestCancel)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!connected) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Connect the tunnel in Overview to check available cover changes, FEC/MTU tuning, speed budgets, and in-process tunnel tests.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp),
                )
            }
        }

        if (isWideLayout) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.Top,
            ) {
                val spacing = Arrangement.spacedBy(12.dp)
                Column(Modifier.weight(1f), verticalArrangement = spacing) { protocol() }
                Column(Modifier.weight(1f), verticalArrangement = spacing) { speed() }
            }
        } else {
            protocol()
            speed()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun UdpCoverSwitchCard(
    state: VpnUiState,
    connected: Boolean,
    onSwitchCover: (String) -> Unit,
) {
    val covers = AndroidVpnProfile.SUPPORTED_COVERS
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Live UDP cover",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = when {
                    !connected -> "Connect to see available covers."
                    state.availableCovers.isEmpty() -> state.coverRefusal ?: "No live UDP cover change is available."
                    state.hubSession -> "Changes the cover on the primary Hub lane."
                    else -> "Probes a standby UDP socket before switching the Common session."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                covers.forEachIndexed { idx, id ->
                    val active = state.cover == id
                    val enabled = connected && !active && id in state.availableCovers
                    val label = id.removeSuffix("-like").uppercase()
                    SegmentedButton(
                        modifier = Modifier.testTag(UiTestTags.coverButton(id)),
                        selected = active,
                        onClick = { if (enabled) onSwitchCover(id) },
                        enabled = enabled,
                        shape = SegmentedButtonDefaults.itemShape(index = idx, count = covers.size),
                        label = { Text(label) },
                    )
                }
            }
            Text(
                text = "Active ${state.cover ?: state.effectiveCarrier ?: "—"} · Peer ${state.peer ?: "—"} · Switches ${state.carrierSwitches}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun LiveTuningCard(
    state: VpnUiState,
    connected: Boolean,
    onTuningSwitch: (TuningSettingSnapshot) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Live FEC Repair & MTU Tuning",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            val tuning = state.tuning
            val current = tuning?.current
            if (!connected || current == null || tuning.entries.none { it != current }) {
                Text(if (connected) "No live tuning changes available." else "Connect to see tuning choices.")
                return@Column
            }
            var pending by remember(tuning) { mutableStateOf<TuningSettingSnapshot>(current) }
            Text(
                "Active repair ${current.repair} · Internal MTU ${current.deviceMtu} B · Path MTU ${current.pathMtu} B",
                style = MaterialTheme.typography.bodySmall,
            )
            if (current.deviceMtu > current.pathMtu) {
                Text("Segmented · Internal MTU exceeds path MTU", style = MaterialTheme.typography.bodySmall)
            }
            val choices = tuning.entries + current
            ChoiceChips("FEC repair ratio", choices.map { it.repair }, pending.repair, UiTestTags::repairChip) {
                pending = pending.copy(repair = it)
            }
            ChoiceChips("Internal MTU (bytes)", choices.map { it.deviceMtu }.sorted(), pending.deviceMtu, UiTestTags::deviceMtuChip) {
                pending = pending.copy(deviceMtu = it)
            }
            ChoiceChips("Capsule / path MTU (bytes)", choices.map { it.pathMtu }.sorted(), pending.pathMtu, UiTestTags::pathMtuChip) {
                pending = pending.copy(pathMtu = it)
            }
            val valid = pending in tuning.entries
            if (pending != current && !valid) {
                Text("This combination is unavailable. Choose another setting or reset.")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    modifier = Modifier.testTag(UiTestTags.TUNING_APPLY),
                    enabled = pending != current && valid,
                    onClick = { onTuningSwitch(pending) },
                ) { Text("Apply tuning") }
                OutlinedButton(enabled = pending != current, onClick = { pending = current }) { Text("Reset") }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun <T> ChoiceChips(
    heading: String,
    choices: List<T>,
    selected: T?,
    tag: (T) -> String,
    onSelect: (T) -> Unit,
) {
    val unique = choices.distinct()
    if (unique.size < 2) return
    Text(heading, style = MaterialTheme.typography.labelMedium)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        unique.forEach { value ->
            FilterChip(
                modifier = Modifier.testTag(tag(value)),
                selected = selected == value,
                onClick = { onSelect(value) },
                label = { Text(value.toString()) },
            )
        }
    }
}

@Composable
private fun SpeedBudgetCard(
    state: VpnUiState,
    connected: Boolean,
    onRateBudgetSet: (Long, Long) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("Live Wire Speed Budget", style = MaterialTheme.typography.titleMedium)
            if (!connected) {
                Text("Connect to adjust speed budgets.")
                return@Column
            }
            val send = state.sendRateBytesPerSec
            val receive = state.receiveRateBytesPerSec
            var up by remember(send, receive) { mutableStateOf(send) }
            var down by remember(send, receive) { mutableStateOf(receive) }
            fun rate(bytes: Long?) = bytes?.let { Formatters.rateBits(it * 8.0) } ?: "—"
            Text("Effective TX / RX budget ${rate(send)} / ${rate(receive)}", style = MaterialTheme.typography.bodySmall)
            val presets = listOf(10L, 50L, 100L, 200L, 500L, 1000L)
            fun preset(bytes: Long?) = presets.firstOrNull { it * 125_000L == bytes }
            ChoiceChips("Upload (Mbit/s)", presets, preset(up), UiTestTags::uploadChip) { up = it * 125_000L }
            ChoiceChips("Download (Mbit/s)", presets, preset(down), UiTestTags::downloadChip) { down = it * 125_000L }
            val changed = up != send || down != receive
            val tx = up
            val rx = down
            val valid = tx != null && rx != null && tx in LIVE_RATE_RANGE && rx in LIVE_RATE_RANGE
            if (!valid) Text("Select a budget for each direction without a usable rate.")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    modifier = Modifier.testTag(UiTestTags.BUDGET_APPLY),
                    enabled = changed && valid,
                    onClick = { if (tx != null && rx != null) onRateBudgetSet(tx, rx) },
                ) { Text("Apply budget") }
                OutlinedButton(
                    enabled = changed,
                    onClick = {
                        up = send
                        down = receive
                    },
                ) { Text("Reset") }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TunnelTestCard(
    state: VpnUiState,
    connected: Boolean,
    onTestPing: (Int) -> Unit,
    onTestSpeed: (String, Int, Int) -> Unit,
    onTestCancel: (Long) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "In-Process Tunnel Test",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            val streams = if (state.hubSession) 1 else 4
            Text(
                text = if (state.hubSession) {
                    "Measures Hub echo round trips and single-flow throughput on the control lane."
                } else {
                    "Runs ICMP ping and four-stream TCP tests inside the tunnel without changing host routes."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val test = state.tunnelTest
            val testRunning = test?.state == "running"
            // Let whole actions wrap in a narrow pane or with a larger system font.
            val buttonPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilledTonalButton(
                    onClick = { onTestPing(5) },
                    enabled = connected && !testRunning,
                    contentPadding = buttonPadding,
                    modifier = Modifier.testTag(UiTestTags.TEST_PING_BTN),
                ) {
                    Text("Ping (5)")
                }
                Button(
                    onClick = { onTestSpeed("download", streams, 4000) },
                    enabled = connected && !testRunning,
                    contentPadding = buttonPadding,
                    modifier = Modifier.testTag(UiTestTags.TEST_DOWNLOAD_BTN),
                ) {
                    Text("Download")
                }
                FilledTonalButton(
                    onClick = { onTestSpeed("upload", streams, 4000) },
                    enabled = connected && !testRunning,
                    contentPadding = buttonPadding,
                    modifier = Modifier.testTag(UiTestTags.TEST_UPLOAD_BTN),
                ) {
                    Text("Upload")
                }
            }
            if (test != null && testRunning) {
                OutlinedButton(
                    onClick = { onTestCancel(test.id) },
                    modifier = Modifier.testTag(UiTestTags.TEST_CANCEL_BTN),
                ) {
                    Text("Cancel Test #${test.id}")
                }
            }
            if (test != null) {
                Spacer(Modifier.height(2.dp))
                val summary = if (test.ping != null) {
                    val p = test.ping
                    "Test #${test.id} (${test.state}): ${p.received}/${p.sent} replies · " +
                        "RTT min/avg/max ${Formatters.rttMicros(p.minUs)} / ${Formatters.rttMicros(p.avgUs)} / ${Formatters.rttMicros(p.maxUs)}"
                } else {
                    "Test #${test.id} (${test.direction ?: test.kind}, ${test.state}): " +
                        "${Formatters.rateBits(test.bitsPerSecond.toDouble())} · " +
                        "${Formatters.bytes(test.bytes)} in ${String.format("%.1f s", test.elapsedMs / 1000.0)}"
                }
                Text(
                    text = summary,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                )
                if (!test.error.isNullOrBlank()) {
                    Text(
                        text = "Error: ${test.error}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        }
    }
}
