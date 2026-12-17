package dev.l2tunnel.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import dev.l2tunnel.android.PrivilegeStatus
import dev.l2tunnel.android.SplitTunnelMode
import dev.l2tunnel.android.StoredProfileSummary
import dev.l2tunnel.android.VpnUiState
import dev.l2tunnel.android.displayProfile

@Composable
fun OverviewScreen(
    state: VpnUiState,
    profiles: List<StoredProfileSummary>,
    activeProfile: StoredProfileSummary?,
    inlineError: String?,
    isWideLayout: Boolean,
    onSelectProfile: (String) -> Unit,
    onConnect: () -> Unit,
    onReconnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenProfilesTab: () -> Unit,
    privilegeStatus: PrivilegeStatus = PrivilegeStatus(),
    onRequestShizukuPermission: () -> Unit = {},
    onOpenRootManager: (String) -> Unit = {},
    onRefreshPrivilege: () -> Unit = {},
) {
    val scroll = rememberScrollState()
    val displayedProfile = state.displayProfile(profiles, activeProfile?.id)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (isWideLayout) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    HeroConnectionCard(
                        state = state,
                        profiles = profiles,
                        activeProfile = activeProfile,
                        inlineError = inlineError,
                        onSelectProfile = onSelectProfile,
                        onConnect = onConnect,
                        onReconnect = onReconnect,
                        onDisconnect = onDisconnect,
                        onOpenProfilesTab = onOpenProfilesTab,
                    )
                    CapabilitySecurityCard(
                        state = state,
                        activeProfile = displayedProfile,
                        privilegeStatus = privilegeStatus,
                        onOpenProfilesTab = onOpenProfilesTab,
                        onRequestShizukuPermission = onRequestShizukuPermission,
                        onOpenRootManager = onOpenRootManager,
                        onRefreshPrivilege = onRefreshPrivilege,
                    )
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    LiveMetricsGrid(state = state, activeProfile = displayedProfile)
                    LiveSparklineCard(state = state)
                }
            }
        } else {
            HeroConnectionCard(
                state = state,
                profiles = profiles,
                activeProfile = activeProfile,
                inlineError = inlineError,
                onSelectProfile = onSelectProfile,
                onConnect = onConnect,
                onReconnect = onReconnect,
                onDisconnect = onDisconnect,
                onOpenProfilesTab = onOpenProfilesTab,
            )
            LiveMetricsGrid(state = state, activeProfile = displayedProfile)
            LiveSparklineCard(state = state)
            CapabilitySecurityCard(
                state = state,
                activeProfile = displayedProfile,
                privilegeStatus = privilegeStatus,
                onOpenProfilesTab = onOpenProfilesTab,
                onRequestShizukuPermission = onRequestShizukuPermission,
                onOpenRootManager = onOpenRootManager,
                onRefreshPrivilege = onRefreshPrivilege,
            )
        }
    }
}

@Composable
private fun HeroConnectionCard(
    state: VpnUiState,
    profiles: List<StoredProfileSummary>,
    activeProfile: StoredProfileSummary?,
    inlineError: String?,
    onSelectProfile: (String) -> Unit,
    onConnect: () -> Unit,
    onReconnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenProfilesTab: () -> Unit,
) {
    var profileMenuOpen by remember { mutableStateOf(false) }
    val runningName = state.profileName?.takeIf { state.running }
    val needsSetup = !state.running && activeProfile?.isValid != true
    val currentError = when {
        !needsSetup -> inlineError
        activeProfile == null -> null
        else -> activeProfile.validationError?.takeIf { it.isNotBlank() }
            ?: "Review the required files and settings in Profiles & Keys."
    }
    val connected = state.running && state.phase == "connected"
    val containerColor = when {
        connected -> MaterialTheme.colorScheme.primaryContainer
        state.phase == "failed" -> MaterialTheme.colorScheme.errorContainer
        state.running -> MaterialTheme.colorScheme.secondaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val contentColor = when {
        connected -> MaterialTheme.colorScheme.onPrimaryContainer
        state.phase == "failed" -> MaterialTheme.colorScheme.onErrorContainer
        state.running -> MaterialTheme.colorScheme.onSecondaryContainer
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor, contentColor = contentColor),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                    Icon(
                        imageVector = if (connected) Icons.Filled.Shield else Icons.Filled.PowerSettingsNew,
                        contentDescription = null,
                        modifier = Modifier.size(28.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text = state.headline,
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.testTag(UiTestTags.OVERVIEW_HEADLINE),
                        )
                        val coverBadge = when (state.effectiveCarrier) {
                            "raw-packet" -> "Fake TCP"
                            else -> state.cover ?: state.effectiveCarrier
                        }
                        Text(
                            text = "Phase: ${state.phase}" +
                                (if (coverBadge != null) " · $coverBadge" else ""),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }

                Box {
                    AssistChip(
                        modifier = Modifier.widthIn(max = 140.dp).testTag(UiTestTags.OVERVIEW_PROFILE_CHIP),
                        colors = AssistChipDefaults.assistChipColors(
                            labelColor = contentColor,
                            trailingIconContentColor = contentColor,
                        ),
                        border = BorderStroke(1.dp, contentColor.copy(alpha = 0.6f)),
                        onClick = { profileMenuOpen = true },
                        label = {
                            Text(
                                text = runningName ?: activeProfile?.id ?: "No profile",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        trailingIcon = {
                            Icon(Icons.Filled.ArrowDropDown, contentDescription = "Select profile")
                        },
                    )
                    DropdownMenu(
                        expanded = profileMenuOpen,
                        onDismissRequest = { profileMenuOpen = false },
                    ) {
                        if (profiles.isEmpty()) {
                            DropdownMenuItem(
                                text = { Text("Import or create a profile…") },
                                onClick = {
                                    profileMenuOpen = false
                                    onOpenProfilesTab()
                                },
                            )
                        } else {
                            profiles.forEach { p ->
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            text = p.id + if (p.isValid) "" else " (incomplete)",
                                            fontWeight = if (p.id == activeProfile?.id) FontWeight.Bold else FontWeight.Normal,
                                        )
                                    },
                                    onClick = {
                                        profileMenuOpen = false
                                        onSelectProfile(p.id)
                                    },
                                )
                            }
                        }
                    }
                }
            }

            if (runningName != null && activeProfile != null && activeProfile.id != runningName) {
                Text(
                    text = "Disconnect and connect again to use ${activeProfile.id}.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            if (!currentError.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    shape = MaterialTheme.shapes.small,
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Filled.Warning, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = currentError,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.testTag(UiTestTags.OVERVIEW_ERROR),
                        )
                    }
                }
            } else if (!needsSetup && !state.detail.isNullOrBlank()) {
                Text(text = state.detail, style = MaterialTheme.typography.bodySmall)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (needsSetup) {
                    Button(onClick = onOpenProfilesTab, modifier = Modifier.weight(1f)) {
                        Text(if (activeProfile == null) "Create or import a profile" else "Complete profile")
                    }
                } else if (!state.running) {
                    Button(
                        onClick = onConnect,
                        modifier = Modifier
                            .weight(1f)
                            .testTag(UiTestTags.OVERVIEW_CONNECT_BTN),
                    ) {
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Connect")
                    }
                } else {
                    Button(
                        onClick = onDisconnect,
                        modifier = Modifier
                            .weight(1f)
                            .testTag(UiTestTags.OVERVIEW_DISCONNECT_BTN),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError,
                        ),
                    ) {
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Disconnect")
                    }
                    FilledTonalButton(
                        onClick = onReconnect,
                        modifier = Modifier.testTag(UiTestTags.OVERVIEW_RECONNECT_BTN),
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Reconnect")
                    }
                }
            }
        }
    }
}

@Composable
private fun LiveMetricsGrid(
    state: VpnUiState,
    activeProfile: StoredProfileSummary?,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            val effectiveCarrier = state.effectiveCarrier
            val endpointSub = when {
                state.carrierSwitches > 0 -> "${state.carrierSwitches} cover switch(es)"
                effectiveCarrier == "raw-packet" -> "Fake TCP · Raw IPv4"
                effectiveCarrier == "tcp" -> "TCP · TLS 1.3"
                effectiveCarrier == "https" -> "HTTPS · HTTP/2"
                effectiveCarrier == "quic" -> "QUIC · TLS 1.3"
                effectiveCarrier == "udp-obfs" -> "Obfuscated UDP"
                effectiveCarrier == "openvpn-like" -> "OpenVPN-like UDP"
                state.cover != null -> "UDP · Dynamic NAT"
                else -> "—"
            }
            val rttSub = when {
                effectiveCarrier == "raw-packet" -> "Raw packet carrier"
                state.cover != null -> "UDP cover ${state.cover}"
                else -> "Carrier ${effectiveCarrier ?: "—"}"
            }
            MetricTile(
                modifier = Modifier.weight(1f),
                label = "Peer Endpoint",
                value = state.peer ?: activeProfile?.profile?.udpPeer ?: "—",
                sub = endpointSub,
            )
            MetricTile(
                modifier = Modifier.weight(1f),
                label = "Session RTT",
                value = Formatters.rttMicros(state.rttMicros),
                sub = rttSub,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            MetricTile(
                modifier = Modifier.weight(1f),
                label = if (state.hubSession) "Hub frame TX rate" else "Wire TX Rate",
                value = if (state.history.isEmpty()) "—" else Formatters.rateBytesPerSec(state.txBytesPerSec),
                sub = state.metrics?.wireSentBytes?.let { "Total ${Formatters.bytes(it)}" } ?: "—",
            )
            MetricTile(
                modifier = Modifier.weight(1f),
                label = if (state.hubSession) "Hub frame RX activity" else "Wire RX Activity",
                value = if (state.history.isEmpty()) "—" else String.format("%.0f pkt/s", state.rxPacketsPerSec),
                sub = state.metrics?.wireReceivedPackets?.let { "Total $it pkts" } ?: "—",
            )
        }
    }
}

@Composable
private fun LiveSparklineCard(state: VpnUiState) {
    if (state.history.size < 2) return
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(text = if (state.hubSession) "Live Hub frame throughput" else "Live Wire TX Throughput", style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(8.dp))
            val lineColor = MaterialTheme.colorScheme.primary
            val values = state.history.map { it.txBytesPerSec }
            val peak = (values.maxOrNull() ?: 1f).coerceAtLeast(1024f)
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(64.dp),
            ) {
                val stepX = size.width / (values.size - 1).coerceAtLeast(1)
                val path = Path()
                values.forEachIndexed { idx, v ->
                    val x = idx * stepX
                    val y = size.height - (v / peak).coerceIn(0f, 1f) * (size.height - 6f) - 3f
                    if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                drawPath(path, color = lineColor, style = Stroke(width = 3f, cap = StrokeCap.Round))
                drawLine(
                    color = lineColor.copy(alpha = 0.2f),
                    start = Offset(0f, size.height - 1f),
                    end = Offset(size.width, size.height - 1f),
                )
            }
            Text(
                text = "Peak window: ${Formatters.rateBytesPerSec(peak)}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun CapabilitySecurityCard(
    state: VpnUiState,
    activeProfile: StoredProfileSummary?,
    privilegeStatus: PrivilegeStatus,
    onOpenProfilesTab: () -> Unit,
    onRequestShizukuPermission: () -> Unit,
    onOpenRootManager: (String) -> Unit,
    onRefreshPrivilege: () -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .testTag(UiTestTags.OVERVIEW_PRIVILEGE_CARD),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                    tint = MaterialTheme.colorScheme.primary,
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "Android Capability, Root & Security",
                    style = MaterialTheme.typography.titleSmall,
                )
            }
            val prof = activeProfile?.profile
            if (prof != null) {
                val splitDesc = when (prof.splitTunnelMode) {
                    SplitTunnelMode.ALL -> "All apps (self-excluded)"
                    SplitTunnelMode.EXCLUDE -> "Exclude ${prof.splitTunnelApps.size} app(s)"
                    SplitTunnelMode.INCLUDE -> "Only ${prof.splitTunnelApps.size} app(s)"
                }
                Text(
                    text = "${prof.layerDisplayLabel()} · ${prof.carrierDisplayLabel()} · ${prof.tunAddress}/${prof.tunPrefixLength} · MTU ${prof.tunMtu}",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium,
                )
                if (prof.usesVpnServiceTun) {
                    Text(
                        text = "Split tunnel: $splitDesc",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    text = if (activeProfile.keystoreSealed) {
                        "Private keys encrypted at rest with Android Keystore (AES-256-GCM)."
                    } else {
                        "Profile has unsealed key files — seal under Android Keystore in Profiles & Keys."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else if (state.running) {
                Text(
                    text = "Saved settings for the running profile are unavailable.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(onClick = onOpenProfilesTab) {
                    Text("Open Profiles & Keys")
                }
            }
            val effectivePrivText = state.effectivePrivilege
                ?: privilegeStatus.summaryLabel()
            Text(
                text = "Privilege: $effectivePrivText",
                style = MaterialTheme.typography.labelMedium,
                color = if (prof?.requiresRoot == true && !privilegeStatus.hasAnyRoot) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.primary
                },
            )
            if (prof?.requiresRoot == true || privilegeStatus.shizukuInstalled || privilegeStatus.hasAnyRoot || privilegeStatus.rootManagerPackage != null) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (privilegeStatus.shizukuNeedsPermission) {
                        FilledTonalButton(
                            modifier = Modifier.testTag(UiTestTags.OVERVIEW_GRANT_SHIZUKU_BTN),
                            onClick = onRequestShizukuPermission,
                        ) {
                            Text("Grant Shizuku")
                        }
                    } else if (!privilegeStatus.suAvailable && privilegeStatus.rootManagerPackage != null) {
                        FilledTonalButton(
                            onClick = { onOpenRootManager(privilegeStatus.rootManagerPackage) },
                        ) {
                            Text("Open ${privilegeStatus.rootManagerName ?: "Root Manager"}")
                        }
                    }
                    OutlinedButton(
                        modifier = Modifier.testTag(UiTestTags.OVERVIEW_REFRESH_ROOT_BTN),
                        onClick = onRefreshPrivilege,
                    ) {
                        Text("Refresh Root")
                    }
                }
            }
            Text(
                text = "TUN (L3) & VXLAN (L2) work unprivileged. Kernel TAP (L2) and Fake TCP (raw-packet) run via Root (Shizuku UID 0 or su) with scoped iptables RST suppression.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
fun MetricTile(
    label: String,
    value: String,
    sub: String,
    modifier: Modifier = Modifier,
) {
    Card(modifier = modifier) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = sub,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
