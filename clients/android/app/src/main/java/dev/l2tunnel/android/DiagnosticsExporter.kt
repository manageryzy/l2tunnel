package dev.l2tunnel.android

import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

/**
 * Redacted diagnostic report exporter matching desktop `CL-16`:
 * excludes all private keys, tokens, and user payload, and redacts IP endpoints by default.
 */
object DiagnosticsExporter {
    private val IPV4_REGEX = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b""")

    // Match a literal before IPv4 so mapped addresses are removed as a unit.
    // URI validates numeric IPv6 syntax locally without a name service lookup.
    private val IPV6_TOKEN = Regex(
        """\[[0-9A-Fa-f:.]{2,45}(?:%[\w.-]+)?\](?::\d{1,5})?|(?<![0-9A-Fa-f:])[0-9A-Fa-f:]{1,39}:[0-9A-Fa-f:.]{0,43}(?:%[\w.-]+)?""",
    )

    fun redactAddresses(text: String): String {
        val masked = IPV6_TOKEN.replace(text) { match ->
            val token = match.value
            val address = token.removePrefix("[").substringBefore(']').substringBefore('%').trimEnd('.')
            if (address.count { it == ':' } >= 2 &&
                runCatching { java.net.URI("http://[$address]") }.isSuccess
            ) {
                "<redacted-ip>"
            } else {
                token
            }
        }
        return IPV4_REGEX.replace(masked, "<redacted-ip>")
    }

    fun buildReportJson(
        appVersion: String,
        state: VpnUiState,
        activeProfile: StoredProfileSummary?,
        redactEndpoints: Boolean = true,
        rootAvailable: Boolean = false,
    ): String {
        fun clean(value: String?): String? =
            if (value == null) null else if (redactEndpoints) redactAddresses(value) else value

        val root = JSONObject()
            .put("schema", "l2tunnel-android-diagnostics-v1")
            .put("redacted", redactEndpoints)
            .put(
                "environment",
                JSONObject()
                    .put("app_version", appVersion)
                    .put("android_release", Build.VERSION.RELEASE ?: "unknown")
                    .put("api_level", Build.VERSION.SDK_INT)
                    .put("supported_abis", JSONArray(Build.SUPPORTED_ABIS?.toList() ?: emptyList<String>())),
            )
            .put(
                "capabilities",
                JSONObject()
                    .put("layer", if (rootAvailable) "tun_tap_vxlan" else "tun_vxlan")
                    .put("tap_supported", rootAvailable)
                    .put("tap_requires_root", true)
                    .put("vxlan_supported", true)
                    .put("vpn_service_protect", true)
                    .put("keystore_envelope_encryption", true),
            )
            .put(
                "session",
                JSONObject()
                    .put("running", state.running)
                    .put("phase", state.phase)
                    .put("headline", clean(state.headline))
                    .put("detail", clean(state.detail))
                    .put("peer", clean(state.peer))
                    .put("cover", state.cover)
                    .put("effective_layer", clean(state.effectiveLayer))
                    .put("effective_carrier", state.effectiveCarrier)
                    .put("rtt_micros", state.rttMicros)
                    .put("metrics_generation", state.metrics?.generation)
                    .put("counter_scope", if (state.hubSession) "hub_frames" else "common_wire")
                    .put("wire_sent_bytes", state.metrics?.wireSentBytes)
                    .put("wire_sent_packets", state.metrics?.wireSentPackets)
                    .put("wire_received_packets", state.metrics?.wireReceivedPackets)
                    .put("wire_send_drops", state.metrics?.wireSendDrops)
                    .put("wire_receive_errors", state.metrics?.wireReceiveErrors)
                    .put("wire_rejected_packets", state.metrics?.wireRejectedPackets)
                    .put("wire_replay_rejections", state.metrics?.wireReplayRejections)
                    .put("native_read_packets", state.metrics?.nativeReadPackets)
                    .put("native_written_packets", state.metrics?.nativeWrittenPackets)
                    .put("carrier_switches", state.carrierSwitches),
            )

        if (activeProfile != null) {
            val prof = activeProfile.profile
            root.put(
                "active_profile",
                JSONObject()
                    .put("id", activeProfile.id)
                    .put("valid", activeProfile.isValid)
                    .put("keystore_sealed", activeProfile.keystoreSealed)
                    .put("peer_key_sha256_prefix", activeProfile.peerKeyFingerprint)
                    .put("secret_files_present", JSONArray(activeProfile.presentSecrets))
                    .put("cover", prof?.cover)
                    .put("noise_profile", prof?.noiseProfile)
                    .put("path_mtu", prof?.pathMtu)
                    .put("tun_mtu", prof?.tunMtu)
                    .put("split_tunnel_mode", prof?.splitTunnelMode?.wire)
                    .put("split_tunnel_app_count", prof?.splitTunnelApps?.size ?: 0)
                    .put("udp_peer", clean(prof?.udpPeer)),
            )
        }

        val metersArr = JSONArray()
        for (m in state.meters.take(64)) {
            metersArr.put(JSONObject().put("path", clean(m.path)).put("value", m.value))
        }
        root.put("meters", metersArr)

        val eventsArr = JSONArray()
        for (e in state.events.takeLast(100)) {
            eventsArr.put(
                JSONObject()
                    .put("timestamp_ms", e.timestampMs)
                    .put("source", clean(e.source))
                    .put("message", clean(e.message)),
            )
        }
        root.put("events", eventsArr)
        return root.toString(2) + "\n"
    }
}
