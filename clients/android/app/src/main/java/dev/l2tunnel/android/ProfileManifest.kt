package dev.l2tunnel.android

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Explicit refusal for unsupported/invalid packet layers on Android. */
class UnsupportedLayerException(message: String) : IllegalArgumentException(message)

/** Per-app split-tunneling mode for Android `VpnService.Builder`. */
enum class SplitTunnelMode(val wire: String) {
    /** Route all apps through the VPN (always excluding `dev.l2tunnel.android` to prevent loops). */
    ALL("all"),

    /** Route all apps except the selected packages (and always `dev.l2tunnel.android`). */
    EXCLUDE("exclude"),

    /** Route only the selected packages (never `dev.l2tunnel.android`). */
    INCLUDE("include"),
    ;

    companion object {
        fun parse(raw: String?): SplitTunnelMode = when (raw?.trim()?.lowercase()) {
            null, "", "all" -> ALL
            "exclude", "disallow", "disallowed" -> EXCLUDE
            "include", "allow", "allowed" -> INCLUDE
            else -> throw IllegalArgumentException("Unsupported split_tunnel_mode: $raw")
        }
    }
}

/**
 * Validated Android tunnel profile combining the Rust native client manifest (`client.json` or
 * `hub.json`) and optional Android interface/privilege parameters (`android_vpn.json`).
 *
 * Supported execution modes:
 * - **Unprivileged L3 TUN (`layer = "tun"`, UDP / Hub carriers):** standard Android `VpnService`.
 * - **Driverless L2 VXLAN (`layer = "tap"` + `vxlan_*` + UDP cover):** unprivileged UDP VTEP.
 * - **Root L2 TAP (`layer = "tap"`, kernel `IFF_TAP`):** requires root (`su` or Shizuku UID 0).
 * - **Root Fake TCP (`carrier = "raw-packet"`):** requires root (`su` or Shizuku UID 0); supports
 *   both Hybrid `VpnService` TUN (L3) and standalone Root TAP (L2).
 */
data class AndroidVpnProfile(
    val profileDir: File,
    val cover: String,
    val udpBind: String,
    val udpPeer: String,
    val pathMtu: Int,
    val tunMtu: Int,
    val noiseProfile: String,
    val handshakeSeconds: Int,
    val tuneRepair: String?,
    val tuneDeviceMtu: String? = null,
    val tunePathMtu: String? = null,
    val tunAddress: String,
    val tunPrefixLength: Int,
    val routes: List<Pair<String, Int>>,
    val dnsServers: List<String>,
    val splitTunnelMode: SplitTunnelMode = SplitTunnelMode.ALL,
    val splitTunnelApps: List<String> = emptyList(),
    val redirectPolicy: RedirectPolicy? = null,
    /** Packet layer: `"tun"` (L3) or `"tap"` (L2 Ethernet). */
    val layer: String = "tun",
    /** Common 1-to-1 carrier: `"udp"` or `"raw-packet"` (Fake TCP). Hub uses [cover] for carrier. */
    val carrier: String = "udp",
    /** Kernel TAP interface name (e.g. `"l2t-tap0"`), used when `layer == "tap"` without VXLAN. */
    val tapDevice: String? = null,
    /** Optional unicast Ethernet MAC address (`02:aa:bb:cc:dd:ee`) for kernel TAP. */
    val tapMac: String? = null,
    /** Optional driverless VXLAN L2 local UDP bind (`IP:PORT`). */
    val vxlanBind: String? = null,
    /** Optional driverless VXLAN L2 remote UDP peer (`IP:PORT`). */
    val vxlanPeer: String? = null,
    /** Optional driverless VXLAN L2 24-bit VNI (`0..16777215`). */
    val vxlanVni: Int? = null,
    /** Protection suite for Fake TCP `raw-packet`: `"aead"` or `"integrity"`. */
    val rawSuite: String = "aead",
    /** Optional TLS cover ClientHello SNI for `raw-packet`. */
    val rawSni: String? = null,
    /** Optional TLS verification hostname for `raw-packet`. */
    val rawServerName: String? = null,
    /** Optional 64-hex SHA-256 leaf certificate pin for `raw-packet`. */
    val rawServerPinSha256: String? = null,
    /** Privilege elevation backend for root-required modes (`AUTO`, `SHIZUKU`, `SU`). */
    val privilegeBackend: PrivilegeBackend = PrivilegeBackend.AUTO,
    /** Whether this profile targets a multi-client Hub v2 server (`hub.json`). */
    val isHub: Boolean = false,
    /** Hub server Noise static X25519 public key (64 hex chars). */
    val hubServerPubHex: String? = null,
    /** Optional TLS cover SNI (for `tcp`/`quic` hub carriers). */
    val hubSni: String? = null,
    /** Optional TLS certificate verification hostname (for `tcp`/`quic` hub carriers). */
    val hubServerName: String? = null,
    /** Optional 64-hex SHA-256 leaf certificate pin (for `tcp`/`quic`/`raw-packet` hub carriers). */
    val hubServerPinSha256: String? = null,
    /** Hub v2 data-plane engine (`swift-fec`, `swift-arq`, `direct`, `legacy`). */
    val hubEngine: String = "swift-fec",
    /** Optional Hub v2 FEC ratio (`off`, `1/8`, `1/4`, `1/3`). */
    val hubFec: String? = null,
    /** Optional Hub v2 payload compression (`none`, `lz4`). */
    val hubCompression: String = "none",
    /** Enable QUIC RFC 9221 DATAGRAM data plane on Hub `quic` carrier. */
    val hubQuicDatagram: Boolean = true,
    /** QUIC congestion controller on Hub `quic` carrier (`bbr` or `cubic`). */
    val hubQuicCc: String = "bbr",
) {
    val isTapLayer: Boolean
        get() = layer.equals("tap", ignoreCase = true)

    val isVxlanL2: Boolean
        get() = isTapLayer && vxlanVni != null

    val isRawPacketCarrier: Boolean
        get() = if (isHub) {
            cover.equals("raw-packet", ignoreCase = true)
        } else {
            carrier.equals("raw-packet", ignoreCase = true)
        }

    /** True when kernel TAP (`IFF_TAP`) or Fake TCP (`SOCK_RAW` + `iptables`) requires UID 0 root. */
    val requiresRoot: Boolean
        get() = (isTapLayer && !isVxlanL2) || isRawPacketCarrier

    /** True when Android's `VpnService.Builder.establish()` TUN descriptor should be used. */
    val usesVpnServiceTun: Boolean
        get() = !isTapLayer

    fun layerDisplayLabel(): String = when {
        isVxlanL2 -> "VXLAN L2 (VNI $vxlanVni)"
        isTapLayer -> "TAP L2 (${tapDevice ?: DEFAULT_TAP_DEVICE})"
        else -> "TUN L3"
    }

    fun carrierDisplayLabel(): String = when {
        isHub -> "Hub · $cover"
        isRawPacketCarrier -> "Fake TCP (raw-packet · $cover)"
        else -> cover
    }

    fun toHubJson(): String {
        val obj = JSONObject()
            .put("version", 1)
            .put("mode", "hub")
            .put("layer", layer.lowercase())
            .put("carrier", cover)
            .put("remote", udpPeer)
            .put("noise_profile", noiseProfile)
            .put("handshake_timeout_secs", handshakeSeconds)
            .put("engine", hubEngine)
            .put("compression", hubCompression)
            .put("device_mtu", tunMtu)
            .put("path_mtu", pathMtu)
            .put("quic_datagram", hubQuicDatagram)
            .put("quic_cc", hubQuicCc)
        if (!hubFec.isNullOrBlank()) {
            obj.put("fec", hubFec.trim())
        }
        if (isVxlanL2) {
            obj.put("vxlan_bind", vxlanBind!!.trim())
            obj.put("vxlan_peer", vxlanPeer!!.trim())
            obj.put("vni", vxlanVni!!)
        } else if (isTapLayer && !tapDevice.isNullOrBlank()) {
            obj.put("device", tapDevice.trim())
        }
        if (isTapLayer && !isVxlanL2 && !tapMac.isNullOrBlank()) {
            obj.put("tap_mac", tapMac.trim().lowercase())
        }
        if (!hubServerPubHex.isNullOrBlank()) {
            obj.put("server_noise_public_hex", hubServerPubHex.trim().lowercase())
        }
        if (!hubSni.isNullOrBlank()) {
            obj.put("sni", hubSni.trim())
        }
        if (!hubServerName.isNullOrBlank()) {
            obj.put("server_name", hubServerName.trim())
        }
        if (!hubServerPinSha256.isNullOrBlank()) {
            obj.put("server_pin_sha256", hubServerPinSha256.trim().lowercase())
        }
        return obj.toString(2) + "\n"
    }

    fun toClientJson(): String {
        val obj = JSONObject()
            .put("version", 1)
            .put("carrier", carrier.lowercase())
            .put("layer", layer.lowercase())
            .put("cover", cover)
            .put("udp_bind", udpBind)
            .put("udp_peer", udpPeer)
            .put("path_mtu", pathMtu)
            .put("tun_mtu", tunMtu)
            .put("noise_profile", noiseProfile)
            .put("handshake_seconds", handshakeSeconds)
        if (!tuneRepair.isNullOrBlank()) {
            obj.put("tune_repair", tuneRepair.trim())
        }
        if (!tuneDeviceMtu.isNullOrBlank()) {
            obj.put("tune_device_mtu", tuneDeviceMtu.trim())
        }
        if (!tunePathMtu.isNullOrBlank()) {
            obj.put("tune_path_mtu", tunePathMtu.trim())
        }
        if (isTapLayer && !isVxlanL2) {
            obj.put("tap_device", tapDevice?.trim()?.ifEmpty { null } ?: DEFAULT_TAP_DEVICE)
            if (!tapMac.isNullOrBlank()) {
                obj.put("tap_mac", tapMac.trim().lowercase())
            }
        }
        if (isVxlanL2) {
            obj.put("vxlan_bind", vxlanBind!!.trim())
            obj.put("vxlan_peer", vxlanPeer!!.trim())
            obj.put("vxlan_vni", vxlanVni!!)
        }
        if (isRawPacketCarrier) {
            obj.put("raw_suite", rawSuite.trim().lowercase())
            if (!rawSni.isNullOrBlank()) {
                obj.put("sni", rawSni.trim())
            }
            if (!rawServerName.isNullOrBlank()) {
                obj.put("server_name", rawServerName.trim())
            }
            if (!rawServerPinSha256.isNullOrBlank()) {
                obj.put("server_pin_sha256", rawServerPinSha256.trim().lowercase())
            }
        }
        return obj.toString(2) + "\n"
    }

    fun toAndroidVpnJson(): String {
        val routesArr = JSONArray()
        for ((dest, prefix) in routes) {
            routesArr.put("$dest/$prefix")
        }
        val dnsArr = JSONArray()
        for (dns in dnsServers) {
            dnsArr.put(dns)
        }
        val appsArr = JSONArray()
        for (pkg in splitTunnelApps.distinct().sorted()) {
            appsArr.put(pkg)
        }
        val obj = JSONObject()
            .put("tun_address", tunAddress)
            .put("tun_prefix", tunPrefixLength)
            .put("routes", routesArr)
            .put("dns", dnsArr)
            .put("split_tunnel_mode", splitTunnelMode.wire)
            .put("split_tunnel_apps", appsArr)
            .put("privilege_backend", privilegeBackend.wire)
        redirectPolicy?.let { obj.put("redirect_policy", it.toJson()) }
        return obj.toString(2) + "\n"
    }

    /**
     * Resolves the effective IPv4 TUN/TAP routes to apply, compiling ASN / GeoIP / Continent / CIDR
     * redirect rules via exact interval subtraction when enabled.
     */
    fun resolveEffectiveRoutes(db: IpGeoAsnDatabase = IpGeoAsnDatabase.builtin()): List<Pair<String, Int>> {
        val policy = redirectPolicy
        if (policy == null || !policy.enabled) return routes
        val compiled = policy.compileIpv4Routes(
            db = db,
            peerHost = udpPeer,
            alwaysIncludeCidrs = routes,
        )
        return compiled.includeRoutes.ifEmpty { routes }
    }

    /**
     * Computes the exact `(allowed, disallowed)` package lists to apply to `VpnService.Builder`,
     * guaranteeing the tunnel app itself (`selfPackage`) is NEVER routed into `tun0` (anti-loop).
     */
    fun resolveSplitTunnelPackages(selfPackage: String): Pair<List<String>, List<String>> {
        val clean = splitTunnelApps.map { it.trim() }.filter { it.isNotEmpty() && it != selfPackage }.distinct()
        return when (splitTunnelMode) {
            SplitTunnelMode.ALL -> emptyList<String>() to listOf(selfPackage)
            SplitTunnelMode.EXCLUDE -> emptyList<String>() to (clean + selfPackage).distinct()
            SplitTunnelMode.INCLUDE -> clean to emptyList()
        }
    }

    companion object {
        const val DEFAULT_TUN_ADDRESS = "10.231.0.2"
        const val DEFAULT_TUN_PREFIX = 30
        const val DEFAULT_TAP_DEVICE = "l2t-tap0"
        val DEFAULT_ROUTES: List<Pair<String, Int>> = listOf("0.0.0.0" to 0)
        val DEFAULT_DNS: List<String> = emptyList()

        val SUPPORTED_LAYERS: List<String> = listOf("tun", "tap")
        val SUPPORTED_CARRIERS: List<String> = listOf("udp", "raw-packet")
        val SUPPORTED_RAW_SUITES: List<String> = listOf("aead", "integrity")
        val SUPPORTED_COVERS: List<String> = listOf("quic-like", "media-like", "tls-like", "stun-like")
        val SUPPORTED_HUB_CARRIERS: List<String> = listOf(
            "quic-like", "media-like", "tls-like", "stun-like", "udp-obfs", "openvpn-like", "tcp", "https", "quic", "raw-packet",
        )
        val SUPPORTED_HUB_ENGINES: List<String> = listOf("swift-fec", "swift-arq", "direct", "legacy")
        val SUPPORTED_NOISE: List<String> = listOf("ik", "ikpsk2")
        val REQUIRED_NON_SECRET_FILES: List<String> = listOf("client.json", "common.json", "noise-peer.pub")
        val REQUIRED_SECRET_FILES: List<String> = listOf("noise-private.key", "member.pk8", "admission.key")
        val REQUIRED_HUB_SECRET_FILES: List<String> = listOf("noise-private.key", "member.pk8")
        val OPTIONAL_SECRET_FILES: List<String> = listOf("noise-psk.key")

        private data class VpnOptions(
            val tunAddress: String = DEFAULT_TUN_ADDRESS,
            val tunPrefix: Int = DEFAULT_TUN_PREFIX,
            val routes: List<Pair<String, Int>> = DEFAULT_ROUTES,
            val dns: List<String> = DEFAULT_DNS,
            val splitMode: SplitTunnelMode = SplitTunnelMode.ALL,
            val splitApps: List<String> = emptyList(),
            val redirectPolicy: RedirectPolicy? = null,
            val privilegeBackend: PrivilegeBackend = PrivilegeBackend.AUTO,
        )

        private fun parseAndroidVpnJson(androidVpnJsonText: String?): VpnOptions {
            if (androidVpnJsonText.isNullOrBlank()) return VpnOptions()
            val vpn = JSONObject(androidVpnJsonText)
            var tunAddress = DEFAULT_TUN_ADDRESS
            var tunPrefix = DEFAULT_TUN_PREFIX
            var routes = DEFAULT_ROUTES
            var dns = DEFAULT_DNS
            var splitMode = SplitTunnelMode.ALL
            var splitApps: List<String> = emptyList()
            var redirectPolicy: RedirectPolicy? = null
            var privilegeBackend = PrivilegeBackend.AUTO

            if (vpn.has("tun_address")) {
                tunAddress = vpn.getString("tun_address").trim()
                require(tunAddress.isNotEmpty()) { "tun_address must not be empty" }
            }
            if (vpn.has("tun_prefix")) {
                tunPrefix = vpn.getInt("tun_prefix")
                require(tunPrefix in 1..128) { "tun_prefix must be in 1..128" }
            }
            if (vpn.has("routes")) {
                routes = parseCidrs(vpn.getJSONArray("routes"))
                require(routes.isNotEmpty()) { "routes must not be empty" }
            }
            if (vpn.has("dns")) {
                val arr = vpn.getJSONArray("dns")
                val list = mutableListOf<String>()
                for (i in 0 until arr.length()) {
                    val entry = arr.getString(i).trim()
                    require(entry.isNotEmpty()) { "DNS server entry must not be empty" }
                    list.add(entry)
                }
                dns = list
            }
            if (vpn.has("split_tunnel_mode") && !vpn.isNull("split_tunnel_mode")) {
                splitMode = SplitTunnelMode.parse(vpn.getString("split_tunnel_mode"))
            }
            if (vpn.has("split_tunnel_apps") && !vpn.isNull("split_tunnel_apps")) {
                val arr = vpn.getJSONArray("split_tunnel_apps")
                val list = mutableListOf<String>()
                for (i in 0 until arr.length()) {
                    val pkg = arr.getString(i).trim()
                    if (pkg.isNotEmpty()) list.add(pkg)
                }
                splitApps = list.distinct()
            }
            if (vpn.has("redirect_policy") && !vpn.isNull("redirect_policy")) {
                redirectPolicy = RedirectPolicy.fromJson(vpn.getJSONObject("redirect_policy"))
            }
            if (vpn.has("privilege_backend") && !vpn.isNull("privilege_backend")) {
                privilegeBackend = PrivilegeBackend.parse(vpn.getString("privilege_backend"))
            }
            return VpnOptions(
                tunAddress = tunAddress,
                tunPrefix = tunPrefix,
                routes = routes,
                dns = dns,
                splitMode = splitMode,
                splitApps = splitApps,
                redirectPolicy = redirectPolicy,
                privilegeBackend = privilegeBackend,
            )
        }

        fun validateTapDeviceName(name: String) {
            require(
                name.isNotEmpty() &&
                    name.length <= 15 &&
                    name.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '_' || it == '-' },
            ) {
                "TAP device name must be 1..15 ASCII letters, digits, '_' or '-'"
            }
        }

        fun validateUnicastMac(mac: String) {
            val trimmed = mac.trim()
            val sep = if (trimmed.contains(':')) ':' else '-'
            val parts = trimmed.split(sep)
            require(parts.size == 6 && parts.all { it.length == 2 }) {
                "Invalid tap_mac (expected 6 hex octets like 02:aa:bb:cc:dd:ee)"
            }
            val bytes = IntArray(6) { idx ->
                parts[idx].toIntOrNull(16)
                    ?: throw IllegalArgumentException("Invalid hex byte in tap_mac: ${parts[idx]}")
            }
            require(bytes.any { it != 0 } && (bytes[0] and 0x01) == 0) {
                "tap_mac must be a non-zero unicast Ethernet MAC address"
            }
        }

        /** Parse and validate a multi-client Hub v2 profile (`hub.json` + optional `android_vpn.json`). */
        fun parseHub(
            profileDir: File,
            hubJsonText: String,
            androidVpnJsonText: String? = null,
        ): AndroidVpnProfile {
            val hub = JSONObject(hubJsonText)
            val version = hub.optInt("version", -1)
            require(version == 1) { "hub.json version must be 1" }
            val layer = hub.optString("layer", "tun").trim().lowercase()
            if (layer !in SUPPORTED_LAYERS) {
                throw UnsupportedLayerException(
                    "Unsupported Hub layer \"$layer\" (expected tun or tap)",
                )
            }
            val carrier = hub.optString("carrier", "").trim()
            require(carrier in SUPPORTED_HUB_CARRIERS) { "Unsupported Hub carrier: $carrier" }
            val remote = hub.optString("remote", "").trim()
            require(remote.isNotEmpty() && remote.contains(':') && !remote.any { it.isWhitespace() }) {
                "hub.json remote must be a valid IP:PORT"
            }
            val noiseProfile = hub.optString("noise_profile", "ik").trim()
            require(noiseProfile in SUPPORTED_NOISE) { "Unsupported Noise profile: $noiseProfile" }
            val serverPubHex = hub.optString("server_noise_public_hex", "").trim()
            require(serverPubHex.length == 64) { "hub.json server_noise_public_hex must be 64 hex chars" }
            val hs = hub.optInt("handshake_timeout_secs", 15)
            require(hs in 1..120) { "handshake_timeout_secs must be in 1..120" }
            val sni = hub.optString("sni", "").trim().ifEmpty { null }
            val serverName = hub.optString("server_name", "").trim().ifEmpty { null }
            val serverPin = hub.optString("server_pin_sha256", "").trim().ifEmpty { null }
            if (serverPin != null) {
                require(serverPin.length == 64) { "server_pin_sha256 must be 64 hex chars" }
            }
            val deviceMtu = hub.optInt("device_mtu", hub.optInt("tun_mtu", 1500)).coerceIn(1280, 9000)
            val pathMtu = hub.optInt("path_mtu", 1400).coerceIn(1200, 1500)
            val hubEngine = hub.optString("engine", "swift-fec").trim().ifEmpty { "swift-fec" }
            val hubFec = hub.optString("fec", "").trim().ifEmpty { null }
            val hubCompression = hub.optString("compression", "none").trim().ifEmpty { "none" }
            val hubQuicDatagram = hub.optBoolean("quic_datagram", true)
            val hubQuicCc = hub.optString("quic_cc", "bbr").trim().ifEmpty { "bbr" }
            val vxlanBind = hub.optString("vxlan_bind", "").trim().ifEmpty { null }
            val vxlanPeer = hub.optString("vxlan_peer", "").trim().ifEmpty { null }
            val vxlanVni = if (hub.has("vni") && !hub.isNull("vni")) {
                hub.getInt("vni")
            } else if (hub.has("vxlan_vni") && !hub.isNull("vxlan_vni")) {
                hub.getInt("vxlan_vni")
            } else {
                null
            }
            val tapDevice = if (layer == "tap" && vxlanVni == null) {
                val dev = hub.optString("device", "").trim().ifEmpty { DEFAULT_TAP_DEVICE }
                validateTapDeviceName(dev)
                dev
            } else {
                null
            }
            val tapMac = hub.optString("tap_mac", "").trim().ifEmpty { null }
            if (tapMac != null) {
                require(layer == "tap" && vxlanVni == null) { "tap_mac requires kernel TAP layer=\"tap\"" }
                validateUnicastMac(tapMac)
            }

            val vpn = parseAndroidVpnJson(androidVpnJsonText)

            return AndroidVpnProfile(
                profileDir = profileDir,
                cover = carrier,
                udpBind = "0.0.0.0:0",
                udpPeer = remote,
                pathMtu = pathMtu,
                tunMtu = deviceMtu,
                noiseProfile = noiseProfile,
                handshakeSeconds = hs,
                tuneRepair = null,
                tunAddress = vpn.tunAddress,
                tunPrefixLength = vpn.tunPrefix,
                routes = vpn.routes,
                dnsServers = vpn.dns,
                splitTunnelMode = vpn.splitMode,
                splitTunnelApps = vpn.splitApps,
                redirectPolicy = vpn.redirectPolicy,
                layer = layer,
                carrier = carrier,
                tapDevice = tapDevice,
                tapMac = tapMac?.lowercase(),
                vxlanBind = vxlanBind,
                vxlanPeer = vxlanPeer,
                vxlanVni = vxlanVni,
                privilegeBackend = vpn.privilegeBackend,
                isHub = true,
                hubServerPubHex = serverPubHex.lowercase(),
                hubSni = sni,
                hubServerName = serverName,
                hubServerPinSha256 = serverPin?.lowercase(),
                hubEngine = hubEngine,
                hubFec = hubFec,
                hubCompression = hubCompression,
                hubQuicDatagram = hubQuicDatagram,
                hubQuicCc = hubQuicCc,
            )
        }

        /**
         * Parse and validate `client.json` (plus optional `android_vpn.json`) from JSON text.
         * Never logs or exposes private key material.
         */
        fun parse(
            profileDir: File,
            clientJsonText: String,
            androidVpnJsonText: String? = null,
        ): AndroidVpnProfile {
            val client = JSONObject(clientJsonText)
            val version = client.optInt("version", -1)
            require(version == 1) { "client.json version must be 1" }

            val carrier = client.optString("carrier", "udp").trim().lowercase()
            require(carrier in SUPPORTED_CARRIERS) {
                "Unsupported carrier \"$carrier\" (expected udp or raw-packet)"
            }

            val layer = if (client.has("layer") && !client.isNull("layer")) {
                client.getString("layer").trim().lowercase()
            } else {
                "tun"
            }
            if (layer !in SUPPORTED_LAYERS) {
                throw UnsupportedLayerException(
                    "Unsupported layer \"$layer\" (expected tun or tap)",
                )
            }

            val vxlanBind = if (client.has("vxlan_bind") && !client.isNull("vxlan_bind")) {
                client.optString("vxlan_bind", "").trim().ifEmpty { null }
            } else {
                null
            }
            val vxlanPeer = if (client.has("vxlan_peer") && !client.isNull("vxlan_peer")) {
                client.optString("vxlan_peer", "").trim().ifEmpty { null }
            } else {
                null
            }
            val vxlanVni = if (client.has("vxlan_vni") && !client.isNull("vxlan_vni")) {
                client.getInt("vxlan_vni")
            } else {
                null
            }
            val vxlanCount = listOf(vxlanBind != null, vxlanPeer != null, vxlanVni != null).count { it }
            if (vxlanCount > 0) {
                require(vxlanCount == 3) {
                    "VXLAN L2 requires all of vxlan_bind, vxlan_peer, and vxlan_vni"
                }
                if (layer != "tap") {
                    throw UnsupportedLayerException("VXLAN L2 requires layer=\"tap\"")
                }
                require(vxlanBind!!.contains(':') && vxlanPeer!!.contains(':')) {
                    "vxlan_bind and vxlan_peer must be valid IP:PORT endpoints"
                }
                require(vxlanBind != vxlanPeer) { "vxlan_bind must differ from vxlan_peer" }
                require(vxlanVni in 0..16_777_215) { "vxlan_vni must be in 0..16777215" }
            }

            val tapMac = if (client.has("tap_mac") && !client.isNull("tap_mac")) {
                client.optString("tap_mac", "").trim().ifEmpty { null }
            } else {
                null
            }
            if (tapMac != null) {
                require(layer == "tap" && vxlanVni == null) {
                    "tap_mac is only valid for kernel TAP L2"
                }
                validateUnicastMac(tapMac)
            }
            val tapDevice = if (layer == "tap" && vxlanVni == null) {
                val dev = if (client.has("tap_device") && !client.isNull("tap_device")) {
                    client.optString("tap_device", "").trim().ifEmpty { DEFAULT_TAP_DEVICE }
                } else {
                    DEFAULT_TAP_DEVICE
                }
                validateTapDeviceName(dev)
                dev
            } else {
                null
            }

            val cover = client.optString("cover", if (carrier == "raw-packet") "tls-like" else "")
            require(cover in SUPPORTED_COVERS) { "Unsupported UDP/raw cover: $cover" }

            val noiseProfile = client.optString("noise_profile", "")
            require(noiseProfile in SUPPORTED_NOISE) { "Unsupported Noise profile: $noiseProfile" }

            val udpBind = client.optString("udp_bind", "").trim()
            val udpPeer = client.optString("udp_peer", "").trim()
            require(udpBind.isNotEmpty() && udpPeer.isNotEmpty()) {
                "udp_bind and udp_peer are required"
            }
            require(udpBind != udpPeer) { "udp_bind must differ from udp_peer" }

            val pathMtu = client.optInt("path_mtu", 0)
            val tunMtu = client.optInt("tun_mtu", 0)
            val handshakeSeconds = client.optInt("handshake_seconds", 0)
            require(pathMtu in 1280..65535) { "path_mtu must be in 1280..65535" }
            require(tunMtu in 1280..65519) { "tun_mtu must be in 1280..65519" }
            require(handshakeSeconds in 1..120) { "handshake_seconds must be in 1..120" }

            val tuneRepair = if (client.has("tune_repair") && !client.isNull("tune_repair")) {
                client.optString("tune_repair", "").trim().ifEmpty { null }
            } else {
                null
            }
            val tuneDeviceMtu = if (client.has("tune_device_mtu") && !client.isNull("tune_device_mtu")) {
                client.optString("tune_device_mtu", "").trim().ifEmpty { null }
            } else {
                null
            }
            val tunePathMtu = if (client.has("tune_path_mtu") && !client.isNull("tune_path_mtu")) {
                client.optString("tune_path_mtu", "").trim().ifEmpty { null }
            } else {
                null
            }

            val rawSuite = if (client.has("raw_suite") && !client.isNull("raw_suite")) {
                client.optString("raw_suite", "aead").trim().lowercase()
            } else {
                "aead"
            }
            require(rawSuite in SUPPORTED_RAW_SUITES) { "raw_suite must be 'aead' or 'integrity'" }
            val rawSni = if (client.has("sni") && !client.isNull("sni")) {
                client.optString("sni", "").trim().ifEmpty { null }
            } else {
                null
            }
            val rawServerName = if (client.has("server_name") && !client.isNull("server_name")) {
                client.optString("server_name", "").trim().ifEmpty { null }
            } else {
                null
            }
            val rawServerPin = if (client.has("server_pin_sha256") && !client.isNull("server_pin_sha256")) {
                client.optString("server_pin_sha256", "").trim().ifEmpty { null }
            } else {
                null
            }
            if (rawServerPin != null) {
                require(rawServerPin.length == 64) { "server_pin_sha256 must be 64 hex chars" }
            }

            val vpn = parseAndroidVpnJson(androidVpnJsonText)

            return AndroidVpnProfile(
                profileDir = profileDir,
                cover = cover,
                udpBind = udpBind,
                udpPeer = udpPeer,
                pathMtu = pathMtu,
                tunMtu = tunMtu,
                noiseProfile = noiseProfile,
                handshakeSeconds = handshakeSeconds,
                tuneRepair = tuneRepair,
                tuneDeviceMtu = tuneDeviceMtu,
                tunePathMtu = tunePathMtu,
                tunAddress = vpn.tunAddress,
                tunPrefixLength = vpn.tunPrefix,
                routes = vpn.routes,
                dnsServers = vpn.dns,
                splitTunnelMode = vpn.splitMode,
                splitTunnelApps = vpn.splitApps,
                redirectPolicy = vpn.redirectPolicy,
                layer = layer,
                carrier = carrier,
                tapDevice = tapDevice,
                tapMac = tapMac?.lowercase(),
                vxlanBind = vxlanBind,
                vxlanPeer = vxlanPeer,
                vxlanVni = vxlanVni,
                rawSuite = rawSuite,
                rawSni = rawSni,
                rawServerName = rawServerName,
                rawServerPinSha256 = rawServerPin?.lowercase(),
                privilegeBackend = vpn.privilegeBackend,
            )
        }

        /**
         * Validates and loads a profile directory, accepting either Keystore-encrypted
         * `<secret>.enc` files (CL-31) or legacy plain secret files (for CLI/harness staging).
         */
        fun loadFromDirectory(profileDir: File): AndroidVpnProfile {
            val hubFile = File(profileDir, "hub.json")
            if (hubFile.isFile) {
                for (secret in REQUIRED_HUB_SECRET_FILES) {
                    val hasEnc = File(profileDir, "$secret${KeystoreSecretStore.ENC_SUFFIX}").isFile
                    val hasPlain = File(profileDir, secret).isFile
                    require(hasEnc || hasPlain) { "Missing required Hub key file: $secret" }
                }
                val vpnFile = File(profileDir, "android_vpn.json")
                val vpnText = if (vpnFile.isFile) vpnFile.readText() else null
                val parsed = parseHub(profileDir, hubFile.readText(), vpnText)
                if (parsed.noiseProfile == "ikpsk2") {
                    val hasEnc = File(profileDir, "noise-psk.key${KeystoreSecretStore.ENC_SUFFIX}").isFile
                    val hasPlain = File(profileDir, "noise-psk.key").isFile
                    require(hasEnc || hasPlain) { "Missing required Hub PSK file: noise-psk.key" }
                }
                if (parsed.cover == "tcp" || parsed.cover == "quic") {
                    require(File(profileDir, "server.cert.der").isFile) {
                        "Hub carrier '${parsed.cover}' requires server.cert.der (from ca= in Share URI)"
                    }
                }
                return parsed
            }
            val clientFile = File(profileDir, "client.json")
            require(clientFile.isFile) { "Missing ${clientFile.name} in ${profileDir.name}" }
            for (name in listOf("common.json", "noise-peer.pub")) {
                require(File(profileDir, name).isFile) { "Missing required profile file: $name" }
            }
            for (secret in REQUIRED_SECRET_FILES) {
                val hasEnc = File(profileDir, "$secret${KeystoreSecretStore.ENC_SUFFIX}").isFile
                val hasPlain = File(profileDir, secret).isFile
                require(hasEnc || hasPlain) { "Missing required key file: $secret" }
            }
            val vpnFile = File(profileDir, "android_vpn.json")
            val vpnText = if (vpnFile.isFile) vpnFile.readText() else null
            val parsed = parse(profileDir, clientFile.readText(), vpnText)
            if (parsed.isRawPacketCarrier) {
                require(File(profileDir, "server.cert.der").isFile) {
                    "Fake TCP (raw-packet) carrier requires server.cert.der (TLS CA certificate)"
                }
            }
            validateAgainstCommonPlan(parsed, File(profileDir, "common.json"))
            return parsed
        }

        /**
         * Reads the initial catalog entry's `path_mtu` (big-endian `u64` at bytes 8..16 of the
         * `L2RC` v2 binary descriptor) from `common.json`, returning `null` if unavailable.
         */
        fun readCommonPlanInitialPathMtu(commonFile: File): Int? {
            if (!commonFile.isFile) return null
            return try {
                val obj = JSONObject(commonFile.readText())
                val catalog = obj.optJSONArray("catalog") ?: return null
                val idx = obj.optInt("initial_index", 0)
                if (idx < 0 || idx >= catalog.length()) return null
                val hex = catalog.optString(idx, "").trim()
                if (hex.length < 32) return null
                // Magic "L2RC" (4c325243) + version 2 (02)
                if (!hex.substring(0, 10).equals("4c32524302", ignoreCase = true)) return null
                val mtuLong = hex.substring(16, 32).toLong(16)
                if (mtuLong in 1L..65535L) mtuLong.toInt() else null
            } catch (_: Exception) {
                null
            }
        }

        /** Verifies `client.json`'s `path_mtu` is large enough for `common.json`'s initial descriptor. */
        fun validateAgainstCommonPlan(profile: AndroidVpnProfile, commonFile: File) {
            val planMtu = readCommonPlanInitialPathMtu(commonFile) ?: return
            require(profile.pathMtu >= planMtu) {
                "path_mtu (${profile.pathMtu}) must be at least $planMtu to match common.json"
            }
        }

        fun parseCidrsText(text: String): List<Pair<String, Int>> {
            val arr = JSONArray()
            text.split(',', '\n', ';')
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .forEach { arr.put(it) }
            val out = parseCidrs(arr)
            require(out.isNotEmpty()) { "At least one CIDR route is required" }
            return out
        }

        private fun parseCidrs(array: JSONArray): List<Pair<String, Int>> {
            val out = mutableListOf<Pair<String, Int>>()
            for (i in 0 until array.length()) {
                val raw = array.getString(i).trim()
                val parts = raw.split("/")
                require(parts.size == 2) { "Invalid CIDR route: $raw" }
                val prefix = parts[1].toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid CIDR prefix in route: $raw")
                require(prefix in 0..128) { "CIDR prefix out of range: $raw" }
                out.add(parts[0] to prefix)
            }
            return out
        }
    }
}
