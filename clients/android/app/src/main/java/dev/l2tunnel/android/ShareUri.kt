package dev.l2tunnel.android

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Byte-exact Kotlin codecs for the shared `l2tunnel://v1/connect?...` (1-to-1 Common v1)
 * and `l2tunnel://v1/hub-connect?...` (multi-client Hub v2) URI formats
 * (`crates/l2tunnel-client-core/src/local/share_uri.rs`).
 *
 * Public URIs contain ONLY non-secret connection & server trust parameters (`peer`/`remote`,
 * `cover`/`carrier`, `noise`, `peer_pub`/`server_pub`, TLS trust parameters, MTUs, `tun`,
 * `routes`, `dns`). Private secrets (`adm`, `key`, `member`, `psk`) are included ONLY on
 * explicit opt-in and never logged.
 */
data class ShareSecrets(
    val admission: ByteArray? = null,
    val noisePrivate: ByteArray? = null,
    val memberPk8: ByteArray? = null,
    val noisePsk: ByteArray? = null,
) {
    val isEmpty: Boolean
        get() = admission == null && noisePrivate == null && memberPk8 == null && noisePsk == null

    fun zeroize() {
        admission?.fill(0)
        noisePrivate?.fill(0)
        memberPk8?.fill(0)
        noisePsk?.fill(0)
    }

    override fun toString(): String =
        "ShareSecrets(adm=${admission != null}, key=${noisePrivate != null}, member=${memberPk8 != null}, psk=${noisePsk != null})"
}

data class ShareProfileUri(
    val name: String? = null,
    val layer: String? = null,
    val carrier: String? = null,
    val peer: String,
    val cover: String = "quic-like",
    val noise: String = "ik",
    val peerPub: ByteArray? = null,
    val sni: String? = null,
    val serverName: String? = null,
    val serverPin: ByteArray? = null,
    val caDer: ByteArray? = null,
    val clientBind: String? = null,
    val tunMtu: Int = 1500,
    val pathMtu: Int = 1500,
    val handshakeSeconds: Int = 30,
    val tun: String? = null,
    val routes: List<String> = emptyList(),
    val dns: List<String> = emptyList(),
    val tuneRepair: String? = null,
    val tuneDeviceMtu: String? = null,
    val tunePathMtu: String? = null,
    val secrets: ShareSecrets = ShareSecrets(),
) {
    val effectiveCarrier: String
        get() = if (carrier.isNullOrBlank() || carrier == "udp") cover else carrier

    fun encode(): String {
        validate()
        val pairs = ArrayList<Pair<String, String>>()
        if (!name.isNullOrBlank()) pairs.add("name" to percentEncode(name))
        if (!layer.isNullOrBlank() && !layer.equals("tun", ignoreCase = true)) {
            pairs.add("layer" to layer.lowercase())
        }
        if (!carrier.isNullOrBlank() && carrier != "udp") pairs.add("carrier" to carrier)
        pairs.add("peer" to percentEncode(peer))
        pairs.add("cover" to cover)
        pairs.add("noise" to noise)
        peerPub?.let { pairs.add("peer_pub" to hexEncode(it)) }
        if (!sni.isNullOrBlank()) pairs.add("sni" to percentEncode(sni))
        if (!serverName.isNullOrBlank()) pairs.add("server_name" to percentEncode(serverName))
        serverPin?.let { pairs.add("pin" to hexEncode(it)) }
        caDer?.let { pairs.add("ca" to base64UrlEncode(it)) }
        if (!clientBind.isNullOrBlank()) pairs.add("bind" to percentEncode(clientBind))
        if (tunMtu != 1500) pairs.add("mtu" to tunMtu.toString())
        if (pathMtu != 1500) pairs.add("path_mtu" to pathMtu.toString())
        if (handshakeSeconds != 30) pairs.add("hs" to handshakeSeconds.toString())
        if (!tun.isNullOrBlank()) pairs.add("tun" to percentEncode(tun))
        if (routes.isNotEmpty()) pairs.add("routes" to percentEncode(routes.joinToString(",")))
        if (dns.isNotEmpty()) pairs.add("dns" to percentEncode(dns.joinToString(",")))
        if (!tuneRepair.isNullOrBlank()) pairs.add("tune_repair" to percentEncode(tuneRepair.trim()))
        if (!tuneDeviceMtu.isNullOrBlank()) pairs.add("tune_device_mtu" to percentEncode(tuneDeviceMtu.trim()))
        if (!tunePathMtu.isNullOrBlank()) pairs.add("tune_path_mtu" to percentEncode(tunePathMtu.trim()))
        secrets.admission?.let { pairs.add("adm" to hexEncode(it)) }
        secrets.noisePrivate?.let { pairs.add("key" to hexEncode(it)) }
        secrets.memberPk8?.let { pairs.add("member" to base64UrlEncode(it)) }
        secrets.noisePsk?.let { pairs.add("psk" to hexEncode(it)) }
        val encoded = PREFIX + "?" + pairs.joinToString("&") { "${it.first}=${it.second}" }
        require(encoded.length <= MAX_URI_BYTES) { "Encoded share URI exceeds $MAX_URI_BYTES bytes" }
        return encoded
    }

    fun validate() {
        if (layer != null) {
            if (!layer.equals("tun", ignoreCase = true) && !layer.equals("tap", ignoreCase = true)) {
                throw UnsupportedLayerException("Unsupported share URI layer: $layer (expected tun or tap)")
            }
        }
        if (carrier != null) {
            require(carrier in SUPPORTED_CARRIERS) { "Unsupported share URI carrier: $carrier" }
        }
        require(peer.isNotBlank() && peer.contains(':') && !peer.any { it.isWhitespace() }) {
            "peer must be a valid host:port"
        }
        require(cover in AndroidVpnProfile.SUPPORTED_COVERS) { "Unsupported UDP cover: $cover" }
        require(noise in AndroidVpnProfile.SUPPORTED_NOISE) { "Unsupported Noise profile: $noise" }
        if (sni != null) {
            require(sni.isNotBlank() && sni.length <= 253 && !sni.any { it.isWhitespace() }) {
                "Invalid cover SNI DNS name: $sni"
            }
        }
        if (serverName != null) {
            require(serverName.isNotBlank() && serverName.length <= 253 && !serverName.any { it.isWhitespace() }) {
                "Invalid server_name"
            }
        }
        if (serverPin != null) require(serverPin.size == 32) { "pin must be 32 bytes" }
        if (caDer != null) {
            require(caDer.size in 1..MAX_CA_DER_BYTES) { "CA DER certificate length out of bounds" }
        }
        if (clientBind != null) {
            require(clientBind.isNotBlank() && clientBind.contains(':') && !clientBind.any { it.isWhitespace() }) {
                "Invalid client_bind IP:port: $clientBind"
            }
        }
        require(tunMtu in 1280..65519) { "mtu must be in 1280..65519" }
        require(pathMtu in 1280..65535) { "path_mtu must be in 1280..65535" }
        require(handshakeSeconds in 1..120) { "hs must be in 1..120" }
        if (peerPub != null) require(peerPub.size == 32) { "peer_pub must be 32 bytes" }
        if (secrets.admission != null) require(secrets.admission.size == 32) { "adm must be 32 bytes" }
        if (secrets.noisePrivate != null) require(secrets.noisePrivate.size == 32) { "key must be 32 bytes" }
        if (secrets.noisePsk != null) {
            require(secrets.noisePsk.size == 32) { "psk must be 32 bytes" }
            require(noise == "ikpsk2") { "psk requires noise=ikpsk2" }
        }
        if (secrets.memberPk8 != null) {
            require(secrets.memberPk8.size in 32..MAX_MEMBER_DER_BYTES) {
                "member PKCS#8 length out of bounds"
            }
        }
        if (!tun.isNullOrBlank()) validateCidr(tun)
        routes.forEach { validateCidr(it) }
    }

    fun toAndroidVpnProfile(profileDir: File): AndroidVpnProfile {
        val (tunAddr, tunPrefix) = if (!tun.isNullOrBlank()) {
            val parts = tun.split('/')
            parts[0] to parts[1].toInt()
        } else {
            AndroidVpnProfile.DEFAULT_TUN_ADDRESS to AndroidVpnProfile.DEFAULT_TUN_PREFIX
        }
        val parsedRoutes = if (routes.isNotEmpty()) {
            AndroidVpnProfile.parseCidrsText(routes.joinToString(","))
        } else {
            AndroidVpnProfile.DEFAULT_ROUTES
        }
        val effectiveLayer = layer?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: "tun"
        val effectiveCarrier = if (carrier.equals("raw-packet", ignoreCase = true)) "raw-packet" else "udp"
        return AndroidVpnProfile(
            profileDir = profileDir,
            cover = cover,
            udpBind = clientBind ?: "0.0.0.0:0",
            udpPeer = peer,
            pathMtu = pathMtu,
            tunMtu = tunMtu,
            noiseProfile = noise,
            handshakeSeconds = handshakeSeconds,
            tuneRepair = tuneRepair,
            tuneDeviceMtu = tuneDeviceMtu,
            tunePathMtu = tunePathMtu,
            tunAddress = tunAddr,
            tunPrefixLength = tunPrefix,
            routes = parsedRoutes,
            dnsServers = dns,
            layer = effectiveLayer,
            carrier = effectiveCarrier,
            tapDevice = if (effectiveLayer == "tap") AndroidVpnProfile.DEFAULT_TAP_DEVICE else null,
            rawSni = sni,
            rawServerName = serverName,
            rawServerPinSha256 = serverPin?.let { hexEncode(it) },
        )
    }

    companion object {
        const val PREFIX = "l2tunnel://v1/connect"
        const val MAX_URI_BYTES = 16_384
        const val MAX_MEMBER_DER_BYTES = 256
        const val MAX_CA_DER_BYTES = 4_096
        private val SUPPORTED_CARRIERS = setOf(
            "udp", "udp-obfs", "openvpn-like", "tcp", "https", "quic", "raw-packet",
        )
        private val KNOWN_KEYS = setOf(
            "name", "carrier", "peer", "cover", "noise", "peer_pub", "sni", "server_name",
            "pin", "ca", "bind", "mtu", "path_mtu", "hs", "tun", "routes", "dns",
            "tune_repair", "tune_device_mtu", "tune_path_mtu", "layer", "adm", "key",
            "member", "psk",
        )

        fun decode(raw: String): ShareProfileUri {
            val trimmed = raw.trim()
            require(trimmed.isNotEmpty() && trimmed.length <= MAX_URI_BYTES) {
                "Share URI is empty or exceeds $MAX_URI_BYTES byte limit"
            }
            require(trimmed.all { it.code in 0x20..0x7E }) { "Share URI must be printable ASCII" }
            val hashIdx = trimmed.indexOf('#')
            val withoutFrag = if (hashIdx >= 0) trimmed.substring(0, hashIdx) else trimmed
            val fragment = if (hashIdx >= 0) percentDecode(trimmed.substring(hashIdx + 1)) else null
            val qIdx = withoutFrag.indexOf('?')
            require(qIdx > 0) { "Share URI missing query parameters" }
            val head = withoutFrag.substring(0, qIdx)
            if (head.equals(HubShareUri.PREFIX, ignoreCase = true)) {
                throw IllegalArgumentException(
                    "Hub v2 share URI (${HubShareUri.PREFIX}) uses the multi-client hub protocol " +
                        "(decode via HubShareUri.decode or import with l2tunnelctl hub import / Desktop UI)",
                )
            }
            require(head.equals(PREFIX, ignoreCase = true)) {
                "Unsupported share URI prefix (expected $PREFIX?...)"
            }
            val query = withoutFrag.substring(qIdx + 1)
            val map = LinkedHashMap<String, String>()
            for (pair in query.split('&')) {
                if (pair.isEmpty()) continue
                val eq = pair.indexOf('=')
                require(eq > 0) { "Malformed query parameter: $pair" }
                val key = pair.substring(0, eq).lowercase()
                val value = percentDecode(pair.substring(eq + 1))
                require(key in KNOWN_KEYS) { "Unknown query parameter: $key" }
                require(!map.containsKey(key)) { "Duplicate query parameter: $key" }
                map[key] = value
            }
            val rawLayer = map["layer"]?.trim()?.lowercase()
            val layer = when {
                rawLayer.isNullOrEmpty() || rawLayer == "tun" -> null
                rawLayer == "tap" -> "tap"
                else -> throw UnsupportedLayerException(
                    "layer=\"$rawLayer\" is unsupported in share URIs (expected tun or tap)",
                )
            }
            val peer = map["peer"] ?: throw IllegalArgumentException("Missing required peer=host:port")
            val name = (map["name"] ?: fragment)?.trim()?.ifEmpty { null }
            val carrier = map["carrier"]?.trim()?.takeIf { it.isNotEmpty() && it != "udp" }
            val cover = map["cover"] ?: "quic-like"
            val noise = map["noise"] ?: "ik"
            val peerPub = map["peer_pub"]?.let { ProfileStore.parseHex32(it) }
            val sni = map["sni"]?.trim()?.ifEmpty { null }
            val serverName = map["server_name"]?.trim()?.ifEmpty { null }
            val serverPin = map["pin"]?.let { ProfileStore.parseHex32(it) }
            val caDer = map["ca"]?.let { base64UrlDecode(it) }
            val clientBind = map["bind"]?.trim()?.ifEmpty { null }
            val tunMtu = map["mtu"]?.toIntOrNull() ?: if (map.containsKey("mtu")) {
                throw IllegalArgumentException("Invalid mtu")
            } else {
                1500
            }
            val pathMtu = map["path_mtu"]?.toIntOrNull() ?: if (map.containsKey("path_mtu")) {
                throw IllegalArgumentException("Invalid path_mtu")
            } else {
                1500
            }
            val hs = map["hs"]?.toIntOrNull() ?: if (map.containsKey("hs")) {
                throw IllegalArgumentException("Invalid hs")
            } else {
                30
            }
            val tun = map["tun"]?.trim()?.ifEmpty { null }
            val routes = map["routes"]
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
            val dns = map["dns"]
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
            val tuneRepair = map["tune_repair"]?.trim()?.ifEmpty { null }
            val tuneDeviceMtu = map["tune_device_mtu"]?.trim()?.ifEmpty { null }
            val tunePathMtu = map["tune_path_mtu"]?.trim()?.ifEmpty { null }
            val secrets = ShareSecrets(
                admission = map["adm"]?.let { ProfileStore.parseHex32(it) },
                noisePrivate = map["key"]?.let { ProfileStore.parseHex32(it) },
                memberPk8 = map["member"]?.let { base64UrlDecode(it) },
                noisePsk = map["psk"]?.let { ProfileStore.parseHex32(it) },
            )
            val parsed = ShareProfileUri(
                name = name,
                layer = layer,
                carrier = carrier,
                peer = peer,
                cover = cover,
                noise = noise,
                peerPub = peerPub,
                sni = sni,
                serverName = serverName,
                serverPin = serverPin,
                caDer = caDer,
                clientBind = clientBind,
                tunMtu = tunMtu,
                pathMtu = pathMtu,
                handshakeSeconds = hs,
                tun = tun,
                routes = routes,
                dns = dns,
                tuneRepair = tuneRepair,
                tuneDeviceMtu = tuneDeviceMtu,
                tunePathMtu = tunePathMtu,
                secrets = secrets,
            )
            parsed.validate()
            return parsed
        }

        internal fun validateCidr(raw: String) {
            val parts = raw.split('/')
            require(parts.size == 2) { "Invalid CIDR: $raw" }
            val prefix = parts[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid CIDR prefix: $raw")
            require(prefix in 0..128) { "CIDR prefix out of range: $raw" }
        }

        fun hexEncode(bytes: ByteArray): String =
            bytes.joinToString("") { "%02x".format(it) }

        internal fun percentEncode(input: String): String {
            val sb = StringBuilder(input.length)
            for (b in input.toByteArray(StandardCharsets.UTF_8)) {
                val c = b.toInt() and 0xFF
                val unreserved = (c in 'a'.code..'z'.code) ||
                    (c in 'A'.code..'Z'.code) ||
                    (c in '0'.code..'9'.code) ||
                    c == '-'.code || c == '_'.code || c == '.'.code || c == '~'.code
                if (unreserved) {
                    sb.append(c.toChar())
                } else {
                    sb.append(String.format("%%%02X", c))
                }
            }
            return sb.toString()
        }

        internal fun percentDecode(input: String): String {
            val out = ByteArrayOutputStream(input.length)
            var i = 0
            while (i < input.length) {
                when (val ch = input[i]) {
                    '%' -> {
                        require(i + 2 < input.length) { "Truncated percent-encoding" }
                        val hi = Character.digit(input[i + 1], 16)
                        val lo = Character.digit(input[i + 2], 16)
                        require(hi >= 0 && lo >= 0) { "Invalid percent-encoding" }
                        out.write((hi shl 4) or lo)
                        i += 3
                    }
                    '+' -> {
                        out.write(' '.code)
                        i += 1
                    }
                    else -> {
                        out.write(ch.code)
                        i += 1
                    }
                }
            }
            return String(out.toByteArray(), StandardCharsets.UTF_8)
        }

        internal fun base64UrlEncode(bytes: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        internal fun base64UrlDecode(text: String): ByteArray =
            Base64.getUrlDecoder().decode(text.trimEnd('='))
    }
}

/**
 * Optional explicit-opt-in secret credentials inside a multi-client hub provisioning URI
 * (`l2tunnel://v1/hub-connect?...`).
 */
data class HubShareSecrets(
    val noisePrivate: ByteArray? = null,
    val memberPk8: ByteArray? = null,
    val noisePsk: ByteArray? = null,
    val obfsKey: ByteArray? = null,
) {
    val isEmpty: Boolean
        get() = noisePrivate == null && memberPk8 == null && noisePsk == null && obfsKey == null

    fun zeroize() {
        noisePrivate?.fill(0)
        memberPk8?.fill(0)
        noisePsk?.fill(0)
        obfsKey?.fill(0)
    }

    override fun toString(): String =
        "HubShareSecrets(key=${noisePrivate != null}, member=${memberPk8 != null}, psk=${noisePsk != null})"
}

/**
 * Byte-exact Kotlin codec for `l2tunnel://v1/hub-connect?...` multi-client Hub v2 URIs
 * (matching `HubShareProfile` in `crates/l2tunnel-client-core/src/local/share_uri.rs`).
 */
data class HubShareUri(
    val name: String? = null,
    val layer: String,
    val carrier: String,
    val remote: String,
    val noise: String = "ik",
    val serverPub: ByteArray,
    val device: String? = null,
    val sni: String? = null,
    val serverName: String? = null,
    val serverPin: ByteArray? = null,
    val caDer: ByteArray? = null,
    val handshakeSeconds: Int = 15,
    val tun: String? = null,
    val routes: List<String> = emptyList(),
    val dns: List<String> = emptyList(),
    val secrets: HubShareSecrets = HubShareSecrets(),
    val transport: HubTransportOptions = HubTransportOptions(),
    val deviceMtu: Int = 1500,
    val pathMtu: Int = 1400,
) {
    /** Reject L2 TAP hub URIs when targeting Android `VpnService` (L3 TUN only). */
    fun requireAndroidTunLayer() {
        if (!layer.equals("tun", ignoreCase = true)) {
            throw UnsupportedLayerException(
                "layer=\"$layer\" is unsupported on Android VpnService (TUN L3 only)",
            )
        }
    }

    /** Convert a validated TUN (`layer="tun"`) or root TAP (`layer="tap"`) Hub Share URI into an [`AndroidVpnProfile`]. */
    fun toAndroidVpnProfile(profileDir: File): AndroidVpnProfile {
        val normLayer = layer.trim().lowercase()
        if (normLayer !in AndroidVpnProfile.SUPPORTED_LAYERS) {
            throw UnsupportedLayerException("Unsupported Hub layer \"$layer\" (expected tun or tap)")
        }
        val (tunAddr, tunPrefix) = if (!tun.isNullOrBlank()) {
            val parts = tun.split('/')
            parts[0] to parts[1].toInt()
        } else {
            AndroidVpnProfile.DEFAULT_TUN_ADDRESS to AndroidVpnProfile.DEFAULT_TUN_PREFIX
        }
        val parsedRoutes = if (routes.isNotEmpty()) {
            AndroidVpnProfile.parseCidrsText(routes.joinToString(","))
        } else {
            AndroidVpnProfile.DEFAULT_ROUTES
        }
        return AndroidVpnProfile(
            profileDir = profileDir,
            cover = carrier,
            udpBind = "0.0.0.0:0",
            udpPeer = remote,
            pathMtu = pathMtu,
            tunMtu = deviceMtu,
            hubTransport = transport,
            noiseProfile = noise,
            handshakeSeconds = handshakeSeconds,
            tuneRepair = null,
            tunAddress = tunAddr,
            tunPrefixLength = tunPrefix,
            routes = parsedRoutes,
            dnsServers = dns,
            layer = normLayer,
            carrier = carrier,
            tapDevice = if (normLayer == "tap") device ?: AndroidVpnProfile.DEFAULT_TAP_DEVICE else null,
            isHub = true,
            hubServerPubHex = ShareProfileUri.hexEncode(serverPub),
            hubSni = sni,
            hubServerName = serverName,
            hubServerPinSha256 = serverPin?.let { ShareProfileUri.hexEncode(it) },
        )
    }

    fun validate() {
        require(layer in SUPPORTED_LAYERS) { "Invalid hub share URI layer '$layer' (expected tap|tun)" }
        require(carrier in SUPPORTED_CARRIERS) { "Unsupported hub share URI carrier '$carrier'" }
        require(remote.isNotBlank() && remote.contains(':') && !remote.any { it.isWhitespace() }) {
            "remote must be a non-empty host:port"
        }
        require(hubDnsHost(remote) == null || (layer == "tun" && carrier == "quic")) {
            "Hub DNS endpoints require QUIC and TUN"
        }
        require(noise in SUPPORTED_NOISE) { "Unsupported Noise profile: $noise" }
        require(deviceMtu in 1280..9000 && pathMtu in 1200..1500) { "Invalid Hub MTU" }
        secrets.obfsKey?.let { require(it.size == 32 && it.any { b -> b.toInt() != 0 }) { "Invalid Hub obfuscation key" } }
        require(serverPub.size == 32) { "server_pub must be 32 bytes" }
        if (device != null) {
            require(
                device.isNotEmpty() &&
                    device.length <= 15 &&
                    device.all { it.isLetterOrDigit() || it == '-' || it == '_' || it == '.' },
            ) { "Invalid device name: $device" }
        }
        if (sni != null) {
            require(sni.isNotBlank() && sni.length <= 253 && !sni.any { it.isWhitespace() }) {
                "Invalid cover SNI DNS name: $sni"
            }
        }
        if (serverName != null) {
            require(serverName.isNotBlank() && serverName.length <= 253 && !serverName.any { it.isWhitespace() }) {
                "Invalid server_name"
            }
        }
        if (serverPin != null) require(serverPin.size == 32) { "pin must be 32 bytes" }
        if (caDer != null) {
            require(caDer.size in 1..ShareProfileUri.MAX_CA_DER_BYTES) {
                "CA DER certificate length out of bounds"
            }
        }
        require(handshakeSeconds in 1..120) { "hs must be in 1..120" }
        if (!tun.isNullOrBlank()) ShareProfileUri.validateCidr(tun)
        routes.forEach { ShareProfileUri.validateCidr(it) }
        if (secrets.noisePrivate != null) require(secrets.noisePrivate.size == 32) { "key must be 32 bytes" }
        if (secrets.memberPk8 != null) {
            require(secrets.memberPk8.size in 32..ShareProfileUri.MAX_MEMBER_DER_BYTES) {
                "member PKCS#8 length out of bounds"
            }
        }
        if (secrets.noisePsk != null) {
            require(secrets.noisePsk.size == 32) { "psk must be 32 bytes" }
            require(noise == "ikpsk2") { "psk requires noise=ikpsk2" }
        }
    }

    fun encode(): String {
        validate()
        val pairs = ArrayList<Pair<String, String>>()
        if (!name.isNullOrBlank()) pairs.add("name" to ShareProfileUri.percentEncode(name))
        pairs.add("layer" to layer)
        pairs.add("carrier" to carrier)
        pairs.add("remote" to ShareProfileUri.percentEncode(remote))
        pairs.add("noise" to noise)
        pairs.add("server_pub" to ShareProfileUri.hexEncode(serverPub))
        if (!device.isNullOrBlank()) pairs.add("device" to ShareProfileUri.percentEncode(device))
        if (!sni.isNullOrBlank()) pairs.add("sni" to ShareProfileUri.percentEncode(sni))
        if (!serverName.isNullOrBlank()) pairs.add("server_name" to ShareProfileUri.percentEncode(serverName))
        serverPin?.let { pairs.add("pin" to ShareProfileUri.hexEncode(it)) }
        caDer?.let { pairs.add("ca" to ShareProfileUri.base64UrlEncode(it)) }
        if (handshakeSeconds != 15) pairs.add("hs" to handshakeSeconds.toString())
        if (!tun.isNullOrBlank()) pairs.add("tun" to ShareProfileUri.percentEncode(tun))
        if (routes.isNotEmpty()) pairs.add("routes" to ShareProfileUri.percentEncode(routes.joinToString(",")))
        if (dns.isNotEmpty()) pairs.add("dns" to ShareProfileUri.percentEncode(dns.joinToString(",")))
        transport.appendTo(pairs, deviceMtu, pathMtu, secrets.obfsKey)
        secrets.noisePrivate?.let { pairs.add("key" to ShareProfileUri.hexEncode(it)) }
        secrets.memberPk8?.let { pairs.add("member" to ShareProfileUri.base64UrlEncode(it)) }
        secrets.noisePsk?.let { pairs.add("psk" to ShareProfileUri.hexEncode(it)) }
        val encoded = PREFIX + "?" + pairs.joinToString("&") { "${it.first}=${it.second}" }
        require(encoded.length <= ShareProfileUri.MAX_URI_BYTES) {
            "Encoded hub share URI exceeds ${ShareProfileUri.MAX_URI_BYTES} bytes"
        }
        return encoded
    }

    companion object {
        const val PREFIX = "l2tunnel://v1/hub-connect"
        private val SUPPORTED_LAYERS = setOf("tap", "tun")
        private val SUPPORTED_CARRIERS = AndroidVpnProfile.SUPPORTED_HUB_CARRIERS
        private val SUPPORTED_NOISE = setOf("ik", "ikpsk2")
        private val KNOWN_KEYS = setOf(
            "name", "layer", "carrier", "remote", "noise", "server_pub", "device",
            "sni", "server_name", "pin", "ca", "hs", "tun", "routes", "dns",
            "engine", "fec", "comp", "mtu", "path_mtu", "quic_dg", "quic_cc",
            "obfs_key", "https_authority", "https_path", "frag_hello",
            "quic_disguise", "quic_defense", "quic_low_sport", "tcp_capsule",
            "key", "member", "psk",
        )

        fun decode(raw: String): HubShareUri {
            val trimmed = raw.trim()
            require(trimmed.isNotEmpty() && trimmed.length <= ShareProfileUri.MAX_URI_BYTES) {
                "Hub share URI is empty or exceeds ${ShareProfileUri.MAX_URI_BYTES} byte limit"
            }
            require(trimmed.all { it.code in 0x20..0x7E }) { "Hub share URI must be printable ASCII" }
            val hashIdx = trimmed.indexOf('#')
            val withoutFrag = if (hashIdx >= 0) trimmed.substring(0, hashIdx) else trimmed
            val fragment = if (hashIdx >= 0) ShareProfileUri.percentDecode(trimmed.substring(hashIdx + 1)) else null
            val qIdx = withoutFrag.indexOf('?')
            require(qIdx > 0) { "Hub share URI missing query parameters" }
            val head = withoutFrag.substring(0, qIdx)
            require(head.equals(PREFIX, ignoreCase = true)) {
                "Unsupported hub share URI prefix (expected $PREFIX?...)"
            }
            val query = withoutFrag.substring(qIdx + 1)
            val map = LinkedHashMap<String, String>()
            for (pair in query.split('&')) {
                if (pair.isEmpty()) continue
                val eq = pair.indexOf('=')
                require(eq > 0) { "Malformed query parameter: $pair" }
                val key = pair.substring(0, eq).lowercase()
                val value = ShareProfileUri.percentDecode(pair.substring(eq + 1))
                require(key in KNOWN_KEYS) { "Unknown query parameter: $key" }
                require(!map.containsKey(key)) { "Duplicate query parameter: $key" }
                map[key] = value
            }
            val layer = map["layer"] ?: throw IllegalArgumentException("Missing required layer=tap|tun")
            val carrier = map["carrier"] ?: throw IllegalArgumentException("Missing required carrier=")
            val remote = map["remote"] ?: throw IllegalArgumentException("Missing required remote=host:port")
            val serverPubHex = map["server_pub"] ?: throw IllegalArgumentException("Missing required server_pub=<64-hex>")
            val serverPub = ProfileStore.parseHex32(serverPubHex)
            val name = (map["name"] ?: fragment)?.trim()?.ifEmpty { null }
            val noise = map["noise"] ?: "ik"
            val device = map["device"]?.trim()?.ifEmpty { null }
            val sni = map["sni"]?.trim()?.ifEmpty { null }
            val serverName = map["server_name"]?.trim()?.ifEmpty { null }
            val serverPin = map["pin"]?.let { ProfileStore.parseHex32(it) }
            val caDer = map["ca"]?.let { ShareProfileUri.base64UrlDecode(it) }
            val hs = map["hs"]?.toIntOrNull() ?: if (map.containsKey("hs")) {
                throw IllegalArgumentException("Invalid hs")
            } else {
                15
            }
            val tun = map["tun"]?.trim()?.ifEmpty { null }
            val routes = map["routes"]
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
            val dns = map["dns"]
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList()
            val transport = HubTransportOptions.fromLink(map)
            val secrets = HubShareSecrets(
                obfsKey = map["obfs_key"]?.let { ProfileStore.parseHex32(it) },
                noisePrivate = map["key"]?.let { ProfileStore.parseHex32(it) },
                memberPk8 = map["member"]?.let { ShareProfileUri.base64UrlDecode(it) },
                noisePsk = map["psk"]?.let { ProfileStore.parseHex32(it) },
            )
            val parsed = HubShareUri(
                transport = transport,
                deviceMtu = map["mtu"]?.toInt() ?: 1500,
                pathMtu = map["path_mtu"]?.toInt() ?: 1400,
                name = name,
                layer = layer,
                carrier = carrier,
                remote = remote,
                noise = noise,
                serverPub = serverPub,
                device = device,
                sni = sni,
                serverName = serverName,
                serverPin = serverPin,
                caDer = caDer,
                handshakeSeconds = hs,
                tun = tun,
                routes = routes,
                dns = dns,
                secrets = secrets,
            )
            parsed.validate()
            return parsed
        }
    }
}

/** Dispatches either `l2tunnel://v1/connect?...` or `l2tunnel://v1/hub-connect?...`. */
sealed class AnyShareUri {
    data class Common(val profile: ShareProfileUri) : AnyShareUri()
    data class Hub(val profile: HubShareUri) : AnyShareUri()

    companion object {
        fun decode(raw: String): AnyShareUri {
            val trimmed = raw.trim()
            val hashIdx = trimmed.indexOf('#')
            val withoutFrag = if (hashIdx >= 0) trimmed.substring(0, hashIdx) else trimmed
            val qIdx = withoutFrag.indexOf('?')
            val head = if (qIdx >= 0) withoutFrag.substring(0, qIdx) else withoutFrag
            return when {
                head.equals(HubShareUri.PREFIX, ignoreCase = true) -> Hub(HubShareUri.decode(trimmed))
                head.equals(ShareProfileUri.PREFIX, ignoreCase = true) -> Common(ShareProfileUri.decode(trimmed))
                else -> throw IllegalArgumentException(
                    "Unsupported share URI prefix (expected ${ShareProfileUri.PREFIX}?... or ${HubShareUri.PREFIX}?...)",
                )
            }
        }
    }
}
