package dev.l2tunnel.android

import org.json.JSONObject

/** Non-secret Hub fields shared by the profile editor, runtime manifest and v1 links. */
data class HubTransportOptions(
    val engine: String = "swift-fec",
    val fec: String? = null,
    val compression: String = "none",
    val quicDatagram: Boolean = true,
    val quicCc: String = "bbr",
    val authority: String? = null,
    val path: String? = null,
    val fragmentHello: Boolean = false,
    val disguise: String = "legacy",
    val defense: String = "standard",
    val lowSport: Boolean = false,
    val capsule: String = "off",
    val txChannels: Int = 1,
    val rxChannels: Int = 1,
    val mapping: String = "crc32",
) {
    init {
        require(engine in AndroidVpnProfile.SUPPORTED_HUB_ENGINES) { "Invalid Hub engine" }
        val ratio = fec.orEmpty().trim().lowercase()
        if (ratio !in setOf("", "off", "none", "0")) {
            val parts = ratio.split('/', limit = 2)
            val numerator = parts.first().toUIntOrNull()
            val denominator = parts.getOrNull(1)?.toUIntOrNull()
            require(numerator != null && denominator != null && denominator in 1u..64u && numerator <= denominator) {
                "Invalid Hub FEC ratio"
            }
        }
        require(compression.trim().lowercase() in setOf("", "none", "off", "lz4")) { "Invalid Hub compression" }
        require(quicCc.trim().lowercase() in setOf("", "bbr", "cubic")) { "Invalid QUIC congestion control" }
        require(disguise.trim().lowercase() in setOf("", "legacy", "h3", "http3")) { "Invalid QUIC disguise" }
        require(defense.trim().lowercase() in setOf("", "standard", "prelude", "stun-prelude", "stun", "stun-cover", "stun-auto", "obfs")) {
            "Invalid QUIC wire defense"
        }
        require(capsule.trim().lowercase() in setOf("", "auto", "on", "true", "1", "off", "false", "0")) { "Invalid TCP capsule" }
        require(txChannels in 1..16 && rxChannels in 1..16) { "Hub MUX channels must be in 1..16" }
        require(mapping in setOf("crc32", "round-robin", "connection-round-robin", "rr")) { "Invalid MUX mapping" }
    }

    fun requiresKey(carrier: String) = carrier == "udp-obfs" || defense.trim().equals("obfs", ignoreCase = true)

    fun writeManifest(obj: JSONObject) {
        obj.put("engine", engine).put("fec", fec).put("compression", compression)
            .put("quic_datagram", quicDatagram).put("quic_cc", quicCc)
            .put("https_authority", authority).put("https_path", path)
            .put("tls_fragment_hello", fragmentHello).put("quic_disguise", disguise)
            .put("quic_wire_defense", defense).put("quic_prefer_low_sport", lowSport)
            .put("tcp_raw_capsule", capsule).put("tx_mux_channels", txChannels)
            .put("rx_mux_channels", rxChannels).put("mux_mapping", mapping)
    }

    internal fun appendTo(
        pairs: MutableList<Pair<String, String>>,
        deviceMtu: Int,
        pathMtu: Int,
        key: ByteArray?,
    ) {
        require(txChannels == 1 && rxChannels == 1 && mapping == "crc32") {
            "Hub v1 links cannot represent custom MUX settings"
        }
        fun add(name: String, value: String?, default: String? = null) {
            if (!value.isNullOrEmpty() && value != default) pairs.add(name to ShareProfileUri.percentEncode(value))
        }
        add("engine", engine, "swift-fec")
        add("fec", fec)
        add("comp", compression, "none")
        add("mtu", deviceMtu.toString(), "1500")
        add("path_mtu", pathMtu.toString(), "1400")
        if (!quicDatagram) add("quic_dg", "0")
        add("quic_cc", quicCc, "bbr")
        key?.let { add("obfs_key", ShareProfileUri.hexEncode(it)) }
        add("https_authority", authority)
        add("https_path", path)
        if (fragmentHello) add("frag_hello", "1")
        add("quic_disguise", disguise, "legacy")
        add("quic_defense", defense, "standard")
        if (lowSport) add("quic_low_sport", "1")
        add("tcp_capsule", capsule, "off")
    }

    companion object {
        internal fun fromManifest(obj: JSONObject): HubTransportOptions {
            fun text(name: String): String? = if (obj.isNull(name)) null else obj.getString(name).trim().ifEmpty { null }
            fun count(name: String) = if (obj.has(name)) obj.get(name).toString().toInt() else 1
            fun flag(name: String, default: Boolean) = if (obj.has(name)) obj.getBoolean(name) else default
            require(obj.isNull("socks_bind")) { "Hub does not provide a SOCKS listener" }
            require(text("paired_downlink_carrier") == null && text("paired_downlink_remote") == null) {
                "Android Hub currently supports one protected connection only"
            }
            return HubTransportOptions(
                engine = text("engine")?.lowercase() ?: "swift-fec",
                fec = text("fec"),
                compression = text("compression") ?: "none",
                quicDatagram = flag("quic_datagram", true),
                quicCc = text("quic_cc") ?: "bbr",
                authority = text("https_authority"),
                path = text("https_path"),
                fragmentHello = flag("tls_fragment_hello", false),
                disguise = text("quic_disguise") ?: "legacy",
                defense = text("quic_wire_defense") ?: "standard",
                lowSport = flag("quic_prefer_low_sport", false),
                // Missing fields in existing Android manifests used auto. URI v1 uses off.
                capsule = text("tcp_raw_capsule") ?: "auto",
                txChannels = count("tx_mux_channels"),
                rxChannels = count("rx_mux_channels"),
                mapping = text("mux_mapping")?.lowercase() ?: "crc32",
            )
        }

        internal fun fromLink(values: Map<String, String>): HubTransportOptions {
            fun flag(key: String, default: Boolean) = when (values[key]) {
                null -> default
                "1", "true" -> true
                "0", "false" -> false
                else -> throw IllegalArgumentException("Invalid $key flag")
            }
            fun text(key: String) = values[key]?.ifEmpty { null }
            return HubTransportOptions(
                engine = text("engine")?.trim()?.lowercase() ?: "swift-fec",
                fec = text("fec"),
                compression = text("comp") ?: "none",
                quicDatagram = flag("quic_dg", true),
                quicCc = text("quic_cc") ?: "bbr",
                authority = text("https_authority"),
                path = text("https_path"),
                fragmentHello = flag("frag_hello", false),
                disguise = text("quic_disguise") ?: "legacy",
                defense = text("quic_defense") ?: "standard",
                lowSport = flag("quic_low_sport", false),
                capsule = text("tcp_capsule") ?: "off",
            )
        }
    }
}
