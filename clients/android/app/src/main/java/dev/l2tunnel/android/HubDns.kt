package dev.l2tunnel.android

import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.CancellationSignal
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** Parse without network I/O. Bracketed IPv6 literals continue through the native numeric path. */
internal fun hubDnsHost(remote: String): String? {
    val port = remote.substringAfterLast(':', "")
    require(port.all { it in '0'..'9' } && (port.toIntOrNull() ?: 0) in 1..65535) { "Invalid Hub port" }
    val name = remote.substringBeforeLast(':')
    if (name.startsWith('[') && name.endsWith(']')) {
        val literal = name.drop(1).dropLast(1)
        require(':' in literal && literal.matches(Regex("[0-9a-fA-F:.]+")) &&
            runCatching { InetAddress.getByName(literal) }.isSuccess) { "Invalid IPv6 endpoint" }
        return null
    }
    val host = name.removeSuffix(".")
    val parts = host.split('.')
    if (host.all { it in '0'..'9' || it == '.' }) {
        require(name == host && parts.size == 4 && parts.all {
            it.toIntOrNull()?.let { n -> n in 0..255 && n.toString() == it } == true
        }) { "Invalid Hub IPv4 address" }
        return null
    }
    require(host.length <= 253 && parts.all { part ->
        part.length in 1..63 && part.first() != '-' && part.last() != '-' &&
            part.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }
    } && host.any { it.isLetter() }) { "Invalid Hub DNS hostname" }
    return name
}

/** Never fall back to process-default DNS while a VPN owns the default route. */
@Suppress("DEPRECATION")
internal fun underlyingLookup(cm: ConnectivityManager, host: String): ByteArray? {
    val active = cm.activeNetwork
    val links = cm.allNetworks.mapNotNull { link ->
        val caps = cm.getNetworkCapabilities(link) ?: return@mapNotNull null
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        ) return@mapNotNull null
        link to (if (link == active) 2 else if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 1 else 0)
    }.sortedByDescending { it.second }
    for ((network, _) in links.take(2)) {
        val address = runCatching {
            val answers = if (Build.VERSION.SDK_INT >= 29) queryA(network, host)
                else network.getAllByName(host).toList()
            answers.filterIsInstance<Inet4Address>().firstOrNull { !it.isAnyLocalAddress && !it.isMulticastAddress }
        }.getOrNull()
        if (address != null) return address.address
    }
    return null
}

@androidx.annotation.RequiresApi(29)
private fun queryA(network: Network, host: String): List<InetAddress> {
    val result = CompletableFuture<List<InetAddress>>()
    val cancel = CancellationSignal()
    try {
        DnsResolver.getInstance().query(
            network, host, DnsResolver.TYPE_A, DnsResolver.FLAG_NO_CACHE_LOOKUP,
            { it.run() }, cancel,
            object : DnsResolver.Callback<List<InetAddress>> {
                override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                    result.complete(if (rcode == 0) answer else emptyList())
                }
                override fun onError(error: DnsResolver.DnsException) {
                    result.complete(emptyList())
                }
            },
        )
        return result.get(1500, TimeUnit.MILLISECONDS)
    } finally {
        cancel.cancel()
    }
}
