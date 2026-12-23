package dev.l2tunnel.android

import android.net.LocalSocket
import android.net.LocalSocketAddress
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.DataInputStream
import java.util.UUID
import org.junit.Assert.assertArrayEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class HubDnsInstrumentedTest {
    @Test
    fun brokerReturnsFreshAnswersAndNeverReusesAFailedAnswer() {
        val name = "l2t-test-" + UUID.randomUUID()
        val host = "home.example.test"
        var address: ByteArray? = null
        FdBrokerServer(name, { false }, { null }, {}, lookup = { if (it == host) address else null }).use { broker ->
            broker.start()
            fun ask(query: String): ByteArray = LocalSocket().use { socket ->
                socket.connect(LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT))
                socket.soTimeout = 4000
                val bytes = query.toByteArray(Charsets.US_ASCII)
                socket.outputStream.write(byteArrayOf(68, bytes.size.toByte()) + bytes)
                ByteArray(5).also { DataInputStream(socket.inputStream).readFully(it) }
            }
            val unavailable = byteArrayOf(48, 0, 0, 0, 0)
            assertArrayEquals(unavailable, ask(host))
            address = byteArrayOf(192.toByte(), 0, 2, 11)
            assertArrayEquals(byteArrayOf(49) + address!!, ask(host))
            address = null
            assertArrayEquals(unavailable, ask(host))
            address = byteArrayOf(192.toByte(), 0, 2, 33)
            assertArrayEquals(byteArrayOf(49) + address!!, ask(host))
            assertArrayEquals(unavailable, ask("other.example.test"))
        }
    }
}
