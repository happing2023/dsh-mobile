package com.clarklevis.dsh.android

import androidx.test.platform.app.InstrumentationRegistry
import com.clarklevis.dsh.android.platform.OkHttpGatewayTransport
import okhttp3.Request
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.IOException

class LanCertificateDeviceTest {
    @Test fun pinnedGatewayRejectsWrongPinAndAcceptsPairedCertificate() {
        val tls = InstrumentationRegistry.getArguments().getString("gatewayTls")
        assumeTrue(tls != null)
        val port = requireNotNull(tls).substringBefore(':')
        val endpoint = "wss://127.0.0.1:$port/ws/mobile"
        fun call(pin: String): Int {
            val client = OkHttpGatewayTransport.secureClient(OkHttpGatewayTransport.defaultClient(), endpoint, pin)
            return client.newCall(Request.Builder().url(endpoint).build()).execute().use { it.code }
        }
        assertTrue(runCatching { call("$port:" + "00".repeat(32)) }.exceptionOrNull() is IOException)
        assertEquals(404, call(tls))
        assertTrue(runCatching {
            OkHttpGatewayTransport.secureClient(OkHttpGatewayTransport.defaultClient(), "ws://192.168.0.1:3081/ws/mobile", tls)
        }.isFailure)
    }
}
