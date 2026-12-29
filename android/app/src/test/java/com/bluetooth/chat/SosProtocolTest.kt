package com.bluetooth.chat

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SosProtocolTest {

    @Test
    fun encodeDecodeRoundtripMatchesRustWireVector() {
        val pkt = SosProtocol.SosPacket(
            msgId = 0x1234,
            ttl = 3,
            statusFlags = SosProtocol.FLAG_TRAPPED or SosProtocol.FLAG_INJURED,
            battery = 78,
            note = "Ali K."
        )
        val raw = SosProtocol.encode(pkt)
        assertEquals(15, raw.size)
        assertTrue(raw.size <= SosProtocol.SOS_MAX_PAYLOAD_BYTES)

        val expected = byteArrayOf(
            'S'.code.toByte(), 'O'.code.toByte(), 'S'.code.toByte(), '1'.code.toByte(),
            0x12, 0x34, 0x03, 0x03, 78,
            'A'.code.toByte(), 'l'.code.toByte(), 'i'.code.toByte(),
            ' '.code.toByte(), 'K'.code.toByte(), '.'.code.toByte()
        )
        assertArrayEquals(expected, raw)

        val decoded = SosProtocol.decode(raw)
        assertNotNull(decoded)
        assertEquals(pkt, decoded)
        assertEquals("Enkaz/Mahsur • Yaralı", SosProtocol.formatStatusLabels(decoded!!.statusFlags))
    }

    @Test
    fun utf8TruncationAnd24ByteHardCap() {
        val longTurkish = "Şükrü Çağlayan Öztürk"
        val pkt = SosProtocol.SosPacket(
            msgId = 0xBEEF,
            ttl = 3,
            statusFlags = SosProtocol.FLAG_MEDICAL_WATER,
            battery = 180,
            note = longTurkish
        )
        val raw = SosProtocol.encode(pkt)
        assertTrue("Payload ${raw.size}B must fit <= 24B", raw.size <= SosProtocol.SOS_MAX_PAYLOAD_BYTES)

        val decoded = SosProtocol.decode(raw)
        assertNotNull(decoded)
        assertEquals(100, decoded!!.battery)
        assertEquals("Şükrü Çağl", decoded.note)
        assertEquals(15, decoded.note.toByteArray(Charsets.UTF_8).size)

        // 4-byte emoji truncation: 3 emojis = 12 bytes <= 15 bytes
        val emojiPkt = SosProtocol.SosPacket(
            msgId = 42,
            ttl = 2,
            statusFlags = SosProtocol.FLAG_SAFE,
            battery = 255,
            note = "🚨🚨🚨🚨🚨🚨"
        )
        val emojiRaw = SosProtocol.encode(emojiPkt)
        assertEquals(9 + 12, emojiRaw.size)
        assertEquals("🚨🚨🚨", SosProtocol.decode(emojiRaw)?.note)
    }

    @Test
    fun ttlDecrementAndRejectInvalidPayloads() {
        val p3 = SosProtocol.SosPacket(7, 3, SosProtocol.FLAG_TRAPPED, 50, "Blok B")
        val p2 = SosProtocol.decrementTtl(p3)
        assertEquals(2, p2?.ttl)
        val p1 = SosProtocol.decrementTtl(p2!!)
        assertEquals(1, p1?.ttl)
        val p0 = SosProtocol.decrementTtl(p1!!)
        assertEquals(0, p0?.ttl)
        assertNull(SosProtocol.decrementTtl(p0!!))

        // Invalid magic, too short, >24B oversized
        assertNull(SosProtocol.decode("BCHT12345".toByteArray()))
        assertNull(SosProtocol.decode("SOS112".toByteArray()))
        val oversized = ByteArray(25) { 'A'.code.toByte() }.apply {
            this[0] = 'S'.code.toByte()
            this[1] = 'O'.code.toByte()
            this[2] = 'S'.code.toByte()
            this[3] = '1'.code.toByte()
        }
        assertNull(SosProtocol.decode(oversized))
    }

    @Test
    fun seenCacheLruEvictionAndOwnSuppression() {
        val cache = SosProtocol.SosSeenCache(maxSize = 3)
        cache.registerOwn(100)
        assertFalse(cache.shouldRelay(100, 3))
        assertFalse(cache.shouldRelay(200, 0))

        assertTrue(cache.shouldRelay(1, 3))
        assertFalse(cache.shouldRelay(1, 2))
        assertTrue(cache.shouldRelay(2, 3))
        assertTrue(cache.shouldRelay(3, 3))
        assertFalse(cache.shouldRelay(100, 3))
        assertTrue(cache.shouldRelay(4, 3)) // evicts 1
        assertTrue(cache.shouldRelay(1, 3))
    }
}
