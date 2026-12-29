package com.bluetooth.chat

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction

/**
 * Connectionless 31-byte BLE Legacy Advertising SOS Beacon protocol.
 * Wire-compatible byte-for-byte with Rust `core/src/sos.rs`.
 *
 * Legacy BLE PDU budget:
 *   3B Flags AD + 2B AD len/type + 2B Company ID (0xFFFF) + max 24B payload = 31 bytes.
 */
object SosProtocol {
    const val SOS_MANUFACTURER_ID: Int = 0xFFFF
    val SOS_MAGIC: ByteArray = "SOS1".toByteArray(Charsets.UTF_8)
    const val SOS_HEADER_BYTES: Int = 9
    const val SOS_MAX_NOTE_BYTES: Int = 15
    const val SOS_MAX_PAYLOAD_BYTES: Int = SOS_HEADER_BYTES + SOS_MAX_NOTE_BYTES // 24B
    const val SOS_DEFAULT_TTL: Int = 3
    const val SOS_SEEN_CAPACITY: Int = 50

    const val FLAG_TRAPPED: Int = 0x01
    const val FLAG_INJURED: Int = 0x02
    const val FLAG_MEDICAL_WATER: Int = 0x04
    const val FLAG_SAFE: Int = 0x08

    data class SosPacket(
        val msgId: Int,
        val ttl: Int = SOS_DEFAULT_TTL,
        val statusFlags: Int,
        val battery: Int,
        val note: String
    )

    /**
     * Truncates `input` so its UTF-8 encoding is at most `maxBytes` bytes without splitting
     * multi-byte UTF-8 characters (safe for Turkish letters & emojis).
     */
    fun truncateUtf8Bytes(input: String, maxBytes: Int = SOS_MAX_NOTE_BYTES): ByteArray {
        val trimmed = input.trim()
        if (trimmed.isEmpty() || maxBytes <= 0) return ByteArray(0)
        val raw = trimmed.toByteArray(Charsets.UTF_8)
        if (raw.size <= maxBytes) return raw

        val sb = StringBuilder()
        var used = 0
        var i = 0
        while (i < trimmed.length) {
            val cp = trimmed.codePointAt(i)
            val charCount = Character.charCount(cp)
            val cpBytes = trimmed.substring(i, i + charCount).toByteArray(Charsets.UTF_8).size
            if (used + cpBytes > maxBytes) break
            sb.appendCodePoint(cp)
            used += cpBytes
            i += charCount
        }
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    fun truncateUtf8String(input: String, maxBytes: Int = SOS_MAX_NOTE_BYTES): String =
        String(truncateUtf8Bytes(input, maxBytes), Charsets.UTF_8)

    /**
     * Encodes an `SosPacket` into a Manufacturer Specific Data payload guaranteed to be
     * `9..=24` bytes (so the full BLE Legacy Advertising PDU never exceeds 31 bytes).
     */
    fun encode(packet: SosPacket): ByteArray {
        val noteBytes = truncateUtf8Bytes(packet.note, SOS_MAX_NOTE_BYTES)
        val totalLen = SOS_HEADER_BYTES + noteBytes.size
        val bb = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        bb.put(SOS_MAGIC)
        bb.putShort((packet.msgId and 0xFFFF).toShort())
        bb.put((packet.ttl.coerceIn(0, 255)).toByte())
        bb.put((packet.statusFlags and 0xFF).toByte())
        bb.put((packet.battery.coerceIn(0, 100)).toByte())
        bb.put(noteBytes)
        return bb.array()
    }

    /**
     * Decodes a BLE Manufacturer Specific Data payload (`0xFFFF`) into an `SosPacket`,
     * or returns `null` if magic, length, or UTF-8 validation fails.
     */
    fun decode(bytes: ByteArray?): SosPacket? {
        if (bytes == null || bytes.size < SOS_HEADER_BYTES || bytes.size > SOS_MAX_PAYLOAD_BYTES) {
            return null
        }
        for (i in SOS_MAGIC.indices) {
            if (bytes[i] != SOS_MAGIC[i]) return null
        }
        val msgId = ((bytes[4].toInt() and 0xFF) shl 8) or (bytes[5].toInt() and 0xFF)
        val ttl = bytes[6].toInt() and 0xFF
        val statusFlags = bytes[7].toInt() and 0xFF
        val battery = (bytes[8].toInt() and 0xFF).coerceIn(0, 100)
        val noteBytes = bytes.copyOfRange(SOS_HEADER_BYTES, bytes.size)
        val note = try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(noteBytes)).toString()
        } catch (_: Exception) {
            return null
        }
        return SosPacket(
            msgId = msgId,
            ttl = ttl,
            statusFlags = statusFlags,
            battery = battery,
            note = note
        )
    }

    /** Returns a copy with `ttl - 1`, or `null` if `ttl <= 0`. */
    fun decrementTtl(packet: SosPacket): SosPacket? {
        if (packet.ttl <= 0) return null
        return packet.copy(ttl = packet.ttl - 1)
    }

    fun formatStatusLabels(flags: Int): String {
        val labels = ArrayList<String>(4)
        if ((flags and FLAG_TRAPPED) != 0) labels.add("Enkaz/Mahsur")
        if ((flags and FLAG_INJURED) != 0) labels.add("Yaralı")
        if ((flags and FLAG_MEDICAL_WATER) != 0) labels.add("Tıbbi/Su")
        if ((flags and FLAG_SAFE) != 0) labels.add("Güvenli")
        return if (labels.isEmpty()) "Acil Yardım" else labels.joinToString(" • ")
    }

    fun rssiProximityLabel(rssi: Int): String = when {
        rssi >= -60 -> "Çok Yakın"
        rssi >= -75 -> "Yakın"
        rssi >= -90 -> "Orta"
        else -> "Uzak"
    }

    /**
     * Thread-safe bounded LRU seen-message cache (default 50 entries) preventing mesh flood loops.
     */
    class SosSeenCache(private val maxSize: Int = SOS_SEEN_CAPACITY) {
        private val seenOrder = LinkedHashSet<Int>()
        private val ownIds = HashSet<Int>()

        @Synchronized
        fun registerOwn(msgId: Int) {
            val id = msgId and 0xFFFF
            ownIds.add(id)
            markSeen(id)
        }

        @Synchronized
        fun isOwn(msgId: Int): Boolean = ownIds.contains(msgId and 0xFFFF)

        @Synchronized
        fun contains(msgId: Int): Boolean = seenOrder.contains(msgId and 0xFFFF)

        @Synchronized
        fun markSeen(msgId: Int): Boolean {
            val id = msgId and 0xFFFF
            if (seenOrder.contains(id)) return false
            if (seenOrder.size >= maxSize.coerceAtLeast(1)) {
                val oldest = seenOrder.iterator().next()
                seenOrder.remove(oldest)
            }
            seenOrder.add(id)
            return true
        }

        @Synchronized
        fun shouldRelay(msgId: Int, ttl: Int): Boolean {
            val id = msgId and 0xFFFF
            if (ttl <= 0 || ownIds.contains(id)) return false
            return markSeen(id)
        }

        @Synchronized
        fun clear() {
            seenOrder.clear()
            ownIds.clear()
        }
    }
}
