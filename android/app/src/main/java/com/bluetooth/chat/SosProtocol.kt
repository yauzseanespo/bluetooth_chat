package com.bluetooth.chat

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Connectionless 31-byte BLE Legacy Advertising SOS Beacon protocol.
 * Wire-compatible byte-for-byte with Rust `core/src/sos.rs`.
 *
 * Legacy BLE PDU budget:
 *   3B Flags AD + 2B AD len/type + 2B Company ID (0xFFFF) + max 24B payload = 31 bytes.
 *
 * Supports both:
 *   - `SOS1` (no GPS): 9B header + up to 15B UTF-8 note = 9..=24 bytes.
 *   - `SOS2` (with GPS): 9B header + 6B quantized WGS-84 GPS (~1.2–2.4m) + up to 9B UTF-8 note = 15..=24 bytes.
 */
object SosProtocol {
    const val SOS_MANUFACTURER_ID: Int = 0xFFFF
    val SOS_MAGIC: ByteArray = "SOS1".toByteArray(Charsets.UTF_8)
    val SOS2_MAGIC: ByteArray = "SOS2".toByteArray(Charsets.UTF_8)
    const val SOS_HEADER_BYTES: Int = 9
    const val SOS_GPS_BYTES: Int = 6
    const val SOS2_HEADER_BYTES: Int = SOS_HEADER_BYTES + SOS_GPS_BYTES // 15B
    const val SOS_MAX_NOTE_BYTES: Int = 15
    const val SOS2_MAX_NOTE_BYTES: Int = 9
    const val SOS_MAX_PAYLOAD_BYTES: Int = SOS_HEADER_BYTES + SOS_MAX_NOTE_BYTES // 24B
    private const val GPS_U24_MAX: Double = 16_777_215.0
    const val SOS_DEFAULT_TTL: Int = 3
    const val SOS_SEEN_CAPACITY: Int = 50

    const val FLAG_TRAPPED: Int = 0x01
    const val FLAG_INJURED: Int = 0x02
    const val FLAG_MEDICAL_WATER: Int = 0x04
    const val FLAG_SAFE: Int = 0x08

    data class SosLocation(
        val lat: Double,
        val lon: Double
    ) {
        fun isValid(): Boolean =
            lat.isFinite() && lon.isFinite() && lat in -90.0..90.0 && lon in -180.0..180.0

        fun formatCoords(): String =
            String.format(Locale.US, "%.5f, %.5f", lat, lon)

        fun encode6Bytes(): ByteArray {
            val clampedLat = if (lat.isFinite()) lat.coerceIn(-90.0, 90.0) else 0.0
            val clampedLon = if (lon.isFinite()) lon.coerceIn(-180.0, 180.0) else 0.0
            val latQ = ((((clampedLat + 90.0) / 180.0) * GPS_U24_MAX).roundToInt()).coerceIn(0, 0xFFFFFF)
            val lonQ = ((((clampedLon + 180.0) / 360.0) * GPS_U24_MAX).roundToInt()).coerceIn(0, 0xFFFFFF)
            return byteArrayOf(
                ((latQ ushr 16) and 0xFF).toByte(),
                ((latQ ushr 8) and 0xFF).toByte(),
                (latQ and 0xFF).toByte(),
                ((lonQ ushr 16) and 0xFF).toByte(),
                ((lonQ ushr 8) and 0xFF).toByte(),
                (lonQ and 0xFF).toByte()
            )
        }

        companion object {
            fun decode6Bytes(bytes: ByteArray, offset: Int = 0): SosLocation? {
                if (bytes.size < offset + SOS_GPS_BYTES) return null
                val latQ = ((bytes[offset].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
                    (bytes[offset + 2].toInt() and 0xFF)
                val lonQ = ((bytes[offset + 3].toInt() and 0xFF) shl 16) or
                    ((bytes[offset + 4].toInt() and 0xFF) shl 8) or
                    (bytes[offset + 5].toInt() and 0xFF)
                val lat = (latQ.toDouble() / GPS_U24_MAX) * 180.0 - 90.0
                val lon = (lonQ.toDouble() / GPS_U24_MAX) * 360.0 - 180.0
                return SosLocation(lat, lon)
            }
        }
    }

    data class SosPacket(
        val msgId: Int,
        val ttl: Int = SOS_DEFAULT_TTL,
        val statusFlags: Int,
        val battery: Int,
        val note: String,
        val location: SosLocation? = null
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
        return sb.toString().trimEnd().toByteArray(Charsets.UTF_8)
    }

    fun truncateUtf8String(input: String, maxBytes: Int = SOS_MAX_NOTE_BYTES): String =
        String(truncateUtf8Bytes(input, maxBytes), Charsets.UTF_8)

    /**
     * Encodes an `SosPacket` into a Manufacturer Specific Data payload guaranteed to be
     * `9..=24` bytes (`SOS1`) or `15..=24` bytes (`SOS2` with GPS), never exceeding the 31-byte BLE PDU cap.
     */
    fun encode(packet: SosPacket): ByteArray {
        val validLoc = packet.location?.takeIf { it.isValid() }
        if (validLoc != null) {
            val noteBytes = truncateUtf8Bytes(packet.note, SOS2_MAX_NOTE_BYTES)
            val totalLen = SOS2_HEADER_BYTES + noteBytes.size
            val bb = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
            bb.put(SOS2_MAGIC)
            bb.putShort((packet.msgId and 0xFFFF).toShort())
            bb.put((packet.ttl.coerceIn(0, 255)).toByte())
            bb.put((packet.statusFlags and 0xFF).toByte())
            bb.put((packet.battery.coerceIn(0, 100)).toByte())
            bb.put(validLoc.encode6Bytes())
            bb.put(noteBytes)
            return bb.array()
        }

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
     * Decodes a BLE Manufacturer Specific Data payload (`0xFFFF`) into an `SosPacket` (`SOS1` or `SOS2`),
     * or returns `null` if magic, length, or UTF-8 validation fails.
     */
    fun decode(bytes: ByteArray?): SosPacket? {
        if (bytes == null || bytes.size < SOS_HEADER_BYTES || bytes.size > SOS_MAX_PAYLOAD_BYTES) {
            return null
        }
        val isV1 = SOS_MAGIC.indices.all { bytes[it] == SOS_MAGIC[it] }
        val isV2 = !isV1 && SOS2_MAGIC.indices.all { bytes[it] == SOS2_MAGIC[it] }
        if (!isV1 && !isV2) return null

        val msgId = ((bytes[4].toInt() and 0xFF) shl 8) or (bytes[5].toInt() and 0xFF)
        val ttl = bytes[6].toInt() and 0xFF
        val statusFlags = bytes[7].toInt() and 0xFF
        val battery = (bytes[8].toInt() and 0xFF).coerceIn(0, 100)

        val location: SosLocation?
        val noteOffset: Int
        if (isV2) {
            if (bytes.size < SOS2_HEADER_BYTES) return null
            location = SosLocation.decode6Bytes(bytes, SOS_HEADER_BYTES) ?: return null
            noteOffset = SOS2_HEADER_BYTES
        } else {
            location = null
            noteOffset = SOS_HEADER_BYTES
        }

        val noteBytes = bytes.copyOfRange(noteOffset, bytes.size)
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
            note = note,
            location = location
        )
    }

    /** Returns true when a packet represents an emergency (anything other than Safe-only). */
    fun isEmergencyFlags(flags: Int): Boolean {
        val safeOnly = (flags and FLAG_SAFE) != 0 &&
            (flags and (FLAG_TRAPPED or FLAG_INJURED or FLAG_MEDICAL_WATER)) == 0
        return !safeOnly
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
