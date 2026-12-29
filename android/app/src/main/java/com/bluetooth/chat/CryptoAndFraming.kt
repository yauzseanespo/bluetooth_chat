package com.bluetooth.chat

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoAndFraming {
    const val FRAME_HEADER_SIZE = 5
    const val PACKET_TYPE_HANDSHAKE: Byte = 0x01
    const val PACKET_TYPE_ENCRYPTED_MSG: Byte = 0x02
    const val PACKET_TYPE_ENCRYPTED_FILE: Byte = 0x03
    const val PACKET_TYPE_SIGNED_HANDSHAKE: Byte = 0x04
    const val MAX_TRANSFER_FILE_BYTES: Int = 256 * 1024
    const val TARGET_COMPRESSED_IMAGE_BYTES: Int = 180 * 1024
    const val CHAT_MANUFACTURER_ID: Int = 0xFFFF
    val CHAT_MANUFACTURER_MAGIC: ByteArray = "BCHT".toByteArray(Charsets.UTF_8)
    private const val FLAG_LAST_CHUNK: Byte = 0x01
    private val HANDSHAKE_DOMAIN = "btchat-hs-v1".toByteArray(Charsets.UTF_8)
    private val X25519_KDF_DOMAIN = "bluetooth_chat_x25519_v1".toByteArray(Charsets.UTF_8)
    private val SAS_DOMAIN = "btchat-sas-v1".toByteArray(Charsets.UTF_8)
    private val HISTORY_AAD = "btchat-history-aad-v1".toByteArray(Charsets.UTF_8)
    private val rng = SecureRandom()

    data class DecodedFilePayload(
        val filename: String,
        val data: ByteArray
    )

    data class SignedHandshakeHello(
        val identityPub: ByteArray,
        val ephemeralX25519Pub: ByteArray,
        val signature: ByteArray
    )

    fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { String.format(Locale.US, "%02x", it.toInt() and 0xFF) }

    fun first8Hex(bytes: ByteArray): String =
        bytesToHex(bytes.copyOfRange(0, minOf(8, bytes.size)))

    fun last8Hex(bytes: ByteArray): String =
        bytesToHex(bytes.copyOfRange(maxOf(0, bytes.size - 8), bytes.size))

    fun hexToBytes(hex: String): ByteArray? {
        val clean = hex.trim()
        if (clean.length % 2 != 0) return null
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun generateRandomKey32(): ByteArray = ByteArray(32).also { rng.nextBytes(it) }

    /**
     * Sanitizes an untrusted filename identically to Rust `sanitize_filename`.
     */
    fun sanitizeFilename(name: String): String {
        val lastSlash = maxOf(name.lastIndexOf('/'), name.lastIndexOf('\\'))
        val base = (if (lastSlash >= 0) name.substring(lastSlash + 1) else name)
            .trim()
            .trimStart('.')
        val unsafeChars = setOf(':', '*', '?', '"', '<', '>', '|', '\u0000')
        val sb = StringBuilder()
        for (ch in base) {
            if (!ch.isISOControl() && ch !in unsafeChars) {
                sb.append(ch)
            }
        }
        var cleaned = sb.toString().trim()
        while (cleaned.toByteArray(Charsets.UTF_8).size > 180 && cleaned.isNotEmpty()) {
            cleaned = cleaned.dropLast(1)
        }
        val finalName = cleaned.trim()
        return if (finalName.isEmpty()) "file.bin" else finalName
    }

    fun addressLast4(address: String): String {
        val hexChars = address.filter { it.isLetterOrDigit() }.uppercase(Locale.US)
        return if (hexChars.isEmpty()) "BLE" else hexChars.takeLast(4)
    }

    fun formatChatDeviceLabel(rawName: String?, address: String): String {
        val last4 = addressLast4(address)
        val trimmed = rawName?.trim()
        return when {
            trimmed.isNullOrEmpty() -> "Bluetooth Chat ($last4)"
            trimmed.endsWith("($last4)") -> trimmed
            else -> "$trimmed ($last4)"
        }
    }

    fun classifyScanResult(
        isConnectable: Boolean,
        isChatAdvertisement: Boolean,
        name: String?,
        showAllConnectable: Boolean
    ): ScanDeviceCategory {
        if (!isConnectable) return ScanDeviceCategory.HIDDEN
        if (isChatAdvertisement) return ScanDeviceCategory.CHAT
        if (!name.isNullOrBlank()) return ScanDeviceCategory.NAMED
        return if (showAllConnectable) ScanDeviceCategory.OTHER else ScanDeviceCategory.HIDDEN
    }

    fun formatConnectableDeviceLabel(
        category: ScanDeviceCategory,
        rawName: String?,
        address: String
    ): String = when (category) {
        ScanDeviceCategory.CHAT -> "⭐ ${formatChatDeviceLabel(rawName, address)}"
        ScanDeviceCategory.NAMED -> "🖥️ ${formatChatDeviceLabel(rawName, address)}"
        ScanDeviceCategory.OTHER -> "BLE Cihazı (${addressLast4(address)})"
        ScanDeviceCategory.HIDDEN -> ""
    }

    fun appendGroupedDebugLog(
        logs: MutableList<GroupedDebugLogEntry>,
        timeStr: String,
        message: String,
        maxSize: Int = 250
    ) {
        val last = logs.lastOrNull()
        if (last != null && last.message == message) {
            logs[logs.lastIndex] = last.copy(timeStr = timeStr, count = last.count + 1)
        } else {
            logs.add(GroupedDebugLogEntry(timeStr = timeStr, message = message, count = 1))
            val cap = maxOf(1, maxSize)
            while (logs.size > cap) {
                logs.removeAt(0)
            }
        }
    }

    fun formatGroupedDebugLog(entry: GroupedDebugLogEntry): String =
        if (entry.count > 1) {
            "[${entry.timeStr}] [${entry.count}x] ${entry.message}"
        } else {
            "[${entry.timeStr}] ${entry.message}"
        }

    fun computeControlAvailability(
        isBusyConnecting: Boolean,
        isConnected: Boolean,
        @Suppress("UNUSED_PARAMETER") isAdvertising: Boolean,
        isScanning: Boolean
    ): ControlAvailability = ControlAvailability(
        disconnectEnabled = isBusyConnecting || isConnected,
        scanEnabled = !isBusyConnecting && !isScanning,
        advertiseEnabled = !isBusyConnecting
    )

    fun hasChatManufacturerMagic(payload: ByteArray?): Boolean {
        if (payload == null || payload.size < CHAT_MANUFACTURER_MAGIC.size) return false
        for (i in CHAT_MANUFACTURER_MAGIC.indices) {
            if (payload[i] != CHAT_MANUFACTURER_MAGIC[i]) return false
        }
        return true
    }

    fun matchesChatAdvertisement(
        serviceUuids: List<UUID>?,
        chatServiceUuid: UUID,
        manufacturerPayload: ByteArray?,
        serviceDataPayload: ByteArray? = null
    ): Boolean = (serviceUuids?.contains(chatServiceUuid) == true) ||
        hasChatManufacturerMagic(manufacturerPayload) ||
        hasChatManufacturerMagic(serviceDataPayload)

    fun describeGattStatus(status: Int): String = when (status) {
        0 -> "GATT_SUCCESS (0)"
        8 -> "GATT_CONN_TIMEOUT (8)"
        19 -> "GATT_CONN_TERMINATE_PEER_USER (19)"
        22 -> "GATT_CONN_TERMINATE_LOCAL_HOST (22)"
        34 -> "GATT_CONN_LMP_TIMEOUT (34)"
        62 -> "GATT_CONN_FAIL_ESTABLISH (62)"
        133 -> "GATT_ERROR (133)"
        257 -> "GATT_FAILURE (257)"
        else -> "STATUS_$status ($status)"
    }

    fun formatServiceUuids(uuids: List<String>): String =
        if (uuids.isEmpty()) "(yok)" else uuids.joinToString(", ")

    data class BondedDeviceCandidate(
        val address: String,
        val name: String?,
        val isLeCapable: Boolean
    )

    fun selectBondedIdentityAddress(
        scannedAddress: String,
        scannedName: String?,
        bonded: List<BondedDeviceCandidate>
    ): String? {
        if (bonded.any { it.address.equals(scannedAddress, ignoreCase = true) }) {
            return null
        }
        val targetName = scannedName?.trim()
        if (targetName.isNullOrEmpty()) return null
        val nameMatches = bonded.filter {
            it.name?.trim()?.equals(targetName, ignoreCase = true) == true
        }
        val leMatches = nameMatches.filter { it.isLeCapable }
        val candidates = if (leMatches.isNotEmpty()) leMatches else nameMatches
        return if (candidates.size == 1) candidates[0].address else null
    }

    fun selectNewlyConnectedIdentityAddress(
        targetAddress: String,
        preConnectAddresses: Set<String>,
        connectedAddresses: List<String>,
        bondedAddresses: Set<String>
    ): String? {
        val targetNorm = targetAddress.uppercase(Locale.US)
        if (connectedAddresses.any { it.uppercase(Locale.US) == targetNorm }) {
            return null
        }
        val preNorm = preConnectAddresses.mapTo(HashSet()) { it.uppercase(Locale.US) }
        val bondedNorm = bondedAddresses.mapTo(HashSet()) { it.uppercase(Locale.US) }
        val newlyConnected = connectedAddresses.filter { it.uppercase(Locale.US) !in preNorm }
        return newlyConnected.firstOrNull { it.uppercase(Locale.US) in bondedNorm }
            ?: newlyConnected.firstOrNull()
            ?: connectedAddresses.firstOrNull { it.uppercase(Locale.US) in bondedNorm }
            ?: connectedAddresses.firstOrNull()
    }

    fun isSupportedImageFilename(filename: String): Boolean {
        val lower = filename.trim().lowercase(Locale.US)
        return lower.endsWith(".png") ||
            lower.endsWith(".jpg") ||
            lower.endsWith(".jpeg") ||
            lower.endsWith(".gif") ||
            lower.endsWith(".webp") ||
            lower.endsWith(".bmp") ||
            lower.endsWith(".heic")
    }

    fun isSupportedAudioFilename(filename: String): Boolean {
        val lower = filename.trim().lowercase(Locale.US)
        return lower.endsWith(".m4a") ||
            lower.endsWith(".mp4") ||
            lower.endsWith(".aac") ||
            lower.endsWith(".webm") ||
            lower.endsWith(".ogg") ||
            lower.endsWith(".opus") ||
            lower.endsWith(".wav") ||
            lower.endsWith(".mp3") ||
            lower.endsWith(".3gp")
    }

    fun formatByteSize(bytes: Int): String =
        if (bytes >= 1024) String.format(Locale.US, "%.1f KB", bytes / 1024.0) else "$bytes B"

    fun computeTransferPercent(completedFrames: Int, totalFrames: Int): Int {
        if (totalFrames <= 0 || completedFrames <= 0) return 0
        if (completedFrames >= totalFrames) return 100
        return ((completedFrames.toLong() * 100L) / totalFrames.toLong()).toInt().coerceIn(0, 100)
    }

    /**
     * Persistent Ed25519 identity key pair compatible with Rust `ed25519-dalek` (RFC 8032).
     */
    class Ed25519IdentityKeyPair(seed: ByteArray) {
        init {
            require(seed.size == 32) { "Ed25519 tohumu 32 byte olmalıdır." }
        }

        private val privateKey = Ed25519PrivateKeyParameters(seed, 0)
        val seedBytes: ByteArray = privateKey.encoded
        val publicBytes: ByteArray = privateKey.generatePublicKey().encoded

        fun sign(message: ByteArray): ByteArray {
            val signer = Ed25519Signer()
            signer.init(true, privateKey)
            signer.update(message, 0, message.size)
            return signer.generateSignature()
        }

        companion object {
            fun generate(): Ed25519IdentityKeyPair {
                val priv = Ed25519PrivateKeyParameters(rng)
                return Ed25519IdentityKeyPair(priv.encoded)
            }

            fun fromSeed(seed: ByteArray): Ed25519IdentityKeyPair = Ed25519IdentityKeyPair(seed)

            fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
                if (publicKey.size != 32 || signature.size != 64) return false
                return try {
                    val pub = Ed25519PublicKeyParameters(publicKey, 0)
                    val verifier = Ed25519Signer()
                    verifier.init(false, pub)
                    verifier.update(message, 0, message.size)
                    verifier.verifySignature(signature)
                } catch (_: Exception) {
                    false
                }
            }
        }
    }

    /**
     * Computes `SHA-256(identityPub)[0..7]` formatted as `AA:BB:CC:DD:EE:FF:00:11`.
     */
    fun identityFingerprint(identityPub: ByteArray): String {
        require(identityPub.size == 32) { "Ed25519 açık anahtarı 32 byte olmalıdır." }
        val digest = MessageDigest.getInstance("SHA-256").digest(identityPub)
        return (0 until 8).joinToString(":") { i ->
            String.format(Locale.US, "%02X", digest[i].toInt() and 0xFF)
        }
    }

    /**
     * Ephemeral X25519 key pair compatible byte-for-byte with Rust `x25519-dalek`
     * and `SHA-256("bluetooth_chat_x25519_v1" || shared_secret)` key derivation.
     */
    class X25519KeyPair private constructor(
        private val privateKey: X25519PrivateKeyParameters
    ) {
        constructor() : this(X25519PrivateKeyParameters(rng))

        val publicBytes: ByteArray = privateKey.generatePublicKey().encoded

        companion object {
            fun fromSecretBytes(secretBytes: ByteArray): X25519KeyPair {
                require(secretBytes.size == 32) { "X25519 gizli anahtarı 32 byte olmalıdır." }
                return X25519KeyPair(X25519PrivateKeyParameters(secretBytes, 0))
            }
        }

        fun deriveSharedAesKey(peerPublicBytes: ByteArray): ByteArray {
            require(peerPublicBytes.size == 32) { "X25519 açık anahtarı 32 byte olmalıdır." }
            val peerPub = X25519PublicKeyParameters(peerPublicBytes, 0)
            val agreement = X25519Agreement()
            agreement.init(privateKey)
            val sharedSecret = ByteArray(32)
            try {
                agreement.calculateAgreement(peerPub, sharedSecret, 0)
            } catch (e: IllegalStateException) {
                throw SecurityException(
                    "Geçersiz X25519 açık anahtarı (düşük mertebeli / tümü sıfır paylaşılan sır).",
                    e
                )
            }
            if (sharedSecret.all { it == 0.toByte() }) {
                throw SecurityException("Geçersiz X25519 açık anahtarı (düşük mertebeli / tümü sıfır paylaşılan sır).")
            }

            val sha256 = MessageDigest.getInstance("SHA-256")
            sha256.update(X25519_KDF_DOMAIN)
            sha256.update(sharedSecret)
            return sha256.digest()
        }
    }

    /**
     * Computes the exact same symmetric 6-digit SAS code as Rust `compute_sas_code`
     * using unsigned lexicographical ordering of the two 32-byte X25519 public keys.
     */
    fun computeSasCode(localPub: ByteArray, peerPub: ByteArray, sharedKey: ByteArray): String {
        require(localPub.size == 32 && peerPub.size == 32 && sharedKey.size == 32)
        val cmp = compareUnsigned(localPub, peerPub)
        val (first, second) = if (cmp <= 0) localPub to peerPub else peerPub to localPub

        val sha256 = MessageDigest.getInstance("SHA-256")
        sha256.update(SAS_DOMAIN)
        sha256.update(first)
        sha256.update(second)
        sha256.update(sharedKey)
        val d = sha256.digest()

        val u32 = ((d[0].toLong() and 0xFF) shl 24) or
            ((d[1].toLong() and 0xFF) shl 16) or
            ((d[2].toLong() and 0xFF) shl 8) or
            (d[3].toLong() and 0xFF)
        val code = u32 % 1_000_000L
        return String.format(Locale.US, "%06d", code)
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val len = minOf(a.size, b.size)
        for (i in 0 until len) {
            val ua = a[i].toInt() and 0xFF
            val ub = b[i].toInt() and 0xFF
            if (ua != ub) return ua - ub
        }
        return a.size - b.size
    }

    /**
     * 64-packet sliding-window anti-replay guard matching Rust `ReplayGuard`.
     */
    class ReplayGuard {
        private var highestSeq: Long = 0L
        private var windowBitmap: Long = 0L

        @Synchronized
        fun reset() {
            highestSeq = 0L
            windowBitmap = 0L
        }

        @Synchronized
        fun accept(seq: Long): Boolean {
            if (seq <= 0L) return false
            return if (seq > highestSeq) {
                val shift = seq - highestSeq
                windowBitmap = if (shift >= 64L) 1L else (windowBitmap shl shift.toInt()) or 1L
                highestSeq = seq
                true
            } else {
                val diff = highestSeq - seq
                if (diff >= 64L) return false
                val mask = 1L shl diff.toInt()
                if ((windowBitmap and mask) != 0L) return false
                windowBitmap = windowBitmap or mask
                true
            }
        }
    }

    /** `0x01 || 32-byte X25519 Public Key` (33 bytes). */
    fun encodeHandshakePacket(publicKey: ByteArray): ByteArray {
        require(publicKey.size == 32) { "X25519 açık anahtarı 32 byte olmalıdır." }
        return byteArrayOf(PACKET_TYPE_HANDSHAKE) + publicKey
    }

    /**
     * `0x04 || Ed25519 identityPub (32B) || X25519 ephemeralPub (32B) || Ed25519 signature (64B)`
     * over `HANDSHAKE_DOMAIN || ephemeralPub` (exact 129 bytes).
     */
    fun encodeSignedHandshakePacket(
        identity: Ed25519IdentityKeyPair,
        ephemeralX25519Pub: ByteArray
    ): ByteArray {
        require(ephemeralX25519Pub.size == 32) { "X25519 açık anahtarı 32 byte olmalıdır." }
        val payloadToSign = HANDSHAKE_DOMAIN + ephemeralX25519Pub
        val sig = identity.sign(payloadToSign)
        require(sig.size == 64) { "Ed25519 imzası 64 byte olmalıdır." }
        return byteArrayOf(PACKET_TYPE_SIGNED_HANDSHAKE) +
            identity.publicBytes +
            ephemeralX25519Pub +
            sig
    }

    fun encodeSignedHandshakePacket(
        identity: Ed25519IdentityKeyPair,
        kx: X25519KeyPair
    ): ByteArray = encodeSignedHandshakePacket(identity, kx.publicBytes)

    /**
     * Parses and verifies a 129-byte `0x04` signed handshake packet.
     * Throws `SecurityException` if the Ed25519 signature is invalid.
     */
    fun decodeAndVerifySignedHandshake(fullPacket: ByteArray): SignedHandshakeHello {
        require(fullPacket.size == 129 && fullPacket[0] == PACKET_TYPE_SIGNED_HANDSHAKE) {
            "Geçersiz 0x04 imzalı el sıkışma paketi."
        }
        val identityPub = fullPacket.copyOfRange(1, 33)
        val ephemeralX25519Pub = fullPacket.copyOfRange(33, 65)
        val signature = fullPacket.copyOfRange(65, 129)
        val signedPayload = HANDSHAKE_DOMAIN + ephemeralX25519Pub
        if (!Ed25519IdentityKeyPair.verify(identityPub, signedPayload, signature)) {
            throw SecurityException("Ed25519 el sıkışma imzası geçersiz (olası MITM)!")
        }
        return SignedHandshakeHello(
            identityPub = identityPub,
            ephemeralX25519Pub = ephemeralX25519Pub,
            signature = signature
        )
    }

    /**
     * `0x02 || 8-byte Counter (BE) || 12-byte Nonce || AES-256-GCM Ciphertext+Tag`
     * with the 8-byte counter bound as AES-GCM AAD.
     */
    fun encodeEncryptedPacket(key: ByteArray, seq: Long, plaintext: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 için 32 byte anahtar gerekir." }
        require(seq > 0L) { "Mesaj sayacı 0'dan büyük olmalıdır." }
        val seqBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(seq).array()
        val nonce = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(seqBytes)
        val ciphertext = cipher.doFinal(plaintext)
        return byteArrayOf(PACKET_TYPE_ENCRYPTED_MSG) + seqBytes + nonce + ciphertext
    }

    /**
     * Verifies AES-GCM tag + 8-byte AAD counter first, then checks `replayGuard` so forged
     * packets cannot advance the anti-replay window.
     */
    fun decryptEncryptedPacket(
        key: ByteArray,
        payloadAfterTypeByte: ByteArray,
        replayGuard: ReplayGuard
    ): ByteArray {
        require(key.size == 32) { "AES-256 için 32 byte anahtar gerekir." }
        require(payloadAfterTypeByte.size >= 20) { "Şifreli paket 8-byte sayaç + 12-byte nonce içermiyor." }
        val seqBytes = payloadAfterTypeByte.copyOfRange(0, 8)
        val seq = ByteBuffer.wrap(seqBytes).order(ByteOrder.BIG_ENDIAN).long
        val nonce = payloadAfterTypeByte.copyOfRange(8, 20)
        val ciphertext = payloadAfterTypeByte.copyOfRange(20, payloadAfterTypeByte.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(seqBytes)
        val plaintext = cipher.doFinal(ciphertext)

        if (!replayGuard.accept(seq)) {
            throw SecurityException("Tekrarlanan (replay) paket engellendi (seq=$seq)")
        }
        return plaintext
    }

    /**
     * `0x03 || 8-byte Counter (BE) || 12-byte Nonce || AES-256-GCM(2B nameLen BE || UTF-8 name || fileBytes)`
     * with 9-byte domain-separated AAD (`0x03 || 8-byte Counter BE`), wire-compatible with Rust `bluetooth_core`.
     */
    fun encodeEncryptedFilePacket(
        key: ByteArray,
        seq: Long,
        filename: String,
        fileBytes: ByteArray
    ): ByteArray {
        require(key.size == 32) { "AES-256 için 32 byte anahtar gerekir." }
        require(seq > 0L) { "Mesaj sayacı 0'dan büyük olmalıdır." }
        require(fileBytes.isNotEmpty()) { "Boş dosya gönderilemez." }
        require(fileBytes.size <= MAX_TRANSFER_FILE_BYTES) {
            "Dosya boyutu BLE limitini aşıyor (${fileBytes.size} > $MAX_TRANSFER_FILE_BYTES)."
        }

        val cleanName = sanitizeFilename(filename)
        val nameBytes = cleanName.toByteArray(Charsets.UTF_8)
        require(nameBytes.size in 1..65535) { "Geçersiz dosya adı uzunluğu." }

        val inner = ByteBuffer.allocate(2 + nameBytes.size + fileBytes.size)
            .order(ByteOrder.BIG_ENDIAN)
            .putShort(nameBytes.size.toShort())
            .put(nameBytes)
            .put(fileBytes)
            .array()

        val seqBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(seq).array()
        val aad = byteArrayOf(PACKET_TYPE_ENCRYPTED_FILE) + seqBytes
        val nonce = ByteArray(12).also { rng.nextBytes(it) }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(inner)
        return byteArrayOf(PACKET_TYPE_ENCRYPTED_FILE) + seqBytes + nonce + ciphertext
    }

    /**
     * Decrypts a `0x03` encrypted file packet (after stripping the leading `0x03` type byte),
     * verifies 9-byte domain-separated AAD (`0x03 || seq`) + `replayGuard`, and unpacks `(filename, data)`.
     */
    fun decryptEncryptedFilePacket(
        key: ByteArray,
        payloadAfterTypeByte: ByteArray,
        replayGuard: ReplayGuard
    ): DecodedFilePayload {
        require(key.size == 32) { "AES-256 için 32 byte anahtar gerekir." }
        require(payloadAfterTypeByte.size >= 20) { "Şifreli dosya paketi çok kısa." }

        val seqBytes = payloadAfterTypeByte.copyOfRange(0, 8)
        val seq = ByteBuffer.wrap(seqBytes).order(ByteOrder.BIG_ENDIAN).long
        val aad = byteArrayOf(PACKET_TYPE_ENCRYPTED_FILE) + seqBytes
        val nonce = payloadAfterTypeByte.copyOfRange(8, 20)
        val ciphertext = payloadAfterTypeByte.copyOfRange(20, payloadAfterTypeByte.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val inner = cipher.doFinal(ciphertext)

        if (!replayGuard.accept(seq)) {
            throw SecurityException("Tekrarlanan (replay) dosya paketi engellendi (seq=$seq)")
        }

        require(inner.size >= 3) { "Çözülen dosya verisi çok kısa." }
        val nameLen = ByteBuffer.wrap(inner, 0, 2).order(ByteOrder.BIG_ENDIAN).short.toInt() and 0xFFFF
        require(nameLen > 0 && inner.size >= 2 + nameLen) { "Dosya adı uzunluğu geçersiz." }
        val rawName = String(inner, 2, nameLen, Charsets.UTF_8)
        val cleanName = sanitizeFilename(rawName)
        val data = inner.copyOfRange(2 + nameLen, inner.size)
        require(data.size <= MAX_TRANSFER_FILE_BYTES) { "Alınan dosya boyutu limiti aşıyor." }
        return DecodedFilePayload(cleanName, data)
    }

    /**
     * Encrypts UTF-8 chat history bytes at rest using AES-256-GCM (`12-byte Nonce || Ciphertext+Tag`).
     */
    fun encryptLocalHistory(storageKey: ByteArray, plainBytes: ByteArray): ByteArray {
        require(storageKey.size == 32) { "Depolama anahtarı 32 byte olmalıdır." }
        val nonce = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(storageKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(HISTORY_AAD)
        val ct = cipher.doFinal(plainBytes)
        return nonce + ct
    }

    /**
     * Decrypts an encrypted local chat history blob (`12-byte Nonce || Ciphertext+Tag`).
     */
    fun decryptLocalHistory(storageKey: ByteArray, blob: ByteArray): ByteArray {
        require(storageKey.size == 32) { "Depolama anahtarı 32 byte olmalıdır." }
        require(blob.size >= 28) { "Şifreli geçmiş verisi geçersiz." }
        val nonce = blob.copyOfRange(0, 12)
        val ct = blob.copyOfRange(12, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(storageKey, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(HISTORY_AAD)
        return cipher.doFinal(ct)
    }

    fun chunkMessage(data: ByteArray, maxPacketSize: Int = 20): List<ByteArray> {
        require(maxPacketSize > FRAME_HEADER_SIZE) { "MTU > $FRAME_HEADER_SIZE olmalıdır." }
        val maxPayload = maxPacketSize - FRAME_HEADER_SIZE
        val total = if (data.isEmpty()) 1 else (data.size + maxPayload - 1) / maxPayload
        val frames = ArrayList<ByteArray>(total)

        if (data.isEmpty()) {
            val bb = ByteBuffer.allocate(FRAME_HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            bb.put(FLAG_LAST_CHUNK)
            bb.putShort(0)
            bb.putShort(1)
            frames.add(bb.array())
            return frames
        }

        var offset = 0
        var seq = 0
        while (offset < data.size) {
            val end = minOf(offset + maxPayload, data.size)
            val sliceLen = end - offset
            val flags: Byte = if (seq + 1 == total) FLAG_LAST_CHUNK else 0
            val bb = ByteBuffer.allocate(FRAME_HEADER_SIZE + sliceLen).order(ByteOrder.LITTLE_ENDIAN)
            bb.put(flags)
            bb.putShort(seq.toShort())
            bb.putShort(total.toShort())
            bb.put(data, offset, sliceLen)
            frames.add(bb.array())
            offset = end
            seq++
        }
        return frames
    }
}

class FrameAssembler(
    private val timeoutMs: Long = 10_000L,
    private val maxTotalDurationMs: Long = 180_000L
) {
    companion object {
        const val MAX_FRAME_CHUNKS = 20_000
    }

    private var expectedTotal: Int? = null
    private var receivedCount = 0
    private var slots: Array<ByteArray?> = emptyArray()
    private var startedAtMs: Long = 0L
    private var lastChunkAtMs: Long = 0L

    @Synchronized
    fun reset() {
        expectedTotal = null
        receivedCount = 0
        slots = emptyArray()
        startedAtMs = 0L
        lastChunkAtMs = 0L
    }

    @Synchronized
    fun pushChunk(frame: ByteArray): ByteArray? {
        if (frame.size < CryptoAndFraming.FRAME_HEADER_SIZE) return null
        val now = System.currentTimeMillis()
        if (expectedTotal != null &&
            (now - lastChunkAtMs > timeoutMs || now - startedAtMs > maxTotalDurationMs)
        ) {
            reset()
        }

        val bb = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN)
        bb.get() // flags
        val seq = bb.short.toInt() and 0xFFFF
        val total = bb.short.toInt() and 0xFFFF
        if (total == 0 || total > MAX_FRAME_CHUNKS || seq >= total) return null

        val payload = frame.copyOfRange(CryptoAndFraming.FRAME_HEADER_SIZE, frame.size)
        if (expectedTotal == null) {
            expectedTotal = total
            slots = arrayOfNulls(total)
            startedAtMs = now
        } else if (expectedTotal != total) {
            // Previous message likely lost a packet; start assembling the new message cleanly.
            reset()
            expectedTotal = total
            slots = arrayOfNulls(total)
            startedAtMs = now
        }
        lastChunkAtMs = now

        if (slots[seq] == null) {
            slots[seq] = payload
            receivedCount++
        }

        if (receivedCount == total) {
            val totalBytes = slots.sumOf { it?.size ?: 0 }
            val result = ByteArray(totalBytes)
            var pos = 0
            for (slot in slots) {
                if (slot != null) {
                    System.arraycopy(slot, 0, result, pos, slot.size)
                    pos += slot.size
                }
            }
            reset()
            return result
        }
        return null
    }
}

enum class PeerTrustStatus {
    UNVERIFIED,
    TRUSTED,
    KEY_MISMATCH
}

enum class ScanDeviceCategory {
    CHAT,
    NAMED,
    OTHER,
    HIDDEN
}

data class GroupedDebugLogEntry(
    val timeStr: String,
    val message: String,
    val count: Int = 1
)

data class ControlAvailability(
    val disconnectEnabled: Boolean,
    val scanEnabled: Boolean,
    val advertiseEnabled: Boolean
)

class TrustedPeersStore(private val storageFile: File) {
    private val peers = LinkedHashMap<String, ByteArray>()

    init {
        loadFromFile()
    }

    private fun normalizeAddress(address: String): String = address.trim().uppercase(Locale.US)

    @Synchronized
    private fun loadFromFile() {
        peers.clear()
        if (!storageFile.exists()) return
        try {
            for (line in storageFile.readLines(Charsets.UTF_8)) {
                val trimmed = line.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                val eq = trimmed.indexOf('=')
                if (eq <= 0) continue
                val addr = normalizeAddress(trimmed.substring(0, eq))
                val hex = trimmed.substring(eq + 1).trim()
                if (addr.isEmpty() || hex.length != 64) continue
                val key = CryptoAndFraming.hexToBytes(hex) ?: continue
                if (key.size == 32) {
                    peers[addr] = key
                }
            }
        } catch (_: Exception) {
        }
    }

    @Synchronized
    private fun saveToFile() {
        storageFile.parentFile?.mkdirs()
        val content = peers.entries.joinToString("\n") { (addr, key) ->
            "$addr=${CryptoAndFraming.bytesToHex(key)}"
        }
        storageFile.writeText(if (content.isEmpty()) "" else "$content\n", Charsets.UTF_8)
    }

    @Synchronized
    fun check(address: String, peerIdentityPub: ByteArray): PeerTrustStatus {
        require(peerIdentityPub.size == 32) { "Ed25519 açık anahtarı 32 byte olmalıdır." }
        val saved = peers[normalizeAddress(address)] ?: return PeerTrustStatus.UNVERIFIED
        return if (saved.contentEquals(peerIdentityPub)) {
            PeerTrustStatus.TRUSTED
        } else {
            PeerTrustStatus.KEY_MISMATCH
        }
    }

    @Synchronized
    fun approve(address: String, peerIdentityPub: ByteArray) {
        require(peerIdentityPub.size == 32) { "Ed25519 açık anahtarı 32 byte olmalıdır." }
        val norm = normalizeAddress(address)
        require(norm.isNotEmpty()) { "Cihaz adresi boş olamaz." }
        peers[norm] = peerIdentityPub.copyOf()
        saveToFile()
    }
}
