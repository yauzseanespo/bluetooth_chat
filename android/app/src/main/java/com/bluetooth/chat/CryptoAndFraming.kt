package com.bluetooth.chat

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoAndFraming {
    const val FRAME_HEADER_SIZE = 5
    const val PACKET_TYPE_HANDSHAKE: Byte = 0x01
    const val PACKET_TYPE_ENCRYPTED_MSG: Byte = 0x02
    private const val FLAG_LAST_CHUNK: Byte = 0x01
    private val X25519_KDF_DOMAIN = "bluetooth_chat_x25519_v1".toByteArray(Charsets.UTF_8)
    private val rng = SecureRandom()

    /**
     * Ephemeral X25519 key pair compatible byte-for-byte with Rust `x25519-dalek`
     * and `SHA-256("bluetooth_chat_x25519_v1" || shared_secret)` key derivation.
     */
    class X25519KeyPair {
        private val privateKey = X25519PrivateKeyParameters(rng)
        val publicBytes: ByteArray = privateKey.generatePublicKey().encoded

        fun deriveSharedAesKey(peerPublicBytes: ByteArray): ByteArray {
            require(peerPublicBytes.size == 32) { "X25519 açık anahtarı 32 byte olmalıdır." }
            val peerPub = X25519PublicKeyParameters(peerPublicBytes, 0)
            val agreement = X25519Agreement()
            agreement.init(privateKey)
            val sharedSecret = ByteArray(32)
            agreement.calculateAgreement(peerPub, sharedSecret, 0)

            val sha256 = MessageDigest.getInstance("SHA-256")
            sha256.update(X25519_KDF_DOMAIN)
            sha256.update(sharedSecret)
            return sha256.digest()
        }
    }

    /** `0x01 || 32-byte X25519 Public Key` (33 bytes). */
    fun encodeHandshakePacket(publicKey: ByteArray): ByteArray {
        require(publicKey.size == 32) { "X25519 açık anahtarı 32 byte olmalıdır." }
        return byteArrayOf(PACKET_TYPE_HANDSHAKE) + publicKey
    }

    /** `0x02 || 12-byte Nonce || AES-256-GCM Ciphertext+Tag`. */
    fun encodeEncryptedPacket(key: ByteArray, plaintext: ByteArray): ByteArray {
        return byteArrayOf(PACKET_TYPE_ENCRYPTED_MSG) + encryptAesGcm(key, plaintext)
    }

    fun encryptAesGcm(key: ByteArray, plaintext: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 için 32 byte anahtar gerekir." }
        val nonce = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        val ciphertext = cipher.doFinal(plaintext)
        return nonce + ciphertext
    }

    fun decryptAesGcm(key: ByteArray, payload: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 için 32 byte anahtar gerekir." }
        require(payload.size >= 12) { "Şifreli veri 12-byte nonce içermiyor." }
        val nonce = payload.copyOfRange(0, 12)
        val ciphertext = payload.copyOfRange(12, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(ciphertext)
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

class FrameAssembler {
    private var expectedTotal: Int? = null
    private var receivedCount = 0
    private var slots: Array<ByteArray?> = emptyArray()

    fun reset() {
        expectedTotal = null
        receivedCount = 0
        slots = emptyArray()
    }

    fun pushChunk(frame: ByteArray): ByteArray? {
        if (frame.size < CryptoAndFraming.FRAME_HEADER_SIZE) return null
        val bb = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN)
        bb.get() // flags
        val seq = bb.short.toInt() and 0xFFFF
        val total = bb.short.toInt() and 0xFFFF
        if (total == 0 || seq >= total) return null

        val payload = frame.copyOfRange(CryptoAndFraming.FRAME_HEADER_SIZE, frame.size)
        if (expectedTotal == null) {
            expectedTotal = total
            slots = arrayOfNulls(total)
        } else if (expectedTotal != total) {
            reset()
            return null
        }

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
