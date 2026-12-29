package com.bluetooth.chat

import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.UUID

class CryptoAndFramingTest {

    @Test
    fun x25519KeyExchangeAndSymmetricSasCodeMatch() {
        val alice = CryptoAndFraming.X25519KeyPair()
        val bob = CryptoAndFraming.X25519KeyPair()

        val aliceKey = alice.deriveSharedAesKey(bob.publicBytes)
        val bobKey = bob.deriveSharedAesKey(alice.publicBytes)
        assertArrayEquals(aliceKey, bobKey)

        val aliceSas = CryptoAndFraming.computeSasCode(alice.publicBytes, bob.publicBytes, aliceKey)
        val bobSas = CryptoAndFraming.computeSasCode(bob.publicBytes, alice.publicBytes, bobKey)
        assertEquals(6, aliceSas.length)
        assertEquals(aliceSas, bobSas)

        // All-zero / low-order X25519 peer public key must be rejected
        assertThrows(SecurityException::class.java) {
            alice.deriveSharedAesKey(ByteArray(32))
        }
    }

    @Test
    fun encrypted0x02PacketAadAndReplayProtection() {
        val alice = CryptoAndFraming.X25519KeyPair()
        val bob = CryptoAndFraming.X25519KeyPair()
        val key = alice.deriveSharedAesKey(bob.publicBytes)

        val guard = CryptoAndFraming.ReplayGuard()
        val pkt = CryptoAndFraming.encodeEncryptedPacket(key, 1L, "Merhaba Android!".toByteArray())
        assertEquals(CryptoAndFraming.PACKET_TYPE_ENCRYPTED_MSG, pkt[0])

        val payload = pkt.copyOfRange(1, pkt.size)
        val decrypted = CryptoAndFraming.decryptEncryptedPacket(key, payload, guard)
        assertEquals("Merhaba Android!", String(decrypted))

        // Replaying the exact same valid packet must throw SecurityException
        assertThrows(SecurityException::class.java) {
            CryptoAndFraming.decryptEncryptedPacket(key, payload, guard)
        }

        // Tampering with the 8-byte AAD counter must fail AEAD authentication
        val forgedPkt = CryptoAndFraming.encodeEncryptedPacket(key, 2L, "Test".toByteArray())
        val forgedPayload = forgedPkt.copyOfRange(1, forgedPkt.size)
        forgedPayload[7] = (forgedPayload[7].toInt() xor 0x01).toByte()
        assertThrows(Exception::class.java) {
            CryptoAndFraming.decryptEncryptedPacket(key, forgedPayload, guard)
        }
    }

    @Test
    fun mtuChunkingOutOfOrderReassemblyAndMaxCap() {
        val original = "Android BLE 20-byte ve 244-byte dinamik MTU parcalama testi!".toByteArray()
        val chunks = CryptoAndFraming.chunkMessage(original, 20)
        assertTrue(chunks.size > 1)

        val assembler = FrameAssembler()
        var reassembled: ByteArray? = null
        for (chunk in chunks.reversed()) {
            reassembled = assembler.pushChunk(chunk)
        }
        assertArrayEquals(original, reassembled)

        // Frame exceeding MAX_FRAME_CHUNKS (20,000) must be rejected cleanly
        val overMax = FrameAssembler.MAX_FRAME_CHUNKS + 1
        val bad = byteArrayOf(
            0,
            0,
            0,
            (overMax and 0xFF).toByte(),
            ((overMax ushr 8) and 0xFF).toByte(),
            0x42
        )
        assertNull(assembler.pushChunk(bad))
    }

    @Test
    fun encrypted0x03FilePacketSanitizationReplayAndHistoryAtRest() {
        val key = CryptoAndFraming.generateRandomKey32()
        val guard = CryptoAndFraming.ReplayGuard()
        val samplePng = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 1, 2, 3, 4)

        assertEquals("gizli.png", CryptoAndFraming.sanitizeFilename("../../gizli?.png"))
        assertEquals("file.bin", CryptoAndFraming.sanitizeFilename("..."))

        val filePkt = CryptoAndFraming.encodeEncryptedFilePacket(
            key,
            1L,
            "../ekran_goruntusu.png",
            samplePng
        )
        assertEquals(CryptoAndFraming.PACKET_TYPE_ENCRYPTED_FILE, filePkt[0])

        val payload = filePkt.copyOfRange(1, filePkt.size)
        val decoded = CryptoAndFraming.decryptEncryptedFilePacket(key, payload, guard)
        assertEquals("ekran_goruntusu.png", decoded.filename)
        assertArrayEquals(samplePng, decoded.data)

        // Replay of exact same 0x03 packet must throw SecurityException
        assertThrows(SecurityException::class.java) {
            CryptoAndFraming.decryptEncryptedFilePacket(key, payload, guard)
        }

        // Cross-type downgrade (decrypting a 0x03 payload as 0x02) must fail AAD check
        val freshGuard = CryptoAndFraming.ReplayGuard()
        assertThrows(Exception::class.java) {
            CryptoAndFraming.decryptEncryptedPacket(key, payload, freshGuard)
        }

        // Large 64 KiB media (compressed photo / voice note) roundtrip over 185B BLE MTU
        val largeAudio = ByteArray(64 * 1024) { ((it * 13) and 0xFF).toByte() }
        val largePkt = CryptoAndFraming.encodeEncryptedFilePacket(key, 2L, "voice_01.m4a", largeAudio)
        val largeChunks = CryptoAndFraming.chunkMessage(largePkt, 185)
        assertTrue(largeChunks.size > 300)
        val largeAsm = FrameAssembler()
        var largeFull: ByteArray? = null
        for (c in largeChunks) {
            largeFull = largeAsm.pushChunk(c)
        }
        assertNotNull(largeFull)
        val largeDecoded = CryptoAndFraming.decryptEncryptedFilePacket(
            key,
            largeFull!!.copyOfRange(1, largeFull.size),
            guard
        )
        assertEquals("voice_01.m4a", largeDecoded.filename)
        assertArrayEquals(largeAudio, largeDecoded.data)
        assertTrue(CryptoAndFraming.isSupportedAudioFilename("voice_01.m4a"))
        assertTrue(CryptoAndFraming.isSupportedAudioFilename("clip.WEBM"))
        assertFalse(CryptoAndFraming.isSupportedAudioFilename("notes.txt"))
        assertEquals("64.0 KB", CryptoAndFraming.formatByteSize(64 * 1024))
        assertEquals("512 B", CryptoAndFraming.formatByteSize(512))

        // Encrypted local history roundtrip + wrong-key rejection
        val storageKey = CryptoAndFraming.generateRandomKey32()
        val historyPlain = "[12:00:00] Ben: Merhaba!\n".toByteArray(Charsets.UTF_8)
        val encBlob = CryptoAndFraming.encryptLocalHistory(storageKey, historyPlain)
        assertFalse(String(encBlob, Charsets.ISO_8859_1).contains("Merhaba!"))
        assertArrayEquals(historyPlain, CryptoAndFraming.decryptLocalHistory(storageKey, encBlob))

        val wrongKey = CryptoAndFraming.generateRandomKey32()
        assertThrows(Exception::class.java) {
            CryptoAndFraming.decryptLocalHistory(wrongKey, encBlob)
        }
    }

    @Test
    fun frameAssemblerInactivityTimeoutAndOverallDurationCap() {
        // Continuous chunks with inter-chunk gaps below timeoutMs must succeed even when
        // total transfer duration exceeds timeoutMs.
        val payload = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".toByteArray()
        val chunks = CryptoAndFraming.chunkMessage(payload, 20)
        assertTrue(chunks.size >= 4)

        val assembler = FrameAssembler(timeoutMs = 150L, maxTotalDurationMs = 5_000L)
        var reassembled: ByteArray? = null
        for ((idx, chunk) in chunks.withIndex()) {
            if (idx > 0) {
                Thread.sleep(60L)
            }
            reassembled = assembler.pushChunk(chunk)
        }
        assertArrayEquals(payload, reassembled)

        // A stalled gap exceeding timeoutMs must reset partial state.
        val stalledPayload = "stalled-gap-reset-test-payload".toByteArray()
        val stalledChunks = CryptoAndFraming.chunkMessage(stalledPayload, 20)
        assertEquals(2, stalledChunks.size)

        val stalledAssembler = FrameAssembler(timeoutMs = 80L, maxTotalDurationMs = 5_000L)
        assertNull(stalledAssembler.pushChunk(stalledChunks[0]))
        Thread.sleep(130L)
        assertNull(stalledAssembler.pushChunk(stalledChunks[1]))

        // Exceeding maxTotalDurationMs must reset even if inter-chunk gaps stay below timeoutMs.
        val cappedPayload = "overall-duration-cap-exceeded-payload-data".toByteArray()
        val cappedChunks = CryptoAndFraming.chunkMessage(cappedPayload, 20)
        assertEquals(3, cappedChunks.size)

        val cappedAssembler = FrameAssembler(timeoutMs = 300L, maxTotalDurationMs = 140L)
        assertNull(cappedAssembler.pushChunk(cappedChunks[0]))
        Thread.sleep(85L)
        assertNull(cappedAssembler.pushChunk(cappedChunks[1]))
        Thread.sleep(85L)
        assertNull(cappedAssembler.pushChunk(cappedChunks[2]))
    }

    @Test
    fun fixedCrossLanguageSasTestVector() {
        val pubA = ByteArray(32) { 0x01 }
        val pubB = ByteArray(32) { 0x02 }
        val sharedKey = ByteArray(32) { 0xAA.toByte() }

        val sasAB = CryptoAndFraming.computeSasCode(pubA, pubB, sharedKey)
        val sasBA = CryptoAndFraming.computeSasCode(pubB, pubA, sharedKey)

        assertEquals("756807", sasAB)
        assertEquals(sasAB, sasBA)
    }

    @Test
    fun signed0x04HandshakeDeterministicVectorAndTofu() {
        val seed = ByteArray(32) { 0x42 }
        val ephemeralPub = ByteArray(32) { 0x11 }
        val identity = CryptoAndFraming.Ed25519IdentityKeyPair.fromSeed(seed)

        assertEquals(
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
            CryptoAndFraming.bytesToHex(identity.publicBytes)
        )
        assertEquals(
            "30:97:E2:DE:E2:CB:4A:34",
            CryptoAndFraming.identityFingerprint(identity.publicBytes)
        )

        val pkt = CryptoAndFraming.encodeSignedHandshakePacket(identity, ephemeralPub)
        assertEquals(129, pkt.size)
        assertEquals(CryptoAndFraming.PACKET_TYPE_SIGNED_HANDSHAKE, pkt[0])

        val decoded = CryptoAndFraming.decodeAndVerifySignedHandshake(pkt)
        assertArrayEquals(identity.publicBytes, decoded.identityPub)
        assertArrayEquals(ephemeralPub, decoded.ephemeralX25519Pub)
        val sigHex = CryptoAndFraming.bytesToHex(decoded.signature)
        assertTrue(sigHex.startsWith("728328840b4507ec4ec5739877f4f3f7"))

        // 1-bit tamper in signature must throw SecurityException
        val tamperedSig = pkt.copyOf()
        tamperedSig[65] = (tamperedSig[65].toInt() xor 0x01).toByte()
        assertThrows(SecurityException::class.java) {
            CryptoAndFraming.decodeAndVerifySignedHandshake(tamperedSig)
        }

        // 1-bit tamper in ephemeral X25519 public key must throw SecurityException
        val tamperedEphem = pkt.copyOf()
        tamperedEphem[33] = (tamperedEphem[33].toInt() xor 0x01).toByte()
        assertThrows(SecurityException::class.java) {
            CryptoAndFraming.decodeAndVerifySignedHandshake(tamperedEphem)
        }

        // Persistent TOFU store: UNVERIFIED -> approve -> TRUSTED -> KEY_MISMATCH
        val storeFile = File.createTempFile("trusted_peers_test", ".txt")
        try {
            val addr = "AA:BB:CC:DD:EE:FF"
            val store = TrustedPeersStore(storeFile)
            assertEquals(PeerTrustStatus.UNVERIFIED, store.check(addr, identity.publicBytes))

            store.approve(addr, identity.publicBytes)
            assertEquals(PeerTrustStatus.TRUSTED, store.check(addr, identity.publicBytes))

            val reloaded = TrustedPeersStore(storeFile)
            assertEquals(
                PeerTrustStatus.TRUSTED,
                reloaded.check("aa:bb:cc:dd:ee:ff", identity.publicBytes)
            )

            val imposter = CryptoAndFraming.Ed25519IdentityKeyPair.generate()
            assertEquals(PeerTrustStatus.KEY_MISMATCH, reloaded.check(addr, imposter.publicBytes))
        } finally {
            storeFile.delete()
        }
    }

    @Test
    fun imageFilenameDetectionAndTransferProgressMath() {
        assertTrue(CryptoAndFraming.isSupportedImageFilename("photo.png"))
        assertTrue(CryptoAndFraming.isSupportedImageFilename("CAMERA_01.JPG"))
        assertTrue(CryptoAndFraming.isSupportedImageFilename("avatar.jpeg"))
        assertTrue(CryptoAndFraming.isSupportedImageFilename("anim.gif"))
        assertTrue(CryptoAndFraming.isSupportedImageFilename("sticker.webp"))

        assertFalse(CryptoAndFraming.isSupportedImageFilename("notes.txt"))
        assertFalse(CryptoAndFraming.isSupportedImageFilename("document.pdf"))
        assertFalse(CryptoAndFraming.isSupportedImageFilename(""))

        assertEquals(0, CryptoAndFraming.computeTransferPercent(0, 0))
        assertEquals(0, CryptoAndFraming.computeTransferPercent(0, 10))
        assertEquals(50, CryptoAndFraming.computeTransferPercent(5, 10))
        assertEquals(100, CryptoAndFraming.computeTransferPercent(10, 10))
        assertEquals(100, CryptoAndFraming.computeTransferPercent(15, 10))
    }

    @Test
    fun crossLanguageX25519And0x02AesGcmWireVector() {
        val alice = CryptoAndFraming.X25519KeyPair.fromSecretBytes(ByteArray(32) { 0x11 })
        val bob = CryptoAndFraming.X25519KeyPair.fromSecretBytes(ByteArray(32) { 0x22 })

        assertEquals(
            "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
            CryptoAndFraming.bytesToHex(alice.publicBytes)
        )
        assertEquals(
            "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20",
            CryptoAndFraming.bytesToHex(bob.publicBytes)
        )

        val aliceKey = alice.deriveSharedAesKey(bob.publicBytes)
        val bobKey = bob.deriveSharedAesKey(alice.publicBytes)
        assertArrayEquals(aliceKey, bobKey)
        assertEquals(
            "92692f78d1b9f56a4de37fb6e8c5789460e34506275c74312ee0bde5f87b3bf8",
            CryptoAndFraming.bytesToHex(aliceKey)
        )
        assertEquals("92692f78d1b9f56a", CryptoAndFraming.first8Hex(aliceKey))

        val wireBytes = CryptoAndFraming.hexToBytes(
            "020000000000000001333333333333333333333333a247904e6adacf07d88dbe45af9442975b22b60d913f672a10e7eda5c4aab8ad54"
        )!!
        assertEquals(CryptoAndFraming.PACKET_TYPE_ENCRYPTED_MSG, wireBytes[0])

        val guard = CryptoAndFraming.ReplayGuard()
        val plaintext = CryptoAndFraming.decryptEncryptedPacket(
            aliceKey,
            wireBytes.copyOfRange(1, wireBytes.size),
            guard
        )
        assertEquals("Merhaba BLE 2026!", String(plaintext, Charsets.UTF_8))
    }

    @Test
    fun chatDeviceLabelFallbackFormatting() {
        assertEquals(
            "Bluetooth Chat (EEFF)",
            CryptoAndFraming.formatChatDeviceLabel(null, "AA:BB:CC:DD:EE:FF")
        )
        assertEquals(
            "Bluetooth Chat (ABCD)",
            CryptoAndFraming.formatChatDeviceLabel("   ", "11:22:33:44:ab:cd")
        )
        assertEquals(
            "Desktop-PC (EEFF)",
            CryptoAndFraming.formatChatDeviceLabel("Desktop-PC", "AA:BB:CC:DD:EE:FF")
        )
        assertEquals(
            "Bluetooth Chat (EEFF)",
            CryptoAndFraming.formatChatDeviceLabel("Bluetooth Chat (EEFF)", "AA:BB:CC:DD:EE:FF")
        )
    }

    @Test
    fun manufacturerDataAndAdvertisementMatchingFilter() {
        val chatUuid = UUID.fromString("6E400001-B5A3-F393-E0A9-E50E24DCCA9E")
        val otherUuid = UUID.fromString("0000180F-0000-1000-8000-00805F9B34FB")

        assertTrue(CryptoAndFraming.hasChatManufacturerMagic("BCHT".toByteArray(Charsets.UTF_8)))
        assertTrue(CryptoAndFraming.hasChatManufacturerMagic("BCHT_v2".toByteArray(Charsets.UTF_8)))
        assertFalse(CryptoAndFraming.hasChatManufacturerMagic("BCH".toByteArray(Charsets.UTF_8)))
        assertFalse(CryptoAndFraming.hasChatManufacturerMagic("NOPE".toByteArray(Charsets.UTF_8)))
        assertFalse(CryptoAndFraming.hasChatManufacturerMagic(null))

        assertTrue(CryptoAndFraming.matchesChatAdvertisement(listOf(chatUuid), chatUuid, null))
        assertTrue(
            CryptoAndFraming.matchesChatAdvertisement(
                emptyList(),
                chatUuid,
                "BCHT".toByteArray(Charsets.UTF_8)
            )
        )
        assertTrue(
            CryptoAndFraming.matchesChatAdvertisement(
                null,
                chatUuid,
                "BCHT1234".toByteArray(Charsets.UTF_8)
            )
        )
        assertTrue(
            CryptoAndFraming.matchesChatAdvertisement(
                emptyList(),
                chatUuid,
                null,
                "BCHT".toByteArray(Charsets.UTF_8)
            )
        )
        assertFalse(
            CryptoAndFraming.matchesChatAdvertisement(
                listOf(otherUuid),
                chatUuid,
                "NOPE".toByteArray(Charsets.UTF_8),
                "NOPE".toByteArray(Charsets.UTF_8)
            )
        )
        assertFalse(CryptoAndFraming.matchesChatAdvertisement(null, chatUuid, null, null))
    }

    @Test
    fun gattStatusDescriptionMapping() {
        assertEquals("GATT_SUCCESS (0)", CryptoAndFraming.describeGattStatus(0))
        assertEquals("GATT_CONN_TIMEOUT (8)", CryptoAndFraming.describeGattStatus(8))
        assertEquals("GATT_CONN_TERMINATE_PEER_USER (19)", CryptoAndFraming.describeGattStatus(19))
        assertEquals("GATT_CONN_TERMINATE_LOCAL_HOST (22)", CryptoAndFraming.describeGattStatus(22))
        assertEquals("GATT_CONN_LMP_TIMEOUT (34)", CryptoAndFraming.describeGattStatus(34))
        assertEquals("GATT_CONN_FAIL_ESTABLISH (62)", CryptoAndFraming.describeGattStatus(62))
        assertEquals("GATT_ERROR (133)", CryptoAndFraming.describeGattStatus(133))
        assertEquals("GATT_FAILURE (257)", CryptoAndFraming.describeGattStatus(257))
        assertEquals("STATUS_42 (42)", CryptoAndFraming.describeGattStatus(42))
    }

    @Test
    fun serviceUuidListFormatting() {
        assertEquals("(yok)", CryptoAndFraming.formatServiceUuids(emptyList()))
        assertEquals(
            "6e400001-b5a3-f393-e0a9-e50e24dcca9e, 00001800-0000-1000-8000-00805f9b34fb",
            CryptoAndFraming.formatServiceUuids(
                listOf(
                    "6e400001-b5a3-f393-e0a9-e50e24dcca9e",
                    "00001800-0000-1000-8000-00805f9b34fb"
                )
            )
        )
    }

    @Test
    fun bondedIdentitySelection() {
        val bonded = listOf(
            CryptoAndFraming.BondedDeviceCandidate("AA:BB:CC:DD:70:AA", "PC-DESKTOP", isLeCapable = true),
            CryptoAndFraming.BondedDeviceCandidate("11:22:33:44:55:66", "Headphones", isLeCapable = false)
        )
        assertEquals(
            "AA:BB:CC:DD:70:AA",
            CryptoAndFraming.selectBondedIdentityAddress("7E:12:34:56:C6:29", "PC-DESKTOP", bonded)
        )
        assertEquals(
            null,
            CryptoAndFraming.selectBondedIdentityAddress("aa:bb:cc:dd:70:aa", "PC-DESKTOP", bonded)
        )
        assertEquals(
            null,
            CryptoAndFraming.selectBondedIdentityAddress("7E:12:34:56:C6:29", "   ", bonded)
        )
        val ambiguous = bonded + CryptoAndFraming.BondedDeviceCandidate("AA:BB:CC:DD:70:BB", "PC-DESKTOP", isLeCapable = true)
        assertEquals(
            null,
            CryptoAndFraming.selectBondedIdentityAddress("7E:12:34:56:C6:29", "PC-DESKTOP", ambiguous)
        )
    }

    @Test
    fun newlyConnectedIdentitySelection() {
        assertEquals(
            null,
            CryptoAndFraming.selectNewlyConnectedIdentityAddress(
                targetAddress = "7E:12:34:56:C6:29",
                preConnectAddresses = emptySet(),
                connectedAddresses = listOf("7e:12:34:56:c6:29"),
                bondedAddresses = setOf("AA:BB:CC:DD:70:AA")
            )
        )
        assertEquals(
            "AA:BB:CC:DD:70:AA",
            CryptoAndFraming.selectNewlyConnectedIdentityAddress(
                targetAddress = "7E:12:34:56:C6:29",
                preConnectAddresses = setOf("99:88:77:66:55:44"),
                connectedAddresses = listOf("99:88:77:66:55:44", "12:34:56:78:9A:BC", "AA:BB:CC:DD:70:AA"),
                bondedAddresses = setOf("aa:bb:cc:dd:70:aa")
            )
        )
        assertEquals(
            "12:34:56:78:9A:BC",
            CryptoAndFraming.selectNewlyConnectedIdentityAddress(
                targetAddress = "7E:12:34:56:C6:29",
                preConnectAddresses = setOf("99:88:77:66:55:44"),
                connectedAddresses = listOf("99:88:77:66:55:44", "12:34:56:78:9A:BC"),
                bondedAddresses = emptySet()
            )
        )
        // Even when 70:AA was already in preConnectAddresses (e.g. already-open BLE ACL),
        // it must still be selected, preferring bonded over unbonded.
        assertEquals(
            "AA:BB:CC:DD:70:AA",
            CryptoAndFraming.selectNewlyConnectedIdentityAddress(
                targetAddress = "C2:20:00:00:00:01",
                preConnectAddresses = setOf("12:34:56:78:9A:BC", "AA:BB:CC:DD:70:AA"),
                connectedAddresses = listOf("12:34:56:78:9A:BC", "AA:BB:CC:DD:70:AA"),
                bondedAddresses = setOf("aa:bb:cc:dd:70:aa")
            )
        )
        // Fallback to any connected GATT device when all connected devices were in preConnectAddresses and unbonded.
        assertEquals(
            "12:34:56:78:9A:BC",
            CryptoAndFraming.selectNewlyConnectedIdentityAddress(
                targetAddress = "C2:20:00:00:00:01",
                preConnectAddresses = setOf("12:34:56:78:9A:BC"),
                connectedAddresses = listOf("12:34:56:78:9A:BC"),
                bondedAddresses = emptySet()
            )
        )
    }

    @Test
    fun scanResultClassification() {
        // Non-connectable packets (e.g. NRPA) are ALWAYS hidden regardless of advertisement/name/toggle
        assertEquals(
            ScanDeviceCategory.HIDDEN,
            CryptoAndFraming.classifyScanResult(
                isConnectable = false,
                isChatAdvertisement = true,
                name = "YAVUZ",
                showAllConnectable = true
            )
        )
        assertEquals(
            ScanDeviceCategory.HIDDEN,
            CryptoAndFraming.classifyScanResult(
                isConnectable = false,
                isChatAdvertisement = false,
                name = null,
                showAllConnectable = true
            )
        )

        // Connectable chat advertisements (Service UUID or 0xFFFF/BCHT) -> CHAT
        assertEquals(
            ScanDeviceCategory.CHAT,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = true,
                name = null,
                showAllConnectable = false
            )
        )
        assertEquals(
            ScanDeviceCategory.CHAT,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = true,
                name = "Android-Peer",
                showAllConnectable = false
            )
        )

        // Connectable named device without chat advertisement -> NAMED (even with toggle OFF)
        assertEquals(
            ScanDeviceCategory.NAMED,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = false,
                name = "YAVUZ",
                showAllConnectable = false
            )
        )
        assertEquals(
            ScanDeviceCategory.NAMED,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = false,
                name = "YAVUZ",
                showAllConnectable = true
            )
        )

        // Connectable unnamed device without chat advertisement -> HIDDEN when toggle OFF, OTHER when ON
        assertEquals(
            ScanDeviceCategory.HIDDEN,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = false,
                name = null,
                showAllConnectable = false
            )
        )
        assertEquals(
            ScanDeviceCategory.HIDDEN,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = false,
                name = "   ",
                showAllConnectable = false
            )
        )
        assertEquals(
            ScanDeviceCategory.OTHER,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = false,
                name = null,
                showAllConnectable = true
            )
        )
        assertEquals(
            ScanDeviceCategory.OTHER,
            CryptoAndFraming.classifyScanResult(
                isConnectable = true,
                isChatAdvertisement = false,
                name = "   ",
                showAllConnectable = true
            )
        )

        // Verify label formatting for each category
        assertEquals(
            "⭐ Bluetooth Chat (EEFF)",
            CryptoAndFraming.formatConnectableDeviceLabel(ScanDeviceCategory.CHAT, null, "AA:BB:CC:DD:EE:FF")
        )
        assertEquals(
            "🖥️ YAVUZ (70AA)",
            CryptoAndFraming.formatConnectableDeviceLabel(ScanDeviceCategory.NAMED, "YAVUZ", "AA:BB:CC:DD:70:AA")
        )
        assertEquals(
            "BLE Cihazı (1234)",
            CryptoAndFraming.formatConnectableDeviceLabel(ScanDeviceCategory.OTHER, null, "AA:BB:CC:DD:12:34")
        )
        assertEquals(
            "",
            CryptoAndFraming.formatConnectableDeviceLabel(ScanDeviceCategory.HIDDEN, "YAVUZ", "AA:BB:CC:DD:70:AA")
        )
    }

    @Test
    fun groupedDebugLogDeduplicationCapAndFormatting() {
        val logs = ArrayList<GroupedDebugLogEntry>()

        // Consecutive identical messages collapse into one entry with updated timeStr and count
        CryptoAndFraming.appendGroupedDebugLog(logs, "12:00:00", "GATT status 133", maxSize = 3)
        CryptoAndFraming.appendGroupedDebugLog(logs, "12:00:02", "GATT status 133", maxSize = 3)
        CryptoAndFraming.appendGroupedDebugLog(logs, "12:00:05", "GATT status 133", maxSize = 3)
        assertEquals(1, logs.size)
        assertEquals(GroupedDebugLogEntry("12:00:05", "GATT status 133", 3), logs[0])
        assertEquals("[12:00:05] [3x] GATT status 133", CryptoAndFraming.formatGroupedDebugLog(logs[0]))

        // Different message creates a separate entry; returning to an earlier message does NOT merge non-consecutively
        CryptoAndFraming.appendGroupedDebugLog(logs, "12:00:06", "MTU 512", maxSize = 3)
        CryptoAndFraming.appendGroupedDebugLog(logs, "12:00:07", "GATT status 133", maxSize = 3)
        assertEquals(3, logs.size)
        assertEquals("[12:00:06] MTU 512", CryptoAndFraming.formatGroupedDebugLog(logs[1]))
        assertEquals("[12:00:07] GATT status 133", CryptoAndFraming.formatGroupedDebugLog(logs[2]))

        // Exceeding maxSize evicts the oldest entry
        CryptoAndFraming.appendGroupedDebugLog(logs, "12:00:08", "Handshake OK", maxSize = 3)
        assertEquals(3, logs.size)
        assertEquals("MTU 512", logs[0].message)
        assertEquals("GATT status 133", logs[1].message)
        assertEquals("Handshake OK", logs[2].message)
    }

    @Test
    fun controlAvailabilityStateMatrix() {
        // IDLE
        assertEquals(
            ControlAvailability(disconnectEnabled = false, scanEnabled = true, advertiseEnabled = true),
            CryptoAndFraming.computeControlAvailability(
                isBusyConnecting = false,
                isConnected = false,
                isAdvertising = false,
                isScanning = false
            )
        )

        // CONNECTING / HANDSHAKING: KES must be enabled, scan & advertise locked
        assertEquals(
            ControlAvailability(disconnectEnabled = true, scanEnabled = false, advertiseEnabled = false),
            CryptoAndFraming.computeControlAvailability(
                isBusyConnecting = true,
                isConnected = false,
                isAdvertising = false,
                isScanning = false
            )
        )

        // CONNECTED (not scanning)
        assertEquals(
            ControlAvailability(disconnectEnabled = true, scanEnabled = true, advertiseEnabled = true),
            CryptoAndFraming.computeControlAvailability(
                isBusyConnecting = false,
                isConnected = true,
                isAdvertising = false,
                isScanning = false
            )
        )

        // ADVERTISING (idle peripheral waiting for central)
        assertEquals(
            ControlAvailability(disconnectEnabled = false, scanEnabled = true, advertiseEnabled = true),
            CryptoAndFraming.computeControlAvailability(
                isBusyConnecting = false,
                isConnected = false,
                isAdvertising = true,
                isScanning = false
            )
        )

        // SCANNING (while idle)
        assertEquals(
            ControlAvailability(disconnectEnabled = false, scanEnabled = false, advertiseEnabled = true),
            CryptoAndFraming.computeControlAvailability(
                isBusyConnecting = false,
                isConnected = false,
                isAdvertising = false,
                isScanning = true
            )
        )

        // CONNECTED + SCANNING
        assertEquals(
            ControlAvailability(disconnectEnabled = true, scanEnabled = false, advertiseEnabled = true),
            CryptoAndFraming.computeControlAvailability(
                isBusyConnecting = false,
                isConnected = true,
                isAdvertising = false,
                isScanning = true
            )
        )
    }
}
