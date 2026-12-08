#[cfg(test)]
mod tests {
    use super::super::bluetooth::{BluetoothAdapter, MockAdapter};
    use super::super::encryption::{generate_key, encrypt_message, decrypt_message};
    use tokio::runtime::Runtime;

    #[test]
    fn mock_adapter_flow() {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let adapter = MockAdapter::new();
            // Discover
            let devices = adapter.discover().await;
            assert_eq!(devices.len(), 1);
            let device = &devices[0];
            // Connect
            assert!(adapter.connect(device).await.is_ok());
            // Prepare message and encrypt
            let key = generate_key();
            let plaintext = b"Hello Bluetooth";
            let (nonce, ciphertext) = encrypt_message(&key, plaintext).expect("encryption");
            // Send encrypted data as two separate packets
            assert!(adapter.send(&ciphertext).await.is_ok());
            assert!(adapter.send(b"second").await.is_ok());
            // Receive preserves packet boundaries
            let packets = adapter.receive().await.expect("receive");
            assert_eq!(packets.len(), 2);
            assert_eq!(packets[0], ciphertext);
            assert_eq!(packets[1], b"second");
            // Buffer must be drained (no duplicate delivery)
            assert!(adapter.receive().await.unwrap().is_empty());
            // Decrypt
            let decrypted = decrypt_message(&key, &nonce, &packets[0]).expect("decryption");
            assert_eq!(decrypted, plaintext);
        });
    }

    #[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
    #[test]
    fn windows_ble_adapter_basics() {
        use super::super::bluetooth::BluetoothDevice;
        use super::super::windows_ble::WindowsBleAdapter;

        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let adapter = WindowsBleAdapter::new();

            // Sending before connecting should fail cleanly
            let err = adapter.send(b"ping").await.unwrap_err();
            assert!(err.contains("Not connected"));

            // Receiving with empty buffer should return empty Vec
            let empty = adapter.receive().await.unwrap();
            assert!(empty.is_empty());

            // Connecting with invalid address should return parse error
            let invalid = BluetoothDevice {
                name: "Bad".into(),
                address: "invalid-mac".into(),
            };
            let conn_err = adapter.connect(&invalid).await.unwrap_err();
            assert!(conn_err.contains("Invalid Bluetooth address"));
        });
    }

    #[test]
    fn aes_gcm_encryption_validation() {
        use super::super::encryption::{decrypt_message, encrypt_message, generate_key};

        let key = generate_key();
        let wrong_key = generate_key();
        assert_ne!(key, wrong_key);

        let plaintext = b"Secret Bluetooth payload";
        let (nonce, mut ciphertext) = encrypt_message(&key, plaintext).expect("encrypt");
        assert_eq!(nonce.len(), 12);
        assert_ne!(ciphertext, plaintext);

        // Wrong key must fail authentication
        assert!(decrypt_message(&wrong_key, &nonce, &ciphertext).is_err());

        // Invalid nonce length must fail
        assert!(decrypt_message(&key, &[0u8; 8], &ciphertext).is_err());

        // Tampered ciphertext must fail authentication
        ciphertext[0] ^= 0xFF;
        assert!(decrypt_message(&key, &nonce, &ciphertext).is_err());
    }

    #[test]
    fn x25519_key_exchange_and_aes_gcm_roundtrip() {
        use super::super::encryption::{decrypt_message, encrypt_message, KeyExchangePair};

        let alice = KeyExchangePair::generate();
        let bob = KeyExchangePair::generate();
        let eve = KeyExchangePair::generate();

        let alice_shared = alice.derive_shared_key(&bob.public_bytes());
        let bob_shared = bob.derive_shared_key(&alice.public_bytes());
        let eve_shared = eve.derive_shared_key(&alice.public_bytes());

        assert_eq!(alice_shared, bob_shared);
        assert_ne!(alice_shared, eve_shared);

        let msg = b"End-to-end X25519 + AES-256-GCM message";
        let (nonce, ciphertext) = encrypt_message(&alice_shared, msg).expect("encrypt");
        let decrypted = decrypt_message(&bob_shared, &nonce, &ciphertext).expect("decrypt");
        assert_eq!(decrypted, msg);
    }

    #[test]
    fn mtu_chunking_and_reassembly() {
        use super::super::framing::{chunk_message, FrameAssembler};

        let payload = b"Uzun bir Bluetooth sohbet mesaji - 20 byte MTU parcalama testi!";
        let chunks = chunk_message(payload, 20).expect("chunk");
        assert!(chunks.len() > 1);
        assert!(chunks.iter().all(|c| c.len() <= 20));

        // Reassemble out of order (reverse) to verify sequence handling
        let mut assembler = FrameAssembler::new();
        let mut reassembled = None;
        for chunk in chunks.iter().rev() {
            reassembled = assembler.push_chunk(chunk).expect("push");
        }
        assert_eq!(reassembled.expect("complete"), payload);

        // Invalid MTU and short frame checks
        assert!(chunk_message(payload, 5).is_err());
        assert!(assembler.push_chunk(&[0, 1]).is_err());
    }

    #[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
    #[test]
    fn windows_ble_peripheral_basics() {
        use super::super::windows_ble_peripheral::WindowsBlePeripheral;

        let peripheral = WindowsBlePeripheral::new();
        assert!(!peripheral.is_advertising());
        assert!(peripheral.take_received().is_empty());

        // Notifying before starting GATT service provider should fail cleanly
        let err = peripheral.notify(b"hello").unwrap_err();
        assert!(err.contains("not started"));
    }

    #[test]
    fn ed25519_signed_handshake_sas_and_mitm_detection() {
        use super::super::encryption::{
            compute_sas_code, decrypt_message, encrypt_message, identity_fingerprint,
            HandshakeHello, IdentityKeyPair, KeyExchangePair, PeerTrustStatus, TrustedPeers,
        };

        let alice_id = IdentityKeyPair::generate();
        let bob_id = IdentityKeyPair::generate();
        let alice_kx = KeyExchangePair::generate();
        let bob_kx = KeyExchangePair::generate();

        let alice_hello = HandshakeHello::create(&alice_id, &alice_kx);
        let bob_hello = HandshakeHello::create(&bob_id, &bob_kx);

        assert!(alice_hello.verify().is_ok());
        assert!(bob_hello.verify().is_ok());

        // Tampered ephemeral key must fail Ed25519 verification (MITM protection)
        let mut tampered = alice_hello.clone();
        tampered.ephemeral_x25519_pub[0] ^= 0xFF;
        assert!(tampered.verify().is_err());

        // Derive HKDF-SHA256 session keys
        let alice_key = alice_kx.derive_shared_key(&bob_hello.ephemeral_x25519_pub);
        let bob_key = bob_kx.derive_shared_key(&alice_hello.ephemeral_x25519_pub);
        assert_eq!(alice_key, bob_key);

        // Both sides compute identical 6-digit SAS code
        let sas_alice = compute_sas_code(&alice_id.public_bytes(), &bob_id.public_bytes(), &alice_key);
        let sas_bob = compute_sas_code(&bob_id.public_bytes(), &alice_id.public_bytes(), &bob_key);
        assert_eq!(sas_alice.len(), 6);
        assert_eq!(sas_alice, sas_bob);
        assert!(!identity_fingerprint(&bob_id.public_bytes()).is_empty());

        // TrustedPeers MITM check
        let mut trust = TrustedPeers::default();
        let bob_addr = "AA:BB:CC:DD:EE:FF";
        assert_eq!(trust.check(bob_addr, &bob_id.public_bytes()), PeerTrustStatus::Unverified);
        trust.approve(bob_addr.to_string(), bob_id.public_bytes());
        assert_eq!(trust.check(bob_addr, &bob_id.public_bytes()), PeerTrustStatus::Trusted);

        let impostor_id = IdentityKeyPair::generate();
        assert_eq!(trust.check(bob_addr, &impostor_id.public_bytes()), PeerTrustStatus::KeyMismatch);

        // AES-256-GCM encryption with derived key
        let (nonce, ct) = encrypt_message(&alice_key, b"Authenticated BLE chat").unwrap();
        let pt = decrypt_message(&bob_key, &nonce, &ct).unwrap();
        assert_eq!(pt, b"Authenticated BLE chat");
    }

    #[test]
    fn auto_x25519_0x01_handshake_and_0x02_encrypted_roundtrip() {
        use super::super::encryption::{decrypt_message, encrypt_message, KeyExchangePair};
        use super::super::framing::{
            chunk_message, decode_protocol_packet, encode_encrypted_packet,
            encode_handshake_packet, DecodedPacket, FrameAssembler,
        };

        let android_kx = KeyExchangePair::generate();
        let pc_kx = KeyExchangePair::generate();

        // 1. Android sends 0x01 + 32-byte X25519 public key over 20-byte BLE MTU chunks
        let android_hs = encode_handshake_packet(&android_kx.public_bytes());
        assert_eq!(android_hs.len(), 33);
        let hs_chunks = chunk_message(&android_hs, 20).unwrap();

        let mut pc_assembler = FrameAssembler::new();
        let mut pc_received_hs = None;
        for c in &hs_chunks {
            if let Some(full) = pc_assembler.push_chunk(c).unwrap() {
                pc_received_hs = Some(full);
            }
        }
        let pc_hs_bytes = pc_received_hs.expect("reassembled 0x01 handshake");
        let peer_pub = match decode_protocol_packet(&pc_hs_bytes).unwrap() {
            DecodedPacket::Handshake(pub_key) => pub_key,
            other => panic!("Expected Handshake packet, got {other:?}"),
        };
        let pc_session_key = pc_kx.derive_shared_key(&peer_pub);

        // 2. PC replies with 0x01 + 32-byte local public key
        let pc_hs = encode_handshake_packet(&pc_kx.public_bytes());
        let mut android_assembler = FrameAssembler::new();
        let mut android_received_hs = None;
        for c in chunk_message(&pc_hs, 20).unwrap() {
            if let Some(full) = android_assembler.push_chunk(&c).unwrap() {
                android_received_hs = Some(full);
            }
        }
        let pc_pub = match decode_protocol_packet(&android_received_hs.unwrap()).unwrap() {
            DecodedPacket::Handshake(pub_key) => pub_key,
            other => panic!("Expected Handshake packet, got {other:?}"),
        };
        let android_session_key = android_kx.derive_shared_key(&pc_pub);
        assert_eq!(pc_session_key, android_session_key);

        // 3. Android sends 0x02 + 12-byte nonce + AES-256-GCM ciphertext
        let msg = b"Merhaba PC! Otomatik X25519 el sikismasi calisiyor.";
        let (nonce, ciphertext) = encrypt_message(&android_session_key, msg).unwrap();
        let enc_pkt = encode_encrypted_packet(&nonce, &ciphertext);
        assert_eq!(enc_pkt[0], 0x02);

        let mut pc_received_msg = None;
        for c in chunk_message(&enc_pkt, 20).unwrap() {
            if let Some(full) = pc_assembler.push_chunk(&c).unwrap() {
                pc_received_msg = Some(full);
            }
        }
        match decode_protocol_packet(&pc_received_msg.unwrap()).unwrap() {
            DecodedPacket::Encrypted { nonce, ciphertext } => {
                let decrypted = decrypt_message(&pc_session_key, nonce, ciphertext).unwrap();
                assert_eq!(decrypted, msg);
            }
            other => panic!("Expected Encrypted packet, got {other:?}"),
        }
    }
}
