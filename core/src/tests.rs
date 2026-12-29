use std::time::Duration;

use crate::bluetooth::{BluetoothAdapter, MockAdapter};
use crate::encryption::{decrypt_message, encrypt_message, generate_key};
use tokio::runtime::Runtime;

#[test]
fn mock_adapter_flow() {
    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        let adapter = MockAdapter::new();
        let devices = adapter.discover().await;
        assert_eq!(devices.len(), 1);
        let device = &devices[0];
        assert!(adapter.connect(device).await.is_ok());

        let key = generate_key();
        let plaintext = b"Hello Bluetooth";
        let (nonce, ciphertext) = encrypt_message(&key, plaintext).expect("encryption");

        assert!(adapter.send(&ciphertext).await.is_ok());
        assert!(adapter.send(b"second").await.is_ok());

        let packets = adapter.receive().await.expect("receive");
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0], ciphertext);
        assert_eq!(packets[1], b"second");
        assert!(adapter.receive().await.unwrap().is_empty());

        let decrypted = decrypt_message(&key, &nonce, &packets[0]).expect("decryption");
        assert_eq!(decrypted, plaintext);

        // Disconnect clears pending packets cleanly
        assert!(adapter.send(b"stale").await.is_ok());
        assert!(adapter.disconnect().await.is_ok());
        assert!(adapter.receive().await.unwrap().is_empty());
    });
}

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
#[test]
fn windows_ble_adapter_basics() {
    use crate::bluetooth::BluetoothDevice;
    use crate::windows_ble::WindowsBleAdapter;

    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        let adapter = WindowsBleAdapter::new();

        assert_eq!(adapter.negotiated_mtu(), 20);
        assert!(!adapter.is_connected());

        let err = adapter.send(b"ping").await.unwrap_err();
        assert!(err.contains("Not connected"));

        let empty = adapter.receive().await.unwrap();
        assert!(empty.is_empty());

        assert!(adapter.disconnect().await.is_ok());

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
    let key = generate_key();
    let wrong_key = generate_key();
    assert_ne!(key, wrong_key);

    let plaintext = b"Secret Bluetooth payload";
    let (nonce, mut ciphertext) = encrypt_message(&key, plaintext).expect("encrypt");
    assert_eq!(nonce.len(), 12);
    assert_ne!(ciphertext, plaintext);

    assert!(decrypt_message(&wrong_key, &nonce, &ciphertext).is_err());
    assert!(decrypt_message(&key, &[0u8; 8], &ciphertext).is_err());

    ciphertext[0] ^= 0xFF;
    assert!(decrypt_message(&key, &nonce, &ciphertext).is_err());
}

#[test]
fn x25519_key_exchange_and_aes_gcm_roundtrip() {
    use crate::encryption::KeyExchangePair;

    let alice = KeyExchangePair::generate();
    let bob = KeyExchangePair::generate();
    let eve = KeyExchangePair::generate();

    let alice_shared = alice.derive_shared_key(&bob.public_bytes()).unwrap();
    let bob_shared = bob.derive_shared_key(&alice.public_bytes()).unwrap();
    let eve_shared = eve.derive_shared_key(&alice.public_bytes()).unwrap();

    assert_eq!(alice_shared, bob_shared);
    assert_ne!(alice_shared, eve_shared);

    // All-zero / low-order X25519 peer public key must be rejected
    assert!(alice.derive_shared_key(&[0u8; 32]).is_err());

    let msg = b"End-to-end X25519 + AES-256-GCM message";
    let (nonce, ciphertext) = encrypt_message(&alice_shared, msg).expect("encrypt");
    let decrypted = decrypt_message(&bob_shared, &nonce, &ciphertext).expect("decrypt");
    assert_eq!(decrypted, msg);
}

#[test]
fn mtu_chunking_reassembly_timeout_and_limits() {
    use crate::framing::{chunk_message, FrameAssembler, MAX_FRAME_CHUNKS};

    let payload = b"Uzun bir Bluetooth sohbet mesaji - 20 byte MTU parcalama testi!";
    let chunks = chunk_message(payload, 20).expect("chunk");
    assert!(chunks.len() > 1);
    assert!(chunks.iter().all(|c| c.len() <= 20));

    let mut assembler = FrameAssembler::new();
    let mut reassembled = None;
    for chunk in chunks.iter().rev() {
        reassembled = assembler.push_chunk(chunk).expect("push");
    }
    assert_eq!(reassembled.expect("complete"), payload);

    assert!(chunk_message(payload, 5).is_err());
    assert!(assembler.push_chunk(&[0, 1]).is_err());

    // Header claiming more than MAX_FRAME_CHUNKS must be rejected without allocating huge Vec
    let too_many = (MAX_FRAME_CHUNKS + 1).to_le_bytes();
    let bad_frame = vec![0u8, 0, 0, too_many[0], too_many[1], 0xAA];
    assert!(assembler.push_chunk(&bad_frame).is_err());

    // Incomplete message interrupted by a new message with different total_chunks must reset
    // and accept the new message's first chunk immediately without dropping it.
    let mut recovery_assembler = FrameAssembler::new();
    assert_eq!(recovery_assembler.push_chunk(&chunks[0]).unwrap(), None);
    let next_msg = b"Yeni mesaj";
    let next_chunks = chunk_message(next_msg, 20).unwrap();
    assert_ne!(next_chunks.len(), chunks.len());
    let mut next_out = None;
    for c in &next_chunks {
        next_out = recovery_assembler.push_chunk(c).unwrap();
    }
    assert_eq!(
        next_out.expect("recovered immediately on new total_chunks"),
        next_msg
    );

    // Incomplete message older than timeout must auto-reset so next message succeeds
    let mut timed_assembler = FrameAssembler::with_timeout(Duration::from_millis(15));
    assert_eq!(timed_assembler.push_chunk(&chunks[0]).unwrap(), None);
    std::thread::sleep(Duration::from_millis(30));

    let fresh_msg = b"Yeni kisa mesaj";
    let fresh_chunks = chunk_message(fresh_msg, 20).unwrap();
    let mut fresh_out = None;
    for c in &fresh_chunks {
        fresh_out = timed_assembler.push_chunk(c).unwrap();
    }
    assert_eq!(fresh_out.expect("recovered after timeout"), fresh_msg);
}

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
#[test]
fn windows_ble_peripheral_basics() {
    use crate::windows_ble_peripheral::WindowsBlePeripheral;

    let peripheral = WindowsBlePeripheral::new();
    assert!(!peripheral.is_advertising());
    assert_eq!(peripheral.subscribed_client_count(), 0);
    assert_eq!(peripheral.negotiated_mtu(), 20);
    assert!(peripheral.take_received().is_empty());

    let err = peripheral.notify(b"hello").unwrap_err();
    assert!(err.contains("not started"));
}

#[test]
fn ed25519_signed_handshake_sas_and_mitm_detection() {
    use crate::encryption::{
        compute_sas_code, identity_fingerprint, HandshakeHello, IdentityKeyPair, KeyExchangePair,
        PeerTrustStatus, TrustedPeers,
    };

    let alice_id = IdentityKeyPair::generate();
    let bob_id = IdentityKeyPair::generate();
    let alice_kx = KeyExchangePair::generate();
    let bob_kx = KeyExchangePair::generate();

    let alice_hello = HandshakeHello::create(&alice_id, &alice_kx);
    let bob_hello = HandshakeHello::create(&bob_id, &bob_kx);

    assert!(alice_hello.verify().is_ok());
    assert!(bob_hello.verify().is_ok());

    let mut tampered = alice_hello.clone();
    tampered.ephemeral_x25519_pub[0] ^= 0xFF;
    assert!(tampered.verify().is_err());

    let alice_key = alice_kx
        .derive_shared_key(&bob_hello.ephemeral_x25519_pub)
        .unwrap();
    let bob_key = bob_kx
        .derive_shared_key(&alice_hello.ephemeral_x25519_pub)
        .unwrap();
    assert_eq!(alice_key, bob_key);

    let sas_alice = compute_sas_code(&alice_id.public_bytes(), &bob_id.public_bytes(), &alice_key);
    let sas_bob = compute_sas_code(&bob_id.public_bytes(), &alice_id.public_bytes(), &bob_key);
    assert_eq!(sas_alice.len(), 6);
    assert_eq!(sas_alice, sas_bob);
    assert!(!identity_fingerprint(&bob_id.public_bytes()).is_empty());

    let mut trust = TrustedPeers::default();
    let bob_addr = "AA:BB:CC:DD:EE:FF";
    assert_eq!(
        trust.check(bob_addr, &bob_id.public_bytes()),
        PeerTrustStatus::Unverified
    );
    trust.approve(bob_addr.to_string(), bob_id.public_bytes());
    assert_eq!(
        trust.check(bob_addr, &bob_id.public_bytes()),
        PeerTrustStatus::Trusted
    );

    let impostor_id = IdentityKeyPair::generate();
    assert_eq!(
        trust.check(bob_addr, &impostor_id.public_bytes()),
        PeerTrustStatus::KeyMismatch
    );

    let (nonce, ct) = encrypt_message(&alice_key, b"Authenticated BLE chat").unwrap();
    let pt = decrypt_message(&bob_key, &nonce, &ct).unwrap();
    assert_eq!(pt, b"Authenticated BLE chat");
}

#[test]
fn auto_x25519_0x01_handshake_and_0x02_encrypted_roundtrip() {
    use crate::encryption::{
        compute_sas_code, decrypt_message_with_aad, encrypt_message_with_aad, KeyExchangePair,
        ReplayGuard,
    };
    use crate::framing::{
        chunk_message, decode_protocol_packet, encode_encrypted_packet, encode_handshake_packet,
        DecodedPacket, FrameAssembler,
    };

    let android_kx = KeyExchangePair::generate();
    let pc_kx = KeyExchangePair::generate();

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
    let pc_session_key = pc_kx.derive_shared_key(&peer_pub).unwrap();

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
    let android_session_key = android_kx.derive_shared_key(&pc_pub).unwrap();
    assert_eq!(pc_session_key, android_session_key);

    // Both endpoints derive the exact same 6-digit SAS verification code from X25519 keys
    let pc_sas = compute_sas_code(&pc_kx.public_bytes(), &peer_pub, &pc_session_key);
    let android_sas = compute_sas_code(&android_kx.public_bytes(), &pc_pub, &android_session_key);
    assert_eq!(pc_sas.len(), 6);
    assert_eq!(pc_sas, android_sas);

    // Send seq=1 encrypted message with AAD binding
    let msg = b"Merhaba PC! Otomatik X25519 + Replay Korumasi calisiyor.";
    let seq1: u64 = 1;
    let (nonce, ciphertext) =
        encrypt_message_with_aad(&android_session_key, &seq1.to_be_bytes(), msg).unwrap();
    let enc_pkt = encode_encrypted_packet(seq1, &nonce, &ciphertext);
    assert_eq!(enc_pkt[0], 0x02);

    let mut pc_replay_guard = ReplayGuard::new();
    let mut pc_received_msg = None;
    for c in chunk_message(&enc_pkt, 20).unwrap() {
        if let Some(full) = pc_assembler.push_chunk(&c).unwrap() {
            pc_received_msg = Some(full);
        }
    }
    let full_pkt = pc_received_msg.unwrap();
    match decode_protocol_packet(&full_pkt).unwrap() {
        DecodedPacket::Encrypted {
            seq,
            seq_aad,
            nonce,
            ciphertext,
        } => {
            let decrypted =
                decrypt_message_with_aad(&pc_session_key, &seq_aad, nonce, ciphertext).unwrap();
            assert!(pc_replay_guard.accept(seq));
            assert_eq!(decrypted, msg);

            // Replaying the exact same valid packet must be rejected by ReplayGuard
            assert!(!pc_replay_guard.accept(seq));
        }
        other => panic!("Expected Encrypted packet, got {other:?}"),
    }

    // Tampering with the 8-byte sequence header must fail AES-GCM AAD verification
    let mut forged = full_pkt.clone();
    forged[8] ^= 0x01; // change seq from 1 to 0 or 2
    if let DecodedPacket::Encrypted {
        seq_aad,
        nonce,
        ciphertext,
        ..
    } = decode_protocol_packet(&forged).unwrap()
    {
        assert!(decrypt_message_with_aad(&pc_session_key, &seq_aad, nonce, ciphertext).is_err());
    }
}

#[test]
fn encrypted_0x03_file_transfer_cross_type_aad_and_sanitization() {
    use crate::encryption::{decrypt_message_with_aad, encrypt_message_with_aad, ReplayGuard};
    use crate::framing::{
        chunk_message, decode_file_inner_payload, decode_protocol_packet,
        encode_encrypted_file_packet, encode_file_inner_payload, file_packet_aad,
        sanitize_filename, DecodedPacket, FrameAssembler, MAX_TRANSFER_FILE_BYTES,
    };

    assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
    assert_eq!(sanitize_filename("..\\..\\ gizli?.png "), "gizli.png");
    assert_eq!(sanitize_filename("..."), "file.bin");

    let key = generate_key();
    let raw_image = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let inner = encode_file_inner_payload("../test_gorsel.png", &raw_image).unwrap();
    let seq = 7u64;
    let aad = file_packet_aad(seq);
    let (nonce, ct) = encrypt_message_with_aad(&key, &aad, &inner).unwrap();
    let pkt = encode_encrypted_file_packet(seq, &nonce, &ct);
    assert_eq!(pkt[0], 0x03);

    // Reassemble over 20-byte BLE MTU chunks
    let mut asm = FrameAssembler::new();
    let mut assembled = None;
    for chunk in chunk_message(&pkt, 20).unwrap() {
        if let Some(full) = asm.push_chunk(&chunk).unwrap() {
            assembled = Some(full);
        }
    }
    let full = assembled.unwrap();
    let mut guard = ReplayGuard::new();

    match decode_protocol_packet(&full).unwrap() {
        DecodedPacket::EncryptedFile {
            seq: rx_seq,
            aad: rx_aad,
            nonce: rx_nonce,
            ciphertext: rx_ct,
        } => {
            let pt = decrypt_message_with_aad(&key, &rx_aad, rx_nonce, rx_ct).unwrap();
            assert!(guard.accept(rx_seq));
            assert!(!guard.accept(rx_seq));
            let (fname, bytes) = decode_file_inner_payload(&pt).unwrap();
            assert_eq!(fname, "test_gorsel.png");
            assert_eq!(bytes, raw_image);
        }
        other => panic!("Expected EncryptedFile, got {other:?}"),
    }

    // Cross-type downgrade attack (flipping 0x03 -> 0x02) must fail AEAD authentication
    let mut downgraded = full.clone();
    downgraded[0] = 0x02;
    if let DecodedPacket::Encrypted {
        seq_aad,
        nonce,
        ciphertext,
        ..
    } = decode_protocol_packet(&downgraded).unwrap()
    {
        assert!(decrypt_message_with_aad(&key, &seq_aad, nonce, ciphertext).is_err());
    }

    // Large media (64 KiB compressed photo / voice note) must roundtrip cleanly over BLE framing
    let large_media: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
    let large_inner = encode_file_inner_payload("voice_01.m4a", &large_media).unwrap();
    let seq2 = 8u64;
    let aad2 = file_packet_aad(seq2);
    let (nonce2, ct2) = encrypt_message_with_aad(&key, &aad2, &large_inner).unwrap();
    let large_pkt = encode_encrypted_file_packet(seq2, &nonce2, &ct2);
    let large_chunks = chunk_message(&large_pkt, 185).unwrap();
    assert!(large_chunks.len() > 300);
    let mut large_assembled = None;
    for chunk in &large_chunks {
        if let Some(full_msg) = asm.push_chunk(chunk).unwrap() {
            large_assembled = Some(full_msg);
        }
    }
    match decode_protocol_packet(&large_assembled.expect("64 KiB media reassembled")).unwrap() {
        DecodedPacket::EncryptedFile {
            seq: rx_seq,
            aad: rx_aad,
            nonce: rx_nonce,
            ciphertext: rx_ct,
        } => {
            let pt = decrypt_message_with_aad(&key, &rx_aad, rx_nonce, rx_ct).unwrap();
            assert!(guard.accept(rx_seq));
            let (fname, bytes) = decode_file_inner_payload(&pt).unwrap();
            assert_eq!(fname, "voice_01.m4a");
            assert_eq!(bytes, large_media);
        }
        other => panic!("Expected EncryptedFile for large media, got {other:?}"),
    }

    // Reject oversized files exceeding MAX_TRANSFER_FILE_BYTES (256 KiB)
    let oversized = vec![0u8; MAX_TRANSFER_FILE_BYTES + 1];
    assert!(encode_file_inner_payload("big.bin", &oversized).is_err());
}

#[test]
fn encrypted_local_history_store_roundtrip_and_tamper_detection() {
    use crate::encryption::IdentityKeyPair;
    use crate::history::{
        derive_history_storage_key, detect_audio_mime, detect_image_mime, encode_base64,
        ChatHistoryEntry, EncryptedHistoryStore,
    };

    assert_eq!(encode_base64(b"Hello!"), "SGVsbG8h");
    assert_eq!(detect_image_mime("Photo.PNG"), Some("image/png"));
    assert_eq!(detect_image_mime("notes.txt"), None);
    assert_eq!(detect_audio_mime("voice_01.m4a"), Some("audio/mp4"));
    assert_eq!(detect_audio_mime("clip.WEBM"), Some("audio/webm"));
    assert_eq!(detect_audio_mime("notes.txt"), None);

    let id = IdentityKeyPair::generate();
    let storage_key = derive_history_storage_key(&id);
    let tmp_path = std::env::temp_dir().join(format!(
        "btchat_hist_test_{}.enc",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_path);

    let store = EncryptedHistoryStore::new(tmp_path.clone(), storage_key);
    assert!(store.load().unwrap().is_empty());

    store
        .append(ChatHistoryEntry::text_message("sent", "Selam!".to_string()))
        .unwrap();
    store
        .append(ChatHistoryEntry::file_message(
            "recv",
            "Dosya alindi".to_string(),
            "foto.png".to_string(),
            Some("C:/tmp/foto.png".to_string()),
        ))
        .unwrap();

    // Verify raw file on disk does NOT contain plaintext
    let raw_disk = std::fs::read(&tmp_path).unwrap();
    assert!(!String::from_utf8_lossy(&raw_disk).contains("Selam!"));

    let loaded = store.load().unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].text, "Selam!");
    assert_eq!(loaded[1].attachment_name.as_deref(), Some("foto.png"));

    // Wrong key must fail AES-GCM authentication and append() must NOT silently wipe existing history
    let wrong_store = EncryptedHistoryStore::new(
        tmp_path.clone(),
        derive_history_storage_key(&IdentityKeyPair::generate()),
    );
    assert!(wrong_store.load().is_err());
    assert!(wrong_store
        .append(ChatHistoryEntry::text_message(
            "sent",
            "Should not overwrite".to_string()
        ))
        .is_err());
    assert_eq!(store.load().unwrap().len(), 2);

    store.clear().unwrap();
    assert!(!tmp_path.exists());
}

#[test]
fn frame_assembler_inactivity_timeout_and_overall_cap() {
    use crate::framing::{chunk_message, FrameAssembler};

    let payload = b"Slow continuous BLE transfer across multiple 20-byte MTU chunks stays alive!";
    let chunks = chunk_message(payload, 20).expect("chunk");
    assert!(chunks.len() >= 5);

    // Total elapsed time (~60ms+) exceeds the 40ms inactivity timeout, but each gap (~12ms)
    // stays below 40ms, so the transfer must succeed without resetting mid-flight.
    let mut asm = FrameAssembler::with_timeout(Duration::from_millis(40));
    let mut reassembled = None;
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(12));
        }
        reassembled = asm.push_chunk(chunk).expect("push");
    }
    assert_eq!(reassembled.expect("continuous transfer completed"), payload);

    // Stalled transfer (silence > inactivity timeout) must reset so the next message succeeds.
    assert_eq!(asm.push_chunk(&chunks[0]).unwrap(), None);
    std::thread::sleep(Duration::from_millis(60));

    let fresh = b"Fresh message after stall";
    let fresh_chunks = chunk_message(fresh, 20).unwrap();
    let mut fresh_out = None;
    for c in &fresh_chunks {
        fresh_out = asm.push_chunk(c).unwrap();
    }
    assert_eq!(fresh_out.expect("recovered after inactivity gap"), fresh);

    // Overall duration cap resets even if chunks keep arriving within the inactivity timeout.
    let mut capped =
        FrameAssembler::with_timeouts(Duration::from_millis(100), Duration::from_millis(30));
    assert_eq!(capped.push_chunk(&chunks[0]).unwrap(), None);
    std::thread::sleep(Duration::from_millis(40));
    // Next push sees started_at.elapsed() > 30ms, resets, and treats fresh_chunks[0] as new msg.
    let mut capped_out = None;
    for c in &fresh_chunks {
        capped_out = capped.push_chunk(c).unwrap();
    }
    assert_eq!(capped_out.expect("recovered after overall cap"), fresh);
}

#[test]
fn fixed_cross_language_sas_test_vector() {
    use crate::encryption::compute_sas_code;

    let pub_a = [0x01u8; 32];
    let pub_b = [0x02u8; 32];
    let shared = [0xAAu8; 32];

    let sas_ab = compute_sas_code(&pub_a, &pub_b, &shared);
    let sas_ba = compute_sas_code(&pub_b, &pub_a, &shared);
    println!("Fixed cross-language SAS test vector: {sas_ab}");
    assert_eq!(sas_ab.len(), 6);
    assert_eq!(sas_ab, sas_ba);
    assert_eq!(sas_ab, "756807");
}

#[test]
fn signed_0x04_handshake_wire_vector_and_mitm_rejection() {
    use crate::encryption::{
        identity_fingerprint, HandshakeHello, IdentityKeyPair, PeerTrustStatus, TrustedPeers,
    };
    use crate::framing::{
        decode_protocol_packet, encode_signed_handshake_packet, DecodedPacket,
        PACKET_TYPE_SIGNED_HANDSHAKE,
    };

    let seed = [0x42u8; 32];
    let ephem_pub = [0x11u8; 32];
    let id = IdentityKeyPair::from_bytes(&seed);

    let mut payload = Vec::with_capacity(12 + 32);
    payload.extend_from_slice(b"btchat-hs-v1");
    payload.extend_from_slice(&ephem_pub);
    let sig = id.sign(&payload);

    let hello = HandshakeHello {
        identity_pub: id.public_bytes(),
        ephemeral_x25519_pub: ephem_pub,
        signature: sig.to_vec(),
    };
    assert!(hello.verify().is_ok());

    let wire = encode_signed_handshake_packet(&hello).expect("encode 0x04");
    assert_eq!(wire.len(), 129);
    assert_eq!(wire[0], PACKET_TYPE_SIGNED_HANDSHAKE);

    let decoded = match decode_protocol_packet(&wire).expect("decode 0x04") {
        DecodedPacket::SignedHandshake(h) => h,
        other => panic!("Expected SignedHandshake, got {other:?}"),
    };
    assert_eq!(decoded, hello);
    assert!(decoded.verify().is_ok());

    // Flipping 1 bit in signature or ephemeral_x25519_pub must fail verify()
    let mut bad_sig = decoded.clone();
    bad_sig.signature[0] ^= 0x01;
    assert!(bad_sig.verify().is_err());

    let mut bad_ephem = decoded.clone();
    bad_ephem.ephemeral_x25519_pub[0] ^= 0x01;
    assert!(bad_ephem.verify().is_err());

    // Reject wrong length 0x04 packets
    assert!(decode_protocol_packet(&wire[..128]).is_err());

    let pub_hex: String = id
        .public_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sig_prefix_hex: String = sig[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let fp = identity_fingerprint(&id.public_bytes());
    println!("0x04 pub_hex={pub_hex} fp={fp} sig16={sig_prefix_hex}");

    assert_eq!(
        pub_hex,
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
    );
    assert_eq!(fp, "30:97:E2:DE:E2:CB:4A:34");
    assert_eq!(sig_prefix_hex, "728328840b4507ec4ec5739877f4f3f7");

    // Verify TrustedPeers TOFU lifecycle + is_known_identity
    let mut peers = TrustedPeers::default();
    let addr = "AA:BB:CC:DD:EE:FF";
    assert!(!peers.is_known_identity(&id.public_bytes()));
    assert_eq!(
        peers.check(addr, &id.public_bytes()),
        PeerTrustStatus::Unverified
    );

    peers.approve(addr.to_string(), id.public_bytes());
    assert!(peers.is_known_identity(&id.public_bytes()));
    assert_eq!(
        peers.check(addr, &id.public_bytes()),
        PeerTrustStatus::Trusted
    );

    let other_id = IdentityKeyPair::from_bytes(&[0x99u8; 32]);
    assert!(!peers.is_known_identity(&other_id.public_bytes()));
    assert_eq!(
        peers.check(addr, &other_id.public_bytes()),
        PeerTrustStatus::KeyMismatch
    );
}

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
#[test]
fn windows_att_payload_from_max_pdu_clamping() {
    use crate::windows_ble_peripheral::att_payload_from_max_pdu;

    assert_eq!(att_payload_from_max_pdu(23), 20);
    assert_eq!(att_payload_from_max_pdu(247), 244);
    assert_eq!(att_payload_from_max_pdu(517), 244);
    assert_eq!(att_payload_from_max_pdu(10), 20);
}

#[test]
fn cross_language_x25519_and_0x02_aes_gcm_wire_vector() {
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm, Key, Nonce,
    };
    use crate::encryption::{decrypt_message_with_aad, KeyExchangePair};
    use crate::framing::{decode_protocol_packet, encode_encrypted_packet, DecodedPacket};

    let to_hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    let alice = KeyExchangePair::from_secret_bytes([0x11u8; 32]);
    let bob = KeyExchangePair::from_secret_bytes([0x22u8; 32]);

    let alice_pub = alice.public_bytes();
    let bob_pub = bob.public_bytes();
    let session_key = alice.derive_shared_key(&bob_pub).unwrap();
    assert_eq!(session_key, bob.derive_shared_key(&alice_pub).unwrap());

    let nonce_bytes = [0x33u8; 12];
    let seq = 1u64;
    let msg = b"Merhaba BLE 2026!";

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&session_key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg,
                aad: &seq.to_be_bytes(),
            },
        )
        .expect("encrypt fixed vector");

    let wire = encode_encrypted_packet(seq, &nonce_bytes, &ct);
    match decode_protocol_packet(&wire).expect("decode 0x02") {
        DecodedPacket::Encrypted {
            seq: rx_seq,
            seq_aad,
            nonce,
            ciphertext,
        } => {
            assert_eq!(rx_seq, seq);
            let pt = decrypt_message_with_aad(&session_key, &seq_aad, nonce, ciphertext)
                .expect("decrypt fixed vector");
            assert_eq!(pt, msg);
        }
        other => panic!("Expected Encrypted packet, got {other:?}"),
    }

    let alice_pub_hex = to_hex(&alice_pub);
    let bob_pub_hex = to_hex(&bob_pub);
    let session_key_hex = to_hex(&session_key);
    let key_prefix_hex = to_hex(&session_key[..8]);
    let wire_hex = to_hex(&wire);

    println!("VECTOR alice_pub={alice_pub_hex}");
    println!("VECTOR bob_pub={bob_pub_hex}");
    println!("VECTOR session_key={session_key_hex}");
    println!("VECTOR key[0..8]={key_prefix_hex}");
    println!("VECTOR wire_0x02={wire_hex}");

    assert_eq!(
        alice_pub_hex,
        "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
    );
    assert_eq!(
        bob_pub_hex,
        "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"
    );
    assert_eq!(
        session_key_hex,
        "92692f78d1b9f56a4de37fb6e8c5789460e34506275c74312ee0bde5f87b3bf8"
    );
    assert_eq!(key_prefix_hex, "92692f78d1b9f56a");
    assert_eq!(
        wire_hex,
        "020000000000000001333333333333333333333333a247904e6adacf07d88dbe45af9442975b22b60d913f672a10e7eda5c4aab8ad54"
    );
}

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
#[test]
fn windows_ble_service_uuid_filter_and_unnamed_fallback() {
    use std::collections::HashMap;

    use crate::windows_ble::{
        filter_and_format_discovered, format_chat_device_name, DiscoveredEntry,
    };

    assert_eq!(
        format_chat_device_name(None, "AA:BB:CC:DD:EE:FF"),
        "Bluetooth Chat (EEFF)"
    );
    assert_eq!(
        format_chat_device_name(Some("   "), "11:22:33:44:AB:CD"),
        "Bluetooth Chat (ABCD)"
    );
    assert_eq!(
        format_chat_device_name(Some("My-PC"), "AA:BB:CC:DD:EE:FF"),
        "My-PC (EEFF)"
    );
    assert_eq!(
        format_chat_device_name(Some("My-PC (EEFF)"), "AA:BB:CC:DD:EE:FF"),
        "My-PC (EEFF)"
    );
    assert_eq!(format_chat_device_name(None, ""), "Bluetooth Chat (BLE)");

    let mut discovered = HashMap::new();
    // Unrelated BLE device (even with a name) must be filtered out
    discovered.insert(
        0x112233445566,
        DiscoveredEntry {
            name: Some("Random Earbuds".to_string()),
            has_chat_service: false,
        },
    );
    // Unrelated unnamed BLE device must be filtered out
    discovered.insert(
        0x001122334455,
        DiscoveredEntry {
            name: None,
            has_chat_service: false,
        },
    );
    // Matching Bluetooth Chat device without LocalName keeps fallback label
    discovered.insert(
        0xAABBCCDDEEFF,
        DiscoveredEntry {
            name: None,
            has_chat_service: true,
        },
    );
    // Matching Bluetooth Chat device with LocalName preserves name + last4
    discovered.insert(
        0x11223344ABCD,
        DiscoveredEntry {
            name: Some("Pixel-8".to_string()),
            has_chat_service: true,
        },
    );

    let filtered = filter_and_format_discovered(&discovered);
    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0].address, "11:22:33:44:AB:CD");
    assert_eq!(filtered[0].name, "Pixel-8 (ABCD)");
    assert_eq!(filtered[1].address, "AA:BB:CC:DD:EE:FF");
    assert_eq!(filtered[1].name, "Bluetooth Chat (EEFF)");
}

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
#[test]
fn windows_ble_manufacturer_data_matching() {
    use crate::windows_ble::has_chat_manufacturer_data;

    assert!(has_chat_manufacturer_data(0xFFFF, b"BCHT"));
    assert!(has_chat_manufacturer_data(0xFFFF, b"BCHT_extra"));
    assert!(!has_chat_manufacturer_data(0x004C, b"BCHT"));
    assert!(!has_chat_manufacturer_data(0xFFFF, b"NOPE"));
    assert!(!has_chat_manufacturer_data(0xFFFF, b"BCH"));
}

#[cfg(all(target_os = "windows", any(feature = "btle", feature = "classic")))]
#[test]
fn windows_ble_write_option_and_notify_result_evaluation() {
    use crate::windows_ble::select_write_with_response;
    use crate::windows_ble_peripheral::evaluate_notify_results;

    // Prefer WriteWithResponse whenever Write is supported (or neither property flag is set)
    assert!(select_write_with_response(true, true));
    assert!(select_write_with_response(true, false));
    assert!(select_write_with_response(false, false));
    // Fall back to WriteWithoutResponse ONLY when Write is unsupported and WriteWithoutResponse is set
    assert!(!select_write_with_response(false, true));

    // Zero subscribed clients or zero successful deliveries must error with diagnostics
    let no_clients = evaluate_notify_results(0, 0, None).unwrap_err();
    assert!(no_clients.contains("No subscribed"));

    let all_failed = evaluate_notify_results(2, 0, Some("status=Unreachable, protocol_error=Some(14)"))
        .unwrap_err();
    assert!(all_failed.contains("all 2"));
    assert!(all_failed.contains("Unreachable"));

    let fallback_detail = evaluate_notify_results(1, 0, None).unwrap_err();
    assert!(fallback_detail.contains("all 1"));

    // At least one successful delivery succeeds
    assert!(evaluate_notify_results(1, 1, None).is_ok());
    assert!(evaluate_notify_results(2, 1, Some("status=Unreachable")).is_ok());
}

#[test]
fn cross_platform_ble_helpers_work_on_all_targets() {
    use crate::bluetooth::{
        att_payload_from_max_pdu, evaluate_notify_results, format_chat_device_label,
        has_chat_manufacturer_data, has_chat_service_data, select_write_with_response,
    };

    assert_eq!(att_payload_from_max_pdu(0), 20);
    assert_eq!(att_payload_from_max_pdu(23), 20);
    assert_eq!(att_payload_from_max_pdu(185), 182);
    assert_eq!(att_payload_from_max_pdu(517), 244);

    assert!(has_chat_manufacturer_data(0xFFFF, b"BCHT"));
    assert!(!has_chat_manufacturer_data(0x004C, b"BCHT"));
    assert!(has_chat_service_data(b"BCHT"));
    assert!(!has_chat_service_data(b"NOPE"));

    assert_eq!(
        format_chat_device_label(None, "aa:bb:cc:dd:ee:ff"),
        "Bluetooth Chat (EEFF)"
    );
    assert_eq!(
        format_chat_device_label(Some("Linux-PC"), "11:22:33:44:ab:cd"),
        "Linux-PC (ABCD)"
    );

    assert!(select_write_with_response(true, true));
    assert!(select_write_with_response(true, false));
    assert!(!select_write_with_response(false, true));

    assert!(evaluate_notify_results(0, 0, None).is_err());
    assert!(evaluate_notify_results(1, 0, Some("disconnected")).is_err());
    assert!(evaluate_notify_results(1, 1, None).is_ok());
}

#[cfg(all(target_os = "linux", any(feature = "btle", feature = "classic")))]
#[tokio::test]
async fn linux_ble_adapter_and_peripheral_basics() {
    use crate::bluetooth::BluetoothAdapter;
    use crate::linux_ble::LinuxBleAdapter;
    use crate::linux_ble_peripheral::LinuxBlePeripheral;

    let adapter = LinuxBleAdapter::new();
    assert!(!adapter.is_connected());
    assert_eq!(adapter.negotiated_mtu(), 20);
    assert!(adapter.send(b"hello").await.is_err());
    assert!(adapter.receive().await.unwrap().is_empty());

    let peripheral = LinuxBlePeripheral::new();
    assert!(!peripheral.is_advertising());
    assert_eq!(peripheral.subscribed_client_count(), 0);
    assert_eq!(peripheral.negotiated_mtu(), 20);
    assert!(peripheral.notify(b"hello").is_err());
    assert!(peripheral.take_received().is_empty());
    assert!(peripheral.stop().is_ok());
}
