//! Regression tests for two-phase silicon-first duress crash recovery, mandatory `op_id`
//! binding, Phase-2 Quick-Drop marker re-sealing, Phase-1 pinning of pending post-duress
//! Quick-Drops, full-chunk Quick-Drop v2 AEAD verification, multi-page (`> 64 KiB`) crash markers,
//! monotonic unlock tickets, and strict marker key derivation.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use stronghold_crypto::{Argon2Params, DeterministicCsprng, PqKemKeypair};
use stronghold_store::{
    ItemKind, ManifestHeader, PAGE_BYTES, VaultCatalog, block_path, list_block_ids,
};

use crate::{
    CoreError, DURESS_MARKER_V3, DuressMarkerHeaderV3, DuressMarkerReadOutcome,
    DuressPendingRecord, HardwareDirective, ProvisionRequest, StrongHoldEngine,
    derive_duress_hw_marker_key, derive_duress_marker_hdr_v3_key, hex_encode_16, hex_encode_32,
    resolve_duress_marker_write_key_strict, sweep_quick_drops_and_reseal_marker,
    try_read_duress_marker_block, verify_prepared_item_blake3, write_duress_marker_block,
    write_duress_marker_block_legacy_v2,
};

fn neutral_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sh_reg_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn qd_key_indistinguishable_and_post_duress_drops_reach_decoy() {
    let tmp = neutral_temp_dir("qd_decoy");
    let mut rng = DeterministicCsprng::from_seed([0x21; 32]);
    let hw0 = [0x11; 32];
    let hw1 = [0x22; 32];
    let bio_hw = [0x33; 32];

    let mut engine = StrongHoldEngine::new();
    engine
        .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();

    let st_primary = engine
        .provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"primary-secret-passphrase",
                duress_passphrase: Some(b"246810"),
                arm_biometric_duress_trap: true,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: Some(bio_hw),
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )
        .unwrap();

    let mpath = tmp.join("store/manifest.bin");
    let pre_hdr = ManifestHeader::from_bytes(&fs::read(&mpath).unwrap()).unwrap();
    let pre_pk = pre_hdr.quick_drop_public_key().unwrap();
    assert_eq!(
        Some(hex_encode_32(&pre_pk.fingerprint())),
        st_primary.pq_kem_fingerprint_hex
    );

    engine.lock_and_zeroize();

    // Execute two-phase biometric duress -> swaps manifest Quick-Drop key to Decoy's PQ key.
    let (p1_st, p1_dir) = engine
        .trigger_biometric_duress_with_hw_and_rng(bio_hw, [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    assert!(p1_st.duress_pending && !p1_st.unlocked);
    let op_id = match p1_dir {
        HardwareDirective::RotateAliasToChaff {
            op_id: Some(op), ..
        } => op,
        _ => {
            assert!(
                matches!(
                    p1_dir,
                    HardwareDirective::RotateAliasToChaff { op_id: Some(_), .. }
                ),
                "expected RotateAliasToChaff with op_id"
            );
            String::new()
        }
    };

    let st_decoy = engine
        .confirm_duress_shred_with_rng(Some(&op_id), &mut rng)
        .unwrap();
    assert!(st_decoy.unlocked && !st_decoy.duress_pending && st_decoy.quick_drop_available);

    let post_hdr = ManifestHeader::from_bytes(&fs::read(&mpath).unwrap()).unwrap();
    let post_pk = post_hdr.quick_drop_public_key().unwrap();
    assert_ne!(post_pk.fingerprint(), pre_pk.fingerprint());
    assert_eq!(
        Some(hex_encode_32(&post_pk.fingerprint())),
        st_decoy.pq_kem_fingerprint_hex
    );

    engine.lock_and_zeroize();

    // Drop both an InlineV1 note and a 9 MiB ChunkedV2 stream while locked post-duress.
    let inline_body = b"Post-duress inline quick-drop note for decoy";
    engine
        .quick_drop_locked(
            ItemKind::Note,
            "DecoyInlineDrop".to_owned(),
            "InlineV1".to_owned(),
            vec!["decoy".to_owned()],
            "text/plain".to_owned(),
            inline_body,
        )
        .unwrap();

    let payload_9m: Vec<u8> = (0..(9 * 1024 * 1024))
        .map(|i| ((i * 29 + 13) % 251) as u8)
        .collect();
    let expected_b3 = hex_encode_32(blake3::hash(&payload_9m).as_bytes());
    let qsid = engine
        .quick_drop_stream_begin(
            ItemKind::Document,
            "DecoyStream9M.bin".to_owned(),
            "ChunkedV2".to_owned(),
            vec!["decoy".to_owned()],
            "application/octet-stream".to_owned(),
        )
        .unwrap();
    for part in payload_9m.chunks(1536 * 1024) {
        engine.stream_write_chunk(&qsid, part).unwrap();
    }
    assert!(engine.stream_finish(&qsid).unwrap().is_none());

    // Unlock Decoy and verify both post-duress Quick-Drops sweep and decrypt cleanly.
    let (_, dir2) = engine
        .unlock_with_passphrase_and_rng(b"246810", [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    let op2 = match dir2 {
        HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
        HardwareDirective::None => None,
    };
    let st_after = engine
        .confirm_duress_shred_with_rng(op2.as_deref(), &mut rng)
        .unwrap();
    assert_eq!(st_after.item_count, 5); // 3 seeded + 1 InlineV1 + 1 ChunkedV2

    let inline_hits = engine.list_items("DecoyInlineDrop", None).unwrap();
    assert_eq!(inline_hits.len(), 1);
    let (_, got_inline) = engine.get_item_payload(&inline_hits[0].id).unwrap();
    assert_eq!(got_inline.as_slice(), inline_body);

    let stream_hits = engine.list_items("DecoyStream9M.bin", None).unwrap();
    assert_eq!(stream_hits.len(), 1);
    assert_eq!(stream_hits[0].size_bytes, payload_9m.len() as u64);
    let plan = engine
        .prepare_item_verification(&stream_hits[0].id)
        .unwrap();
    assert!(engine.item_matches_verification_plan(&plan));
    assert_eq!(plan.chunk_count(), 3);
    assert_eq!(
        verify_prepared_item_blake3(&plan, || false).unwrap(),
        expected_b3
    );

    let mut reassembled = Vec::with_capacity(payload_9m.len());
    for idx in 0..3 {
        let c = engine.read_item_chunk(&stream_hits[0].id, idx).unwrap();
        reassembled.extend_from_slice(&c);
    }
    assert_eq!(reassembled, payload_9m);

    // Verify item_matches_verification_plan turns false if item is modified or deleted.
    engine
        .put_item(
            Some(&inline_hits[0].id),
            ItemKind::Note,
            "DecoyInlineDrop".to_owned(),
            "Modified".to_owned(),
            vec![],
            "text/plain".to_owned(),
            b"updated body",
        )
        .unwrap();
    let inline_plan = engine
        .prepare_item_verification(&inline_hits[0].id)
        .unwrap();
    assert!(engine.item_matches_verification_plan(&inline_plan));
    engine.delete_item(&inline_hits[0].id).unwrap();
    assert!(!engine.item_matches_verification_plan(&inline_plan));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cold_boot_silicon_first_and_mandatory_op_id_binding() {
    let tmp = neutral_temp_dir("cold_opid");
    let mut rng = DeterministicCsprng::from_seed([0x32; 32]);
    let hw0 = [0x44; 32];
    let hw1 = [0x55; 32];

    let store_dir = tmp.join("store");
    let mpath = store_dir.join("manifest.bin");

    let phase1_manifest: Vec<u8>;
    let phase1_blocks: BTreeSet<[u8; 16]>;
    {
        let mut engine1 = StrongHoldEngine::new();
        engine1
            .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        engine1
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"primary-cold-boot-secret",
                    duress_passphrase: Some(b"135790"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        engine1
            .put_item(
                None,
                ItemKind::Note,
                "ConfidentialSource".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                b"must be wiped after recovery confirmation",
            )
            .unwrap();
        engine1.lock_and_zeroize();

        let (p1_st, _) = engine1
            .unlock_with_passphrase_and_rng(b"135790", [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(p1_st.duress_pending && !p1_st.unlocked);
        phase1_manifest = fs::read(&mpath).unwrap();
        phase1_blocks = list_block_ids(&store_dir).unwrap().into_iter().collect();
    }

    // Cold boot: 0 flash mutations prior to confirm_duress_shred, Primary unlock fenced.
    let mut engine2 = StrongHoldEngine::new();
    let (rec_st, rec_dir) = engine2
        .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    assert!(rec_st.duress_pending && !rec_st.unlocked && !rec_st.quick_drop_available);
    assert_eq!(fs::read(&mpath).unwrap(), phase1_manifest);
    let cold_blocks: BTreeSet<[u8; 16]> = list_block_ids(&store_dir).unwrap().into_iter().collect();
    assert_eq!(cold_blocks, phase1_blocks);

    let rec_op_id = match rec_dir {
        HardwareDirective::RotateAliasToChaff {
            op_id: Some(op), ..
        } => op,
        _ => {
            assert!(matches!(
                rec_dir,
                HardwareDirective::RotateAliasToChaff { op_id: Some(_), .. }
            ));
            String::new()
        }
    };

    // Primary passphrase unlock must fail while duress recovery is pending.
    assert!(matches!(
        engine2.unlock_with_passphrase_and_rng(
            b"primary-cold-boot-secret",
            [Some(hw0), Some(hw1)],
            &mut rng
        ),
        Err(CoreError::Unauthorized)
    ));
    assert!(engine2.status().unwrap().duress_pending);

    // Missing or empty op_id -> duress_op_id_required (pending state preserved).
    assert!(matches!(
        engine2.confirm_duress_shred_with_rng(None, &mut rng),
        Err(CoreError::InvalidInput("duress_op_id_required"))
    ));
    assert!(matches!(
        engine2.confirm_duress_shred_with_rng(Some(""), &mut rng),
        Err(CoreError::InvalidInput("duress_op_id_required"))
    ));
    assert!(engine2.status().unwrap().duress_pending);

    // Wrong op_id -> duress_op_id_mismatch (pending state and flash preserved).
    let wrong_op = if rec_op_id == "00000000000000000000000000000000" {
        "ffffffffffffffffffffffffffffffff"
    } else {
        "00000000000000000000000000000000"
    };
    assert!(matches!(
        engine2.confirm_duress_shred_with_rng(Some(wrong_op), &mut rng),
        Err(CoreError::InvalidInput("duress_op_id_mismatch"))
    ));
    assert!(engine2.status().unwrap().duress_pending);
    assert_eq!(fs::read(&mpath).unwrap(), phase1_manifest);

    // Matching op_id completes Phase 2 cleanly.
    let done_st = engine2
        .confirm_duress_shred_with_rng(Some(&rec_op_id), &mut rng)
        .unwrap();
    assert!(!done_st.duress_pending && !done_st.unlocked && done_st.quick_drop_available);
    assert_ne!(fs::read(&mpath).unwrap(), phase1_manifest);

    assert!(matches!(
        engine2.unlock_with_passphrase_and_rng(
            b"primary-cold-boot-secret",
            [Some(hw0), Some(hw1)],
            &mut rng
        ),
        Err(CoreError::Unauthorized)
    ));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn phase2_crash_after_qd_sweep_keeps_adopted_chunks() {
    let tmp = neutral_temp_dir("p2_sweep_crash");
    let mut rng = DeterministicCsprng::from_seed([0x43; 32]);
    let hw0 = [0x61; 32];
    let hw1 = [0x72; 32];
    let store_dir = tmp.join("store");

    let payload_9m: Vec<u8> = (0..(9 * 1024 * 1024))
        .map(|i| ((i * 37 + 5) % 253) as u8)
        .collect();
    let expected_b3 = hex_encode_32(blake3::hash(&payload_9m).as_bytes());

    {
        let mut engine = StrongHoldEngine::new();
        engine
            .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"primary-before-duress",
                    duress_passphrase: Some(b"888888"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        engine.lock_and_zeroize();

        // Transition into post-duress mode so manifest Quick-Drop key belongs to Decoy.
        let (_, dir1) = engine
            .unlock_with_passphrase_and_rng(b"888888", [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        let op1 = match dir1 {
            HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
            HardwareDirective::None => None,
        };
        engine
            .confirm_duress_shred_with_rng(op1.as_deref(), &mut rng)
            .unwrap();
        engine.lock_and_zeroize();

        // Seal a 9 MiB Quick-Drop v2 stream + an InlineV1 drop while locked post-duress.
        let qsid = engine
            .quick_drop_stream_begin(
                ItemKind::Document,
                "AdoptedBeforeCrash9M.bin".to_owned(),
                String::new(),
                vec![],
                "application/octet-stream".to_owned(),
            )
            .unwrap();
        for part in payload_9m.chunks(3 * 1024 * 1024) {
            engine.stream_write_chunk(&qsid, part).unwrap();
        }
        engine.stream_finish(&qsid).unwrap();

        engine
            .quick_drop_locked(
                ItemKind::Note,
                "InlineBeforeCrash".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                b"inline adopted before crash",
            )
            .unwrap();

        // Stage Phase 1 again, then run ONLY Phase-2 `sweep_quick_drops_and_reseal_marker`
        // and simulate a sudden crash BEFORE `shred_complement_blocks` runs!
        let (p1_st, _) = engine
            .unlock_with_passphrase_and_rng(b"888888", [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(p1_st.duress_pending);

        let pending = engine.pending_duress.as_mut().unwrap();
        let pre_sweep_count = pending.record_for_recovery.decoy_live_blocks.len();
        let Ok(vmk) = pending.decoy_vmk.unmask_or_err() else {
            return;
        };
        let pq_kem = PqKemKeypair::from_seed(&pending.payload.pq_kem_seed);
        let mut catalog = VaultCatalog::load_from_disk(
            &store_dir,
            &pending.vault_id,
            &pending.payload.index_block_id,
            &vmk,
        )
        .unwrap();
        sweep_quick_drops_and_reseal_marker(
            &store_dir,
            pending,
            &vmk,
            &pq_kem,
            &mut catalog,
            &mut rng,
        );
        // Phase 1 already pinned the pending envelopes and the 3 ChunkedV2 chunks, so the sweep
        // only has to re-seal the freshly re-encrypted InlineV1 chunk. Either way the marker must
        // now cover every block the swept Decoy catalog owns.
        let kept: BTreeSet<[u8; 16]> = pending
            .record_for_recovery
            .decoy_live_blocks
            .iter()
            .copied()
            .collect();
        assert!(
            catalog
                .live_block_set(pending.payload.index_block_id)
                .is_subset(&kept),
            "marker keep list must cover every block of the swept Decoy catalog"
        );
        assert!(
            kept.len() > pre_sweep_count,
            "marker must be re-sealed with the re-encrypted InlineV1 chunk"
        );
    }

    // Cold-boot recovery + confirm_duress_shred runs `shred_complement_blocks` against the re-sealed marker.
    let mut recovered = StrongHoldEngine::new();
    let (rec_st, rec_dir) = recovered
        .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    assert!(rec_st.duress_pending);
    let rec_op = match rec_dir {
        HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
        HardwareDirective::None => None,
    };
    recovered
        .confirm_duress_shred_with_rng(rec_op.as_deref(), &mut rng)
        .unwrap();

    // Unlock Decoy and verify every adopted chunk survived complement shredding intact!
    let (_, dir_open) = recovered
        .unlock_with_passphrase_and_rng(b"888888", [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    let op_open = match dir_open {
        HardwareDirective::RotateAliasToChaff { op_id, .. } => op_id,
        HardwareDirective::None => None,
    };
    let open_st = recovered
        .confirm_duress_shred_with_rng(op_open.as_deref(), &mut rng)
        .unwrap();
    assert!(open_st.unlocked);
    assert_eq!(open_st.item_count, 5);

    let big_items = recovered
        .list_items("AdoptedBeforeCrash9M.bin", None)
        .unwrap();
    assert_eq!(big_items.len(), 1);
    let plan = recovered
        .prepare_item_verification(&big_items[0].id)
        .unwrap();
    assert_eq!(
        verify_prepared_item_blake3(&plan, || false).unwrap(),
        expected_b3
    );

    let inline_items = recovered.list_items("InlineBeforeCrash", None).unwrap();
    assert_eq!(inline_items.len(), 1);
    let (_, inline_bytes) = recovered.get_item_payload(&inline_items[0].id).unwrap();
    assert_eq!(inline_bytes.as_slice(), b"inline adopted before crash");

    let _ = fs::remove_dir_all(&tmp);
}

/// How Phase 1 of a Decoy unlock is cut off before the shell confirms Phase 2.
#[derive(Clone, Copy, Debug)]
enum Phase1Interruption {
    /// `lock_and_zeroize` fires (screen-off, USB attach, backgrounding) while the alias rotates.
    LockBetweenPhases,
    /// The process dies; the next launch finds the hardware-keyed marker on cold boot.
    ProcessDeath,
}

fn rotate_op_id(directive: &HardwareDirective) -> String {
    match directive {
        HardwareDirective::RotateAliasToChaff {
            op_id: Some(op), ..
        } => op.clone(),
        _ => String::new(),
    }
}

#[test]
fn interrupted_post_duress_unlock_keeps_pending_decoy_quick_drops() {
    for (seed, interruption) in [
        (0x5A, Phase1Interruption::LockBetweenPhases),
        (0x5B, Phase1Interruption::ProcessDeath),
    ] {
        let tmp = neutral_temp_dir(&format!("pending_qd_{seed:x}"));
        let mut rng = DeterministicCsprng::from_seed([seed; 32]);
        let hw0 = [0x61; 32];
        let hw1 = [0x62; 32];
        let hw = [Some(hw0), Some(hw1)];
        let store_dir = tmp.join("store");
        let block_set =
            || -> BTreeSet<[u8; 16]> { list_block_ids(&store_dir).unwrap().into_iter().collect() };

        let mut engine = StrongHoldEngine::new();
        engine
            .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
            .unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"primary-pending-drop-secret",
                    duress_passphrase: Some(b"975310"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        engine.lock_and_zeroize();

        // First duress completes: the manifest now advertises Decoy's Quick-Drop key.
        let (_, first_dir) = engine
            .unlock_with_passphrase_and_rng(b"975310", hw, &mut rng)
            .unwrap();
        let first = engine
            .confirm_duress_shred_with_rng(Some(&rotate_op_id(&first_dir)), &mut rng)
            .unwrap();
        assert!(first.unlocked && !first.duress_pending, "{interruption:?}");
        let seeded_items = first.item_count;
        engine.lock_and_zeroize();

        // While locked, an InlineV1 note and a 5 MiB ChunkedV2 stream (2 chunks) are dropped.
        let before_drops = block_set();
        let inline_body = b"dropped while locked after duress; never seen by the user yet";
        engine
            .quick_drop_locked(
                ItemKind::Note,
                "PendingInlineDrop".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                inline_body,
            )
            .unwrap();
        let payload_5m: Vec<u8> = (0..(5 * 1024 * 1024))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let expected_b3 = hex_encode_32(blake3::hash(&payload_5m).as_bytes());
        let qsid = engine
            .quick_drop_stream_begin(
                ItemKind::Document,
                "PendingStream5M.bin".to_owned(),
                String::new(),
                vec![],
                "application/octet-stream".to_owned(),
            )
            .unwrap();
        for part in payload_5m.chunks(1536 * 1024) {
            engine.stream_write_chunk(&qsid, part).unwrap();
        }
        assert!(engine.stream_finish(&qsid).unwrap().is_none());
        let drop_blocks: BTreeSet<[u8; 16]> =
            block_set().difference(&before_drops).copied().collect();
        assert_eq!(drop_blocks.len(), 4, "2 envelopes + 2 stream chunks");

        // Phase 1 of the next Decoy unlock, cut off before Phase 2.
        let (p1_st, p1_dir) = engine
            .unlock_with_passphrase_and_rng(b"975310", hw, &mut rng)
            .unwrap();
        assert!(p1_st.duress_pending && !p1_st.unlocked);
        let recovery_op = match interruption {
            Phase1Interruption::LockBetweenPhases => {
                engine.lock_and_zeroize();
                assert!(engine.status().unwrap().duress_pending);
                rotate_op_id(&p1_dir)
            }
            Phase1Interruption::ProcessDeath => {
                drop(engine);
                engine = StrongHoldEngine::new();
                let (rec_st, rec_dir) = engine
                    .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
                    .unwrap();
                assert!(rec_st.duress_pending && !rec_st.unlocked);
                rotate_op_id(&rec_dir)
            }
        };

        // Recovery runs without Decoy's VMK, so only the marker's keep list survives the shred.
        let recovered = engine
            .confirm_duress_shred_with_rng(Some(&recovery_op), &mut rng)
            .unwrap();
        assert!(!recovered.unlocked && !recovered.duress_pending);
        assert!(
            drop_blocks.is_subset(&block_set()),
            "{interruption:?}: pending Decoy Quick-Drops must survive recovery"
        );

        // The next uninterrupted unlock adopts both drops with their content intact.
        let (_, dir2) = engine
            .unlock_with_passphrase_and_rng(b"975310", hw, &mut rng)
            .unwrap();
        let adopted = engine
            .confirm_duress_shred_with_rng(Some(&rotate_op_id(&dir2)), &mut rng)
            .unwrap();
        assert!(adopted.unlocked && !adopted.duress_pending);
        assert_eq!(adopted.item_count, seeded_items + 2, "{interruption:?}");

        let inline_hits = engine.list_items("PendingInlineDrop", None).unwrap();
        assert_eq!(inline_hits.len(), 1);
        let (_, got_inline) = engine.get_item_payload(&inline_hits[0].id).unwrap();
        assert_eq!(got_inline.as_slice(), inline_body);

        let stream_hits = engine.list_items("PendingStream5M.bin", None).unwrap();
        assert_eq!(stream_hits.len(), 1);
        assert_eq!(stream_hits[0].size_bytes, payload_5m.len() as u64);
        let plan = engine
            .prepare_item_verification(&stream_hits[0].id)
            .unwrap();
        assert_eq!(
            verify_prepared_item_blake3(&plan, || false).unwrap(),
            expected_b3
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}

#[test]
fn first_duress_marker_never_pins_primary_addressed_quick_drops() {
    let tmp = neutral_temp_dir("first_duress_qd");
    let mut rng = DeterministicCsprng::from_seed([0x5C; 32]);
    let hw0 = [0x63; 32];
    let hw1 = [0x64; 32];
    let hw = [Some(hw0), Some(hw1)];
    let store_dir = tmp.join("store");

    let mut engine = StrongHoldEngine::new();
    engine
        .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
        .unwrap();
    engine
        .provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"primary-first-duress-secret",
                duress_passphrase: Some(b"864201"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )
        .unwrap();
    engine.lock_and_zeroize();

    // A drop sealed before any duress is addressed to Primary's key: Primary data.
    let before_drop: BTreeSet<[u8; 16]> = list_block_ids(&store_dir).unwrap().into_iter().collect();
    engine
        .quick_drop_locked(
            ItemKind::Note,
            "PrimarySourceDrop".to_owned(),
            String::new(),
            vec![],
            "text/plain".to_owned(),
            b"sealed to Primary before duress; must not outlive it",
        )
        .unwrap();
    let primary_drop: Vec<[u8; 16]> = list_block_ids(&store_dir)
        .unwrap()
        .into_iter()
        .filter(|id| !before_drop.contains(id))
        .collect();
    assert_eq!(primary_drop.len(), 1);

    // First duress, interrupted: recovery (no VMK) must still shred the Primary-addressed drop.
    let (_, dir) = engine
        .unlock_with_passphrase_and_rng(b"864201", hw, &mut rng)
        .unwrap();
    engine.lock_and_zeroize();
    let recovered = engine
        .confirm_duress_shred_with_rng(Some(&rotate_op_id(&dir)), &mut rng)
        .unwrap();
    assert!(!recovered.unlocked && !recovered.duress_pending);
    assert!(!block_path(&store_dir, &primary_drop[0]).exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn middle_page_corruption_is_rejected_by_quick_drop_v2() {
    let tmp = neutral_temp_dir("mid_page_tamper");
    let mut rng = DeterministicCsprng::from_seed([0x54; 32]);
    let hw0 = [0x81; 32];
    let hw1 = [0x82; 32];
    let store_dir = tmp.join("store");

    let mut engine = StrongHoldEngine::new();
    engine
        .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    engine
        .provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"mid-page-verify-pass",
                duress_passphrase: None,
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: false,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )
        .unwrap();
    engine.lock_and_zeroize();

    let before: BTreeSet<[u8; 16]> = list_block_ids(&store_dir).unwrap().into_iter().collect();

    // 10,000 B spans 3 encrypted 4096 B pages (4054 + 4054 + 1892 B -> 12,288 B on disk).
    let payload_10k = vec![0x6B; 10_000];
    let qsid = engine
        .quick_drop_stream_begin(
            ItemKind::Document,
            "ThreePageTampered.bin".to_owned(),
            String::new(),
            vec![],
            "application/octet-stream".to_owned(),
        )
        .unwrap();
    engine.stream_write_chunk(&qsid, &payload_10k).unwrap();
    engine.stream_finish(&qsid).unwrap();

    let after: BTreeSet<[u8; 16]> = list_block_ids(&store_dir).unwrap().into_iter().collect();
    let chunk_blk = after
        .difference(&before)
        .copied()
        .find(|id| {
            fs::metadata(block_path(&store_dir, id)).unwrap().len() == (3 * PAGE_BYTES) as u64
        })
        .unwrap();

    // Flip interior bytes strictly on page 1 (leaving page 0 and page 2 untouched).
    let chunk_file = block_path(&store_dir, &chunk_blk);
    let mut disk_bytes = fs::read(&chunk_file).unwrap();
    assert_eq!(disk_bytes.len(), 3 * PAGE_BYTES);
    disk_bytes[PAGE_BYTES + 200] ^= 0xFF;
    disk_bytes[PAGE_BYTES + 1024] ^= 0xA5;
    fs::write(&chunk_file, &disk_bytes).unwrap();

    let (st, _) = engine
        .unlock_with_passphrase_and_rng(b"mid-page-verify-pass", [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    assert_eq!(st.item_count, 0);
    assert!(engine.list_items("", None).unwrap().is_empty());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn large_decoy_marker_over_16_pages_recovers_on_cold_boot() {
    let tmp = neutral_temp_dir("large_marker");
    let mut rng = DeterministicCsprng::from_seed([0x65; 32]);
    let hw0 = [0x91; 32];
    let hw1 = [0x92; 32];
    let store_dir = tmp.join("store");

    let expected_op_hex: String;
    {
        let mut engine = StrongHoldEngine::new();
        engine
            .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"large-marker-primary",
                    duress_passphrase: Some(b"456789"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        engine.lock_and_zeroize();

        let (p1_st, _) = engine
            .unlock_with_passphrase_and_rng(b"456789", [Some(hw0), Some(hw1)], &mut rng)
            .unwrap();
        assert!(p1_st.duress_pending);

        let pending = engine.pending_duress.as_ref().unwrap();
        expected_op_hex = hex_encode_16(&pending.op_id);
        let mut large_record = pending.record_for_recovery.clone();
        for i in 0..3_200u32 {
            let mut blk = [0u8; 16];
            blk[..4].copy_from_slice(&i.to_le_bytes());
            blk[15] = 0xEE;
            large_record.decoy_live_blocks.push(blk);
        }

        let Ok(unmasked_marker_key) = pending.marker_key.unmask_or_err() else {
            return;
        };
        write_duress_marker_block(
            &store_dir,
            &pending.vault_id,
            &pending.marker_block_id,
            &unmasked_marker_key,
            &large_record,
            &mut rng,
        )
        .unwrap();

        let marker_len = fs::metadata(block_path(&store_dir, &pending.marker_block_id))
            .unwrap()
            .len();
        assert!(
            marker_len > (16 * PAGE_BYTES) as u64,
            "marker must exceed 64 KiB / 16 pages (actual {marker_len} B)"
        );
    }

    let mut cold = StrongHoldEngine::new();
    let (rec_st, rec_dir) = cold
        .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw0), Some(hw1)], &mut rng)
        .unwrap();
    assert!(rec_st.duress_pending);
    let got_op = match rec_dir {
        HardwareDirective::RotateAliasToChaff {
            op_id: Some(op), ..
        } => op,
        _ => {
            assert!(matches!(
                rec_dir,
                HardwareDirective::RotateAliasToChaff { op_id: Some(_), .. }
            ));
            String::new()
        }
    };
    assert_eq!(got_op, expected_op_hex);
    assert!(
        cold.pending_duress_recovery
            .as_ref()
            .unwrap()
            .record
            .decoy_live_blocks
            .len()
            >= 3_200
    );

    let done = cold
        .confirm_duress_shred_with_rng(Some(&got_op), &mut rng)
        .unwrap();
    assert!(!done.duress_pending);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn stale_unlock_ticket_cannot_clobber_newer_session() {
    let tmp = neutral_temp_dir("ticket_race");
    let mut rng = DeterministicCsprng::from_seed([0x76; 32]);
    let hw0 = [0xA4; 32];
    let hw1 = [0xB5; 32];
    let hw_pair = [Some(hw0), Some(hw1)];

    let mut engine = StrongHoldEngine::new();
    engine
        .init_storage_with_hw_and_rng(tmp.clone(), hw_pair, &mut rng)
        .unwrap();
    engine
        .provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"ticket-sequence-pass",
                duress_passphrase: Some(b"112233"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )
        .unwrap();
    engine
        .put_item(
            None,
            ItemKind::Note,
            "ActiveTicket2Note".to_owned(),
            String::new(),
            vec![],
            "text/plain".to_owned(),
            b"session 2 must survive stale ticket 1 completion",
        )
        .unwrap();
    engine.lock_and_zeroize();

    // Overlapping out-of-lock KDF preparations: Ticket 1 starts, then Ticket 2 starts.
    let (root1, hdr1, pend1, ticket1) = engine.prepare_passphrase_unlock_with_hw(&hw_pair).unwrap();
    let (root2, hdr2, pend2, ticket2) = engine.prepare_passphrase_unlock_with_hw(&hw_pair).unwrap();
    assert!(ticket2 > ticket1);

    let unwrapped1 = hdr1
        .try_unlock_with_passphrase(&hw_pair, b"ticket-sequence-pass")
        .unwrap();
    let unwrapped2 = hdr2
        .try_unlock_with_passphrase(&hw_pair, b"ticket-sequence-pass")
        .unwrap();

    // Ticket 2 finishes first and installs its unlocked session.
    let (st2, _) = engine
        .complete_passphrase_unlock(
            &root2,
            &hdr2.vault_instance_id(),
            pend2,
            ticket2,
            &hw_pair,
            unwrapped2,
        )
        .unwrap();
    assert!(st2.unlocked);
    let installed_sid = engine.current_session_id().unwrap();

    // Slower Ticket 1 arrives later: must fail with Unauthorized WITHOUT locking or replacing Ticket 2's session!
    let res1 = engine.complete_passphrase_unlock(
        &root1,
        &hdr1.vault_instance_id(),
        pend1,
        ticket1,
        &hw_pair,
        unwrapped1,
    );
    assert!(matches!(res1, Err(CoreError::Unauthorized)));

    assert!(engine.status().unwrap().unlocked);
    assert_eq!(engine.current_session_id(), Some(installed_sid));
    assert_eq!(
        engine.list_items("ActiveTicket2Note", None).unwrap().len(),
        1
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn strict_marker_key_rejects_missing_slot_hw_even_with_bio_secret() {
    let vid = [0x7E; 32];
    let hw_other = [0x19; 32];
    let hw_decoy = [0x28; 32];
    let bio_secret = [0x9F; 32];

    // Missing Decoy slot secret at alias 0 or 1 must fail closed even when bio_secret is Some.
    assert!(matches!(
        resolve_duress_marker_write_key_strict(&[None, Some(hw_other)], 0, Some(bio_secret), &vid),
        Err(CoreError::Unauthorized)
    ));
    assert!(matches!(
        resolve_duress_marker_write_key_strict(&[Some(hw_other), None], 1, Some(bio_secret), &vid),
        Err(CoreError::Unauthorized)
    ));
    assert!(matches!(
        resolve_duress_marker_write_key_strict(&[None, None], 0, Some(bio_secret), &vid),
        Err(CoreError::Unauthorized)
    ));

    // Present Decoy slot secret derives strictly from Decoy's slot secret (never bio_secret).
    let derived =
        resolve_duress_marker_write_key_strict(&[None, Some(hw_decoy)], 1, Some(bio_secret), &vid)
            .unwrap();
    let expected = derive_duress_hw_marker_key(&hw_decoy, &vid).unwrap();
    let bio_derived = derive_duress_hw_marker_key(&bio_secret, &vid).unwrap();
    assert_eq!(derived.as_bytes(), expected.as_bytes());
    assert_ne!(derived.as_bytes(), bio_derived.as_bytes());

    // End-to-end check: biometric duress trigger with partial hw_secrets missing Decoy's slot fails closed.
    let tmp = neutral_temp_dir("strict_marker_key");
    let mut rng = DeterministicCsprng::from_seed([0x87; 32]);
    let mut engine = StrongHoldEngine::new();
    engine
        .init_storage_with_hw_and_rng(tmp.clone(), [Some(hw_other), Some(hw_decoy)], &mut rng)
        .unwrap();
    engine
        .provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"strict-key-primary",
                duress_passphrase: Some(b"998877"),
                arm_biometric_duress_trap: true,
                seed_sample_decoy_items: true,
                hw_secrets: [hw_other, hw_decoy],
                bio_duress_hw_secret: Some(bio_secret),
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )
        .unwrap();
    let primary_alias = engine.session.as_ref().unwrap().hw_alias_index;
    engine.lock_and_zeroize();

    let mut missing_decoy_hw = [None, None];
    missing_decoy_hw[usize::from(primary_alias)] = Some(hw_other);
    assert!(matches!(
        engine.trigger_biometric_duress_with_hw_and_rng(bio_secret, missing_decoy_hw, &mut rng),
        Err(CoreError::Unauthorized)
    ));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn truncated_multipage_duress_marker_still_fences_primary_on_cold_boot() {
    let tmp = neutral_temp_dir("corrupt_2page_marker");
    let mut rng = DeterministicCsprng::from_seed([0x93; 32]);
    let hw0 = [0x31; 32];
    let hw1 = [0x42; 32];
    let hw = [Some(hw0), Some(hw1)];
    let store_dir = tmp.join("store");

    let marker_id: [u8; 16];
    let intact_two_page_bytes: Vec<u8>;
    {
        let mut engine = StrongHoldEngine::new();
        engine
            .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
            .unwrap();
        engine
            .provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"primary-fenced-by-corrupt-marker",
                    duress_passphrase: Some(b"654321"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )
            .unwrap();
        engine
            .put_item(
                None,
                ItemKind::Note,
                "PrimaryMustNeverOpen".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                b"fenced after power loss mid-write of 2-page marker",
            )
            .unwrap();
        engine.lock_and_zeroize();

        let (p1_st, _) = engine
            .unlock_with_passphrase_and_rng(b"654321", hw, &mut rng)
            .unwrap();
        assert!(p1_st.duress_pending);

        let pending = engine.pending_duress.as_ref().unwrap();
        marker_id = pending.marker_block_id;
        let mut two_page_record = pending.record_for_recovery.clone();
        // ~180 block IDs (~3.9 KiB Base64 + JSON framing > 4,054 B, <= 8,108 B) -> exact 2 pages (8,192 B).
        for i in 0..180u32 {
            let mut blk = [0u8; 16];
            blk[..4].copy_from_slice(&i.to_le_bytes());
            blk[15] = 0xCC;
            two_page_record.decoy_live_blocks.push(blk);
        }
        let Ok(unmasked_marker_key) = pending.marker_key.unmask_or_err() else {
            return;
        };
        write_duress_marker_block(
            &store_dir,
            &pending.vault_id,
            &marker_id,
            &unmasked_marker_key,
            &two_page_record,
            &mut rng,
        )
        .unwrap();
        intact_two_page_bytes = fs::read(block_path(&store_dir, &marker_id)).unwrap();
        assert_eq!(
            intact_two_page_bytes.len(),
            3 * PAGE_BYTES,
            "v3 fixture must produce 1 header page + 2 body pages (3 pages total)"
        );
    }

    let marker_file = block_path(&store_dir, &marker_id);

    // 1. Corrupt page 1 of the 2-page marker (leaving page 0 authentic under `duress.marker.hw.v2`).
    let mut corrupted_page1 = intact_two_page_bytes.clone();
    for b in &mut corrupted_page1[PAGE_BYTES..] {
        *b ^= 0xA5;
    }
    fs::write(&marker_file, &corrupted_page1).unwrap();

    // Cold boot via `init_storage_with_hw_and_rng` must immediately record a fail-closed fence.
    let mut cold = StrongHoldEngine::new();
    let (cold_st, _) = cold
        .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
        .unwrap();
    assert!(cold_st.duress_pending && !cold_st.unlocked && !cold_st.quick_drop_available);

    assert!(matches!(
        cold.unlock_with_passphrase_and_rng(b"primary-fenced-by-corrupt-marker", hw, &mut rng),
        Err(CoreError::Unauthorized)
    ));
    let (prep_root, prep_hdr, prep_pending, prep_ticket) =
        cold.prepare_passphrase_unlock_with_hw(&hw).unwrap();
    assert!(prep_pending);
    let unwrapped_primary = prep_hdr
        .try_unlock_with_passphrase(&hw, b"primary-fenced-by-corrupt-marker")
        .unwrap();
    assert!(matches!(
        cold.complete_passphrase_unlock(
            &prep_root,
            &prep_hdr.vault_instance_id(),
            prep_pending,
            prep_ticket,
            &hw,
            unwrapped_primary,
        ),
        Err(CoreError::Unauthorized)
    ));
    assert!(matches!(
        cold.quick_drop_locked(
            ItemKind::Note,
            "BlockedDrop".to_owned(),
            String::new(),
            vec![],
            "text/plain".to_owned(),
            b"must fail closed",
        ),
        Err(CoreError::Unauthorized)
    ));
    assert!(matches!(
        cold.quick_drop_stream_begin(
            ItemKind::Document,
            "BlockedStream.bin".to_owned(),
            String::new(),
            vec![],
            "application/octet-stream".to_owned(),
        ),
        Err(CoreError::Unauthorized)
    ));

    // 2. Also verify mid-page tail truncation (`PAGE_BYTES + 512`) and page-boundary truncation (`PAGE_BYTES`),
    //    as well as cold boot where `init_storage` runs without hw secrets before `unlock_with_passphrase`.
    for truncated_len in [PAGE_BYTES + 512, PAGE_BYTES] {
        fs::write(&marker_file, &intact_two_page_bytes[..truncated_len]).unwrap();

        let mut cold_trunc = StrongHoldEngine::new();
        cold_trunc.init_storage(tmp.clone()).unwrap();
        assert!(matches!(
            cold_trunc.unlock_with_passphrase_and_rng(
                b"primary-fenced-by-corrupt-marker",
                hw,
                &mut rng
            ),
            Err(CoreError::Unauthorized)
        ));
        assert!(cold_trunc.status().unwrap().duress_pending);
    }

    // 3. Decoy passphrase unlock recovers cleanly: replaces & unlinks the corrupt marker, shreds Primary, and opens Decoy.
    fs::write(&marker_file, &corrupted_page1).unwrap();
    let mut recover_decoy = StrongHoldEngine::new();
    let (fenced_st, _) = recover_decoy
        .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
        .unwrap();
    assert!(fenced_st.duress_pending);

    let (d_p1, d_dir) = recover_decoy
        .unlock_with_passphrase_and_rng(b"654321", hw, &mut rng)
        .unwrap();
    assert!(d_p1.duress_pending);
    assert!(
        !marker_file.exists(),
        "corrupt marker replaced by fresh Phase-1 marker"
    );
    let d_done = recover_decoy
        .confirm_duress_shred_with_rng(Some(&rotate_op_id(&d_dir)), &mut rng)
        .unwrap();
    assert!(d_done.unlocked && !d_done.duress_pending);
    assert!(
        recover_decoy
            .list_items("PrimaryMustNeverOpen", None)
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn decoy_drop_survives_phase2_when_catalog_at_capacity_or_sweep_skipped() {
    let tmp = neutral_temp_dir("decoy_drop_cap_or_abort");
    let mut rng = DeterministicCsprng::from_seed([0xA8; 32]);
    let hw0 = [0x51; 32];
    let hw1 = [0x52; 32];
    let hw = [Some(hw0), Some(hw1)];
    let store_dir = tmp.join("store");
    let block_set =
        || -> BTreeSet<[u8; 16]> { list_block_ids(&store_dir).unwrap().into_iter().collect() };

    let mut engine = StrongHoldEngine::new();
    engine
        .init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)
        .unwrap();
    engine
        .provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"primary-before-cap-test",
                duress_passphrase: Some(b"432109"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )
        .unwrap();
    engine.lock_and_zeroize();

    // Complete initial duress so `manifest.bin` advertises Decoy's PQ Quick-Drop public key.
    let (_, first_dir) = engine
        .unlock_with_passphrase_and_rng(b"432109", hw, &mut rng)
        .unwrap();
    let first_st = engine
        .confirm_duress_shred_with_rng(Some(&rotate_op_id(&first_dir)), &mut rng)
        .unwrap();
    assert!(first_st.unlocked && !first_st.duress_pending);
    let seeded_items = first_st.item_count;
    engine.lock_and_zeroize();

    // Seal an InlineV1 drop and a 5 MiB (2-chunk) ChunkedV2 drop while locked post-duress.
    let before_drops = block_set();
    let inline_body = b"unadopted decoy inline note must survive phase-2 shred";
    engine
        .quick_drop_locked(
            ItemKind::Note,
            "SurvivingInlineDrop".to_owned(),
            "s".repeat(65_536),
            vec![],
            "text/plain".to_owned(),
            inline_body,
        )
        .unwrap();

    let payload_5m: Vec<u8> = (0..(5 * 1024 * 1024))
        .map(|i| ((i * 19 + 11) % 251) as u8)
        .collect();
    let expected_b3 = hex_encode_32(blake3::hash(&payload_5m).as_bytes());
    let qsid = engine
        .quick_drop_stream_begin(
            ItemKind::Document,
            "SurvivingStream5M.bin".to_owned(),
            "s".repeat(65_536),
            vec![],
            "application/octet-stream".to_owned(),
        )
        .unwrap();
    for part in payload_5m.chunks(2 * 1024 * 1024) {
        engine.stream_write_chunk(&qsid, part).unwrap();
    }
    assert!(engine.stream_finish(&qsid).unwrap().is_none());

    let drop_blocks: BTreeSet<[u8; 16]> = block_set().difference(&before_drops).copied().collect();
    assert_eq!(
        drop_blocks.len(),
        4,
        "2 envelopes + 2 ChunkedV2 payload chunks"
    );

    // Case 1: Phase-2 sweep skipped/aborted (`should_abort` returns `true`).
    // Both Decoy Quick-Drops remain un-adopted, yet MUST survive `shred_complement_blocks`!
    let (_, abort_dir) = engine
        .unlock_with_passphrase_and_rng(b"432109", hw, &mut rng)
        .unwrap();
    let aborted_p2 = engine
        .confirm_duress_shred_with_rng_and_abort(
            Some(&rotate_op_id(&abort_dir)),
            &|| true,
            &mut rng,
        )
        .unwrap();
    assert!(aborted_p2.unlocked && !aborted_p2.duress_pending);
    assert_eq!(aborted_p2.item_count, seeded_items);
    assert!(
        drop_blocks.is_subset(&block_set()),
        "un-adopted Decoy drops must survive Phase-2 complement shred when sweep aborts"
    );

    // Case 2: Fill Decoy's catalog to within < 48 KiB of the 32 MiB encoded catalog ceiling so
    // `commit_prewritten_item` fails with `CatalogCapacityExceeded` during a normal Phase-2 sweep!
    // (`8,192 * 4,054 = 33,210,368 B` max JSON; one ASCII filler subtitle leaves `< 48 KiB` headroom,
    // while each pending drop carries a `64 KiB` subtitle!)
    let filler = engine
        .put_item(
            None,
            ItemKind::Note,
            "NearCapacityFiller".to_owned(),
            "f".repeat(33_160_000),
            vec![],
            "text/plain".to_owned(),
            b"catalog filler",
        )
        .unwrap();
    assert!(matches!(
        engine.put_item(
            None,
            ItemKind::Note,
            "OverflowProbe".to_owned(),
            "p".repeat(65_536),
            vec![],
            "text/plain".to_owned(),
            b"x",
        ),
        Err(CoreError::Store(
            stronghold_store::StoreError::CatalogCapacityExceeded
        ))
    ));
    engine.lock_and_zeroize();

    // Run a normal (`should_abort = false`) Decoy unlock + Phase 2 while Decoy's catalog is at capacity.
    let (_, cap_dir) = engine
        .unlock_with_passphrase_and_rng(b"432109", hw, &mut rng)
        .unwrap();
    let cap_p2 = engine
        .confirm_duress_shred_with_rng(Some(&rotate_op_id(&cap_dir)), &mut rng)
        .unwrap();
    assert!(cap_p2.unlocked && !cap_p2.duress_pending);
    assert_eq!(
        cap_p2.item_count,
        seeded_items + 1,
        "drops cannot be committed while catalog is at capacity"
    );
    assert!(
        drop_blocks.is_subset(&block_set()),
        "un-adopted Decoy drops must survive Phase-2 complement shred when catalog hits 32 MiB bound"
    );

    // Free catalog capacity by deleting the filler item, lock, and unlock Decoy once more:
    // both preserved Decoy Quick-Drops now sweep into Decoy's catalog intact!
    engine.delete_item(&filler.id).unwrap();
    engine.lock_and_zeroize();

    let (_, adopt_dir) = engine
        .unlock_with_passphrase_and_rng(b"432109", hw, &mut rng)
        .unwrap();
    let adopt_p2 = engine
        .confirm_duress_shred_with_rng(Some(&rotate_op_id(&adopt_dir)), &mut rng)
        .unwrap();
    assert!(adopt_p2.unlocked && !adopt_p2.duress_pending);
    assert_eq!(adopt_p2.item_count, seeded_items + 2);

    let inline_hits = engine.list_items("SurvivingInlineDrop", None).unwrap();
    assert_eq!(inline_hits.len(), 1);
    let (_, got_inline) = engine.get_item_payload(&inline_hits[0].id).unwrap();
    assert_eq!(got_inline.as_slice(), inline_body);

    let stream_hits = engine.list_items("SurvivingStream5M.bin", None).unwrap();
    assert_eq!(stream_hits.len(), 1);
    let plan = engine
        .prepare_item_verification(&stream_hits[0].id)
        .unwrap();
    assert_eq!(
        verify_prepared_item_blake3(&plan, || false).unwrap(),
        expected_b3
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v3_16_page_duress_marker_truncation_fencing_and_legacy_v2_compat()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = neutral_temp_dir("v3_16_page_marker_fence");
    let mut rng = DeterministicCsprng::from_seed([0xB4; 32]);
    let hw0 = [0x61; 32];
    let hw1 = [0x62; 32];
    let hw = [Some(hw0), Some(hw1)];
    let store_dir = tmp.join("store");

    let marker_id: [u8; 16];
    let vault_id: [u8; 32];
    let marker_key: stronghold_crypto::Key32;
    let large_record: DuressPendingRecord;
    let intact_v3_bytes: Vec<u8>;
    {
        let mut engine = StrongHoldEngine::new();
        engine.init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)?;
        engine.provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"primary-v3-16page-secret",
                duress_passphrase: Some(b"887766"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )?;
        let _ = engine.put_item(
            None,
            ItemKind::Note,
            "PrimaryMustStayFencedV3".to_owned(),
            String::new(),
            vec![],
            "text/plain".to_owned(),
            b"sensitive primary record fenced even on 1-page 4096B truncation",
        )?;
        engine.lock_and_zeroize();

        let (p1_st, _) = engine.unlock_with_passphrase_and_rng(b"887766", hw, &mut rng)?;
        assert!(p1_st.duress_pending);

        let pending = engine
            .pending_duress
            .as_ref()
            .ok_or("missing pending_duress")?;
        marker_id = pending.marker_block_id;
        vault_id = pending.vault_id;
        marker_key = pending.marker_key.unmask_or_err()?;
        let mut rec = pending.record_for_recovery.clone();
        // ~3,200 block IDs (~77 KiB Base64 JSON) -> >= 19 body pages + 1 header page = >= 20 pages (> 64 KiB).
        for i in 0..3_200u32 {
            let mut blk = [0u8; 16];
            blk[..4].copy_from_slice(&i.to_le_bytes());
            blk[15] = 0xD3;
            rec.decoy_live_blocks.push(blk);
        }
        large_record = rec;
        write_duress_marker_block(
            &store_dir,
            &vault_id,
            &marker_id,
            &marker_key,
            &large_record,
            &mut rng,
        )?;
        intact_v3_bytes = fs::read(block_path(&store_dir, &marker_id))?;
    }

    assert!(
        intact_v3_bytes.len() >= 16 * PAGE_BYTES,
        "v3 marker fixture must be >= 16 pages (64 KiB+)"
    );
    assert!(intact_v3_bytes.len().is_multiple_of(PAGE_BYTES));
    let marker_file = block_path(&store_dir, &marker_id);
    let candidates = [marker_key];

    // 1. Truncate to 1 page (4096 B), 5 pages, and unaligned lengths -> MUST all return CorruptAuthenticated
    //    and fence Primary unlock on cold boot.
    for trunc_len in [
        PAGE_BYTES,
        PAGE_BYTES + 512,
        5 * PAGE_BYTES,
        5 * PAGE_BYTES + 137,
    ] {
        fs::write(&marker_file, &intact_v3_bytes[..trunc_len])?;
        assert!(matches!(
            try_read_duress_marker_block(&store_dir, &vault_id, &marker_id, &candidates),
            DuressMarkerReadOutcome::CorruptAuthenticated
        ));

        let mut cold = StrongHoldEngine::new();
        let (cold_st, _) = cold.init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)?;
        assert!(cold_st.duress_pending && !cold_st.unlocked && !cold_st.quick_drop_available);
        assert!(matches!(
            cold.unlock_with_passphrase_and_rng(b"primary-v3-16page-secret", hw, &mut rng),
            Err(CoreError::Unauthorized)
        ));
    }

    // 2. Corrupt body page (leaving page-0 v3 header intact) -> CorruptAuthenticated.
    let mut corrupt_body = intact_v3_bytes.clone();
    for b in &mut corrupt_body[3 * PAGE_BYTES..4 * PAGE_BYTES] {
        *b ^= 0x5A;
    }
    fs::write(&marker_file, &corrupt_body)?;
    assert!(matches!(
        try_read_duress_marker_block(&store_dir, &vault_id, &marker_id, &candidates),
        DuressMarkerReadOutcome::CorruptAuthenticated
    ));

    // 3. Header/body `op_id` field mismatch -> CorruptAuthenticated.
    let body_pages = u32::try_from((intact_v3_bytes.len() - PAGE_BYTES) / PAGE_BYTES)?;
    let mut mismatched_op_id = large_record.op_id;
    mismatched_op_id[0] ^= 0xFF;
    let mismatched_hdr = DuressMarkerHeaderV3 {
        version: DURESS_MARKER_V3,
        op_id: mismatched_op_id,
        primary_slot_index: large_record.primary_slot_index,
        primary_alias_index: large_record.primary_alias_index,
        decoy_index_block_id: large_record.decoy_index_block_id,
        body_pages,
    };
    let hdr_key = derive_duress_marker_hdr_v3_key(&candidates[0], &vault_id)?;
    let hdr_json = serde_json::to_vec(&mismatched_hdr)?;
    let bad_hdr_page =
        stronghold_store::encode_pages(&hdr_key, &vault_id, &marker_id, &hdr_json, &mut rng)?;
    let mut mismatched_file = Vec::with_capacity(intact_v3_bytes.len());
    mismatched_file.extend_from_slice(&bad_hdr_page);
    mismatched_file.extend_from_slice(&intact_v3_bytes[PAGE_BYTES..]);
    fs::write(&marker_file, &mismatched_file)?;
    assert!(matches!(
        try_read_duress_marker_block(&store_dir, &vault_id, &marker_id, &candidates),
        DuressMarkerReadOutcome::CorruptAuthenticated
    ));

    // 4. Intact 16+-page v3 marker recovers on cold boot and completes Phase 2 cleanly.
    fs::write(&marker_file, &intact_v3_bytes)?;
    let mut recover_v3 = StrongHoldEngine::new();
    let (v3_st, v3_dir) = recover_v3.init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)?;
    assert!(v3_st.duress_pending);
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(v3_op_id),
        ..
    } = v3_dir
    else {
        return Err("expected RotateAliasToChaff for intact v3 marker".into());
    };
    let v3_done = recover_v3.confirm_duress_shred_with_rng(Some(&v3_op_id), &mut rng)?;
    assert!(!v3_done.unlocked && !v3_done.duress_pending);
    assert!(!marker_file.exists());
    assert!(matches!(
        recover_v3.unlock_with_passphrase_and_rng(b"primary-v3-16page-secret", hw, &mut rng),
        Err(CoreError::Unauthorized)
    ));
    let (_, post_v3_dir) = recover_v3.unlock_with_passphrase_and_rng(b"887766", hw, &mut rng)?;
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(post_v3_op),
        ..
    } = post_v3_dir
    else {
        return Err("expected post-cold-boot Decoy RotateAliasToChaff".into());
    };
    let v3_decoy_open = recover_v3.confirm_duress_shred_with_rng(Some(&post_v3_op), &mut rng)?;
    assert!(v3_decoy_open.unlocked && !v3_decoy_open.duress_pending);
    assert!(
        recover_v3
            .list_items("PrimaryMustStayFencedV3", None)?
            .is_empty()
    );
    let _ = fs::remove_dir_all(&tmp);

    // 5. Legacy v2 marker (`write_duress_marker_block_legacy_v2`) still recovers via fallback probing
    //    and completes Phase 2 cleanly.
    let tmp_v2 = neutral_temp_dir("legacy_v2_marker_compat");
    let store_v2 = tmp_v2.join("store");
    let v2_marker_id: [u8; 16];
    {
        let mut eng_v2 = StrongHoldEngine::new();
        eng_v2.init_storage_with_hw_and_rng(tmp_v2.clone(), hw, &mut rng)?;
        eng_v2.provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"primary-legacy-v2-compat",
                duress_passphrase: Some(b"776655"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )?;
        let _ = eng_v2.put_item(
            None,
            ItemKind::Note,
            "LegacyV2PrimaryNote".to_owned(),
            String::new(),
            vec![],
            "text/plain".to_owned(),
            b"must be shredded after legacy v2 cold-boot recovery",
        )?;
        eng_v2.lock_and_zeroize();

        let (st1, _) = eng_v2.unlock_with_passphrase_and_rng(b"776655", hw, &mut rng)?;
        assert!(st1.duress_pending);
        let pending = eng_v2
            .pending_duress
            .as_ref()
            .ok_or("missing v2 pending_duress")?;
        v2_marker_id = pending.marker_block_id;
        let mk = pending.marker_key.unmask_or_err()?;
        write_duress_marker_block_legacy_v2(
            &store_v2,
            &pending.vault_id,
            &v2_marker_id,
            &mk,
            &pending.record_for_recovery,
            &mut rng,
        )?;
    }

    let mut cold_v2 = StrongHoldEngine::new();
    let (v2_st, v2_dir) = cold_v2.init_storage_with_hw_and_rng(tmp_v2.clone(), hw, &mut rng)?;
    assert!(v2_st.duress_pending);
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(v2_op), ..
    } = v2_dir
    else {
        return Err("expected RotateAliasToChaff for legacy v2 marker".into());
    };
    let v2_done = cold_v2.confirm_duress_shred_with_rng(Some(&v2_op), &mut rng)?;
    assert!(!v2_done.unlocked && !v2_done.duress_pending);
    assert!(!block_path(&store_v2, &v2_marker_id).exists());
    assert!(matches!(
        cold_v2.unlock_with_passphrase_and_rng(b"primary-legacy-v2-compat", hw, &mut rng),
        Err(CoreError::Unauthorized)
    ));
    let (_, post_v2_dir) = cold_v2.unlock_with_passphrase_and_rng(b"776655", hw, &mut rng)?;
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(post_v2_op),
        ..
    } = post_v2_dir
    else {
        return Err("expected post-cold-boot v2 Decoy RotateAliasToChaff".into());
    };
    let v2_decoy_open = cold_v2.confirm_duress_shred_with_rng(Some(&post_v2_op), &mut rng)?;
    assert!(v2_decoy_open.unlocked && !v2_decoy_open.duress_pending);
    assert!(cold_v2.list_items("LegacyV2PrimaryNote", None)?.is_empty());

    let _ = fs::remove_dir_all(&tmp_v2);
    Ok(())
}

#[test]
fn post_duress_decoy_catalog_load_fails_closed_on_io_and_capacity_while_first_duress_falls_back()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DeterministicCsprng::from_seed([0xC5; 32]);
    let hw0 = [0x71; 32];
    let hw1 = [0x72; 32];
    let hw = [Some(hw0), Some(hw1)];

    // Part A: First duress (`!is_already_post_duress`) falls back to `VaultCatalog::new()` even when
    // Decoy's index block is missing (`StoreError::Io`) or oversized (`CatalogCapacityExceeded`).
    let tmp_first = neutral_temp_dir("first_duress_fallback_ok");
    let store_first = tmp_first.join("store");
    {
        let mut eng = StrongHoldEngine::new();
        eng.init_storage_with_hw_and_rng(tmp_first.clone(), hw, &mut rng)?;
        eng.provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"first-duress-primary",
                duress_passphrase: Some(b"112233"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: true,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )?;
        eng.lock_and_zeroize();

        let raw_hdr = fs::read(tmp_first.join("store/manifest.bin"))?;
        let hdr = stronghold_store::ManifestHeader::from_bytes(&raw_hdr)?;
        let decoy_unwrapped = hdr.try_unlock_with_passphrase(&hw, b"112233")?;
        let decoy_idx_path = block_path(&store_first, &decoy_unwrapped.payload.index_block_id);
        let oversized = fs::File::create(&decoy_idx_path)?;
        oversized.set_len((stronghold_store::MAX_ENCODED_CATALOG_BYTES + PAGE_BYTES) as u64)?;
        drop(oversized);

        let (p1, dir) = eng.unlock_with_passphrase_and_rng(b"112233", hw, &mut rng)?;
        assert!(p1.duress_pending);
        let HardwareDirective::RotateAliasToChaff {
            op_id: Some(op_id), ..
        } = dir
        else {
            return Err("expected RotateAliasToChaff on first duress".into());
        };
        let done = eng.confirm_duress_shred_with_rng(Some(&op_id), &mut rng)?;
        assert!(done.unlocked && !done.duress_pending);
        assert_eq!(done.item_count, 0);
    }
    let _ = fs::remove_dir_all(&tmp_first);

    // Part B: Already-post-duress (`manifest.bin` carries Decoy's Quick-Drop public key) MUST propagate
    // `StoreError::Io` and `StoreError::CatalogCapacityExceeded` fail-closed in BOTH Phase 1 and Phase 2
    // without overwriting Decoy's lived-in catalog block.
    let tmp_post = neutral_temp_dir("post_duress_fail_closed");
    let store_post = tmp_post.join("store");
    let mut eng = StrongHoldEngine::new();
    eng.init_storage_with_hw_and_rng(tmp_post.clone(), hw, &mut rng)?;
    eng.provision_vault_with_rng(
        ProvisionRequest {
            primary_passphrase: b"post-duress-primary",
            duress_passphrase: Some(b"334455"),
            arm_biometric_duress_trap: false,
            seed_sample_decoy_items: true,
            hw_secrets: [hw0, hw1],
            bio_duress_hw_secret: None,
            kdf_params: Argon2Params::FAST_TEST_8MIB,
        },
        &mut rng,
    )?;
    eng.lock_and_zeroize();

    // Execute initial duress so `manifest.bin` advertises Decoy's Quick-Drop public key.
    let (_, init_dir) = eng.unlock_with_passphrase_and_rng(b"334455", hw, &mut rng)?;
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(init_op),
        ..
    } = init_dir
    else {
        return Err("expected initial RotateAliasToChaff".into());
    };
    let st_open = eng.confirm_duress_shred_with_rng(Some(&init_op), &mut rng)?;
    assert!(st_open.unlocked);
    let _ = eng.put_item(
        None,
        ItemKind::Note,
        "LivedInPostDuressDecoyNote".to_owned(),
        String::new(),
        vec![],
        "text/plain".to_owned(),
        b"must never be silently wiped to empty catalog on transient I/O or capacity error",
    )?;
    let expected_count = eng.status()?.item_count;
    eng.lock_and_zeroize();

    let raw_hdr = fs::read(tmp_post.join("store/manifest.bin"))?;
    let hdr = stronghold_store::ManifestHeader::from_bytes(&raw_hdr)?;
    let decoy_unwrapped = hdr.try_unlock_with_passphrase(&hw, b"334455")?;
    let decoy_idx_path = block_path(&store_post, &decoy_unwrapped.payload.index_block_id);
    let intact_decoy_index = fs::read(&decoy_idx_path)?;

    // 1. Phase 1 `StoreError::Io` (missing index `.blk`) fails closed.
    fs::remove_file(&decoy_idx_path)?;
    assert!(matches!(
        eng.unlock_with_passphrase_and_rng(b"334455", hw, &mut rng),
        Err(CoreError::Store(stronghold_store::StoreError::Io))
    ));
    assert!(!decoy_idx_path.exists());

    // 2. Phase 1 `StoreError::CatalogCapacityExceeded` (oversized > 32 MiB index `.blk`) fails closed.
    let oversized_len = (stronghold_store::MAX_ENCODED_CATALOG_BYTES + PAGE_BYTES) as u64;
    {
        let f = fs::File::create(&decoy_idx_path)?;
        f.set_len(oversized_len)?;
    }
    assert!(matches!(
        eng.unlock_with_passphrase_and_rng(b"334455", hw, &mut rng),
        Err(CoreError::Store(
            stronghold_store::StoreError::CatalogCapacityExceeded
        ))
    ));
    assert_eq!(fs::metadata(&decoy_idx_path)?.len(), oversized_len);

    // 3. Restore intact Decoy catalog, complete Phase 1, then trigger `CatalogCapacityExceeded` and `Io`
    //    before Phase 2 (`confirm_duress_shred_with_rng`) -> both fail closed without clobbering Decoy!
    fs::write(&decoy_idx_path, &intact_decoy_index)?;
    let (p1_ok, p1_dir) = eng.unlock_with_passphrase_and_rng(b"334455", hw, &mut rng)?;
    assert!(p1_ok.duress_pending);
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(p2_op), ..
    } = p1_dir
    else {
        return Err("expected RotateAliasToChaff in post-duress Phase 1".into());
    };

    {
        let f = fs::File::create(&decoy_idx_path)?;
        f.set_len(oversized_len)?;
    }
    assert!(matches!(
        eng.confirm_duress_shred_with_rng(Some(&p2_op), &mut rng),
        Err(CoreError::Store(
            stronghold_store::StoreError::CatalogCapacityExceeded
        ))
    ));
    assert_eq!(fs::metadata(&decoy_idx_path)?.len(), oversized_len);

    fs::remove_file(&decoy_idx_path)?;
    assert!(matches!(
        eng.confirm_duress_shred_with_rng(Some(&p2_op), &mut rng),
        Err(CoreError::Store(stronghold_store::StoreError::Io))
    ));

    // Restore intact Decoy index `.blk` and retry Phase 2 idempotently -> Decoy opens with all items intact!
    fs::write(&decoy_idx_path, &intact_decoy_index)?;
    let recovered = eng.confirm_duress_shred_with_rng(Some(&p2_op), &mut rng)?;
    assert!(recovered.unlocked && !recovered.duress_pending);
    assert_eq!(recovered.item_count, expected_count);
    assert_eq!(eng.list_items("LivedInPostDuressDecoyNote", None)?.len(), 1);

    let _ = fs::remove_dir_all(&tmp_post);
    Ok(())
}

#[test]
fn stream_blake3_digest_source_delete_pending_and_revision_tag_guarded_delete()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Legacy `VaultItemMeta` JSON without `source_delete_pending` defaults cleanly to `false`.
    let legacy_json = r#"{
        "id_bytes":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
        "kind":"document",
        "title":"LegacyDoc.pdf",
        "subtitle":"",
        "tags":["v023"],
        "mime_type":"application/pdf",
        "size_bytes":1024,
        "created_at_unix":1700000000,
        "updated_at_unix":1700000000,
        "wrapped_dek":[9,9,9,9],
        "chunk_blocks":[[16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1]],
        "search_body":"legacydoc"
    }"#;
    let parsed_legacy: stronghold_store::VaultItemMeta = serde_json::from_str(legacy_json)?;
    assert!(!parsed_legacy.source_delete_pending);
    let legacy_summary = parsed_legacy.to_summary();
    assert!(!legacy_summary.source_delete_pending);
    assert_eq!(legacy_summary.revision_tag.len(), 64);

    // 2. Full engine test for `stream_finish_with_digest`, EXIF-stripped photo stream digest,
    //    `source_delete_pending` persistence, and `delete_item_if_unchanged`.
    let tmp = neutral_temp_dir("move_in_out_core_helpers");
    let mut rng = DeterministicCsprng::from_seed([0xD6; 32]);
    let hw0 = [0x81; 32];
    let hw1 = [0x82; 32];
    let hw = [Some(hw0), Some(hw1)];

    let mut engine = StrongHoldEngine::new();
    engine.init_storage_with_hw_and_rng(tmp.clone(), hw, &mut rng)?;
    engine.provision_vault_with_rng(
        ProvisionRequest {
            primary_passphrase: b"move-helpers-pass",
            duress_passphrase: None,
            arm_biometric_duress_trap: false,
            seed_sample_decoy_items: false,
            hw_secrets: [hw0, hw1],
            bio_duress_hw_secret: None,
            kdf_params: Argon2Params::FAST_TEST_8MIB,
        },
        &mut rng,
    )?;

    // Multi-chunk streamed document (`4.5 MiB`) with `source_delete_pending = true`.
    let doc_bytes: Vec<u8> = (0..(4 * 1024 * 1024 + 512 * 1024))
        .map(|i| ((i * 29 + 13) % 251) as u8)
        .collect();
    let expected_doc_b3 = hex_encode_32(blake3::hash(&doc_bytes).as_bytes());
    let sid = engine.stream_put_begin_with_options(
        None,
        ItemKind::Document,
        "FieldFootage.mp4".to_owned(),
        "video/mp4".to_owned(),
        vec!["move-in".to_owned()],
        "video/mp4".to_owned(),
        true,
    )?;
    for chunk in doc_bytes.chunks(1024 * 1024) {
        let _ = engine.stream_write_chunk(&sid, chunk)?;
    }
    let (maybe_doc, stream_b3) = engine.stream_finish_with_digest(&sid)?;
    let doc_summary = maybe_doc.ok_or("expected unlocked stream ItemSummary")?;
    assert_eq!(stream_b3, expected_doc_b3);
    assert!(doc_summary.source_delete_pending);
    assert_eq!(doc_summary.revision_tag.len(), 64);

    let verify_plan = engine.prepare_item_verification(&doc_summary.id)?;
    let verified_b3 = verify_prepared_item_blake3(&verify_plan, || false)?;
    assert_eq!(verified_b3, stream_b3);

    // Photo stream with EXIF APP1 (`0xFFE1`) segment -> `stream_blake3_hex` matches post-strip vault digest!
    let mut raw_jpeg = vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xE1, 0x00, 0x0A, b'E', b'x', b'i', b'f', 0x00, 0x00, 0x12, 0x34, // APP1 EXIF
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
        0xAB, 0xCD, 0xEF, // scan data
        0xFF, 0xD9, // EOI
    ];
    let raw_unstripped_b3 = hex_encode_32(blake3::hash(&raw_jpeg).as_bytes());
    let psid = engine.stream_put_begin(
        None,
        ItemKind::Photo,
        "StrippedPhoto.jpg".to_owned(),
        String::new(),
        vec![],
        "image/jpeg".to_owned(),
    )?;
    let _ = engine.stream_write_chunk(&psid, &raw_jpeg)?;
    raw_jpeg.clear();
    let (maybe_photo, photo_stream_b3) = engine.stream_finish_with_digest(&psid)?;
    let photo_summary = maybe_photo.ok_or("expected photo summary")?;
    assert_ne!(photo_stream_b3, raw_unstripped_b3);
    let photo_plan = engine.prepare_item_verification(&photo_summary.id)?;
    assert_eq!(
        verify_prepared_item_blake3(&photo_plan, || false)?,
        photo_stream_b3
    );

    // Lock & unlock -> verify `source_delete_pending == true` persists on disk.
    let initial_rev = doc_summary.revision_tag.clone();
    engine.lock_and_zeroize();
    let _ = engine.unlock_with_passphrase_and_rng(b"move-helpers-pass", hw, &mut rng)?;
    let (reloaded, _, _) = engine.get_item_meta(&doc_summary.id)?;
    assert!(reloaded.source_delete_pending);
    assert_eq!(reloaded.revision_tag, initial_rev);

    // Clear `source_delete_pending` -> rotates `revision_tag` and persists.
    let cleared = engine.set_source_delete_pending(&doc_summary.id, false)?;
    assert!(!cleared.source_delete_pending);
    assert_ne!(cleared.revision_tag, initial_rev);

    // Stale `revision_tag` rejected by `delete_item_if_unchanged` without deleting the item!
    assert!(matches!(
        engine.delete_item_if_unchanged(&doc_summary.id, &initial_rev),
        Err(CoreError::InvalidInput("item_revision_changed"))
    ));
    assert_eq!(engine.list_items("FieldFootage.mp4", None)?.len(), 1);

    // Update item content -> previous `cleared.revision_tag` also becomes stale.
    let updated_note = engine.put_item(
        Some(&doc_summary.id),
        ItemKind::Document,
        "FieldFootage.mp4".to_owned(),
        "updated".to_owned(),
        vec!["move-in".to_owned()],
        "video/mp4".to_owned(),
        b"updated bytes while export was mid-flight",
    )?;
    assert!(matches!(
        engine.delete_item_if_unchanged(&doc_summary.id, &cleared.revision_tag),
        Err(CoreError::InvalidInput("item_revision_changed"))
    ));
    let (_, surviving_bytes) = engine.get_item_payload(&doc_summary.id)?;
    assert_eq!(
        surviving_bytes.as_slice(),
        b"updated bytes while export was mid-flight"
    );

    // Matching `updated_note.revision_tag` deletes cleanly; second call returns `item_not_found`.
    engine.delete_item_if_unchanged(&doc_summary.id, &updated_note.revision_tag)?;
    assert!(engine.list_items("FieldFootage.mp4", None)?.is_empty());
    assert!(matches!(
        engine.delete_item_if_unchanged(&doc_summary.id, &updated_note.revision_tag),
        Err(CoreError::InvalidInput("item_not_found"))
    ));

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn post_duress_decoy_bitflip_fails_closed_preserving_blocks_and_crashed_first_duress_missing_index_recovers()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = DeterministicCsprng::from_seed([0xD5; 32]);
    let hw0 = [0x81; 32];
    let hw1 = [0x82; 32];
    let hw = [Some(hw0), Some(hw1)];

    // -------------------------------------------------------------------------
    // Part A: Post-duress Decoy catalog bitflip (`StoreError::Crypto`) and format
    // corruption (`StoreError::CorruptFormat`) MUST fail closed in both Phase 1
    // and Phase 2 without overwriting Decoy's index or shredding Decoy blocks.
    // -------------------------------------------------------------------------
    let tmp_post = neutral_temp_dir("post_duress_bitflip_fail_closed");
    let store_post = tmp_post.join("store");
    let mut eng = StrongHoldEngine::new();
    eng.init_storage_with_hw_and_rng(tmp_post.clone(), hw, &mut rng)?;
    eng.provision_vault_with_rng(
        ProvisionRequest {
            primary_passphrase: b"post-duress-bitflip-primary",
            duress_passphrase: Some(b"445566"),
            arm_biometric_duress_trap: false,
            seed_sample_decoy_items: true,
            hw_secrets: [hw0, hw1],
            bio_duress_hw_secret: None,
            kdf_params: Argon2Params::FAST_TEST_8MIB,
        },
        &mut rng,
    )?;
    eng.lock_and_zeroize();

    // Transition into post-duress (`manifest.bin` now advertises Decoy's Quick-Drop key).
    let (_, init_dir) = eng.unlock_with_passphrase_and_rng(b"445566", hw, &mut rng)?;
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(init_op),
        ..
    } = init_dir
    else {
        return Err("expected initial RotateAliasToChaff".into());
    };
    let _ = eng.confirm_duress_shred_with_rng(Some(&init_op), &mut rng)?;
    let decoy_doc = eng.put_item(
        None,
        ItemKind::Document,
        "PostDuressCriticalDoc.bin".to_owned(),
        "lived-in decoy payload".to_owned(),
        vec!["decoy-keep".to_owned()],
        "application/octet-stream".to_owned(),
        &vec![0x5Au8; 100_000],
    )?;
    let expected_count = eng.status()?.item_count;
    eng.lock_and_zeroize();

    let raw_hdr = fs::read(store_post.join("manifest.bin"))?;
    let hdr = stronghold_store::ManifestHeader::from_bytes(&raw_hdr)?;
    let decoy_unwrapped = hdr.try_unlock_with_passphrase(&hw, b"445566")?;
    let decoy_idx_path = block_path(&store_post, &decoy_unwrapped.payload.index_block_id);
    let intact_decoy_index = fs::read(&decoy_idx_path)?;
    let pre_bitflip_blocks: Vec<([u8; 16], Vec<u8>)> =
        stronghold_store::list_block_ids(&store_post)?
            .into_iter()
            .filter(|id| *id != decoy_unwrapped.payload.index_block_id)
            .map(|id| {
                let bytes = fs::read(block_path(&store_post, &id)).unwrap_or_default();
                (id, bytes)
            })
            .collect();

    // 1. Flip 1 bit in post-duress Decoy index `.blk` -> Phase 1 fails closed with `StoreError::Crypto`,
    //    preserving ALL Decoy payload chunk blocks untouched on disk!
    let mut bitflipped_index = intact_decoy_index.clone();
    bitflipped_index[128] ^= 0x01;
    fs::write(&decoy_idx_path, &bitflipped_index)?;
    assert!(matches!(
        eng.unlock_with_passphrase_and_rng(b"445566", hw, &mut rng),
        Err(CoreError::Store(stronghold_store::StoreError::Crypto(_)))
    ));
    assert_eq!(fs::read(&decoy_idx_path)?, bitflipped_index);
    for (blk_id, orig_bytes) in &pre_bitflip_blocks {
        assert_eq!(&fs::read(block_path(&store_post, blk_id))?, orig_bytes);
    }

    // 2. Unaligned post-duress Decoy index (`CorruptFormat`) -> Phase 1 also fails closed!
    let mut unaligned_index = intact_decoy_index.clone();
    unaligned_index.extend_from_slice(&[0xABu8; 77]);
    fs::write(&decoy_idx_path, &unaligned_index)?;
    assert!(matches!(
        eng.unlock_with_passphrase_and_rng(b"445566", hw, &mut rng),
        Err(CoreError::Store(
            stronghold_store::StoreError::CorruptFormat(_)
        ))
    ));

    // 3. Restore intact Decoy index for Phase 1, then inject bitflip before Phase 2 -> fails closed!
    fs::write(&decoy_idx_path, &intact_decoy_index)?;
    let (_, p1_dir) = eng.unlock_with_passphrase_and_rng(b"445566", hw, &mut rng)?;
    let HardwareDirective::RotateAliasToChaff {
        op_id: Some(p2_op), ..
    } = p1_dir
    else {
        return Err("expected post-duress Phase 1 RotateAliasToChaff".into());
    };
    fs::write(&decoy_idx_path, &bitflipped_index)?;
    assert!(matches!(
        eng.confirm_duress_shred_with_rng(Some(&p2_op), &mut rng),
        Err(CoreError::Store(stronghold_store::StoreError::Crypto(_)))
    ));
    for (blk_id, orig_bytes) in &pre_bitflip_blocks {
        assert_eq!(&fs::read(block_path(&store_post, blk_id))?, orig_bytes);
    }

    // Restore intact Decoy index -> Phase 2 succeeds and `PostDuressCriticalDoc.bin` decrypts intact!
    fs::write(&decoy_idx_path, &intact_decoy_index)?;
    let st_recovered = eng.confirm_duress_shred_with_rng(Some(&p2_op), &mut rng)?;
    assert_eq!(st_recovered.item_count, expected_count);
    let (_, doc_bytes) = eng.get_item_payload(&decoy_doc.id)?;
    assert_eq!(doc_bytes.as_slice(), &vec![0x5Au8; 100_000]);
    let _ = fs::remove_dir_all(&tmp_post);

    // -------------------------------------------------------------------------
    // Part B: Crashed FIRST duress (`!is_already_post_duress`) when Decoy's index
    // `.blk` is missing (or bitflipped) pre-encrypts `repair_decoy_index_paged`
    // in Phase 1 and materializes a valid post-duress Decoy catalog on cold boot!
    // -------------------------------------------------------------------------
    for corrupt_instead_of_unlink in [false, true] {
        let tag = if corrupt_instead_of_unlink {
            "crashed_first_duress_corrupt_idx"
        } else {
            "crashed_first_duress_missing_idx"
        };
        let tmp_crash = neutral_temp_dir(tag);
        let store_crash = tmp_crash.join("store");
        let decoy_idx_id: [u8; 16];
        {
            let mut eng_first = StrongHoldEngine::new();
            eng_first.init_storage_with_hw_and_rng(tmp_crash.clone(), hw, &mut rng)?;
            eng_first.provision_vault_with_rng(
                ProvisionRequest {
                    primary_passphrase: b"first-crash-primary-secret",
                    duress_passphrase: Some(b"998877"),
                    arm_biometric_duress_trap: false,
                    seed_sample_decoy_items: true,
                    hw_secrets: [hw0, hw1],
                    bio_duress_hw_secret: None,
                    kdf_params: Argon2Params::FAST_TEST_8MIB,
                },
                &mut rng,
            )?;
            let _ = eng_first.put_item(
                None,
                ItemKind::Note,
                "PrimaryMustBeShredded".to_owned(),
                String::new(),
                vec![],
                "text/plain".to_owned(),
                b"shredded during cold-boot recovery",
            )?;
            eng_first.lock_and_zeroize();

            let raw_m = fs::read(store_crash.join("manifest.bin"))?;
            let m_hdr = stronghold_store::ManifestHeader::from_bytes(&raw_m)?;
            let decoy_u = m_hdr.try_unlock_with_passphrase(&hw, b"998877")?;
            decoy_idx_id = decoy_u.payload.index_block_id;
            let idx_file = block_path(&store_crash, &decoy_idx_id);
            if corrupt_instead_of_unlink {
                let mut damaged = fs::read(&idx_file)?;
                damaged[64] ^= 0xFF;
                fs::write(&idx_file, &damaged)?;
            } else {
                fs::remove_file(&idx_file)?;
            }

            // Phase 1 duress succeeds despite missing/corrupt Decoy index, embedding `repair_decoy_index_paged`.
            let (p1_st, _) = eng_first.unlock_with_passphrase_and_rng(b"998877", hw, &mut rng)?;
            assert!(p1_st.duress_pending);
            // Simulate abrupt crash before Phase 2 (`drop(eng_first)` without `confirm_duress_shred`).
        }

        // Cold boot without Decoy's passphrase -> detects marker and completes Phase 2 via `repair_decoy_index_paged`.
        let mut cold_eng = StrongHoldEngine::new();
        let (cold_st, cold_dir) =
            cold_eng.init_storage_with_hw_and_rng(tmp_crash.clone(), hw, &mut rng)?;
        assert!(cold_st.duress_pending && !cold_st.unlocked);
        let HardwareDirective::RotateAliasToChaff {
            op_id: Some(cold_op),
            ..
        } = cold_dir
        else {
            return Err("expected RotateAliasToChaff on cold-boot recovery".into());
        };
        let done_cold = cold_eng.confirm_duress_shred_with_rng(Some(&cold_op), &mut rng)?;
        assert!(!done_cold.unlocked && !done_cold.duress_pending);
        assert!(block_path(&store_crash, &decoy_idx_id).is_file());

        // Primary is permanently destroyed!
        assert!(matches!(
            cold_eng.unlock_with_passphrase_and_rng(b"first-crash-primary-secret", hw, &mut rng),
            Err(CoreError::Unauthorized)
        ));

        // Subsequent post-duress Decoy unlock (`is_already_post_duress == true`) loads the repaired
        // `4096 B` empty catalog cleanly and accepts new items!
        let (_, post_dir) = cold_eng.unlock_with_passphrase_and_rng(b"998877", hw, &mut rng)?;
        let HardwareDirective::RotateAliasToChaff {
            op_id: Some(post_op),
            ..
        } = post_dir
        else {
            return Err("expected post-recovery Decoy RotateAliasToChaff".into());
        };
        let post_open = cold_eng.confirm_duress_shred_with_rng(Some(&post_op), &mut rng)?;
        assert!(post_open.unlocked && !post_open.duress_pending);
        assert_eq!(post_open.item_count, 0);
        let fresh_note = cold_eng.put_item(
            None,
            ItemKind::Note,
            "PostRecoveryDecoyNote".to_owned(),
            String::new(),
            vec![],
            "text/plain".to_owned(),
            b"decoy catalog fully operational after cold-boot first-duress repair",
        )?;
        let (_, read_back) = cold_eng.get_item_payload(&fresh_note.id)?;
        assert_eq!(
            read_back.as_slice(),
            b"decoy catalog fully operational after cold-boot first-duress repair"
        );

        // Also verify `< 4096 B` `.blk` remnant engages the cold-boot fail-closed fence (`B3.3`).
        cold_eng.lock_and_zeroize();
        let remnant_id = [0xEE; 16];
        let remnant_path = block_path(&store_crash, &remnant_id);
        fs::write(&remnant_path, [0x77u8; 512])?;
        let mut fenced_eng = StrongHoldEngine::new();
        let (fenced_st, _) =
            fenced_eng.init_storage_with_hw_and_rng(tmp_crash.clone(), hw, &mut rng)?;
        assert!(fenced_st.duress_pending);
        fs::remove_file(&remnant_path)?;

        let _ = fs::remove_dir_all(&tmp_crash);
    }

    // -------------------------------------------------------------------------
    // Part C: Legacy `v2` marker (`4096 B` 1-page) is re-sealed to `v3` (`>= 8192 B`)
    // on cold-boot detection (`B3.3`).
    // -------------------------------------------------------------------------
    let tmp_v2_reseal = neutral_temp_dir("v2_resealed_to_v3_on_cold_boot");
    let store_v2_reseal = tmp_v2_reseal.join("store");
    let v2_id: [u8; 16];
    {
        let mut eng_v2 = StrongHoldEngine::new();
        eng_v2.init_storage_with_hw_and_rng(tmp_v2_reseal.clone(), hw, &mut rng)?;
        eng_v2.provision_vault_with_rng(
            ProvisionRequest {
                primary_passphrase: b"v2-reseal-primary",
                duress_passphrase: Some(b"554433"),
                arm_biometric_duress_trap: false,
                seed_sample_decoy_items: false,
                hw_secrets: [hw0, hw1],
                bio_duress_hw_secret: None,
                kdf_params: Argon2Params::FAST_TEST_8MIB,
            },
            &mut rng,
        )?;
        eng_v2.lock_and_zeroize();
        let _ = eng_v2.unlock_with_passphrase_and_rng(b"554433", hw, &mut rng)?;
        let pending = eng_v2.pending_duress.as_ref().ok_or("missing pending")?;
        v2_id = pending.marker_block_id;
        let mk = pending.marker_key.unmask_or_err()?;
        write_duress_marker_block_legacy_v2(
            &store_v2_reseal,
            &pending.vault_id,
            &v2_id,
            &mk,
            &pending.record_for_recovery,
            &mut rng,
        )?;
    }
    assert_eq!(
        fs::metadata(block_path(&store_v2_reseal, &v2_id))?.len(),
        PAGE_BYTES as u64
    );
    let mut cold_reseal = StrongHoldEngine::new();
    let (reseal_st, _) =
        cold_reseal.init_storage_with_hw_and_rng(tmp_v2_reseal.clone(), hw, &mut rng)?;
    assert!(reseal_st.duress_pending);
    assert!(
        fs::metadata(block_path(&store_v2_reseal, &v2_id))?.len() >= (2 * PAGE_BYTES) as u64,
        "cold-boot recovery must re-seal legacy v2 1-page marker into v3 (>= 2 pages)"
    );
    let _ = fs::remove_dir_all(&tmp_v2_reseal);

    Ok(())
}
