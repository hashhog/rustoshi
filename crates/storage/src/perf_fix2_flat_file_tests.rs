//! Tests for moving block bodies and undo data to `blk*.dat` / `rev*.dat`
//! flat files, keeping `stage_tip_and_blocks` `WriteBatch` size independent of
//! block body size, flat-file reorg/disconnect, `--prune` unlinking, crash
//! recovery with uncommitted tip vs pre-written flat-file tail, and legacy
//! `CF_BLOCKS` / `CF_UNDO` fallback reads.

use super::*;
use crate::blockstore::MIN_BLOCKS_TO_KEEP;
use crate::columns::{CF_BLOCKS, CF_BLOCK_INDEX, CF_UNDO};
use crate::db::ChainDb;
use crate::prune::{auto_prune, manual_prune_to_height, PruneCoordConfig};
use rustoshi_consensus::chain_state::ChainState;
use rustoshi_consensus::params::ChainParams;
use rustoshi_consensus::pow::{get_block_proof, ChainWork};
use rustoshi_consensus::validation::{self, CoinEntry as VCoinEntry, UtxoView};
use rustoshi_primitives::{Block, BlockHeader, Encodable, Hash256, OutPoint, Transaction, TxIn, TxOut};
use std::fs::OpenOptions;
use std::io::Write;
use tempfile::TempDir;

fn open_temp_store() -> (TempDir, ChainDb) {
    let dir = TempDir::new().expect("temp dir");
    let db = ChainDb::open(dir.path()).expect("open db");
    (dir, db)
}

fn bip34_script_sig(height: u32, tag: u8) -> Vec<u8> {
    let mut script = if height == 0 {
        vec![0x00]
    } else if height <= 16 {
        vec![0x50 + height as u8]
    } else {
        let mut num = Vec::new();
        let mut h = height;
        while h > 0 {
            num.push((h & 0xff) as u8);
            h >>= 8;
        }
        if num.last().copied().unwrap_or(0) & 0x80 != 0 {
            num.push(0);
        }
        let mut s = vec![num.len() as u8];
        s.extend_from_slice(&num);
        s
    };
    script.extend_from_slice(&[0x01, tag]);
    script
}

fn make_sized_block(height: u32, prev: Hash256, payload_bytes: usize, tag: u8) -> Block {
    let mut outputs = vec![TxOut {
        value: 50_0000_0000,
        script_pubkey: vec![0x51], // OP_TRUE
    }];
    if payload_bytes > 0 {
        let mut op_ret = Vec::with_capacity(1 + payload_bytes);
        op_ret.push(0x6a); // OP_RETURN
        op_ret.resize(1 + payload_bytes, tag);
        outputs.push(TxOut {
            value: 0,
            script_pubkey: op_ret,
        });
    }
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bip34_script_sig(height, tag),
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs,
        lock_time: 0,
    };
    let mut block = Block {
        header: BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: prev,
            merkle_root: Hash256::ZERO,
            timestamp: 1_700_000_000 + height * 600,
            bits: 0x207f_ffff,
            nonce: height,
        },
        transactions: vec![tx],
    };
    block.header.merkle_root = block.compute_merkle_root();
    while !block.header.validate_pow_against_declared_target() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

fn make_sized_undo(height: u32, script_bytes: usize) -> UndoData {
    UndoData {
        spent_coins: vec![CoinEntry {
            height,
            is_coinbase: false,
            value: 12_345_678 + height as u64,
            script_pubkey: vec![0x51; script_bytes.max(1)],
        }],
    }
}

/// 1. Block body and undo round-trip through `blk00000.dat` / `rev00000.dat`
/// flat files without populating `CF_BLOCKS` or `CF_UNDO`, keeping only compact
/// coordinates in `CF_BLOCK_INDEX`.
#[test]
fn flat_file_block_and_undo_roundtrip_without_rocksdb_payloads() {
    let (dir, db) = open_temp_store();
    let store = BlockStore::new(&db);

    let block = make_sized_block(1, Hash256([0x11; 32]), 32 * 1024, 0xA1);
    let hash = block.block_hash();
    let undo = make_sized_undo(1, 4 * 1024);

    store.put_block(&hash, &block).expect("put_block");
    store.put_undo(&hash, &undo).expect("put_undo");

    let blk0 = dir.path().join("blocks").join("blk00000.dat");
    let rev0 = dir.path().join("blocks").join("rev00000.dat");
    assert!(
        blk0.exists() && blk0.metadata().unwrap().len() >= 32 * 1024,
        "block body must be written to flat file {}",
        blk0.display()
    );
    assert!(
        rev0.exists() && rev0.metadata().unwrap().len() >= 4 * 1024,
        "undo record must be written to flat file {}",
        rev0.display()
    );

    // RocksDB CF_BLOCKS and CF_UNDO must NOT hold the block body or undo bytes.
    assert!(
        db.get_cf(CF_BLOCKS, hash.as_bytes()).unwrap().is_none(),
        "CF_BLOCKS must stay empty for flat-file blocks"
    );
    assert!(
        db.get_cf(CF_UNDO, hash.as_bytes()).unwrap().is_none(),
        "CF_UNDO must stay empty for flat-file undo"
    );

    // Round-trip through BlockStore public read APIs.
    assert!(store.has_block(&hash).unwrap());
    assert!(store.has_block_uncached(&hash).unwrap());
    assert_eq!(store.get_block(&hash).unwrap(), Some(block));
    assert_eq!(
        store.get_undo(&hash).unwrap().expect("undo present").spent_coins,
        undo.spent_coins
    );

    // Consensus-safety check: corrupting a byte in rev00000.dat must be caught
    // by the trailing 32-byte sha256d checksum rather than returning a silently
    // corrupted spent coin to disconnect_block.
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = OpenOptions::new().read(true).write(true).open(&rev0).unwrap();
        f.seek(SeekFrom::Start(12)).unwrap();
        let mut orig = [0u8; 1];
        f.read_exact(&mut orig).unwrap();
        f.seek(SeekFrom::Start(12)).unwrap();
        f.write_all(&[orig[0] ^ 0xff]).unwrap();
        let err = store.get_undo(&hash).expect_err("corrupted rev00000.dat must fail checksum");
        assert!(
            matches!(err, crate::db::StorageError::Corruption(_)),
            "expected Corruption on rev00000.dat bit-flip, got {err:?}"
        );
        f.seek(SeekFrom::Start(12)).unwrap();
        f.write_all(&orig).unwrap();
    }
    assert_eq!(
        store.get_undo(&hash).unwrap().expect("restored undo").spent_coins,
        undo.spent_coins
    );

    // Consensus-safety check 2: if a mutated copy sharing the same header hash
    // was written first, a subsequent `put_block` of the honest body MUST
    // repoint the coordinate to the honest payload rather than treating the
    // existing coordinate as an idempotent duplicate.
    let honest = make_sized_block(2, Hash256([0x22; 32]), 128, 0xB2);
    let shared_hash = honest.block_hash();
    let mut mutated = honest.clone();
    mutated.transactions.push(honest.transactions[0].clone()); // merkle mismatch, same header hash!
    assert_eq!(mutated.block_hash(), shared_hash);
    store.put_block(&shared_hash, &mutated).unwrap();
    assert_eq!(store.get_block(&shared_hash).unwrap().unwrap().transactions.len(), 2);
    store.put_block(&shared_hash, &honest).unwrap();
    assert_eq!(
        store.get_block(&shared_hash).unwrap(),
        Some(honest),
        "honest block must overwrite mutated payload sharing the same header hash"
    );
}

/// 2. `stage_tip_and_blocks` `WriteBatch` byte size over N blocks must NOT
/// grow with block body or undo payload size (fails on base where bodies +
/// undo are serialized into the RocksDB `WriteBatch`).
#[test]
fn stage_tip_and_blocks_write_batch_size_independent_of_block_body_size() {
    const N: u32 = 12;

    let measure_batch_bytes = |body_payload: usize, undo_payload: usize| -> usize {
        let (_dir, db) = open_temp_store();
        let store = BlockStore::new(&db);
        let mut view = store.utxo_view();
        let mut pending = Vec::with_capacity(N as usize);
        let mut prev = Hash256([0x01; 32]);
        for h in 1..=N {
            let blk = make_sized_block(h, prev, body_payload, (h & 0xff) as u8);
            let hash = blk.block_hash();
            prev = hash;
            view.add_utxo(
                &OutPoint { txid: hash, vout: 0 },
                VCoinEntry {
                    height: h,
                    is_coinbase: true,
                    value: 50_0000_0000,
                    script_pubkey: vec![0x51],
                },
            );
            pending.push((hash, blk, make_sized_undo(h, undo_payload)));
        }
        let tip_hash = pending.last().unwrap().0;
        let mut batch = store.new_batch();
        view.stage_tip_and_blocks(&mut batch, &tip_hash, N, &pending, &[], None)
            .expect("stage_tip_and_blocks");
        batch.size_in_bytes()
    };

    let small_bytes = measure_batch_bytes(64, 16);
    // 12 blocks * ~220 KiB = ~2.64 MiB of block+undo payloads.
    let large_bytes = measure_batch_bytes(200 * 1024, 20 * 1024);

    assert!(
        large_bytes < 16 * 1024,
        "WriteBatch size ({large_bytes} B) must carry only UTXOs, coordinates, and tip (<16 KiB), not multi-MiB bodies/undo"
    );
    assert!(
        large_bytes <= small_bytes + 512,
        "WriteBatch size must not scale with block body size: small={small_bytes} B vs large={large_bytes} B"
    );
}

/// 3. Reorg / disconnect reads block bodies and undo records from flat files
/// (`blk*.dat` / `rev*.dat`) with `CF_BLOCKS` and `CF_UNDO` completely empty,
/// restoring spent coins on disconnect and activating the heavier branch.
#[test]
fn reorg_disconnect_reads_body_and_undo_from_flat_files() {
    let (dir, db) = open_temp_store();
    let store = BlockStore::new(&db);
    let params = ChainParams::regtest();
    store.init_genesis(&params).expect("init_genesis");

    // Mature coinbase height is 100 on regtest; build shared trunk 1..=101 so
    // block 1's coinbase can be spent legally by branch A at height 102.
    let mut cs = ChainState::new(params.genesis_hash, 0, params.clone());
    let mut view = store.utxo_view();
    let mut prev_hash = params.genesis_hash;
    let mut prev_work = get_block_proof(params.genesis_block.header.bits);
    let mut block1_cb_outpoint = OutPoint::null();

    for h in 1..=101u32 {
        let blk = make_sized_block(h, prev_hash, 0, 0x10);
        let hash = blk.block_hash();
        let (v_undo, _fees) = cs
            .process_block(&blk, &mut view, 0, true, 1_800_000_000, false, 0)
            .unwrap_or_else(|e| panic!("trunk block {h} failed: {e:?}"));
        if h == 1 {
            block1_cb_outpoint = OutPoint {
                txid: blk.transactions[0].txid(),
                vout: 0,
            };
        }
        store.put_header(&hash, &blk.header).unwrap();
        store.put_block(&hash, &blk).unwrap();
        let s_undo = UndoData {
            spent_coins: v_undo
                .spent_coins
                .iter()
                .map(|c| CoinEntry {
                    height: c.height,
                    is_coinbase: c.is_coinbase,
                    value: c.value,
                    script_pubkey: c.script_pubkey.clone(),
                })
                .collect(),
        };
        store.put_undo(&hash, &s_undo).unwrap();
        prev_work = prev_work.saturating_add(&get_block_proof(blk.header.bits));
        let mut status = BlockStatus::new();
        status.set(BlockStatus::VALID_SCRIPTS);
        status.set(BlockStatus::HAVE_DATA);
        status.set(BlockStatus::HAVE_UNDO);
        store
            .put_block_index(
                &hash,
                &BlockIndexEntry {
                    height: h,
                    status,
                    n_tx: 1,
                    timestamp: blk.header.timestamp,
                    bits: blk.header.bits,
                    nonce: blk.header.nonce,
                    version: blk.header.version,
                    prev_hash,
                    chain_work: prev_work.0,
                },
            )
            .unwrap();
        store.put_height_index(h, &hash).unwrap();
        prev_hash = hash;
    }
    let fork_hash = prev_hash;
    let fork_work = prev_work;

    // Branch A (height 102): spends block 1's coinbase output!
    let spend_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: block1_cb_outpoint.clone(),
            script_sig: vec![], // OP_TRUE scriptPubKey needs no scriptSig? Push OP_TRUE not needed, empty scriptSig leaves OP_TRUE on stack!
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 49_9999_0000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    };
    let cb_a102 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bip34_script_sig(102, 0xA2),
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 50_0001_0000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    };
    let mut a102 = Block {
        header: BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: fork_hash,
            merkle_root: Hash256::ZERO,
            timestamp: 1_700_000_000 + 102 * 600,
            bits: 0x207f_ffff,
            nonce: 0,
        },
        transactions: vec![cb_a102, spend_tx.clone()],
    };
    a102.header.merkle_root = a102.compute_merkle_root();
    while !a102.header.validate_pow_against_declared_target() {
        a102.header.nonce = a102.header.nonce.wrapping_add(1);
    }
    let a102_hash = a102.block_hash();
    let (a102_v_undo, _) = cs
        .process_block(&a102, &mut view, 0, true, 1_800_000_000, false, 0)
        .expect("connect A102");
    assert_eq!(a102_v_undo.spent_coins.len(), 1);
    let a102_undo = UndoData {
        spent_coins: vec![CoinEntry {
            height: a102_v_undo.spent_coins[0].height,
            is_coinbase: a102_v_undo.spent_coins[0].is_coinbase,
            value: a102_v_undo.spent_coins[0].value,
            script_pubkey: a102_v_undo.spent_coins[0].script_pubkey.clone(),
        }],
    };
    store.put_header(&a102_hash, &a102.header).unwrap();
    store.put_block(&a102_hash, &a102).unwrap();
    store.put_undo(&a102_hash, &a102_undo).unwrap();
    let a102_work = fork_work.saturating_add(&get_block_proof(a102.header.bits));
    let mut status = BlockStatus::new();
    status.set(BlockStatus::VALID_SCRIPTS);
    status.set(BlockStatus::HAVE_DATA);
    status.set(BlockStatus::HAVE_UNDO);
    store
        .put_block_index(
            &a102_hash,
            &BlockIndexEntry {
                height: 102,
                status,
                n_tx: 2,
                timestamp: a102.header.timestamp,
                bits: a102.header.bits,
                nonce: a102.header.nonce,
                version: a102.header.version,
                prev_hash: fork_hash,
                chain_work: a102_work.0,
            },
        )
        .unwrap();
    store.put_height_index(102, &a102_hash).unwrap();
    view.flush_with_tip(&a102_hash, 102).expect("flush A102");

    // Confirm CF_BLOCKS and CF_UNDO do NOT hold A102; undo lives in rev00000.dat.
    assert!(
        db.get_cf(CF_BLOCKS, a102_hash.as_bytes()).unwrap().is_none(),
        "A102 body must live in flat file, not CF_BLOCKS"
    );
    assert!(
        db.get_cf(CF_UNDO, a102_hash.as_bytes()).unwrap().is_none(),
        "A102 undo must live in flat file, not CF_UNDO"
    );
    assert!(dir.path().join("blocks").join("rev00000.dat").exists());
    assert!(view.get_utxo(&block1_cb_outpoint).is_none(), "spent on branch A");

    // Competing heavier branch B (heights 102 and 103 off fork_hash).
    let b102 = make_sized_block(102, fork_hash, 0, 0xB2);
    let b102_hash = b102.block_hash();
    let b102_work = fork_work.saturating_add(&get_block_proof(b102.header.bits));
    let b103 = make_sized_block(103, b102_hash, 0, 0xB3);
    let b103_hash = b103.block_hash();
    let b103_work = b102_work.saturating_add(&get_block_proof(b103.header.bits));

    for (h, blk, hash, prev, work) in [
        (102u32, &b102, b102_hash, fork_hash, b102_work),
        (103u32, &b103, b103_hash, b102_hash, b103_work),
    ] {
        store.put_header(&hash, &blk.header).unwrap();
        store.put_block(&hash, blk).unwrap();
        let mut st = BlockStatus::new();
        st.set(BlockStatus::HAVE_DATA);
        store
            .put_block_index(
                &hash,
                &BlockIndexEntry {
                    height: h,
                    status: st,
                    n_tx: 1,
                    timestamp: blk.header.timestamp,
                    bits: blk.header.bits,
                    nonce: blk.header.nonce,
                    version: blk.header.version,
                    prev_hash: prev,
                    chain_work: work.0,
                },
            )
            .unwrap();
    }

    let get_block = |h: &Hash256| -> Option<Block> { store.get_block(h).ok().flatten() };
    let get_undo = |h: &Hash256| -> Option<validation::UndoData> {
        store.get_undo(h).ok().flatten().map(|u| validation::UndoData {
            spent_coins: u
                .spent_coins
                .iter()
                .map(|c| VCoinEntry {
                    height: c.height,
                    is_coinbase: c.is_coinbase,
                    value: c.value,
                    script_pubkey: c.script_pubkey.clone(),
                })
                .collect(),
        })
    };
    let get_block_index = |h: &Hash256| -> Option<validation::BlockIndexEntry> {
        store.get_block_index(h).ok().flatten().map(|e| validation::BlockIndexEntry {
            height: e.height,
            timestamp: e.timestamp,
            bits: e.bits,
            prev_hash: e.prev_hash,
            chain_work: ChainWork::from_be_bytes(e.chain_work).0,
        })
    };

    cs.reorganize(b103_hash, &get_block, &get_undo, &get_block_index, &mut view)
        .expect("reorganize reading body+undo from flat files must succeed");
    assert_eq!(cs.tip_hash(), b103_hash);
    assert_eq!(cs.tip_height(), 103);
    // Block 1's coinbase output was spent on A102 and MUST be restored on branch B!
    let restored = view
        .get_utxo(&block1_cb_outpoint)
        .expect("undo from rev00000.dat must restore spent coin on reorg");
    assert_eq!(restored.value, 50_0000_0000);
    // A102's spend output must be gone.
    let a102_spend_op = OutPoint {
        txid: spend_tx.txid(),
        vout: 0,
    };
    assert!(view.get_utxo(&a102_spend_op).is_none());
}

/// 4. `--prune` unlinks `blk*.dat` and `rev*.dat` flat files whose blocks are
/// all below the `MIN_BLOCKS_TO_KEEP` retention floor, while `--prune=1` manual
/// mode never auto-prunes (and `pruneblockchain` manual prune still unlinks).
#[test]
fn auto_prune_unlinks_flat_files_below_floor_while_manual_prune1_keeps_them() {
    let (dir, db) = open_temp_store();
    let store = BlockStore::new(&db);
    let params = ChainParams::regtest();
    store.init_genesis(&params).expect("init_genesis");

    // Write 65 × 2 MiB blocks (~130 MiB > MAX_BLOCKFILE_SIZE = 128 MiB) so
    // blk00000.dat fills and rotates to blk00001.dat around height 64..65, then
    // advance to height 360 (> 65 + MIN_BLOCKS_TO_KEEP) with tiny blocks.
    let tip = MIN_BLOCKS_TO_KEEP + 72; // 360
    let mut prev = params.genesis_hash;
    for h in 1..=tip {
        let payload = if h <= 65 { 2 * 1024 * 1024 } else { 0 };
        let blk = make_sized_block(h, prev, payload, (h & 0xff) as u8);
        let hash = blk.block_hash();
        prev = hash;

        store.put_header(&hash, &blk.header).unwrap();
        store.put_block(&hash, &blk).unwrap();
        store.put_undo(&hash, &make_sized_undo(h, 32)).unwrap();
        store.put_height_index(h, &hash).unwrap();

        let mut status = BlockStatus::new();
        status.set(BlockStatus::VALID_SCRIPTS);
        status.set(BlockStatus::HAVE_DATA);
        status.set(BlockStatus::HAVE_UNDO);
        store
            .put_block_index(
                &hash,
                &BlockIndexEntry {
                    height: h,
                    status,
                    n_tx: 1,
                    timestamp: blk.header.timestamp,
                    bits: blk.header.bits,
                    nonce: blk.header.nonce,
                    version: blk.header.version,
                    prev_hash: blk.header.prev_block_hash,
                    chain_work: [0u8; 32],
                },
            )
            .unwrap();
    }
    store.set_best_block(&prev, tip).unwrap();

    let blocks_dir = dir.path().join("blocks");
    let blk0 = blocks_dir.join("blk00000.dat");
    let rev0 = blocks_dir.join("rev00000.dat");
    let blk1 = blocks_dir.join("blk00001.dat");
    assert!(blk0.exists(), "blk00000.dat must exist before pruning");
    assert!(rev0.exists(), "rev00000.dat must exist before pruning");
    assert!(blk1.exists(), "blk00001.dat must exist after >128 MiB rotation");

    // Manual mode (--prune=1) MUST NEVER auto-prune or unlink flat files.
    let manual_cfg = PruneCoordConfig::from_mib(Some(1), 0);
    assert!(
        auto_prune(&store, &manual_cfg, tip).unwrap().is_none(),
        "--prune=1 must never auto-prune"
    );
    assert!(blk0.exists(), "--prune=1 auto_prune must keep blk00000.dat");
    assert!(rev0.exists(), "--prune=1 auto_prune must keep rev00000.dat");

    // Auto-prune mode (--prune=550) MUST unlink blk00000.dat and rev00000.dat
    // below the retention floor while keeping blk00001.dat and tip data intact.
    let auto_cfg = PruneCoordConfig::from_mib(Some(550), 0);
    let outcome = auto_prune(&store, &auto_cfg, tip)
        .unwrap()
        .expect("auto_prune must fire above retention floor");
    assert_eq!(outcome.new_prune_height, tip - MIN_BLOCKS_TO_KEEP - 1);
    assert!(
        !blk0.exists(),
        "auto_prune must unlink blk00000.dat once all its blocks are below tip - 288"
    );
    assert!(
        !rev0.exists(),
        "auto_prune must unlink rev00000.dat alongside blk00000.dat"
    );
    assert!(blk1.exists(), "current block file blk00001.dat must remain");
    assert!(
        store.has_block(&prev).unwrap(),
        "tip block body in blk00001.dat must remain readable"
    );
    assert!(
        store.has_block(&params.genesis_hash).unwrap(),
        "genesis body must remain available after pruning blk00000.dat"
    );

    // Also verify manual_prune_to_height under --prune=1 unlinks rotated files.
    let (dir2, db2) = open_temp_store();
    let store2 = BlockStore::new(&db2);
    store2.init_genesis(&params).unwrap();
    let mut prev2 = params.genesis_hash;
    for h in 1..=tip {
        let payload = if h <= 65 { 2 * 1024 * 1024 } else { 0 };
        let blk = make_sized_block(h, prev2, payload, (h & 0xff) as u8);
        let hash = blk.block_hash();
        prev2 = hash;
        store2.put_header(&hash, &blk.header).unwrap();
        store2.put_block(&hash, &blk).unwrap();
        store2.put_undo(&hash, &make_sized_undo(h, 16)).unwrap();
        store2.put_height_index(h, &hash).unwrap();
        let mut st = BlockStatus::new();
        st.set(BlockStatus::HAVE_DATA);
        st.set(BlockStatus::HAVE_UNDO);
        store2
            .put_block_index(
                &hash,
                &BlockIndexEntry {
                    height: h,
                    status: st,
                    n_tx: 1,
                    timestamp: blk.header.timestamp,
                    bits: blk.header.bits,
                    nonce: blk.header.nonce,
                    version: blk.header.version,
                    prev_hash: blk.header.prev_block_hash,
                    chain_work: [0u8; 32],
                },
            )
            .unwrap();
    }
    store2.set_best_block(&prev2, tip).unwrap();
    let blk0_m = dir2.path().join("blocks").join("blk00000.dat");
    let rev0_m = dir2.path().join("blocks").join("rev00000.dat");
    assert!(blk0_m.exists() && rev0_m.exists());
    let m_out = manual_prune_to_height(&store2, &manual_cfg, tip, 70).unwrap();
    assert_eq!(m_out.new_prune_height, 70);
    assert!(!blk0_m.exists(), "pruneblockchain under --prune=1 must unlink blk00000.dat");
    assert!(!rev0_m.exists(), "pruneblockchain under --prune=1 must unlink rev00000.dat");
}

/// 5. Crash / restart recovery when flat files hold pre-written tail blocks
/// ahead of the last committed RocksDB tip batch (plus unindexed trailing bytes).
#[test]
fn crash_recovery_uncommitted_tip_with_prewritten_flat_file_tail() {
    let dir = TempDir::new().expect("temp dir");
    let params = ChainParams::regtest();
    let mut blocks = Vec::new();
    let mut hashes = Vec::new();
    let mut prev = params.genesis_hash;
    for h in 1..=8u32 {
        let b = make_sized_block(h, prev, 4096, h as u8);
        prev = b.block_hash();
        hashes.push(prev);
        blocks.push(b);
    }

    let blk0_path = dir.path().join("blocks").join("blk00000.dat");
    let size_after_6: u64;
    {
        let db = ChainDb::open(dir.path()).expect("open db");
        let store = BlockStore::new(&db);
        store.init_genesis(&params).unwrap();

        // Connect and commit tip at height 3.
        let mut view = store.utxo_view();
        for i in 0..3 {
            let h = (i + 1) as u32;
            store.put_header(&hashes[i], &blocks[i].header).unwrap();
            store.put_block(&hashes[i], &blocks[i]).unwrap();
            store.put_undo(&hashes[i], &make_sized_undo(h, 64)).unwrap();
            store.put_height_index(h, &hashes[i]).unwrap();
            view.add_utxo(
                &OutPoint { txid: hashes[i], vout: 0 },
                VCoinEntry {
                    height: h,
                    is_coinbase: true,
                    value: 50_0000_0000,
                    script_pubkey: vec![0x51],
                },
            );
        }
        view.flush_with_tip_and_blocks(&hashes[2], 3, &[], &[], None)
            .expect("commit height 3");

        // Pre-write blocks 4..=6 to flat files & index WITHOUT committing tip!
        for i in 3..6 {
            let h = (i + 1) as u32;
            store.put_header(&hashes[i], &blocks[i].header).unwrap();
            store.put_block(&hashes[i], &blocks[i]).unwrap();
            store.put_undo(&hashes[i], &make_sized_undo(h, 64)).unwrap();
            store.put_height_index(h, &hashes[i]).unwrap();
        }
        assert!(blk0_path.exists(), "blk00000.dat must exist before crash");
        size_after_6 = blk0_path.metadata().unwrap().len();

        // Also append torn/unindexed bytes at the end of blk00000.dat as if a
        // crash interrupted a 7th write before indexing.
        let mut f = OpenOptions::new().append(true).open(&blk0_path).unwrap();
        f.write_all(&[0xde, 0xad, 0xbe, 0xef, 0x11, 0x22]).unwrap();
        // Drop db + view WITHOUT flushing height 6's UTXOs or tip.
    }

    // Restart on the same datadir.
    let db2 = ChainDb::open(dir.path()).expect("reopen db after crash");
    let store2 = BlockStore::new(&db2);
    assert_eq!(
        store2.get_best_height().unwrap(),
        Some(3),
        "committed tip must remain at height 3 after uncommitted crash"
    );
    assert_eq!(store2.get_best_block_hash().unwrap(), Some(hashes[2]));

    // Committed blocks 1..=3 and pre-written blocks 4..=6 are readable.
    for i in 0..6 {
        assert_eq!(store2.get_block(&hashes[i]).unwrap(), Some(blocks[i].clone()));
        assert_eq!(
            store2.get_undo(&hashes[i]).unwrap().unwrap().spent_coins,
            make_sized_undo((i + 1) as u32, 64).spent_coins
        );
    }

    // Re-replaying 4..=8 on restart must not duplicate 4..=6 in blk00000.dat or
    // fail on the torn tail bytes, and must advance cleanly to height 8.
    let mut view2 = store2.utxo_view();
    for i in 3..8 {
        let h = (i + 1) as u32;
        store2.put_header(&hashes[i], &blocks[i].header).unwrap();
        store2.put_block(&hashes[i], &blocks[i]).unwrap();
        store2.put_undo(&hashes[i], &make_sized_undo(h, 64)).unwrap();
        store2.put_height_index(h, &hashes[i]).unwrap();
        view2.add_utxo(
            &OutPoint { txid: hashes[i], vout: 0 },
            VCoinEntry {
                height: h,
                is_coinbase: true,
                value: 50_0000_0000,
                script_pubkey: vec![0x51],
            },
        );
    }
    view2
        .flush_with_tip_and_blocks(&hashes[7], 8, &[], &[], None)
        .expect("commit height 8 after recovery");
    let _ = size_after_6;

    assert_eq!(store2.get_best_height().unwrap(), Some(8));
    for i in 0..8 {
        assert_eq!(store2.get_block(&hashes[i]).unwrap(), Some(blocks[i].clone()));
        assert_eq!(
            store2.get_undo(&hashes[i]).unwrap().unwrap().spent_coins,
            make_sized_undo((i + 1) as u32, 64).spent_coins
        );
    }
}

/// 6. Dual-read fallback: existing datadirs with block bodies in `CF_BLOCKS`
/// and undo records in `CF_UNDO` (no flat-file coordinates in `CF_BLOCK_INDEX`)
/// continue to read cleanly alongside new flat-file blocks.
#[test]
fn dual_read_falls_back_to_legacy_cf_blocks_and_cf_undo() {
    let (dir, db) = open_temp_store();
    let store = BlockStore::new(&db);

    // Seed a legacy RocksDB-backed block + undo directly into CF_BLOCKS / CF_UNDO.
    let legacy_blk = make_sized_block(10, Hash256([0xAA; 32]), 512, 0x10);
    let legacy_hash = legacy_blk.block_hash();
    let legacy_undo = make_sized_undo(10, 48);
    db.put_cf(CF_BLOCKS, legacy_hash.as_bytes(), &legacy_blk.serialize())
        .unwrap();
    db.put_cf(
        CF_UNDO,
        legacy_hash.as_bytes(),
        &format_v2::encode_undo_data(&legacy_undo),
    )
    .unwrap();
    assert!(
        db.get_cf(CF_BLOCK_INDEX, legacy_hash.as_bytes())
            .unwrap()
            .is_none(),
        "legacy test entry has no flat-file coordinates"
    );

    // Write a new block + undo via BlockStore (must go to flat files only).
    let flat_blk = make_sized_block(11, legacy_hash, 512, 0x11);
    let flat_hash = flat_blk.block_hash();
    let flat_undo = make_sized_undo(11, 48);
    store.put_block(&flat_hash, &flat_blk).unwrap();
    store.put_undo(&flat_hash, &flat_undo).unwrap();

    assert!(dir.path().join("blocks").join("blk00000.dat").exists());
    assert!(
        db.get_cf(CF_BLOCKS, flat_hash.as_bytes()).unwrap().is_none(),
        "new block must not be written to CF_BLOCKS"
    );
    assert!(
        db.get_cf(CF_UNDO, flat_hash.as_bytes()).unwrap().is_none(),
        "new undo must not be written to CF_UNDO"
    );

    // Both legacy and flat-file records must resolve seamlessly.
    assert!(store.has_block(&legacy_hash).unwrap());
    assert!(store.has_block_uncached(&legacy_hash).unwrap());
    assert_eq!(store.get_block(&legacy_hash).unwrap(), Some(legacy_blk));
    assert_eq!(
        store.get_undo(&legacy_hash).unwrap().unwrap().spent_coins,
        legacy_undo.spent_coins
    );

    assert!(store.has_block(&flat_hash).unwrap());
    assert!(store.has_block_uncached(&flat_hash).unwrap());
    assert_eq!(store.get_block(&flat_hash).unwrap(), Some(flat_blk));
    assert_eq!(
        store.get_undo(&flat_hash).unwrap().unwrap().spent_coins,
        flat_undo.spent_coins
    );
}

struct SyncHookResetGuard;

impl Drop for SyncHookResetGuard {
    fn drop(&mut self) {
        crate::db::flat_sync_test_hook::reset();
        rustoshi_consensus::fatal::reset_for_tests();
    }
}

/// 7. Review point 1: when `FlatBlockStore::flush` hits a `sync_data` error on
/// the first attempt inside `commit_staged`, dirty file numbers must remain in
/// `dirty_blk_files` / `dirty_rev_files` so the retry still `fdatasync`s them
/// strictly before `db.write(batch)` advances `META_BEST_BLOCK_HASH`.
#[test]
fn flush_retry_after_sync_error_fsyncs_dirty_flat_files_before_tip_write() {
    use crate::db::flat_sync_test_hook::{self, FlatSyncEvent};

    let _serial = rustoshi_consensus::fatal::test_serial_guard();
    let _reset = SyncHookResetGuard;

    let (_dir, db) = open_temp_store();
    let store = BlockStore::new(&db);
    let params = ChainParams::regtest();
    store.init_genesis(&params).expect("init_genesis");

    // Case A: connect-loop pattern (`pending = &[]`) with dirty blk00000.dat and
    // rev00000.dat waiting to be synced before the tip batch commits.
    let b1 = make_sized_block(1, params.genesis_hash, 1024, 0x11);
    let h1 = b1.block_hash();
    let u1 = make_sized_undo(1, 64);
    db.with_flat_store(|fs| {
        fs.write_block_bytes_deferred(&b1.serialize(), Some((1, b1.header.timestamp as u64)))?;
        fs.write_undo_bytes_deferred(0, &h1, &format_v2::encode_undo_data(&u1))?;
        Ok(())
    })
    .expect("stage deferred flat-file bytes");

    let mut view = store.utxo_view();
    view.add_utxo(
        &OutPoint { txid: h1, vout: 0 },
        VCoinEntry {
            height: 1,
            is_coinbase: true,
            value: 50_0000_0000,
            script_pubkey: vec![0x51],
        },
    );

    // Fail the 1st sync_data call (`blk00000.dat` on attempt 1); retry must
    // sync BOTH `blk00000.dat` and `rev00000.dat` before `DbWriteBatch`.
    flat_sync_test_hook::arm(&[1]);
    view.flush_with_tip_and_blocks(&h1, 1, &[], &[], None)
        .expect("retry after first sync_data failure must succeed");
    let events_a = flat_sync_test_hook::take_events();
    flat_sync_test_hook::reset();
    assert_eq!(
        events_a,
        vec![
            FlatSyncEvent::SyncData {
                is_blk: true,
                file_num: 0,
                ok: false,
            },
            FlatSyncEvent::SyncData {
                is_blk: true,
                file_num: 0,
                ok: true,
            },
            FlatSyncEvent::SyncData {
                is_blk: false,
                file_num: 0,
                ok: true,
            },
            FlatSyncEvent::DbWriteBatch,
        ],
        "retry must fsync dirty blk and rev files before writing the tip batch"
    );
    assert_eq!(store.get_best_block_hash().unwrap(), Some(h1));

    // Case B: `blk00000.dat` sync succeeds on attempt 1, `rev00000.dat` sync
    // fails on attempt 1 (2nd sync_data call); retry must still sync `rev00000.dat`
    // before `DbWriteBatch`.
    let b2 = make_sized_block(2, h1, 1024, 0x22);
    let h2 = b2.block_hash();
    let u2 = make_sized_undo(2, 64);
    db.with_flat_store(|fs| {
        fs.write_block_bytes_deferred(&b2.serialize(), Some((2, b2.header.timestamp as u64)))?;
        fs.write_undo_bytes_deferred(0, &h2, &format_v2::encode_undo_data(&u2))?;
        Ok(())
    })
    .expect("stage deferred flat-file bytes for block 2");
    view.add_utxo(
        &OutPoint { txid: h2, vout: 0 },
        VCoinEntry {
            height: 2,
            is_coinbase: true,
            value: 50_0000_0000,
            script_pubkey: vec![0x51],
        },
    );

    flat_sync_test_hook::arm(&[2]);
    view.flush_with_tip_and_blocks(&h2, 2, &[], &[], None)
        .expect("retry after rev sync_data failure must succeed");
    let events_b = flat_sync_test_hook::take_events();
    flat_sync_test_hook::reset();
    assert_eq!(
        events_b,
        vec![
            FlatSyncEvent::SyncData {
                is_blk: true,
                file_num: 0,
                ok: true,
            },
            FlatSyncEvent::SyncData {
                is_blk: false,
                file_num: 0,
                ok: false,
            },
            FlatSyncEvent::SyncData {
                is_blk: false,
                file_num: 0,
                ok: true,
            },
            FlatSyncEvent::DbWriteBatch,
        ],
        "retry must fsync dirty rev file before writing the tip batch"
    );
    assert_eq!(store.get_best_block_hash().unwrap(), Some(h2));

    // Case C: both initial and retry sync_data fail -> tip MUST NOT advance.
    let b3 = make_sized_block(3, h2, 1024, 0x33);
    let h3 = b3.block_hash();
    db.with_flat_store(|fs| {
        fs.write_block_bytes_deferred(&b3.serialize(), Some((3, b3.header.timestamp as u64)))?;
        Ok(())
    })
    .unwrap();
    view.add_utxo(
        &OutPoint { txid: h3, vout: 0 },
        VCoinEntry {
            height: 3,
            is_coinbase: true,
            value: 50_0000_0000,
            script_pubkey: vec![0x51],
        },
    );
    flat_sync_test_hook::arm(&[1, 2]);
    let err = view
        .flush_with_tip_and_blocks(&h3, 3, &[], &[], None)
        .expect_err("double sync_data failure must fail flush");
    let events_c = flat_sync_test_hook::take_events();
    flat_sync_test_hook::reset();
    assert!(
        !events_c.contains(&FlatSyncEvent::DbWriteBatch),
        "tip batch must not write when retry sync also fails ({err}): {events_c:?}"
    );
    assert_eq!(store.get_best_block_hash().unwrap(), Some(h2));
    rustoshi_consensus::fatal::reset_for_tests();
}

/// 8. Review point 2a: `put_block_at_height` and `put_undo` must `fdatasync`
/// their flat file BEFORE `raw_write_internal` commits the `[b'l', hash]`
/// locator to RocksDB, and a failed `fdatasync` must leave the locator absent.
#[test]
fn put_block_and_put_undo_fsync_before_committing_locators() {
    use crate::db::flat_sync_test_hook::{self, FlatSyncEvent};

    let _serial = rustoshi_consensus::fatal::test_serial_guard();
    let _reset = SyncHookResetGuard;

    let (_dir, db) = open_temp_store();
    let store = BlockStore::new(&db);
    let params = ChainParams::regtest();
    store.init_genesis(&params).expect("init_genesis");

    let b1 = make_sized_block(1, params.genesis_hash, 2048, 0x41);
    let h1 = b1.block_hash();
    let u1 = make_sized_undo(1, 96);

    flat_sync_test_hook::arm(&[]);
    store
        .put_block_at_height(&h1, &b1, 1)
        .expect("put_block_at_height");
    let blk_events = flat_sync_test_hook::take_events();
    flat_sync_test_hook::reset();
    assert_eq!(
        blk_events,
        vec![
            FlatSyncEvent::SyncData {
                is_blk: true,
                file_num: 0,
                ok: true,
            },
            FlatSyncEvent::DbWriteBatch,
        ],
        "put_block_at_height must fsync blk00000.dat before committing [b'l', hash]"
    );

    flat_sync_test_hook::arm(&[]);
    store.put_undo(&h1, &u1).expect("put_undo");
    let rev_events = flat_sync_test_hook::take_events();
    flat_sync_test_hook::reset();
    assert_eq!(
        rev_events,
        vec![
            FlatSyncEvent::SyncData {
                is_blk: false,
                file_num: 0,
                ok: true,
            },
            FlatSyncEvent::DbWriteBatch,
        ],
        "put_undo must fsync rev00000.dat before committing [b'l', hash]"
    );

    // If sync_data fails during `put_block_at_height`, `[b'l', h2]` must NOT be committed.
    let b2 = make_sized_block(2, h1, 2048, 0x42);
    let h2 = b2.block_hash();
    flat_sync_test_hook::arm(&[1]);
    let res = store.put_block_at_height(&h2, &b2, 2);
    let fail_events = flat_sync_test_hook::take_events();
    flat_sync_test_hook::reset();
    assert!(res.is_err(), "put_block_at_height must fail when sync_data fails");
    assert!(
        !fail_events.contains(&FlatSyncEvent::DbWriteBatch),
        "locator batch must not commit when sync_data fails"
    );
    assert!(
        db.get_cf(CF_BLOCK_INDEX, &flat_loc_key(h2.as_bytes()))
            .unwrap()
            .is_none(),
        "[b'l', h2] locator must remain absent after failed sync_data"
    );
    rustoshi_consensus::fatal::reset_for_tests();
}

/// 9. Review point 2b: on a restart where `blk00000.dat` is shorter than the
/// indexed `BlockFileInfo.n_size` (or a locator points to a valid record with a
/// different block header hash), `has_block` and `has_block_uncached` must
/// return `false` and `get_block` must reject header-hash mismatches with
/// `StorageError::Corruption`, allowing gap-fill to re-request and rewrite
/// missing blocks cleanly.
#[test]
fn restart_with_flat_file_shorter_than_indexed_n_size_and_mismatched_hash_marks_has_block_false() {
    let dir = TempDir::new().expect("temp dir");
    let params = ChainParams::regtest();
    let mut blocks = Vec::new();
    let mut hashes = Vec::new();
    let mut prev = params.genesis_hash;
    for h in 1..=8u32 {
        let b = make_sized_block(h, prev, 4096, h as u8);
        prev = b.block_hash();
        hashes.push(prev);
        blocks.push(b);
    }
    let wrong_hash = make_sized_block(99, params.genesis_hash, 64, 0x99).block_hash();

    let blk0_path = dir.path().join("blocks").join("blk00000.dat");
    let rev0_path = dir.path().join("blocks").join("rev00000.dat");
    let n_size_after_3: u32;
    let n_undo_after_3: u32;
    let indexed_n_size_after_6: u32;

    {
        let db = ChainDb::open(dir.path()).expect("open db");
        let store = BlockStore::new(&db);
        store.init_genesis(&params).unwrap();

        let mut view = store.utxo_view();
        for i in 0..3 {
            let h = (i + 1) as u32;
            store.put_header(&hashes[i], &blocks[i].header).unwrap();
            store
                .put_block_at_height(&hashes[i], &blocks[i], h)
                .unwrap();
            store.put_undo(&hashes[i], &make_sized_undo(h, 64)).unwrap();
            store.put_height_index(h, &hashes[i]).unwrap();
            view.add_utxo(
                &OutPoint { txid: hashes[i], vout: 0 },
                VCoinEntry {
                    height: h,
                    is_coinbase: true,
                    value: 50_0000_0000,
                    script_pubkey: vec![0x51],
                },
            );
        }
        view.flush_with_tip_and_blocks(&hashes[2], 3, &[], &[], None)
            .expect("commit tip 3");

        (n_size_after_3, n_undo_after_3) = db
            .with_flat_store(|fs| {
                let fi = fs.get_file_info(0).unwrap();
                Ok((fi.n_size, fi.n_undo_size))
            })
            .unwrap();

        // Index locators for blocks 4..=6 ahead of tip 3.
        for i in 3..6 {
            let h = (i + 1) as u32;
            store.put_header(&hashes[i], &blocks[i].header).unwrap();
            store
                .put_block_at_height(&hashes[i], &blocks[i], h)
                .unwrap();
            store.put_undo(&hashes[i], &make_sized_undo(h, 64)).unwrap();
            store.put_height_index(h, &hashes[i]).unwrap();
        }
        indexed_n_size_after_6 = db
            .with_flat_store(|fs| Ok(fs.get_file_info(0).unwrap().n_size))
            .unwrap();
        assert!(indexed_n_size_after_6 > n_size_after_3);

        // Also point `wrong_hash`'s locator at intact block 1's coordinates.
        let loc_b1 = db
            .get_cf(CF_BLOCK_INDEX, &flat_loc_key(hashes[0].as_bytes()))
            .unwrap()
            .expect("block 1 locator");
        db.put_cf(CF_BLOCK_INDEX, &flat_loc_key(wrong_hash.as_bytes()), &loc_b1)
            .unwrap();
    }

    // Simulate a crash where RocksDB kept the locators + indexed `n_size` for
    // blocks 4..=6, while `blk00000.dat` / `rev00000.dat` lost their tail bytes
    // (block 4 is torn mid-record and blocks 5..=6 lie past EOF).
    let truncated_blk_len = (n_size_after_3 + 24) as u64;
    assert!(truncated_blk_len < indexed_n_size_after_6 as u64);
    OpenOptions::new()
        .write(true)
        .open(&blk0_path)
        .unwrap()
        .set_len(truncated_blk_len)
        .unwrap();
    OpenOptions::new()
        .write(true)
        .open(&rev0_path)
        .unwrap()
        .set_len((n_undo_after_3 + 12) as u64)
        .unwrap();

    // Restart on the truncated datadir.
    let db2 = ChainDb::open(dir.path()).expect("reopen db");
    let store2 = BlockStore::new(&db2);
    let restored_n_size = db2
        .with_flat_store(|fs| Ok(fs.get_file_info(0).unwrap().n_size))
        .unwrap();
    assert_eq!(restored_n_size, indexed_n_size_after_6);
    assert!(
        blk0_path.metadata().unwrap().len() < restored_n_size as u64,
        "test precondition: blk00000.dat on disk ({}) must be shorter than indexed n_size ({})",
        blk0_path.metadata().unwrap().len(),
        restored_n_size
    );

    // Committed blocks 1..=3 remain valid and readable.
    for i in 0..3 {
        assert!(store2.has_block(&hashes[i]).unwrap());
        assert!(store2.has_block_uncached(&hashes[i]).unwrap());
        assert_eq!(store2.get_block(&hashes[i]).unwrap(), Some(blocks[i].clone()));
    }

    // Truncated / missing blocks 4..=6 MUST report `has_block == false` so
    // gap-fill re-requests them instead of wedging on `already_stored > 0`.
    for i in 3..6 {
        assert!(
            !store2.has_block(&hashes[i]).unwrap(),
            "block {} truncated past EOF must report has_block=false",
            i + 1
        );
        assert!(
            !store2.has_block_uncached(&hashes[i]).unwrap(),
            "block {} truncated past EOF must report has_block_uncached=false",
            i + 1
        );
        assert!(
            store2.get_block(&hashes[i]).is_err(),
            "truncated block {} must error on get_block",
            i + 1
        );
    }

    // Mis-pointed locator whose record deserializes to a different header hash
    // MUST report `has_block == false` and `Err(StorageError::Corruption)` on `get_block`.
    assert!(
        !store2.has_block(&wrong_hash).unwrap(),
        "locator pointing to another block's header hash must report has_block=false"
    );
    assert!(
        !store2.has_block_uncached(&wrong_hash).unwrap(),
        "locator pointing to another block's header hash must report has_block_uncached=false"
    );
    let wrong_err = store2
        .get_block(&wrong_hash)
        .expect_err("get_block must reject deserialized block whose header hash != requested hash");
    assert!(
        matches!(wrong_err, crate::db::StorageError::Corruption(_)),
        "expected StorageError::Corruption on header hash mismatch, got {wrong_err:?}"
    );

    // Re-downloading and connecting blocks 4..=8 rewrites the lost records and
    // advances cleanly to height 8.
    let mut view2 = store2.utxo_view();
    for i in 3..8 {
        let h = (i + 1) as u32;
        store2.put_header(&hashes[i], &blocks[i].header).unwrap();
        store2
            .put_block_at_height(&hashes[i], &blocks[i], h)
            .unwrap();
        store2.put_undo(&hashes[i], &make_sized_undo(h, 64)).unwrap();
        store2.put_height_index(h, &hashes[i]).unwrap();
        view2.add_utxo(
            &OutPoint { txid: hashes[i], vout: 0 },
            VCoinEntry {
                height: h,
                is_coinbase: true,
                value: 50_0000_0000,
                script_pubkey: vec![0x51],
            },
        );
    }
    view2
        .flush_with_tip_and_blocks(&hashes[7], 8, &[], &[], None)
        .expect("commit height 8 after recovery");

    assert_eq!(store2.get_best_height().unwrap(), Some(8));
    for i in 0..8 {
        assert!(store2.has_block(&hashes[i]).unwrap());
        assert_eq!(store2.get_block(&hashes[i]).unwrap(), Some(blocks[i].clone()));
        assert_eq!(
            store2.get_undo(&hashes[i]).unwrap().unwrap().spent_coins,
            make_sized_undo((i + 1) as u32, 64).spent_coins
        );
    }
}

/// 10. Review point 3: `rev*.dat` undo checksums must commit to `block_hash || undo`
/// so a swapped undo offset pointing at another block's intact undo record fails
/// with `StorageError::Corruption` and refuses to disconnect on reorg.
#[test]
fn swapped_undo_offset_returns_corruption_and_refuses_disconnect() {
    let (_dir, db) = open_temp_store();
    let store = BlockStore::new(&db);
    let params = ChainParams::regtest();
    store.init_genesis(&params).expect("init_genesis");

    let mut cs = ChainState::new(params.genesis_hash, 0, params.clone());
    let mut view = store.utxo_view();
    let mut prev_hash = params.genesis_hash;
    let mut prev_work = get_block_proof(params.genesis_block.header.bits);
    let mut block1_cb_outpoint = OutPoint::null();

    for h in 1..=101u32 {
        let blk = make_sized_block(h, prev_hash, 0, 0x10);
        let hash = blk.block_hash();
        let (v_undo, _) = cs
            .process_block(&blk, &mut view, 0, true, 1_800_000_000, false, 0)
            .unwrap();
        if h == 1 {
            block1_cb_outpoint = OutPoint {
                txid: blk.transactions[0].txid(),
                vout: 0,
            };
        }
        store.put_header(&hash, &blk.header).unwrap();
        store.put_block_at_height(&hash, &blk, h).unwrap();
        let s_undo = UndoData {
            spent_coins: v_undo
                .spent_coins
                .iter()
                .map(|c| CoinEntry {
                    height: c.height,
                    is_coinbase: c.is_coinbase,
                    value: c.value,
                    script_pubkey: c.script_pubkey.clone(),
                })
                .collect(),
        };
        store.put_undo(&hash, &s_undo).unwrap();
        prev_work = prev_work.saturating_add(&get_block_proof(blk.header.bits));
        let mut status = BlockStatus::new();
        status.set(BlockStatus::VALID_SCRIPTS);
        status.set(BlockStatus::HAVE_DATA);
        status.set(BlockStatus::HAVE_UNDO);
        store
            .put_block_index(
                &hash,
                &BlockIndexEntry {
                    height: h,
                    status,
                    n_tx: 1,
                    timestamp: blk.header.timestamp,
                    bits: blk.header.bits,
                    nonce: blk.header.nonce,
                    version: blk.header.version,
                    prev_hash,
                    chain_work: prev_work.0,
                },
            )
            .unwrap();
        store.put_height_index(h, &hash).unwrap();
        prev_hash = hash;
    }

    // A102 spends block 1's 50 BTC coinbase output -> creates 49.9999 BTC output.
    let spend_a102 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: block1_cb_outpoint.clone(),
            script_sig: vec![],
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 49_9999_0000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    };
    let a102_outpoint = OutPoint {
        txid: spend_a102.txid(),
        vout: 0,
    };
    let cb_a102 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bip34_script_sig(102, 0xA2),
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 50_0001_0000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    };
    let mut a102 = Block {
        header: BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: prev_hash,
            merkle_root: Hash256::ZERO,
            timestamp: 1_700_000_000 + 102 * 600,
            bits: 0x207f_ffff,
            nonce: 0,
        },
        transactions: vec![cb_a102, spend_a102],
    };
    a102.header.merkle_root = a102.compute_merkle_root();
    while !a102.header.validate_pow_against_declared_target() {
        a102.header.nonce = a102.header.nonce.wrapping_add(1);
    }
    let a102_hash = a102.block_hash();
    let (a102_v_undo, _) = cs
        .process_block(&a102, &mut view, 0, true, 1_800_000_000, false, 0)
        .expect("connect A102");
    let a102_undo = UndoData {
        spent_coins: vec![CoinEntry {
            height: a102_v_undo.spent_coins[0].height,
            is_coinbase: a102_v_undo.spent_coins[0].is_coinbase,
            value: a102_v_undo.spent_coins[0].value,
            script_pubkey: a102_v_undo.spent_coins[0].script_pubkey.clone(),
        }],
    };
    let a102_work = prev_work.saturating_add(&get_block_proof(a102.header.bits));
    store.put_header(&a102_hash, &a102.header).unwrap();
    store.put_block_at_height(&a102_hash, &a102, 102).unwrap();
    store.put_undo(&a102_hash, &a102_undo).unwrap();
    let mut st102 = BlockStatus::new();
    st102.set(BlockStatus::VALID_SCRIPTS);
    st102.set(BlockStatus::HAVE_DATA);
    st102.set(BlockStatus::HAVE_UNDO);
    store
        .put_block_index(
            &a102_hash,
            &BlockIndexEntry {
                height: 102,
                status: st102,
                n_tx: 2,
                timestamp: a102.header.timestamp,
                bits: a102.header.bits,
                nonce: a102.header.nonce,
                version: a102.header.version,
                prev_hash,
                chain_work: a102_work.0,
            },
        )
        .unwrap();
    store.put_height_index(102, &a102_hash).unwrap();

    // A103 spends A102's 49.9999 BTC output -> creates 49.9998 BTC output.
    // Both A102 and A103 have exactly 1 spent coin in their undo record, with
    // different values (50.0000 BTC vs 49.9999 BTC), so without `block_hash` in
    // the undo checksum, swapping A103's undo_pos to A102's undo_pos would pass
    // checksum verification AND succeed in `disconnect_block` while restoring
    // the WRONG coin value onto `a102_outpoint`!
    let spend_a103 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: a102_outpoint.clone(),
            script_sig: vec![],
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 49_9998_0000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    };
    let a103_outpoint = OutPoint {
        txid: spend_a103.txid(),
        vout: 0,
    };
    let cb_a103 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bip34_script_sig(103, 0xA3),
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 50_0001_0000,
            script_pubkey: vec![0x51],
        }],
        lock_time: 0,
    };
    let mut a103 = Block {
        header: BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: a102_hash,
            merkle_root: Hash256::ZERO,
            timestamp: 1_700_000_000 + 103 * 600,
            bits: 0x207f_ffff,
            nonce: 0,
        },
        transactions: vec![cb_a103, spend_a103],
    };
    a103.header.merkle_root = a103.compute_merkle_root();
    while !a103.header.validate_pow_against_declared_target() {
        a103.header.nonce = a103.header.nonce.wrapping_add(1);
    }
    let a103_hash = a103.block_hash();
    let (a103_v_undo, _) = cs
        .process_block(&a103, &mut view, 0, true, 1_800_000_000, false, 0)
        .expect("connect A103");
    let a103_undo = UndoData {
        spent_coins: vec![CoinEntry {
            height: a103_v_undo.spent_coins[0].height,
            is_coinbase: a103_v_undo.spent_coins[0].is_coinbase,
            value: a103_v_undo.spent_coins[0].value,
            script_pubkey: a103_v_undo.spent_coins[0].script_pubkey.clone(),
        }],
    };
    let a103_work = a102_work.saturating_add(&get_block_proof(a103.header.bits));
    store.put_header(&a103_hash, &a103.header).unwrap();
    store.put_block_at_height(&a103_hash, &a103, 103).unwrap();
    store.put_undo(&a103_hash, &a103_undo).unwrap();
    let mut st103 = BlockStatus::new();
    st103.set(BlockStatus::VALID_SCRIPTS);
    st103.set(BlockStatus::HAVE_DATA);
    st103.set(BlockStatus::HAVE_UNDO);
    store
        .put_block_index(
            &a103_hash,
            &BlockIndexEntry {
                height: 103,
                status: st103,
                n_tx: 2,
                timestamp: a103.header.timestamp,
                bits: a103.header.bits,
                nonce: a103.header.nonce,
                version: a103.header.version,
                prev_hash: a102_hash,
                chain_work: a103_work.0,
            },
        )
        .unwrap();
    store.put_height_index(103, &a103_hash).unwrap();
    view.flush_with_tip(&a103_hash, 103).expect("flush A103");

    // Competing heavier branch B (heights 103 and 104 off A102, disconnecting only A103).
    let b103 = make_sized_block(103, a102_hash, 0, 0xB3);
    let b103_hash = b103.block_hash();
    let b103_work = a102_work.saturating_add(&get_block_proof(b103.header.bits));
    let b104 = make_sized_block(104, b103_hash, 0, 0xB4);
    let b104_hash = b104.block_hash();
    let b104_work = b103_work.saturating_add(&get_block_proof(b104.header.bits));
    for (h, blk, hash, prev, work) in [
        (103u32, &b103, b103_hash, a102_hash, b103_work),
        (104u32, &b104, b104_hash, b103_hash, b104_work),
    ] {
        store.put_header(&hash, &blk.header).unwrap();
        store.put_block_at_height(&hash, blk, h).unwrap();
        let mut st = BlockStatus::new();
        st.set(BlockStatus::HAVE_DATA);
        store
            .put_block_index(
                &hash,
                &BlockIndexEntry {
                    height: h,
                    status: st,
                    n_tx: 1,
                    timestamp: blk.header.timestamp,
                    bits: blk.header.bits,
                    nonce: blk.header.nonce,
                    version: blk.header.version,
                    prev_hash: prev,
                    chain_work: work.0,
                },
            )
            .unwrap();
    }

    // Swap A103's undo_pos to point at A102's intact undo record in rev00000.dat.
    let raw_loc_102 = db
        .get_cf(CF_BLOCK_INDEX, &flat_loc_key(a102_hash.as_bytes()))
        .unwrap()
        .unwrap();
    let raw_loc_103_orig = db
        .get_cf(CF_BLOCK_INDEX, &flat_loc_key(a103_hash.as_bytes()))
        .unwrap()
        .unwrap();
    let (loc_102, _) = decode_flat_loc(&raw_loc_102).unwrap();
    let (mut loc_103_swapped, hr_103) = decode_flat_loc(&raw_loc_103_orig).unwrap();
    loc_103_swapped.undo_pos = loc_102.undo_pos;
    db.put_cf(
        CF_BLOCK_INDEX,
        &flat_loc_key(a103_hash.as_bytes()),
        &encode_flat_loc(&loc_103_swapped, hr_103),
    )
    .unwrap();

    // 1. Reading A103's undo MUST fail with StorageError::Corruption.
    let undo_err = store
        .get_undo(&a103_hash)
        .expect_err("swapped undo offset must fail block-hash checksum");
    assert!(
        matches!(undo_err, crate::db::StorageError::Corruption(_)),
        "expected StorageError::Corruption on swapped undo offset, got {undo_err:?}"
    );

    // 2. Reorg onto B104 MUST fail and MUST NOT disconnect A103.
    let get_block = |h: &Hash256| -> Option<Block> { store.get_block(h).ok().flatten() };
    let get_undo = |h: &Hash256| -> Option<validation::UndoData> {
        store.get_undo(h).ok().flatten().map(|u| validation::UndoData {
            spent_coins: u
                .spent_coins
                .iter()
                .map(|c| VCoinEntry {
                    height: c.height,
                    is_coinbase: c.is_coinbase,
                    value: c.value,
                    script_pubkey: c.script_pubkey.clone(),
                })
                .collect(),
        })
    };
    let get_block_index = |h: &Hash256| -> Option<validation::BlockIndexEntry> {
        store
            .get_block_index(h)
            .ok()
            .flatten()
            .map(|e| validation::BlockIndexEntry {
                height: e.height,
                timestamp: e.timestamp,
                bits: e.bits,
                prev_hash: e.prev_hash,
                chain_work: ChainWork::from_be_bytes(e.chain_work).0,
            })
    };

    let reorg_err = cs.reorganize(b104_hash, &get_block, &get_undo, &get_block_index, &mut view);
    assert!(
        reorg_err.is_err(),
        "reorganize must refuse to disconnect A103 when its undo offset points to A102's undo"
    );
    assert_eq!(cs.tip_hash(), a103_hash, "active tip must remain A103");
    assert_eq!(cs.tip_height(), 103);
    assert!(
        view.get_utxo(&a102_outpoint).is_none(),
        "A102 output spent by A103 must remain spent"
    );
    assert_eq!(
        view.get_utxo(&a103_outpoint).map(|c| c.value),
        Some(49_9998_0000),
        "A103 output must remain unspent"
    );

    // Restore A103's true undo_pos: undo read and reorg now succeed cleanly.
    db.put_cf(
        CF_BLOCK_INDEX,
        &flat_loc_key(a103_hash.as_bytes()),
        &raw_loc_103_orig,
    )
    .unwrap();
    assert_eq!(
        store.get_undo(&a103_hash).unwrap().unwrap().spent_coins[0].value,
        49_9999_0000
    );
    cs.reorganize(b104_hash, &get_block, &get_undo, &get_block_index, &mut view)
        .expect("reorganize with true undo_pos must succeed");
    assert_eq!(cs.tip_hash(), b104_hash);
    assert_eq!(
        view.get_utxo(&a102_outpoint).map(|c| c.value),
        Some(49_9999_0000),
        "disconnecting A103 with true undo restores exact 49.9999 BTC coin"
    );
}
