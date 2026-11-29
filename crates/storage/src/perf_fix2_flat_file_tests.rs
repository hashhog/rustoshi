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
