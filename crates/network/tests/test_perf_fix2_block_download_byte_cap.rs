//! Byte-cap tests for `BlockDownloader::received_blocks` (`MAX_RECEIVED_BLOCK_BYTES`).

use rustoshi_network::block_download::{BlockDownloader, MAX_RECEIVED_BLOCKS};
use rustoshi_network::message::NetworkMessage;
use rustoshi_network::PeerId;
use rustoshi_primitives::{Block, BlockHeader, Encodable, Hash256, OutPoint, Transaction, TxIn, TxOut};
use std::collections::HashMap;

fn make_large_block(height: u32, payload_bytes: usize) -> Block {
    let mut script_pubkey = Vec::with_capacity(1 + payload_bytes);
    script_pubkey.push(0x6a); // OP_RETURN
    script_pubkey.resize(1 + payload_bytes, (height & 0xff) as u8);
    Block {
        header: BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: Hash256([0x11; 32]),
            merkle_root: Hash256::ZERO,
            timestamp: 1_700_000_000 + height,
            bits: 0x207f_ffff,
            nonce: height,
        },
        transactions: vec![Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: height.to_le_bytes().to_vec(),
                sequence: 0xFFFF_FFFF,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 50_0000_0000,
                script_pubkey,
            }],
            lock_time: 0,
        }],
    }
}

/// `BlockDownloader` must bound out-of-order buffered blocks by total bytes
/// (e.g. 256 MiB) in addition to `MAX_RECEIVED_BLOCKS = 512`, without
/// deadlocking when the front block later arrives or loosing shed blocks.
#[test]
fn block_downloader_refuses_to_buffer_above_byte_cap_and_recovers() {
    const TOTAL_BLOCKS: u32 = 200;
    const PAYLOAD_BYTES: usize = 2 * 1024 * 1024; // ~2 MiB per block (~398 MiB for 199 blocks)
    // Even if MAX_RECEIVED_BLOCK_BYTES is 256 MiB, at ~2 MiB/block at most 128
    // blocks fit (well below MAX_RECEIVED_BLOCKS = 512 and 199 delivered).
    const EXPECTED_MAX_BUFFERED_AT_2MIB: usize = 130;

    assert!(
        (TOTAL_BLOCKS as usize) < MAX_RECEIVED_BLOCKS,
        "test must stay well below the 512-block count cap so only the byte cap triggers"
    );

    let mut dl = BlockDownloader::with_per_peer_cap(0, TOTAL_BLOCKS, 128);
    let peer_a = PeerId(1);
    let peer_b = PeerId(2);
    dl.add_peer(peer_a);
    dl.add_peer(peer_b);

    let mut blocks_by_hash: HashMap<Hash256, (u32, Block)> = HashMap::new();
    let mut order: Vec<(Hash256, u32)> = Vec::with_capacity(TOTAL_BLOCKS as usize);
    for h in 1..=TOTAL_BLOCKS {
        let blk = make_large_block(h, PAYLOAD_BYTES);
        assert!(blk.serialized_size() > PAYLOAD_BYTES);
        let hash = blk.block_hash();
        order.push((hash, h));
        blocks_by_hash.insert(hash, (h, blk));
    }

    dl.enqueue_blocks(order.clone());
    let initial_reqs = dl.assign_requests();
    assert!(!initial_reqs.is_empty(), "initial getdata requests must be sent");

    // Hold back block 1 (the front of pending_hashes) so blocks 2..=TOTAL_BLOCKS
    // arrive out of order and try to accumulate ~398 MiB in `received_blocks`.
    for &(hash, h) in &order[1..] {
        let blk = blocks_by_hash.get(&hash).unwrap().1.clone();
        let peer = if h % 2 == 0 { peer_a } else { peer_b };
        let _ = dl.block_received(peer, blk);
        let _ = dl.take_refill_requests();
    }

    let buffered = dl.received_blocks_count();
    assert!(
        buffered <= EXPECTED_MAX_BUFFERED_AT_2MIB,
        "BlockDownloader buffered {buffered} × ~2 MiB blocks (~{} MiB), exceeding byte cap!",
        buffered * 2
    );

    // While the byte cap is saturated and block 1 is already in flight,
    // assign_requests must exert backpressure (0 new getdata).
    let backpressured = dl.assign_requests();
    assert!(
        backpressured.is_empty(),
        "assign_requests must pause new getdata when received_blocks hits the byte cap"
    );

    // Now deliver block 1 (the front block needed to unblock validation). It
    // MUST be accepted even when the byte cap is full so validation never deadlocks!
    let (h1_hash, _) = order[0];
    let b1 = blocks_by_hash.get(&h1_hash).unwrap().1.clone();
    assert_eq!(
        dl.block_received(peer_a, b1),
        Some(h1_hash),
        "front block needed to advance validation must never be dropped at the byte cap"
    );

    // Drain ready blocks in order and serve any re-requested blocks until all
    // 200 blocks have been validated in exact chain order.
    let mut validated_heights = Vec::new();
    for _round in 0..16 {
        while let Some(blk) = dl.next_block_to_validate() {
            let h = blocks_by_hash.get(&blk.block_hash()).unwrap().0;
            validated_heights.push(h);
        }
        if validated_heights.len() == TOTAL_BLOCKS as usize {
            break;
        }
        let mut reqs = dl.take_refill_requests();
        reqs.extend(dl.assign_requests());
        for (peer, msg) in reqs {
            if let NetworkMessage::GetData(invs) = msg {
                for inv in invs {
                    let blk = blocks_by_hash.get(&inv.hash).unwrap().1.clone();
                    let _ = dl.block_received(peer, blk);
                }
            }
        }
    }

    let expected: Vec<u32> = (1..=TOTAL_BLOCKS).collect();
    assert_eq!(
        validated_heights, expected,
        "all {TOTAL_BLOCKS} blocks must validate in exact order after byte-cap backpressure"
    );
    assert_eq!(dl.received_blocks_count(), 0);
}
