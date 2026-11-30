//! Regression and backward-compatibility tests for partitioned `CF_UTXO`
//! two-level SST indexes + bloom filters (`perf-fix2-rustoshi-utxo-bloom-partition`).

use rocksdb::{
    BlockBasedIndexType, BlockBasedOptions, Cache, ColumnFamilyDescriptor, DB, FlushOptions,
    Options,
};
use rustoshi_consensus::validation::{CoinEntry as ConsensusCoinEntry, UtxoView};
use rustoshi_primitives::{Hash256, OutPoint};
use rustoshi_storage::columns::{ALL_COLUMN_FAMILIES, CF_META, CF_UTXO};
use rustoshi_storage::db::META_DB_VERSION;
use rustoshi_storage::{BlockStore, ChainDb, CoinEntry, CURRENT_DB_VERSION};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

fn read_utxo_block_based_table_options(db_dir: &Path) -> BTreeMap<String, String> {
    let mut opt_files: Vec<PathBuf> = fs::read_dir(db_dir)
        .expect("read db_dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.starts_with("OPTIONS-"))
                .unwrap_or(false)
        })
        .collect();
    opt_files.sort();
    let latest = opt_files.last().expect("at least one OPTIONS-* file");
    let text = fs::read_to_string(latest).expect("read OPTIONS-*");

    let mut in_section = false;
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_section = line == r#"[TableOptions/BlockBasedTable "utxo"]"#;
            continue;
        }
        if in_section {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn make_outpoint(idx: u32) -> OutPoint {
    let mut txid = [0u8; 32];
    txid[0..4].copy_from_slice(&idx.to_be_bytes());
    txid[4..8].copy_from_slice(&idx.wrapping_mul(0x9E37_79B9).to_le_bytes());
    txid[28..32].copy_from_slice(&(!idx).to_be_bytes());
    OutPoint {
        txid: Hash256(txid),
        vout: idx % 4,
    }
}

fn make_coin(idx: u32, salt: u8) -> CoinEntry {
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&[salt.wrapping_add(idx as u8); 32]);
    CoinEntry {
        height: 850_000 + (idx % 10_000),
        is_coinbase: idx % 17 == 0,
        value: 10_000 + (idx as u64) * 7,
        script_pubkey: spk,
    }
}

fn make_consensus_coin(idx: u32, salt: u8) -> ConsensusCoinEntry {
    let c = make_coin(idx, salt);
    ConsensusCoinEntry {
        height: c.height,
        is_coinbase: c.is_coinbase,
        value: c.value,
        script_pubkey: c.script_pubkey,
    }
}

/// Read persisted SST `TableProperties` via `DB::open_cf_for_read_only` (which
/// reads the on-disk `.sst` properties blocks directly without rewriting OPTIONS).
fn read_utxo_aggregated_table_properties(db_dir: &Path) -> BTreeMap<String, String> {
    let db_opts = Options::default();
    let db = DB::open_cf_for_read_only(&db_opts, db_dir, ALL_COLUMN_FAMILIES, false)
        .expect("open_cf_for_read_only");
    let cf = db.cf_handle(CF_UTXO).expect("utxo cf");
    let raw = db
        .property_value_cf(&cf, "rocksdb.aggregated-table-properties")
        .expect("property_value_cf")
        .unwrap_or_default();
    let mut map = BTreeMap::new();
    for item in raw.split(';') {
        if let Some((k, v)) = item.trim().split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn open_legacy_unpartitioned_db(db_dir: &Path, create: bool) -> DB {
    let mut db_opts = Options::default();
    db_opts.create_if_missing(create);
    db_opts.create_missing_column_families(create);
    let cache = Cache::new_lru_cache(32 * 1024 * 1024);
    let cf_descs: Vec<ColumnFamilyDescriptor> = ALL_COLUMN_FAMILIES
        .iter()
        .map(|name| {
            let mut cf_opts = Options::default();
            let mut block_opts = BlockBasedOptions::default();
            block_opts.set_block_cache(&cache);
            if *name == CF_UTXO {
                block_opts.set_index_type(BlockBasedIndexType::BinarySearch);
                block_opts.set_partition_filters(false);
                block_opts.set_bloom_filter(10.0, false);
                block_opts.set_cache_index_and_filter_blocks(true);
            }
            cf_opts.set_block_based_table_factory(&block_opts);
            ColumnFamilyDescriptor::new(*name, cf_opts)
        })
        .collect();
    DB::open_cf_descriptors(&db_opts, db_dir, cf_descs).expect("open legacy DB")
}

#[test]
fn cf_utxo_options_enable_partitioned_two_level_index_and_bloom_filters() {
    let opt_dir = TempDir::new().expect("tempdir opt");
    {
        let _db =
            ChainDb::open_optimized(opt_dir.path(), 300 * 1024 * 1024).expect("open_optimized");
    }
    let opt_map = read_utxo_block_based_table_options(opt_dir.path());
    assert_eq!(
        opt_map.get("index_type").map(String::as_str),
        Some("kTwoLevelIndexSearch"),
        "ChainDb::open_optimized CF_UTXO must configure kTwoLevelIndexSearch, got: {opt_map:?}"
    );
    assert_eq!(
        opt_map.get("partition_filters").map(String::as_str),
        Some("true"),
        "ChainDb::open_optimized CF_UTXO must enable partition_filters, got: {opt_map:?}"
    );
    assert_eq!(
        opt_map.get("metadata_block_size").map(String::as_str),
        Some("4096"),
        "ChainDb::open_optimized CF_UTXO must set metadata_block_size=4096, got: {opt_map:?}"
    );
    assert_eq!(
        opt_map.get("cache_index_and_filter_blocks").map(String::as_str),
        Some("true"),
        "ChainDb::open_optimized CF_UTXO must cache index and filter blocks"
    );
    assert_eq!(
        opt_map
            .get("cache_index_and_filter_blocks_with_high_priority")
            .map(String::as_str),
        Some("true"),
        "ChainDb::open_optimized CF_UTXO must cache index/filter blocks with high priority"
    );
    assert_eq!(
        opt_map
            .get("pin_top_level_index_and_filter")
            .map(String::as_str),
        Some("true"),
        "ChainDb::open_optimized CF_UTXO must pin top-level index and filter"
    );

    let std_dir = TempDir::new().expect("tempdir std");
    {
        let _db = ChainDb::open(std_dir.path()).expect("open");
    }
    let std_map = read_utxo_block_based_table_options(std_dir.path());
    assert_eq!(
        std_map.get("index_type").map(String::as_str),
        Some("kTwoLevelIndexSearch"),
        "ChainDb::open CF_UTXO must also configure kTwoLevelIndexSearch, got: {std_map:?}"
    );
    assert_eq!(
        std_map.get("partition_filters").map(String::as_str),
        Some("true"),
        "ChainDb::open CF_UTXO must also enable partition_filters, got: {std_map:?}"
    );
    assert_eq!(
        std_map.get("metadata_block_size").map(String::as_str),
        Some("4096"),
        "ChainDb::open CF_UTXO must also set metadata_block_size=4096, got: {std_map:?}"
    );
}

#[test]
fn cf_utxo_flushed_ssts_write_partitioned_filter_blocks() {
    let dir = TempDir::new().expect("tempdir");
    // Insert 25,000 coins (~8.6 KiB index > 2 * 4 KiB metadata_block_size), close, and reopen
    // `ChainDb::open_optimized` so RocksDB WAL recovery flushes the CF_UTXO memtable
    // into an L0 SST using `ChainDb::open_optimized`'s live `BlockBasedOptions`.
    let n_coins = 25_000u32;
    {
        let db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024).expect("open_optimized");
        let store = BlockStore::new(&db);
        let mut view = store.utxo_view_with_cache(64 * 1024 * 1024);
        for i in 0..n_coins {
            view.add_utxo(&make_outpoint(i), make_consensus_coin(i, 0x11));
        }
        view.flush().expect("flush utxo_view");
    }
    // Reopen via ChainDb::open_optimized to trigger WAL recovery -> SST flush with real CF_UTXO options.
    {
        let _db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024).expect("reopen to flush WAL");
    }

    let props = read_utxo_aggregated_table_properties(dir.path());
    let index_partitions: u64 = props
        .get("# index partitions")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let top_level_index_bytes: u64 = props
        .get("top-level index size")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let filter_bytes: u64 = props
        .get("filter block size")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        filter_bytes > 0,
        "instrument check: flushed CF_UTXO SST must have non-zero bloom filter bytes, got props={props:?}"
    );
    assert!(
        index_partitions >= 2 && top_level_index_bytes > 0,
        "flushed CF_UTXO SSTs must write multiple two-level index/filter partitions (index_partitions={index_partitions}, top_level_index_bytes={top_level_index_bytes}, filter_bytes={filter_bytes}, props={props:?})"
    );

    let db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024).expect("reopen");
    let store = BlockStore::new(&db);
    for i in 0..n_coins {
        let got = store
            .get_utxo(&make_outpoint(i))
            .expect("get_utxo")
            .expect("coin present");
        assert_eq!(got, make_coin(i, 0x11));
    }
    for miss in n_coins..(n_coins + 200) {
        assert!(
            store.get_utxo(&make_outpoint(miss)).expect("miss").is_none(),
            "absent outpoint {miss} must return None"
        );
    }
}

#[test]
fn legacy_unpartitioned_ssts_roundtrip_and_compact_to_partitioned_ssts() {
    let dir = TempDir::new().expect("tempdir");

    // 1. Seed a pre-upgrade chainstate datadir using legacy unpartitioned CF_UTXO options
    // (`BinarySearch` + `partition_filters = false` + `set_bloom_filter(10.0, false)`).
    {
        let legacy_db = open_legacy_unpartitioned_db(dir.path(), true);
        let meta_cf = legacy_db.cf_handle(CF_META).expect("meta cf");
        legacy_db
            .put_cf(&meta_cf, META_DB_VERSION, CURRENT_DB_VERSION.to_le_bytes())
            .expect("stamp version");
    }

    // Populate 16,000 coins encoded via an isolated staging ChainDb into two legacy SST flushes.
    for batch_idx in 0..2u32 {
        let staging = TempDir::new().expect("staging");
        let mut raw_kvs = Vec::new();
        {
            let sdb = ChainDb::open(staging.path()).expect("staging db");
            let sstore = BlockStore::new(&sdb);
            let mut sview = sstore.utxo_view_with_cache(64 * 1024 * 1024);
            let start = batch_idx * 8_000;
            for i in start..(start + 8_000) {
                sview.add_utxo(&make_outpoint(i), make_consensus_coin(i, 0x22));
            }
            sview.flush().expect("flush staging");
            for (k, v) in sdb.iter_cf(CF_UTXO).expect("iter staging") {
                raw_kvs.push((k, v));
            }
        }
        {
            let legacy_db = open_legacy_unpartitioned_db(dir.path(), false);
            let utxo_cf = legacy_db.cf_handle(CF_UTXO).expect("utxo cf");
            for (k, v) in raw_kvs {
                legacy_db.put_cf(&utxo_cf, &k, &v).expect("put legacy coin");
            }
            let mut fo = FlushOptions::default();
            fo.set_wait(true);
            legacy_db
                .flush_cf_opt(&utxo_cf, &fo)
                .expect("flush legacy sst");
        }
    }

    let pre_props = read_utxo_aggregated_table_properties(dir.path());
    let pre_partitions: u64 = pre_props
        .get("# index partitions")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let pre_filter_bytes: u64 = pre_props
        .get("filter block size")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        pre_partitions == 0 && pre_filter_bytes > 0,
        "precondition failed: legacy SSTs must have 0 index partitions and non-zero unpartitioned filter (partitions={pre_partitions}, filter={pre_filter_bytes}, props={pre_props:?})"
    );

    // 2. Open the legacy datadir with `ChainDb::open_optimized` (without reindexing!),
    // verify reads + negative lookups across legacy SSTs, then spend/update/insert coins
    // across three sessions so L0 reaches RocksDB's compaction trigger (4 L0 files) and
    // `ChainDb::open_optimized` itself compacts legacy + new SSTs into L1!
    {
        let db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024)
            .expect("open_optimized on legacy SSTs");
        let store = BlockStore::new(&db);

        for i in 0..16_000u32 {
            let got = store
                .get_utxo(&make_outpoint(i))
                .expect("read legacy coin")
                .expect("legacy coin present");
            assert_eq!(got, make_coin(i, 0x22), "legacy coin {i} mismatch");
        }
        for miss in 50_000..50_300u32 {
            assert!(
                store.get_utxo(&make_outpoint(miss)).expect("miss").is_none(),
                "negative lookup on legacy SSTs must return None"
            );
            assert!(
                !store.has_utxo(&make_outpoint(miss)).expect("has_utxo miss"),
                "has_utxo on legacy SSTs must return false"
            );
        }

        let mut view = store.utxo_view_with_cache(64 * 1024 * 1024);
        // Spend 0..2000, replace 2000..4000, keep 4000..16000, add 16000..21000.
        for i in 0..2_000u32 {
            let existing = view.get_utxo(&make_outpoint(i)).expect("view get_utxo");
            let expected = make_consensus_coin(i, 0x22);
            assert_eq!(
                (
                    existing.height,
                    existing.is_coinbase,
                    existing.value,
                    existing.script_pubkey
                ),
                (
                    expected.height,
                    expected.is_coinbase,
                    expected.value,
                    expected.script_pubkey
                )
            );
            view.spend_utxo(&make_outpoint(i));
        }
        for i in 2_000..4_000u32 {
            view.spend_utxo(&make_outpoint(i));
            view.add_utxo(&make_outpoint(i), make_consensus_coin(i, 0x77));
        }
        for i in 16_000..21_000u32 {
            view.add_utxo(&make_outpoint(i), make_consensus_coin(i, 0x99));
        }
        view.flush().expect("flush mixed mutations batch 1");
    }

    // Session 2: reopen (flushes WAL -> 3rd L0 SST, creating mixed legacy + new SSTs),
    // verify mixed-SST reads, then write batch 2 (21000..26000 final).
    {
        let db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024)
            .expect("reopen mixed legacy + new SSTs");
        let store = BlockStore::new(&db);
        for i in 0..2_000u32 {
            assert!(store.get_utxo(&make_outpoint(i)).unwrap().is_none());
        }
        for i in 2_000..4_000u32 {
            assert_eq!(store.get_utxo(&make_outpoint(i)).unwrap(), Some(make_coin(i, 0x77)));
        }
        for i in 4_000..16_000u32 {
            assert_eq!(store.get_utxo(&make_outpoint(i)).unwrap(), Some(make_coin(i, 0x22)));
        }
        for i in 16_000..21_000u32 {
            assert_eq!(store.get_utxo(&make_outpoint(i)).unwrap(), Some(make_coin(i, 0x99)));
        }
        let mut view = store.utxo_view_with_cache(64 * 1024 * 1024);
        for i in 21_000..26_000u32 {
            view.add_utxo(&make_outpoint(i), make_consensus_coin(i, 0x99));
        }
        view.flush().expect("flush batch 2");
    }

    // Session 3: reopen (flushes WAL -> 4th L0 SST, triggering RocksDB L0->L1 auto-compaction
    // under `ChainDb::open_optimized`'s live `CF_UTXO` options). Plain `drop` joins any
    // in-flight RocksDB compaction (`rocksdb_close`) before we inspect SST properties.
    {
        let _db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024)
            .expect("reopen to trigger L0->L1 compaction");
        std::thread::sleep(Duration::from_millis(200));
    }

    let post_props = read_utxo_aggregated_table_properties(dir.path());
    let post_partitions: u64 = post_props
        .get("# index partitions")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let post_top_level: u64 = post_props
        .get("top-level index size")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let post_filter: u64 = post_props
        .get("filter block size")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        post_filter > 0,
        "instrument check: post-compaction CF_UTXO SSTs must retain bloom filters, got props={post_props:?}"
    );
    assert!(
        post_partitions >= 2 && post_top_level > 0,
        "after compaction under ChainDb::open_optimized, CF_UTXO SSTs must use partitioned two-level index/filters (partitions={post_partitions}, top_level_index_bytes={post_top_level}, filter_bytes={post_filter}, props={post_props:?})"
    );

    // 4. Final round-trip + snapshot scan check on compacted partitioned SSTs.
    let db = ChainDb::open_optimized(dir.path(), 64 * 1024 * 1024)
        .expect("reopen after full compaction");
    let store = BlockStore::new(&db);
    for i in 0..2_000u32 {
        assert!(store.get_utxo(&make_outpoint(i)).unwrap().is_none());
    }
    for i in 2_000..4_000u32 {
        assert_eq!(store.get_utxo(&make_outpoint(i)).unwrap(), Some(make_coin(i, 0x77)));
    }
    for i in 4_000..16_000u32 {
        assert_eq!(store.get_utxo(&make_outpoint(i)).unwrap(), Some(make_coin(i, 0x22)));
    }
    for i in 16_000..26_000u32 {
        assert_eq!(store.get_utxo(&make_outpoint(i)).unwrap(), Some(make_coin(i, 0x99)));
    }
    let snap = db.snapshot();
    let total_live = db.iter_cf_at(&snap, CF_UTXO).expect("iter_cf_at").count();
    assert_eq!(total_live, 24_000, "expected 24,000 live coins after spend+replace+insert");
}
