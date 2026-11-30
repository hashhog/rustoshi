//! rustoshi - A Bitcoin full node in Rust.
//!
//! This is the main entry point that wires all subsystems together:
//! - Parse CLI arguments
//! - Initialize the database
//! - Start the P2P network
//! - Begin chain synchronization
//! - Launch the RPC server
//! - Handle graceful shutdown

use clap::{Parser, Subcommand};
use rand::RngCore;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tokio::io::AsyncWriteExt;

mod ops;
mod swiftsync;
#[cfg(test)]
mod sm_sweep_main_tests;
use ops::{
    daemonize, debug_categories_to_directives, notify_ready, remove_pid_file, write_pid_file,
    ConfFile, ReopenableLogFile,
};

use rustoshi_consensus::{
    dump_mempool, get_block_proof, init_script_check_threads, load_mempool,
    read_script_checks_total, should_skip_scripts, ChainParams, ChainState, ChainWork,
    FeeEstimator, NetworkId, ValidationError,
};
use rustoshi_network::{
    asmap as asmap_mod, resolve_blocks_in_flight_per_peer, BlockDownloader, CFCheckptMessage,
    CFHeadersMessage, CFilterMessage, GetHeadersMessage, HeaderSync, InvType, InvVector,
    MisbehaviorReason, NetGroupManager, NetworkMessage, PeerEvent, PeerManager, PeerManagerConfig,
    CFCHECKPT_INTERVAL, DEFAULT_MAX_PEER_CONNECTIONS, MAX_GETCFHEADERS_SIZE, MAX_GETCFILTERS_SIZE, NODE_COMPACT_FILTERS,
    PROTOCOL_VERSION,
};
use rustoshi_primitives::{Encodable, Hash256, OutPoint};
use rustoshi_rpc::{
    filter_incoming_headers, start_rest_server, start_rpc_server, PeerState, RestConfig, RpcConfig,
    RpcState,
};
use rustoshi_storage::{
    block_store::{BlockIndexEntry, BlockStatus},
    coinstats_compute_next_entry, coinstats_genesis_entry,
    indexes::BlockFilterIndex,
    BlockStore, BodyAdmission, BodyWriteDone, BodyWriteJob, BodyWriter, ChainDb,
    CoinStatsIndex, HistoricalBackfill, UtxoCacheState,
    BACKFILL_BODIES_PER_REQUEST, HISTORICAL_BACKFILL_DISABLE_ENV,
    historical_backfill_is_enabled,
};

// ============================================================
// CLI DEFINITIONS
// ============================================================

#[derive(Parser, Debug)]
#[command(name = "rustoshi", version, about = "A Bitcoin full node in Rust")]
struct Cli {
    /// Network to connect to: mainnet, testnet3, testnet4, signet, regtest
    #[arg(long, default_value = "testnet4")]
    network: String,

    /// Data directory for blockchain data and configuration
    #[arg(long, default_value = "~/.rustoshi")]
    datadir: String,

    /// RPC bind address
    #[arg(long, default_value = "127.0.0.1:8332")]
    rpcbind: String,

    /// RPC authentication user
    #[arg(long)]
    rpcuser: Option<String>,

    /// RPC authentication password
    #[arg(long)]
    rpcpassword: Option<String>,

    /// Path to a PEM-encoded TLS certificate (chain) for the JSON-RPC server.
    ///
    /// When BOTH `--rpc-tls-cert` and `--rpc-tls-key` are set, rustoshi binds
    /// the RPC endpoint as HTTPS instead of HTTP. When neither is set,
    /// behaviour is unchanged (HTTP). Setting only one is a startup error.
    ///
    /// Mirrors Bitcoin Core's libevent+OpenSSL HTTPS pattern from
    /// `bitcoin-core/src/httpserver.cpp` (W119 / FIX-64). Required for
    /// clearnet PayJoin (BIP-78) which mandates HTTPS or .onion.
    #[arg(long = "rpc-tls-cert", value_name = "PATH")]
    rpc_tls_cert: Option<String>,

    /// Path to a PEM-encoded private key (PKCS#8, RSA, or SEC1) for the
    /// JSON-RPC server.  See `--rpc-tls-cert` for activation semantics.
    #[arg(long = "rpc-tls-key", value_name = "PATH")]
    rpc_tls_key: Option<String>,

    /// Listen for incoming P2P connections
    #[arg(long, default_value = "true")]
    listen: bool,

    /// Advertise NODE_BLOOM (BIP 37) and serve BIP 35 mempool requests.
    /// Mirrors Bitcoin Core's `-peerbloomfilters` (default: disabled, per
    /// `bitcoin-core/src/net_processing.h:44 DEFAULT_PEERBLOOMFILTERS=false`).
    #[arg(long, default_value = "false")]
    peerbloomfilters: bool,

    /// FIX-88 W121 G29: enable the BIP-157/158 compact-block-filter index.
    ///
    /// Mirrors Bitcoin Core's `-blockfilterindex=basic` (default: disabled,
    /// per `bitcoin-core/src/index/blockfilterindex.h` and `init.cpp:992`).
    /// When set, every block connected (and the genesis block at startup)
    /// is indexed into `CF_BLOCKFILTER` + `CF_BLOCKFILTER_HEADER` so the
    /// node can serve `getcfilters` / `getcfheaders` / `getcfcheckpt` P2P
    /// messages and `getblockfilter` / REST `/rest/blockfilter` queries.
    ///
    /// Accepts the same values as Core: `0`/`false`/`basic`/`1`/`true`.
    /// rustoshi only supports the BIP-158 basic filter type; any non-zero
    /// value enables it.  `--peerblockfilters` REQUIRES this flag, per Core
    /// `init.cpp:994-996`.
    #[arg(
        long = "blockfilterindex",
        default_value = "false",
        value_name = "0|1|basic",
    )]
    blockfilterindex: String,

    /// FIX-88 W121 G30: advertise `NODE_COMPACT_FILTERS` (BIP-157) and
    /// serve BIP-157 P2P filter messages.
    ///
    /// Mirrors Bitcoin Core's `-peerblockfilters` (default: disabled, per
    /// `bitcoin-core/src/init.cpp:993 DEFAULT_PEERBLOCKFILTERS`).  Core
    /// rejects `-peerblockfilters` without `-blockfilterindex` (init.cpp
    /// 994-996); rustoshi enforces the same precondition at startup.
    /// The service bit is gated through
    /// `crates/network/src/peer_manager.rs::should_advertise_compact_filters`,
    /// which also requires `BIP157_P2P_HANDLERS_REGISTERED` (FIX-82).
    #[arg(long, default_value = "false")]
    peerblockfilters: bool,

    /// P2P listen port (overrides network default)
    #[arg(long)]
    port: Option<u16>,

    /// Maximum mempool size in megabytes (Bitcoin Core `-maxmempool`).
    /// The byte limit is `megabytes * 1_000_000`. Core rejects values below 5.
    #[arg(long, default_value_t = 300)]
    maxmempool: u64,

    /// Maintain at most <n> automatic connections to peers (Bitcoin Core
    /// `-maxconnections`, default 125). This is the budget for ALL automatic
    /// connections, not an outbound count: the outbound targets are
    /// min(8, n) full-relay plus min(2, n - full-relay) block-relay-only, the
    /// inbound cap is n - full-relay - block-relay - 1 (the 1 is the feeler,
    /// which only runs while the total is below n), see
    /// `PeerManagerConfig::with_max_connections`. `0` runs the node fully
    /// offline: no listener and no outbound connection of any kind.
    #[arg(long, default_value_t = DEFAULT_MAX_PEER_CONNECTIONS)]
    maxconnections: usize,

    /// Connect ONLY to the specified peer(s) (`<ip:port>`), repeatable.
    /// Mirrors Bitcoin Core's `-connect=<ip:port>`: when set, rustoshi pins
    /// to exactly these peers and disables DNS-seed resolution, anchors, and
    /// addrman-driven auto-outbound dialing (Core's `-connect` implies
    /// `-dnsseed=0`). Use to run isolated against a trusted/local node, e.g.
    /// `--connect=127.0.0.1:8333`.
    #[arg(long)]
    connect: Vec<String>,

    /// Disable DNS-seed resolution (Bitcoin Core `-nodnsseed` / `-dnsseed=0`).
    /// Independent of `--connect`; suppresses only DNS lookups while still
    /// allowing addrman/anchor-driven outbound. When `--connect` is set, DNS
    /// seeding is already skipped regardless of this flag.
    #[arg(long = "nodnsseed", default_value = "false")]
    nodnsseed: bool,

    /// Disable the hardcoded fixed-seed bootstrap fallback (Bitcoin Core
    /// `-fixedseeds=0`). Default off, i.e. the fallback is ENABLED (Core
    /// `DEFAULT_FIXEDSEEDS=true`). When set, the node never injects the
    /// mainnet fixed seeds even with an empty address book.
    #[arg(long = "nofixedseeds", default_value = "false")]
    nofixedseeds: bool,

    /// Relay and mine non-standard transactions (Bitcoin Core `-acceptnonstdtxn`).
    /// Rejected on mainnet. Default off, so standardness stays required.
    #[arg(long = "acceptnonstdtxn", default_value = "false")]
    acceptnonstdtxn: bool,

    /// Fees smaller than this (BTC/kvB) are rejected from the mempool
    /// (Bitcoin Core `-minrelaytxfee`). Default is 0.00000100 (100 sat/kvB).
    #[arg(long = "minrelaytxfee")]
    minrelaytxfee: Option<String>,

    /// Fee rate (BTC/kvB) the wallet uses when fee estimation has
    /// insufficient data (Bitcoin Core `-fallbackfee`). 0 disables the
    /// fallback, and then a send with no estimate fails. Default: 0.
    #[arg(long = "fallbackfee")]
    fallbackfee: Option<String>,

    /// Specify your own public address `<ip>[:port]` to advertise to peers
    /// (Bitcoin Core `-externalip`; repeatable and/or comma-separated). A
    /// bare IP uses the P2P listen port. Implies `--discover=false` unless
    /// `--discover` is given explicitly (Core init.cpp:815).
    #[arg(long = "externalip", value_delimiter = ',')]
    externalip: Vec<String>,

    /// Discover own public address from what outbound peers report in their
    /// VERSION (Bitcoin Core `-discover`; default: true unless `--externalip`
    /// is set). `--discover` alone means true.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    discover: Option<bool>,

    /// Enable transaction indexing
    #[arg(long)]
    txindex: bool,

    /// Enable the coin statistics index (`-coinstatsindex`).
    ///
    /// Maintains a per-height running MuHash3072 + UTXO-set counts so that
    /// `gettxoutsetinfo` can answer for a HISTORICAL `hash_or_height`, not
    /// just the tip. Mirrors Bitcoin Core's `-coinstatsindex`
    /// (`src/index/coinstatsindex.cpp`, default off).
    #[arg(long = "coinstatsindex")]
    coinstatsindex: bool,

    /// Enable the transaction-output spender index (`-txospenderindex`).
    ///
    /// Maintains a `spent outpoint -> spending txid` mapping for every
    /// non-coinbase input of every connected block, so the
    /// `gettxspendingprevout` RPC can resolve CONFIRMED spends
    /// (`mempool_only=false`). Reorg-safe: the keys are re-derived from a
    /// disconnected block's own inputs and erased. Mirrors Bitcoin Core's
    /// `-txospenderindex` (`src/index/txospenderindex.cpp`,
    /// `DEFAULT_TXOSPENDERINDEX{false}`, default off). The RPC's mempool form
    /// works regardless of this flag.
    #[arg(long = "txospenderindex")]
    txospenderindex: bool,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    loglevel: String,

    /// Prometheus metrics port (0 to disable)
    #[arg(long, default_value = "9332")]
    metrics_port: u16,

    /// Address the metrics/health listener binds. The endpoint has no
    /// authentication, so it defaults to loopback like `--rpcbind`; pass
    /// `0.0.0.0` (or a LAN address) only behind a firewall.
    #[arg(long = "metricsbind", default_value = "127.0.0.1", value_name = "ADDR")]
    metricsbind: String,

    /// P2P liveness watchdog: restart (exit 1) if no inbound P2P activity for
    /// this many seconds while >=1 peer is connected. 0 disables. Default 900
    /// (15 min): healthy nodes see ping/inv within ~2 min, so 15 min of total
    /// P2P silence is a wedged async runtime. See
    /// receipts/rustoshi-live-p2p-hang-2026-07-24.md.
    #[arg(long = "p2p-watchdog-secs", default_value = "900", value_name = "SECS")]
    p2p_watchdog_secs: u64,

    /// Prune blockchain data to this many MiB
    #[arg(long)]
    prune: Option<u64>,

    /// Total UTXO cache budget in MiB. Mirrors Bitcoin Core's `-dbcache`, but
    /// split blockbrew-style (`split_dbcache`): 80% to the in-memory coins
    /// cache held in front of the on-disk chainstate, 20% to the RocksDB shared
    /// block cache (which, unlike Core's leveldb, serves hot UTXO reads). A
    /// larger budget is the single highest-leverage IBD speedup — coins created
    /// and spent within the cache window never touch disk, old-coin spends hit
    /// RAM, and the bigger block cache cuts SST index/filter/data misses. The
    /// default (2560 MiB) splits to 2048 coins + 512 block, preserving prior
    /// runtime behaviour byte-for-byte; raise it (e.g. `--dbcache=8192`) on a
    /// box with spare RAM. See `bitcoin-core/src/kernel/caches.h`
    /// (`DEFAULT_KERNEL_CACHE`).
    #[arg(long = "dbcache", default_value = "2560", value_name = "MiB")]
    dbcache: usize,

    /// Import blocks from blk*.dat files or stdin (use "-" for stdin).
    /// For blk*.dat: pass the directory containing the files.
    /// For stdin: pipe framed data [4B height LE][4B size LE][block bytes].
    #[arg(long, value_name = "PATH")]
    import_blocks: Option<String>,

    /// Run as a background daemon (Bitcoin Core `-daemon`).
    /// Forks via libc daemon(0,0), detaches stdio, writes a PID file.
    #[arg(long, default_value = "false")]
    daemon: bool,

    /// Path to PID file (default: `<datadir>/rustoshi.pid`).
    /// Always written on launch, removed on graceful shutdown.
    #[arg(long, value_name = "PATH")]
    pidfile: Option<String>,

    /// Bitcoin Core-style debug-category list, comma-separated.
    /// E.g. `--debug=net,mempool,rpc`. `--debug=all` enables every category;
    /// `--debug=0` disables all. Stacks on top of `--loglevel`.
    #[arg(long = "debug", value_name = "CATEGORIES")]
    debug_categories: Option<String>,

    /// Path to a TOML or Bitcoin Core-style key=value config file.
    /// Parsed before CLI defaults so CLI flags always win.
    /// Default search order: explicit `--conf`, then `<datadir>/rustoshi.conf`,
    /// then `~/.rustoshi/rustoshi.conf`.
    #[arg(long = "conf", value_name = "PATH")]
    conf: Option<String>,

    /// If true, write logs to stdout in addition to the debug log file.
    /// Mirrors Bitcoin Core's `-printtoconsole` (default: true).
    /// Use `--no-printtoconsole` to disable stdout logging while keeping the
    /// debug log file.  Implicitly disabled when `--daemon` is set.
    #[arg(
        long = "printtoconsole",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
    )]
    printtoconsole: bool,

    /// Path to the rustoshi debug log file (default: `<datadir>/debug.log`).
    /// SIGHUP reopens this file in place for logrotate compatibility.
    #[arg(long = "debuglogfile", value_name = "PATH")]
    debuglogfile: Option<String>,

    /// File descriptor for sd_notify-style readiness signaling.
    /// When set, rustoshi writes "READY=1\n" to the FD once startup is
    /// complete, allowing process supervisors to detect successful launch.
    #[arg(long = "ready-fd", value_name = "FD")]
    ready_fd: Option<i32>,

    /// Path to a Bitcoin Core-format UTXO snapshot to load on startup.
    /// Mirrors Core's `-loadsnapshot=<path>` (see
    /// `bitcoin-core/src/rpc/blockchain.cpp::loadtxoutset`). The snapshot's
    /// blockhash must be in `chainparams.assumeutxo_data` and its serialized
    /// UTXO hash must match the recorded value, otherwise the load is
    /// rejected and the node continues a normal genesis IBD.
    #[arg(long = "load-snapshot", value_name = "PATH")]
    load_snapshot: Option<String>,

    /// Skip genesis→snapshot-base P2P backfill after `--load-snapshot`.
    ///
    /// rustoshi has one P2P pipeline; background backfill shares it with
    /// forward sync. Campaign slices that only need the snapshot tip can
    /// disable backfill so header-sync and getdata are not starved (observed
    /// 2026-09-19: 66,069 stored-0 iterations, zero block requests). Also
    /// honoured via `HASHHOG_DISABLE_HISTORICAL_BACKFILL=1`. Default off
    /// (backfill remains armed when a snapshot hole exists).
    #[arg(long = "no-historical-backfill", default_value = "false")]
    no_historical_backfill: bool,

    /// Enable the unauthenticated REST HTTP server.
    /// Mirrors Bitcoin Core's `-rest` (default off; see
    /// `bitcoin-core/src/init.cpp DEFAULT_REST_ENABLE = false`). When set,
    /// rustoshi binds an axum server on `--restbind` exposing the same
    /// `/rest/*` URI surface as Core 31.99 (`bitcoin-core/src/rest.cpp`).
    #[arg(long = "rest", default_value = "false")]
    rest: bool,

    /// REST bind address (e.g. `127.0.0.1:8333`). Defaults to the RPC bind
    /// IP with the RPC port + 100 — i.e. mainnet 127.0.0.1:8432, testnet4
    /// 127.0.0.1:48432. Bitcoin Core multiplexes REST on the same port as
    /// JSON-RPC; rustoshi uses a separate port because the underlying RPC
    /// server (`jsonrpsee 0.22`) owns its listener and does not expose a
    /// hookable HTTP router. The REST surface is otherwise byte-compatible
    /// with Core's. Has no effect unless `--rest` is also set.
    #[arg(long = "restbind", value_name = "ADDR")]
    restbind: Option<String>,

    /// Path to an ASMap binary file for AS-based IP bucketing (anti-eclipse).
    /// If not absolute, the path is resolved relative to the datadir.
    /// When loaded, peers are grouped by Autonomous System Number (ASN)
    /// instead of /16 subnet prefix, providing stronger eclipse-attack protection.
    ///
    /// Mirrors Bitcoin Core's `-asmap=<file>` from `src/init.cpp`.
    #[arg(long = "asmap", value_name = "PATH")]
    asmap: Option<String>,

    /// SOCKS5 proxy for clearnet (IPv4/IPv6) outbound connections.
    ///
    /// Mirrors Bitcoin Core's `-proxy=<host:port>`. When set, all clearnet
    /// outbound connections go through this proxy. Also used as the Tor
    /// fallback when `--onion` is unset.
    ///
    /// Example: `--proxy=127.0.0.1:9050`
    #[arg(long = "proxy", value_name = "HOST:PORT")]
    proxy: Option<String>,

    /// Dedicated SOCKS5 proxy for Tor v3 (.onion) outbound connections.
    ///
    /// Mirrors Bitcoin Core's `-onion=<host:port>`. Takes precedence over
    /// `--proxy` for Tor v3 peers learned via ADDRv2.
    ///
    /// Example: `--onion=127.0.0.1:9050`
    #[arg(long = "onion", value_name = "HOST:PORT")]
    onion: Option<String>,

    /// I2P SAM 3.1 bridge address for I2P outbound connections.
    ///
    /// Mirrors Bitcoin Core's `-i2psam=<host:port>`. When set, I2P peers
    /// learned via ADDRv2 become reachable through the SAM bridge.
    ///
    /// Example: `--i2psam=127.0.0.1:7656`
    #[arg(long = "i2psam", value_name = "HOST:PORT")]
    i2psam: Option<String>,

    /// Treat CJDNS addresses (fc00::/8 IPv6) as reachable.
    ///
    /// Mirrors Bitcoin Core's `-cjdnsreachable`. Enable only when the host
    /// has a working CJDNS interface and can route fc00::/8 natively.
    #[arg(long = "cjdnsreachable", default_value = "false")]
    cjdnsreachable: bool,

    /// Override the built-in assumevalid script-verification skip.
    ///
    /// Mirrors Bitcoin Core's `-assumevalid=<hex>`. Pass `0` (or an all-zero
    /// 32-byte hash) to DISABLE the skip entirely so every block below the
    /// built-in assumevalid height is FULLY script-verified — this is what the
    /// mainnet-history replay harness uses (`--assumevalid=0`). Pass a 32-byte
    /// hex block hash to set a custom assumed-valid point.
    ///
    /// Example: `--assumevalid=0`
    #[arg(long = "assumevalid", value_name = "HEX|0")]
    assumevalid: Option<String>,

    /// Number of script-verification threads. Mirrors Bitcoin Core's `-par=<n>`
    /// (`init.cpp:513`, `chainstatemanager_args.cpp:53-60`):
    ///
    /// - `0` (default) = auto (`GetNumCores()` total, then extra workers =
    ///   that minus 1, capped at 15)
    /// - `>0` = that many total verification threads (`1` = serial)
    /// - `<0` = leave that many cores free
    ///
    /// Worker count must not change any accept/reject decision.
    #[arg(
        long = "par",
        value_name = "N",
        default_value_t = 0,
        allow_hyphen_values = true
    )]
    par: i32,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Reindex the blockchain from stored block data
    Reindex,
    /// Wipe and resync the blockchain
    Resync,
    /// SwiftSync batch pass: fully validate a height range against Core undo
    /// data + unspent-hints, no UTXO set (hashhog SwiftSync design, BIP 457).
    SwiftsyncPass(swiftsync::PassArgs),
}

// ============================================================
// DATA DIRECTORY HANDLING
// ============================================================

/// Resolve the data directory path, expanding ~ and appending network subdirectory.
///
/// Mainnet data is stored directly in the data directory, while other networks
/// use subdirectories (following Bitcoin Core's convention).
/// Expand `~` in a datadir string and return the base path (no network
/// subdirectory).  The cookie file is written here so that all
/// implementations share the same `<datadir>/.cookie` convention.
/// Core `ParseMoney` for a BTC/kvB `-minrelaytxfee` value: at most 8 decimal
/// places, no floats. 0.00001005 BTC/kvB is 1005 sat/kvB.
fn parse_btc_kvb_to_sats(amount: &str) -> anyhow::Result<u64> {
    let amount = amount.trim();
    if amount.is_empty() || amount.starts_with('-') || amount.starts_with('+') {
        anyhow::bail!("minrelaytxfee amount out of range");
    }
    let (whole, frac) = match amount.split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (amount, ""),
    };
    if frac.len() > 8
        || whole.chars().any(|c| !c.is_ascii_digit())
        || frac.chars().any(|c| !c.is_ascii_digit())
    {
        anyhow::bail!("minrelaytxfee amount out of range");
    }
    let whole_sats: u64 = if whole.is_empty() {
        0
    } else {
        whole
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("minrelaytxfee amount out of range"))?
    };
    let mut frac_digits = frac.to_string();
    while frac_digits.len() < 8 {
        frac_digits.push('0');
    }
    let frac_sats: u64 = if frac_digits.is_empty() {
        0
    } else {
        frac_digits
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("minrelaytxfee amount out of range"))?
    };
    whole_sats
        .checked_mul(100_000_000)
        .and_then(|whole| whole.checked_add(frac_sats))
        .ok_or_else(|| anyhow::anyhow!("minrelaytxfee amount out of range"))
}

/// Core wallet.cpp `-fallbackfee`: ParseMoney in BTC/kvB, refuse to start on
/// a bad amount, warn above HIGH_TX_FEE_PER_KB (0.01 BTC/kvB). Unset is
/// Core's DEFAULT_FALLBACK_FEE, 0, which disables the fallback.
fn fallback_fee_sat_kvb(amount: Option<&str>) -> anyhow::Result<u64> {
    let Some(amount) = amount else {
        return Ok(0);
    };
    let sat_kvb = parse_btc_kvb_to_sats(amount)
        .map_err(|_| anyhow::anyhow!("Invalid amount for -fallbackfee=<amount>: '{amount}'"))?;
    if sat_kvb > 1_000_000 {
        tracing::warn!(
            "-fallbackfee is set very high! This is the transaction fee you may pay when fee estimates are not available."
        );
    }
    Ok(sat_kvb)
}

fn resolve_base_datadir(datadir: &str) -> PathBuf {
    let expanded = if datadir.starts_with('~') {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        datadir.replacen('~', &home, 1)
    } else {
        datadir.to_string()
    };
    PathBuf::from(expanded)
}

/// Median of a (partial) median-time-past timestamp window.
///
/// Mirrors Bitcoin Core `CBlockIndex::GetMedianTimePast` (chain.h):
/// Core fills a fixed-size buffer by walking `pprev` for up to
/// `nMedianTimeSpan` (11) steps, **stopping early when `pindex` is null**,
/// then returns the middle element of the *populated* range. Near genesis
/// that range is shorter than 11 — Core does not special-case it, it just
/// medians whatever it has. This helper does the same: it takes the
/// timestamps already gathered (in any order) and returns the median, or
/// `None` for an empty slice.
fn median_time_past(timestamps: &mut [u32]) -> Option<u32> {
    if timestamps.is_empty() {
        return None;
    }
    timestamps.sort_unstable();
    Some(timestamps[timestamps.len() / 2])
}

/// Compute the median-time-past (MTP) of the block at `tip_hash` by walking
/// up to 11 ancestors via the block store.
///
/// Returns the median of **whatever ancestor timestamps are reachable** —
/// the full 11-block window when available, a shorter window when the walk
/// runs off the front of the chain (genesis-adjacent) or hits a header
/// that isn't stored. This matches Core's `GetMedianTimePast`, which
/// likewise medians a partial window rather than refusing to produce a
/// value.
///
/// Returns `None` only when **zero** ancestor headers are reachable, e.g.
/// when `tip_hash` is the base block of a freshly-loaded assumeUTXO
/// snapshot whose own header was never downloaded. Callers that connect
/// blocks past a snapshot base must use [`mtp_for_connect`] instead, which
/// falls back to the trusted `AssumeutxoData::base_mtp` chainparams
/// constant in that case.
///
/// Gate 6 (audit F5): a header READ ERROR is `Err`, never a shorter window.
/// It used to `break` on any `Err` exactly as on a missing header, so a
/// failing disk produced a partial-window median or `None` -> MTP 0, which
/// waived time-too-old and turned every time-locked transaction into a
/// `bad-txns-nonfinal` VERDICT. The error carries
/// [`rustoshi_consensus::fatal::SYSTEM_FAULT_TAG`].
fn compute_mtp_via_store(
    block_store: &BlockStore,
    tip_hash: &rustoshi_primitives::Hash256,
) -> Result<Option<u32>, String> {
    use rustoshi_consensus::params::MEDIAN_TIME_PAST_WINDOW;
    let mut timestamps: Vec<u32> = Vec::with_capacity(MEDIAN_TIME_PAST_WINDOW);
    let mut current = *tip_hash;
    for _ in 0..MEDIAN_TIME_PAST_WINDOW {
        match block_store.get_header(&current) {
            Ok(Some(header)) => {
                timestamps.push(header.timestamp);
                if header.prev_block_hash == rustoshi_primitives::Hash256::ZERO {
                    // Walked off the front of the chain.
                    break;
                }
                current = header.prev_block_hash;
            }
            // Header not stored (e.g. the parent is below an assumeUTXO
            // snapshot base): stop the walk here and median what we have,
            // exactly as Core stops at a null `pprev`.
            Ok(None) => break,
            Err(e) => {
                return Err(format!(
                    "{}: MTP header read {} failed: {}",
                    rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
                    current,
                    e
                ))
            }
        }
    }
    Ok(median_time_past(&mut timestamps))
}

/// Timestamp of `parent_hash` for the BIP-94 timewarp gate. `Ok(0)` when the
/// header is not stored (unchanged behaviour); `Err` (tagged system fault) on
/// a read error, which used to collapse to 0 as well (gate 6).
fn parent_timestamp_for_connect(
    block_store: &BlockStore,
    parent_hash: &rustoshi_primitives::Hash256,
) -> Result<u32, String> {
    match block_store.get_header(parent_hash) {
        Ok(h) => Ok(h.map(|h| h.timestamp).unwrap_or(0)),
        Err(e) => Err(format!(
            "{}: parent header read {} failed: {}",
            rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
            parent_hash,
            e
        )),
    }
}

/// Serve `peer`'s queued getdata items, at most as many as its outbound queue
/// has free slots for (Core `ProcessGetData` stops at `fPauseSend`). Whatever
/// is left waits for the next getdata or validation tick. Each item sends at
/// most one message, so a peer that is not reading costs at most one queue's
/// worth of block reads, not one per item it asked for (audit H4: 50,000
/// items naming one block were 50,000 disk reads in a single pass).
async fn serve_queued_getdata(
    queue: &mut rustoshi_network::GetDataQueue,
    peer_id: rustoshi_network::PeerId,
    block_store: &BlockStore<'_>,
    rpc_state: &RwLock<RpcState>,
    peer_state: &RwLock<PeerState>,
) {
    let capacity = {
        let ps = peer_state.read().await;
        match ps.peer_manager {
            Some(ref pm) => pm.send_capacity(peer_id),
            None => 0,
        }
    };
    for item in queue.take_batch(peer_id, capacity) {
        let item = &item;
        match item.inv_type {
            // MSG_CMPCT_BLOCK: a Core peer that chose us as a
            // BIP-152 high-bandwidth peer fetches an announced
            // tip this way. A fully validated block within
            // MAX_CMPCTBLOCK_DEPTH of a fresh tip is answered with
            // a cmpctblock, anything else with the full block
            // (ProcessGetBlockData, IsMsgCmpctBlk arm).
            InvType::MsgBlock | InvType::MsgWitnessBlock | InvType::MsgCmpctBlock => {
                // Connected blocks write their body to blk*.dat before advancing
                // or announcing the tip, matching Bitcoin Core's SaveBlockToDisk
                // ordering, so `block_store.get_block` resolves immediately.
                let found = block_store.get_block(&item.hash).ok().flatten();
                match found {
                    Some(block) => {
                        tracing::debug!(
                            "Serving block {} to peer {}",
                            item.hash, peer_id.0
                        );
                        let reply = if item.inv_type == InvType::MsgCmpctBlock {
                            let (tip_height, tip_hash) = {
                                let rpc = rpc_state.read().await;
                                (rpc.best_height, rpc.best_hash)
                            };
                            let block_index = block_store
                                .get_block_index(&item.hash)
                                .ok()
                                .flatten();
                            let tip_time = block_store
                                .get_block_index(&tip_hash)
                                .ok()
                                .flatten()
                                .map(|e| e.timestamp);
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            block_getdata_reply(
                                item.inv_type,
                                block,
                                block_index.as_ref(),
                                tip_height,
                                tip_time,
                                now,
                                rand::random::<u64>(),
                            )
                        } else {
                            NetworkMessage::Block(block)
                        };
                        let ps = peer_state.read().await;
                        if let Some(ref pm) = ps.peer_manager {
                            pm.try_send_to_peer(peer_id, reply);
                        }
                    }
                    _ => {
                        tracing::debug!(
                            "Block {} not found for peer {}",
                            item.hash, peer_id.0
                        );
                    }
                }
            }
            InvType::MsgTx | InvType::MsgWitnessTx => {
                // Serve transaction from mempool (by txid)
                let rpc = rpc_state.read().await;
                if let Some(entry) = rpc.mempool.get(&item.hash) {
                    let tx = entry.tx.clone();
                    let txid = entry.txid;
                    drop(rpc);
                    let sent = {
                        let ps = peer_state.read().await;
                        if let Some(ref pm) = ps.peer_manager {
                            pm.try_send_to_peer(
                                peer_id,
                                NetworkMessage::Tx(tx),
                            )
                        } else {
                            false
                        }
                    };
                    // Core ProcessGetData drops the tx from the
                    // unbroadcast set once the reply is queued.
                    if sent {
                        rpc_state
                            .write()
                            .await
                            .mempool
                            .remove_unbroadcast(&txid);
                    }
                }
            }
            InvType::MsgWtx => {
                // BIP 339: a wtxidrelay peer requests a tx by
                // its wtxid. Resolve the wtxid → entry via the
                // mempool's wtxid index and serve the full tx.
                // On miss, reply with notfound (Core sends a
                // notfound so the peer can retry elsewhere).
                let rpc = rpc_state.read().await;
                let served = rpc
                    .mempool
                    .get_by_wtxid(&item.hash)
                    .map(|entry| (entry.txid, entry.tx.clone()));
                drop(rpc);
                let sent_txid = {
                    let ps = peer_state.read().await;
                    if let Some(ref pm) = ps.peer_manager {
                        match served {
                            Some((txid, tx)) => {
                                let sent = pm.try_send_to_peer(
                                    peer_id,
                                    NetworkMessage::Tx(tx),
                                );
                                if sent { Some(txid) } else { None }
                            }
                            None => {
                                pm.try_send_to_peer(
                                    peer_id,
                                    NetworkMessage::NotFound(vec![
                                        item.clone(),
                                    ]),
                                );
                                None
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some(txid) = sent_txid {
                    rpc_state
                        .write()
                        .await
                        .mempool
                        .remove_unbroadcast(&txid);
                }
            }
            _ => {}
        }
    }
}

/// How far below the header tip `header_chain_height_of` scans the height
/// index for a stored header that has no block-index entry (headers written
/// before `store_validated_header` began inserting one). One full headers
/// batch, far deeper than any reorg we follow.
const HEADER_CHAIN_FALLBACK_SCAN: u32 = rustoshi_network::MAX_HEADERS_PER_REQUEST as u32;

/// Height of `hash` on our header chain (the height index) at or below
/// `max_height`, or None. Core resolves a headers message's parent with an
/// O(1) `LookupBlockIndex`; this used to walk the height index from the
/// header tip down to genesis on every attacker-supplied `prev`, ~1M reads
/// per message on mainnet (audit H3). Now: the block index names the height,
/// one height-index read confirms it is on our header chain. A header we
/// store but never block-indexed gets a scan bounded to the top
/// `HEADER_CHAIN_FALLBACK_SCAN` heights; an unknown hash costs two reads.
fn header_chain_height_of(
    block_store: &BlockStore,
    hash: &Hash256,
    max_height: u32,
) -> Option<u32> {
    let on_chain_at = |h: u32| {
        h <= max_height && block_store.get_hash_by_height(h).ok().flatten() == Some(*hash)
    };
    if let Some(entry) = block_store.get_block_index(hash).ok().flatten() {
        // The entry's height is authoritative: a side-branch header is
        // simply not on our header chain, no scan needed.
        return on_chain_at(entry.height).then_some(entry.height);
    }
    if !matches!(block_store.get_header(hash), Ok(Some(_))) {
        return None;
    }
    let floor = max_height.saturating_sub(HEADER_CHAIN_FALLBACK_SCAN);
    (floor..=max_height).rev().find(|&h| on_chain_at(h))
}

/// How recent our best header must be for every new peer to get an initial
/// getheaders, not only the one sync peer (Core net_processing.cpp
/// SendMessages: `m_best_header->Time() > NodeClock::now() - 24h`).
const INITIAL_GETHEADERS_EVERY_PEER_WINDOW_SECS: u64 = 24 * 60 * 60;

/// Whether a newly connected peer gets its own initial getheaders.
///
/// Core starts header sync with a single peer only while it is far behind;
/// once its best header is within 24h of now it sends the initial getheaders
/// to every peer that can serve blocks (`CanServeBlocks`: NODE_NETWORK or
/// NODE_NETWORK_LIMITED). rustoshi only ever asked the one `start_sync` peer,
/// so a block found while it was down reached it only from that peer. On
/// mainnet 2026-10-30 that peer answered every locator with a stale batch
/// forking at 957448; 973840 had been mined during the restart, so no peer
/// announced it, and rustoshi sat at blocks = headers = 973839 with 18 peers
/// until the next block was announced.
fn initial_getheaders_to_peer(best_header_time: Option<u32>, now: u64, services: u64) -> bool {
    let serves_blocks =
        services & (rustoshi_network::NODE_NETWORK | rustoshi_network::NODE_NETWORK_LIMITED) != 0;
    serves_blocks
        && best_header_time
            .is_some_and(|t| u64::from(t) + INITIAL_GETHEADERS_EVERY_PEER_WINDOW_SECS > now)
}

/// Store a header that passed the header-validation gates (the last step of
/// the `process_headers` closure).
///
/// Gate 6 (audit F12): a failed WRITE (disk full) is our fault, not the
/// peer's. It used to come back as a bare `e.to_string()` and land in the
/// "genuinely invalid content" branch, banning EVERY peer that sent headers
/// while the disk was full. The error is tagged as a system fault (and
/// `ChainDb` has latched AbortNode).
fn store_validated_header(
    block_store: &BlockStore,
    header: &rustoshi_primitives::BlockHeader,
    height: u32,
) -> Result<(), String> {
    block_store
        .put_header(&header.block_hash(), header)
        .map_err(|e| {
            format!(
                "{}: put_header failed: {}",
                rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
                e
            )
        })?;
    block_store
        .put_height_index(height, &header.block_hash())
        .map_err(|e| {
            format!(
                "{}: put_height_index failed: {}",
                rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
                e
            )
        })?;
    // Core AcceptBlockHeader inserts a CBlockIndex even when the body has
    // not arrived: nTx 0, nChainWork = parent + GetBlockProof, VALID_TREE,
    // no HAVE_DATA. getblockheader and getchaintips read that entry. A
    // header that already has one (submitheader, or a connected block
    // re-announced) keeps it — overwriting would zero nTx on a block that
    // already has data.
    let hash = header.block_hash();
    let existing = block_store.get_block_index(&hash).map_err(|e| {
        format!(
            "{}: get_block_index failed: {}",
            rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
            e
        )
    })?;
    if existing.is_none() {
        let parent_work = block_store
            .get_block_index(&header.prev_block_hash)
            .ok()
            .flatten()
            .map(|e| ChainWork::from_be_bytes(e.chain_work))
            .unwrap_or(ChainWork::ZERO);
        let mut status = BlockStatus::new();
        status.set(BlockStatus::VALID_TREE);
        let entry = BlockIndexEntry {
            height,
            status,
            n_tx: 0,
            timestamp: header.timestamp,
            bits: header.bits,
            nonce: header.nonce,
            version: header.version,
            prev_hash: header.prev_block_hash,
            chain_work: parent_work
                .saturating_add(&get_block_proof(header.bits))
                .0,
        };
        block_store.put_block_index(&hash, &entry).map_err(|e| {
            format!(
                "{}: put_block_index failed: {}",
                rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
                e
            )
        })?;
    }
    Ok(())
}

/// What the headers handler does with a `process_headers` error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderErrorAction {
    /// Local disk / DB failure (or AbortNode latched): never punish.
    SystemFault,
    /// Headers that do not connect: Core's tolerated-unconnecting path.
    Unconnecting,
    /// Invalid header content: punish (`bad-header`).
    Invalid,
}

/// Classify a header-sync error (gate 6: system faults first, so a tagged
/// I/O error can never be read as invalid content).
fn header_error_action(e: &str) -> HeaderErrorAction {
    if rustoshi_consensus::fatal::is_system_fault_str(e) || rustoshi_consensus::fatal::is_aborted() {
        HeaderErrorAction::SystemFault
    } else if e.contains("not connected") || e.contains("not in our chain") {
        HeaderErrorAction::Unconnecting
    } else {
        HeaderErrorAction::Invalid
    }
}

/// Gate 6 "retry once, then halt": remembers the last block whose connect hit
/// a system fault. A second fault on the same block latches AbortNode.
#[derive(Default)]
struct SystemFaultRetry {
    last: Option<rustoshi_primitives::Hash256>,
}

impl SystemFaultRetry {
    /// True if this is the first system fault for `hash` (retry allowed);
    /// false if it already faulted once (halt).
    fn note(&mut self, hash: rustoshi_primitives::Hash256) -> bool {
        if self.last == Some(hash) {
            false
        } else {
            self.last = Some(hash);
            true
        }
    }
}

/// A forward block whose connect needs a header this node does not have yet.
///
/// Since gate 6 a block whose consensus rules need a pre-snapshot header —
/// in practice the BIP68 time lock of an input whose coin's block is below
/// the snapshot's header band (Core `CalculateSequenceLocks`:
/// `GetAncestor(max(nCoinHeight - 1, 0))->GetMedianTimePast()`) — fails
/// closed with `MissingAncestorHeader(h)`: no verdict. Core never meets this
/// (assumeUTXO activation requires the full header chain). Here the header
/// arrives only through the historical backfill.
///
/// Two things wedged a snapshot-started node at that block (R4 slices on
/// rung 940000: block 940004 needs header 935419, the ladder entry carries
/// 2,027 headers; every arm stuck at 940003):
///
/// * the block was DROPPED (handed out by `next_block_to_validate`, never
///   requeued, the downloader's validated-tip counter left one ahead), so
///   every later buffered block failed `PrevBlockNotFound` and was dropped
///   too;
/// * the backfill yields to the forward download
///   ([`historical_backfill_may_drive`]), which was now waiting on it.
///
/// Now the block is parked: put back at the front of the validation queue
/// (body kept), connects pause until the header window at `h` is present,
/// and while parked the backfill may fetch HEADERS (never bodies) even
/// though the forward download is busy.
#[derive(Default)]
struct AncestorHeaderWait {
    parked: Option<(rustoshi_primitives::Hash256, u32)>,
}

impl AncestorHeaderWait {
    /// Park `block` until the header at `need` (and its MTP window) is
    /// stored. Returns true the first time this block/height is parked (log
    /// once, not every tick).
    fn park(&mut self, block: rustoshi_primitives::Hash256, need: u32) -> bool {
        let first = self.parked != Some((block, need));
        self.parked = Some((block, need));
        first
    }

    /// The missing header height a parked block waits on.
    fn waiting_on(&self) -> Option<u32> {
        self.parked.map(|(_, h)| h)
    }

    /// True when forward connects may run: nothing parked, or the missing
    /// header window has arrived (then the wait is cleared). Fails closed: a
    /// read error keeps the block parked (the retry would only re-park it).
    fn ready(&mut self, store: &BlockStore<'_>) -> bool {
        use rustoshi_consensus::SequenceLockContext;
        let Some((block, need)) = self.parked else {
            return true;
        };
        if rustoshi_storage::StoreSeqLockCtx::new(store)
            .try_get_mtp_at_height(need)
            .is_ok()
        {
            tracing::info!(
                "ancestor header {} is now stored; retrying parked block {}",
                need, block
            );
            self.parked = None;
            true
        } else {
            false
        }
    }
}

/// Park a forward block on a missing ancestor header and say so once.
fn park_on_missing_ancestor(
    wait: &mut AncestorHeaderWait,
    backfill_armed: bool,
    block: rustoshi_primitives::Hash256,
    height: u32,
    need: u32,
) {
    if !wait.park(block, need) {
        return;
    }
    if backfill_armed {
        tracing::warn!(
            "block {} at height {} parked: its consensus checks need ancestor header {} \
             (below the assumeUTXO header band; no verdict). The historical backfill is \
             fetching headers ahead of the forward download; the block is retried as soon \
             as that header window is stored",
            block, height, need
        );
    } else {
        tracing::error!(
            "block {} at height {} parked: its consensus checks need ancestor header {} \
             and this node has no historical backfill running (--no-historical-backfill / \
             HASHHOG_DISABLE_HISTORICAL_BACKFILL, or not armed yet) — the tip cannot \
             advance past it until the full header chain is present",
            block, height, need
        );
    }
}

/// Outcome of a pre-connect gate that can fail for two very different
/// reasons (gate 6).
#[derive(Debug)]
enum ConnectGateError {
    /// The block's own content is invalid: a verdict.
    Invalid(String),
    /// A local read failed: NOT a verdict; no mark, no ban.
    System(String),
}

/// Connect-time backstop for Core's FIRST contextual header gate,
/// `bad-diffbits` (bitcoin-core/src/validation.cpp:4088:
/// `if (block.nBits != GetNextWorkRequired(pindexPrev, &block, params))`).
///
/// The header-acceptance path already runs this gate (see the
/// `process_headers` closure below). This runs it a SECOND time, immediately
/// before the block is connected, for two reasons:
///
/// * `ChainState::process_block` calls `contextual_check_block_header` with
///   `expected_bits = None` — it holds no header chain and cannot recompute
///   `GetNextWorkRequired` itself — so without this the nBits-equals-required
///   comparison happens nowhere on the connect path.
/// * It is independent of the header path, so anything admitted through the
///   narrow assumeUTXO snapshot-base carve-out is still caught before it can
///   mutate the UTXO set.
///
/// The parent height is read from `CF_BLOCK_INDEX` (authoritative — the parent
/// of a block we are about to connect is by definition already connected, or is
/// the assumeUTXO base), never from the height→hash index: that index is
/// attacker-poisonable and resolving retarget ancestors through it inverts the
/// check. See `rustoshi_storage::header_context` for the full argument.
fn check_connect_diffbits(
    block_store: &BlockStore,
    header: &rustoshi_primitives::BlockHeader,
    params: &rustoshi_consensus::ChainParams,
) -> Result<(), ConnectGateError> {
    let parent_height = match block_store.get_block_index(&header.prev_block_hash) {
        Ok(Some(entry)) => entry.height,
        // The parent is not in the block index, so this block does not extend
        // anything we have connected. `process_block` rejects it with
        // `PrevBlockNotFound` (and the reorg path re-validates it against its
        // real parent); there is no height to gate against here.
        Ok(None) => return Ok(()),
        // Gate 6 (audit B2): a block-index READ error is ours, not the
        // block's. It used to become `BadDifficulty` -> persisted
        // FAILED_VALIDITY + a 100-point ban.
        Err(e) => {
            return Err(ConnectGateError::System(format!(
                "{}: block index read failed: {}",
                rustoshi_consensus::fatal::SYSTEM_FAULT_TAG,
                e
            )))
        }
    };
    let mut cache = rustoshi_storage::HeaderCache::new(256);
    let gate = rustoshi_storage::diffbits_gate_for_header(
        block_store,
        &mut cache,
        &header.prev_block_hash,
        header.bits,
        header.timestamp,
        parent_height.saturating_add(1),
        None,
        params,
    )
    .map_err(|reason| {
        if rustoshi_consensus::fatal::is_system_fault_str(&reason) {
            ConnectGateError::System(reason)
        } else {
            ConnectGateError::Invalid(reason)
        }
    })?;
    match gate {
        rustoshi_storage::DiffBitsGate::Required(expected) => {
            if header.bits != expected {
                Err(ConnectGateError::Invalid(format!(
                    "bad-diffbits: nBits {:#010x} != required {:#010x} (parent {} at height {})",
                    header.bits, expected, header.prev_block_hash, parent_height
                )))
            } else {
                Ok(())
            }
        }
        // Already downgraded to Core's PermittedDifficultyTransition and logged
        // at WARN inside the gate.
        rustoshi_storage::DiffBitsGate::DegradedSnapshotBase => Ok(()),
    }
}

/// MTP to use as the `IsFinalTx` / `ContextualCheckBlock` `nLockTimeCutoff`
/// when connecting the block whose parent is `parent_hash`.
///
/// This is [`compute_mtp_via_store`] plus the assumeUTXO boundary case.
/// On a freshly-loaded snapshot node, header sync starts *at* the snapshot
/// base, so neither the base block nor its 10 ancestors have stored
/// headers. The first post-snapshot block (e.g. mainnet 944,184) is then
/// connected with its parent being that header-less base, and
/// `compute_mtp_via_store` returns `None`.
///
/// Before this path existed, the connect loop did `.unwrap_or(0)`, so the
/// `nLockTimeCutoff` collapsed to `0` and every transaction with a
/// time-based `nLockTime` in the first post-snapshot block was rejected as
/// `bad-txns-nonfinal` — wedging the chain at the snapshot base (mainnet
/// 2026-05-20). Bitcoin Core never hits this because it validates the
/// whole header chain before activating a snapshot, so the base block's
/// `CBlockIndex` always has a real `GetMedianTimePast()`.
///
/// When the store yields no MTP and `parent_hash` is a configured
/// assumeUTXO snapshot base, we fall back to the trusted
/// `AssumeutxoData::base_mtp` chainparams constant (the median of the 11
/// block timestamps ending at the snapshot base height). Once a few
/// post-snapshot headers are stored, `compute_mtp_via_store`'s partial
/// window takes over and converges to the exact 11-block MTP.
fn mtp_for_connect(
    block_store: &BlockStore,
    parent_hash: &rustoshi_primitives::Hash256,
    params: &rustoshi_consensus::ChainParams,
) -> Result<Option<u32>, String> {
    if let Some(mtp) = compute_mtp_via_store(block_store, parent_hash)? {
        return Ok(Some(mtp));
    }
    // No ancestor headers reachable. If the parent is a trusted assumeUTXO
    // snapshot base, use its pinned MTP so the first post-snapshot block
    // validates `IsFinalTx` correctly.
    Ok(params
        .assumeutxo_for_blockhash(parent_hash)
        .and_then(|d| d.base_mtp))
}

/// The two inputs `process_block` needs from the parent's header chain, read
/// fallibly (gate 6). `Err` is a `ValidationError::SystemFault`: the caller
/// must not connect, mark or punish.
fn connect_time_inputs(
    block_store: &BlockStore,
    tip_hash: &rustoshi_primitives::Hash256,
    parent_hash: &rustoshi_primitives::Hash256,
    params: &rustoshi_consensus::ChainParams,
) -> Result<(u32, u32), ValidationError> {
    let mtp = mtp_for_connect(block_store, tip_hash, params)
        .map_err(ValidationError::SystemFault)?
        .unwrap_or(0);
    let prev_timestamp =
        parent_timestamp_for_connect(block_store, parent_hash).map_err(ValidationError::SystemFault)?;
    Ok((mtp, prev_timestamp))
}

/// Run the connect-path bad-diffbits backstop and then `process_block`,
/// mapping a gate system fault to `ValidationError::SystemFault` (no verdict)
/// and a gate content failure to `BadDifficulty` (verdict).
fn diffbits_gate_to_validation(
    gate: Result<(), ConnectGateError>,
    block_hash: &rustoshi_primitives::Hash256,
    height: u32,
) -> Result<(), ValidationError> {
    match gate {
        Ok(()) => Ok(()),
        Err(ConnectGateError::Invalid(reason)) => {
            tracing::error!(
                "connect-path bad-diffbits backstop rejected block {} at height {}: {}",
                block_hash, height, reason
            );
            Err(ValidationError::BadDifficulty)
        }
        Err(ConnectGateError::System(reason)) => {
            tracing::error!(
                "connect-path bad-diffbits backstop could not run for block {} at height {}: {} \
                 (system fault, NOT a verdict)",
                block_hash, height, reason
            );
            Err(ValidationError::SystemFault(reason))
        }
    }
}

/// Gate 6: whether a connect failure may be acted on as a verdict (persisted
/// FAILED_VALIDITY mark) at all. False for a system fault, and false for
/// ANY error once AbortNode has latched: state read after a failed write or
/// read is not trusted, and Core records nothing after AbortNode.
fn connect_error_is_verdict(e: &ValidationError) -> bool {
    !rustoshi_consensus::fatal::is_aborted() && e.is_invalid_block_verdict()
}

/// Apply a `--assumevalid=<hex|0>` CLI override onto the chain params.
///
/// Mirrors Bitcoin Core's `-assumevalid`. `0` (or an all-zero 32-byte hash)
/// clears BOTH `assumed_valid_block` and `assumed_valid_height`, so the faithful
/// 5-condition gate (`should_skip_scripts`) short-circuits to `false` for every
/// block — the whole chain is fully script-verified. This is the knob the
/// mainnet-history replay harness drives.
///
/// A non-zero 32-byte hex value sets a custom assumed-valid block hash. The
/// height-indexed gate additionally requires a PAIRED height that cannot be
/// resolved at config time (Core derives it dynamically via `GetAncestor`), so
/// the height is cleared to `None`; this keeps the skip disabled (fail-safe,
/// full verification) rather than pairing the custom hash with the built-in
/// 938343 height — which would be the nimrod-class hash/height mismatch bug.
fn apply_assumevalid_override(params: &mut ChainParams, value: &str) -> anyhow::Result<()> {
    let trimmed = value.trim();
    let stripped = trimmed.strip_prefix("0x").unwrap_or(trimmed);

    // `0` or an all-zero 256-bit hash => DISABLE the assumevalid skip entirely.
    let is_zero =
        stripped == "0" || (stripped.len() == 64 && stripped.bytes().all(|b| b == b'0'));
    if is_zero {
        params.assumed_valid_block = None;
        params.assumed_valid_height = None;
        // NO logging here, on purpose. `apply_assumevalid_override` is called
        // from `async_main` BEFORE `tracing_subscriber::...init()` (see the
        // "LOGGING SETUP" block below), so a `tracing::` event emitted at this
        // point has no global subscriber installed and is silently DROPPED --
        // it reaches neither stdout nor debug.log. That is exactly why the
        // 2026-09-05 boundary-campaign run recorded `ack=n/a` for rustoshi
        // despite a real `--assumevalid=0` launch: the flag WAS honoured, the
        // banner just never made it to a sink. The operator-visible banner now
        // lives after logging init and is read off the EFFECTIVE `params`, so
        // it cannot assert something the skip gate does not actually do.
        return Ok(());
    }

    let hash = Hash256::from_hex(stripped).map_err(|_| {
        anyhow::anyhow!(
            "invalid --assumevalid value {:?}: expected a 32-byte hex block hash or 0",
            value
        )
    })?;
    params.assumed_valid_block = Some(hash);
    params.assumed_valid_height = None;
    // `eprintln!`, not `tracing::warn!`, for the same pre-subscriber reason as
    // the zero branch above: this runs before logging init, so a tracing event
    // here would be dropped and the operator would never see the warning. The
    // file already uses bare `eprintln!` for pre-init diagnostics (see the
    // `-debug: unknown category` path in `async_main`).
    eprintln!(
        "rustoshi: custom --assumevalid hash set but no paired height is known; \
         assumevalid skip stays DISABLED (fail-safe full verification)"
    );
    Ok(())
}

/// Compute the faithful 5-condition assumevalid skip-scripts decision for a block
/// about to be connected.
///
/// Mirrors Bitcoin Core `validation.cpp:2346-2382`. The caller provides the
/// best-header hash so this helper can look up that header's chain_work and bits
/// from block_store (condition 4 + condition 5). The block's own chain_work is
/// computed locally as `prev_chain_work + get_block_proof(bits)` because
/// `put_block_index` for THIS block happens AFTER `process_block` returns.
///
/// # Safety
/// - Returning `true` skips script validation. Callers MUST pass the real
///   `best_header_hash` from `header_sync.best_header_hash()` — never a zero
///   sentinel — so conditions 2–5 are faithfully evaluated.
/// - For paths without a live header sync (import from blk files), pass
///   `skip_scripts: false` directly rather than calling this function.
fn compute_skip_scripts(
    block_hash: &Hash256,
    block_height: u32,
    block_bits: u32,
    prev_block_hash: &Hash256,
    best_header_hash: Hash256,
    block_store: &BlockStore,
    params: &ChainParams,
) -> bool {
    // Condition 1 early-exit: only compute if assumevalid is configured.
    if params.assumed_valid_block.is_none() || params.assumed_valid_height.is_none() {
        return false;
    }

    // Compute this block's chain work = prev_work + get_block_proof(bits).
    let prev_chain_work = block_store
        .get_block_index(prev_block_hash)
        .ok()
        .flatten()
        .map(|e| e.chain_work)
        .unwrap_or([0u8; 32]);
    let block_chain_work = ChainWork::from_be_bytes(prev_chain_work)
        .saturating_add(&get_block_proof(block_bits))
        .0;

    // Get the best-header's chain_work and bits for conditions 4 and 5.
    let (best_header_chain_work, best_header_bits) = block_store
        .get_block_index(&best_header_hash)
        .ok()
        .flatten()
        .map(|e| (e.chain_work, e.bits))
        .unwrap_or(([0u8; 32], 0));

    should_skip_scripts(
        block_hash,
        block_height,
        &block_chain_work,
        &best_header_chain_work,
        best_header_bits,
        &|h| block_store.get_hash_by_height(h).ok().flatten(),
        params,
    )
}

/// Pattern C0 (txindex-on-connect): persist a `txid -> block_hash` mapping
/// for every transaction in `block`. Called from every block-connect path
/// (stdin import, framed import, IBD validation interval, IBD per-block
/// validation) so that `getrawtransaction` can resolve a tx via the
/// txindex without an explicit blockhash. Errors are logged but do not
/// abort the connect — failing to write the txindex is a soft failure
/// (the block has been validated, the UTXO is correct; the worst case is
/// that `getrawtransaction(txid)` returns "not found" until the txindex
/// is rebuilt).
///
/// Mirrors `bitcoin-core/src/index/txindex.cpp::CustomAppend` (fired from
/// `BaseIndex::BlockConnected`).
///
/// See CORE-PARITY-AUDIT/_txindex-revert-on-reorg-fleet-result-2026-05-05.md
/// for the cross-impl finding that motivated this wiring.
/// Convert a consensus-layer `UndoData` (produced by `process_block`) into
/// the storage-layer `UndoData` so it can be persisted via the block store.
///
/// Mirrors `validation_undo_to_storage` in `crates/rpc/src/server.rs` (the
/// submitblock/reorg path), which is crate-private there. Unit B: the linear
/// P2P/IBD connect path persists undo for the reorg-retention window so a
/// reorg arriving over P2P can disconnect these blocks.
fn connect_undo_to_storage(
    undo: &rustoshi_consensus::validation::UndoData,
) -> rustoshi_storage::block_store::UndoData {
    rustoshi_storage::block_store::UndoData {
        spent_coins: undo
            .spent_coins
            .iter()
            .map(|c| rustoshi_storage::block_store::CoinEntry {
                height: c.height,
                is_coinbase: c.is_coinbase,
                value: c.value,
                script_pubkey: c.script_pubkey.clone(),
            })
            .collect(),
    }
}

/// Reorg-retention window (Unit B): how many blocks of body + undo, below
/// the tip, the linear connect path keeps on disk so a P2P-delivered reorg
/// can disconnect them. Core's `MIN_BLOCKS_TO_KEEP` (288) — a comfortable
/// superset of rustoshi's `MAX_REORG_DEPTH` (288). Bodies/undo strictly
/// below `tip - REORG_RETENTION_BLOCKS` are dropped by the retention pruner.
const REORG_RETENTION_BLOCKS: u32 = 288;

/// BIP-152 / DoS parity: maximum depth below the active tip for which we will
/// serve a *targeted* `blocktxn` (a small, cheap-to-request response that
/// nonetheless forces a full-block disk read on our side) in reply to a
/// `getblocktxn`. Blocks deeper than this are served as a FULL block instead,
/// so an attacker cannot cheaply force repeated deep disk reads for a tiny
/// response — they must receive over the network everything we read from disk.
/// Mirrors Bitcoin Core's `MAX_BLOCKTXN_DEPTH` (net_processing.cpp:140) and its
/// enforcement at net_processing.cpp:4276-4303.
const MAX_BLOCKTXN_DEPTH: u32 = 10;

/// True iff a `getblocktxn` for a block at `block_height` may be answered with
/// a targeted `blocktxn` — i.e. the block is within `MAX_BLOCKTXN_DEPTH` of the
/// active tip. Mirrors Core's
/// `pindex->nHeight >= m_chainman.ActiveChain().Height() - MAX_BLOCKTXN_DEPTH`
/// (net_processing.cpp:4276); `saturating_sub` handles the near-genesis case
/// (tip within `MAX_BLOCKTXN_DEPTH` of height 0) exactly like Core's signed
/// arithmetic, where the RHS goes negative and the comparison is always true.
fn blocktxn_within_depth(block_height: u32, tip_height: u32) -> bool {
    block_height >= tip_height.saturating_sub(MAX_BLOCKTXN_DEPTH)
}

/// The transactions a `getblocktxn` asks for, in request order, or `None` if
/// any index is past the end of the block.
///
/// Core `SendBlockTransactions` (net_processing.cpp) answers an out-of-range
/// index with `Misbehaving(peer, "getblocktxn with out-of-bounds tx indices")`
/// and sends nothing. This used to `filter_map` the bad indices away, so a
/// probing peer paid no penalty (audit C2).
fn blocktxn_transactions(
    block: &rustoshi_primitives::Block,
    indices: &[u16],
) -> Option<Vec<Arc<rustoshi_primitives::Transaction>>> {
    indices
        .iter()
        .map(|&idx| block.transactions.get(idx as usize).map(|tx| Arc::new(tx.clone())))
        .collect()
}

/// Verdict on a `cmpctblock` header, taken before any reconstruction work.
#[derive(Debug, PartialEq, Eq)]
enum CmpctHeaderGate {
    /// Parent known and PoW valid: reconstruct.
    Accept,
    /// Parent header unknown: send getheaders, do not reconstruct.
    UnknownParent,
    /// Hash does not meet nBits, or nBits is easier than `pow_limit`.
    HighHash,
}

/// Gate a `cmpctblock` header the way Core does before it touches the
/// mempool or allocates a partial block (net_processing.cpp CMPCTBLOCK):
/// an unknown `hashPrevBlock` gets `MaybeSendGetHeaders` and nothing else,
/// and the header must pass `ProcessNewBlockHeaders` (PoW against
/// `pow_limit`) or the peer is punished.
///
/// Without this, any made-up ~100-byte header was reconstructed against the
/// whole mempool and could park a partial block in memory (audit C3, H1).
fn cmpctblock_header_gate(
    header: &rustoshi_primitives::BlockHeader,
    parent_known: bool,
    params: &ChainParams,
) -> CmpctHeaderGate {
    if !parent_known {
        return CmpctHeaderGate::UnknownParent;
    }
    if !rustoshi_consensus::check_proof_of_work(
        header.block_hash().as_bytes(),
        header.bits,
        params,
    ) {
        return CmpctHeaderGate::HighHash;
    }
    CmpctHeaderGate::Accept
}

/// Mirrors Bitcoin Core's `MAX_CMPCTBLOCK_DEPTH` (net_processing.cpp:138).
const MAX_CMPCTBLOCK_DEPTH: u32 = 5;

/// Core's `BLOCK_VALID_MASK`: the low three status bits hold the validity
/// level (VALID_HEADER .. VALID_SCRIPTS), compared as a number, not as bits.
const BLOCK_VALID_MASK: u32 = 7;

/// Core `CBlockIndex::IsValid(BLOCK_VALID_SCRIPTS)` plus `BLOCK_HAVE_DATA`:
/// the block's scripts were validated, nothing on it or below it failed, and
/// its body is stored. `BlockStatus::has(VALID_SCRIPTS)` is a bitwise test of
/// 0b101, which a VALID_HEADER or VALID_CHAIN entry would also pass.
fn block_fully_validated(entry: &BlockIndexEntry) -> bool {
    let raw = entry.status.raw();
    raw & BLOCK_VALID_MASK >= BlockStatus::VALID_SCRIPTS
        && raw & BlockStatus::HAVE_DATA != 0
        && raw & (BlockStatus::FAILED_VALIDITY | BlockStatus::FAILED_CHILD) == 0
}

/// Core `CanDirectFetch()` (net_processing.cpp): the active tip's time is
/// later than `now - 20 * nPowTargetSpacing`. An unknown tip time is stale.
fn tip_allows_direct_fetch(tip_time: Option<u32>, now: u64) -> bool {
    let window = 20 * rustoshi_consensus::params::TARGET_BLOCK_TIME as u64;
    tip_time.is_some_and(|t| t as u64 > now.saturating_sub(window))
}

/// Build the reply to a getdata block item. For `MSG_CMPCT_BLOCK` Core
/// (ProcessGetBlockData, IsMsgCmpctBlk arm) sends a BIP-152 `cmpctblock`
/// (coinbase prefilled, SipHash short wtxids keyed from header+nonce) when
/// the tip is fresh (`CanDirectFetch`) and the block is within
/// `MAX_CMPCTBLOCK_DEPTH` of it; otherwise (deeper, stale tip, or any other
/// inv type) the full block. Core only reaches that arm for a block that is
/// fully validated with data (`BlockRequestAllowed` + `BLOCK_HAVE_DATA`), so a
/// failed or not-yet-validated block is never compacted here.
fn block_getdata_reply(
    inv_type: InvType,
    block: rustoshi_primitives::Block,
    block_index: Option<&BlockIndexEntry>,
    tip_height: u32,
    tip_time: Option<u32>,
    now: u64,
    nonce: u64,
) -> NetworkMessage {
    if inv_type == InvType::MsgCmpctBlock && tip_allows_direct_fetch(tip_time, now) {
        if let Some(entry) = block_index.filter(|e| block_fully_validated(e)) {
            // Core: pindex->nHeight >= tip->nHeight - MAX_CMPCTBLOCK_DEPTH
            // (signed arithmetic, hence saturating_sub).
            if entry.height >= tip_height.saturating_sub(MAX_CMPCTBLOCK_DEPTH) {
                let cb = rustoshi_network::CmpctBlock::from_block(&block, nonce);
                return NetworkMessage::CmpctBlock(cb.serialize());
            }
        }
    }
    NetworkMessage::Block(block)
}

/// Result of [`reorg_retention_prune_targets`]: the bodies/undo to drop
/// this flush plus the watermark to persist atomically alongside them.
struct ReorgPrunePlan {
    /// `(height, hash)` whose body + undo should be deleted this flush.
    targets: Vec<(u32, rustoshi_primitives::Hash256)>,
    /// New value for the persisted reorg-retention prune watermark
    /// (`META_REORG_PRUNE_HEIGHT`) — the highest height we have now
    /// guaranteed is pruned-or-genesis. `None` means "do not move the
    /// watermark this flush" (nothing is deep enough to prune yet).
    new_watermark: Option<u32>,
}

/// Compute the reorg-retention prune plan for a flush at `tip_height`.
///
/// CONTIGUOUS-SWEEP design (the fix for the fixed-`scan_back`-window bug):
/// the pruner resumes from a persisted WATERMARK rather than re-scanning a
/// fixed number of heights below the floor. Let
/// `floor = tip_height - retention` (the lowest height we KEEP) and
/// `highest_prunable = floor - 1`. We prune the CONTIGUOUS active-chain
/// range `[watermark + 1 .. highest_prunable]` and then advance the
/// watermark to `highest_prunable`. Because the watermark is persisted in
/// the SAME atomic batch as the deletes, the sweep is O(blocks-newly-buried-
/// since-last-flush) — exactly the blocks that crossed below the floor — and
/// has NO dependence on flush cadence. A flush that buries 50 000 blocks at
/// once (cold start / cache-pressure stall) prunes all 50 000; the old code
/// only ever looked at the bottom `scan_back` (= 2000) of them and leaked
/// the rest toward the ~500 GB archive.
///
/// MIGRATION / backward-compatibility: a datadir written before Unit B (or
/// a freshly-bootstrapped one) has NO `META_REORG_PRUNE_HEIGHT` key, so
/// `get_reorg_prune_height()` returns `None`. In that case we DO NOT walk
/// the entire already-buried history (which could be ~950 k heights and a
/// huge one-shot batch). Instead we SEED the watermark at `highest_prunable`
/// and prune nothing this flush; from the next flush onward the contiguous
/// sweep keeps the window bounded going forward. Existing buried bodies from
/// before the upgrade are left in place (the operator already accepted that
/// footprint pre-Unit-B; an explicit BIP-159 prune can reclaim them).
///
/// Genesis (height 0) is never pruned. Heights whose body is already gone
/// (idempotent re-run) are skipped to keep the batch small; the watermark
/// still advances past them so they are never revisited.
fn reorg_retention_prune_targets(
    block_store: &BlockStore,
    tip_height: u32,
    retention: u32,
) -> ReorgPrunePlan {
    let mut targets = Vec::new();
    // Highest height we are allowed to prune = (tip - retention) - 1.
    let floor = match tip_height.checked_sub(retention) {
        Some(f) if f > 0 => f, // floor is the lowest height we KEEP
        // Not deep enough to prune anything yet — leave the watermark alone.
        _ => {
            return ReorgPrunePlan {
                targets,
                new_watermark: None,
            }
        }
    };
    let highest_prunable = floor.saturating_sub(1);
    if highest_prunable == 0 {
        // The only prunable height would be genesis — nothing to do.
        return ReorgPrunePlan {
            targets,
            new_watermark: None,
        };
    }

    // Resume from the persisted watermark. On a pre-Unit-B / fresh datadir
    // there is no watermark: SEED it at `highest_prunable` and prune nothing
    // this flush (no full-history re-walk). `None` is intentionally distinct
    // from `Some(0)` so this migration case is unambiguous.
    let resume_after = match block_store.get_reorg_prune_height() {
        Ok(Some(wm)) => wm,
        Ok(None) => {
            return ReorgPrunePlan {
                targets,
                new_watermark: Some(highest_prunable),
            }
        }
        Err(e) => {
            // Reading the watermark failed (corruption) — skip pruning this
            // flush rather than risk an unbounded or wrong-range delete.
            tracing::error!("reorg prune: reading watermark failed: {}", e);
            return ReorgPrunePlan {
                targets,
                new_watermark: None,
            };
        }
    };

    // Already caught up (watermark at or above the prunable frontier):
    // nothing new fell below the floor since the last flush.
    if resume_after >= highest_prunable {
        return ReorgPrunePlan {
            targets,
            new_watermark: None,
        };
    }

    // Prune the CONTIGUOUS range (watermark, highest_prunable]. Start at
    // max(watermark + 1, 1) so genesis is never touched.
    let start = resume_after.saturating_add(1).max(1);
    for h in start..=highest_prunable {
        if let Ok(Some(hash)) = block_store.get_hash_by_height(h) {
            // Skip if the body is already gone (idempotent prune already ran)
            // — the watermark still advances past it below.
            if block_store.has_block(&hash).unwrap_or(false) {
                targets.push((h, hash));
            }
        }
    }
    ReorgPrunePlan {
        targets,
        new_watermark: Some(highest_prunable),
    }
}

/// ARCH-2 R-1: writes NOTHING unless `-txindex` is on (Core
/// `DEFAULT_TXINDEX{false}`, `index/txindex.h:19` — with the flag off Core has
/// no txindex instance at all). When on, the block's rows go in one batch
/// together with the `idx_tip/tx` built-through marker
/// (`rustoshi_storage::index_tip`), which advances only contiguously.
fn write_tx_index_entries(
    block_store: &BlockStore,
    enabled: bool,
    block: &rustoshi_primitives::Block,
    block_hash: rustoshi_primitives::Hash256,
    height: u32,
) {
    if !enabled {
        return;
    }
    if let Err(e) = block_store.write_tx_index_block(block, block_hash, height) {
        tracing::warn!(
            "tx_index write failed for block {} at height {}: {}",
            block_hash, height, e
        );
    }
}

/// Core's `DEFAULT_MAX_TIP_AGE` (kernel/chainstatemanager_opts.h:24): a tip
/// older than this means the node is still in initial block download.
const ANNOUNCE_MAX_TIP_AGE_SECS: u64 = 24 * 60 * 60;

/// Whether a freshly connected tip with header time `tip_time` should be
/// relayed. Core `PeerManagerImpl::UpdatedBlockTip` (net_processing.cpp:2162)
/// returns early while `fInitialDownload`; the IBD test that matters on a
/// synced node is the tip-age clause of `IsInitialBlockDownload`.
fn should_announce_tip(tip_time: u32, now_secs: u64) -> bool {
    (tip_time as u64).saturating_add(ANNOUNCE_MAX_TIP_AGE_SECS) >= now_secs
}

/// BUG-11 (test_w136_relay_flags.rs G6): announce a block that became the
/// active tip via P2P to every established peer — `headers` to peers that sent
/// `sendheaders`, `inv` otherwise (Core `SendMessages`, net_processing.cpp
/// ~5838-5960). Before this, `announce_block` was only reached from the mining
/// RPCs, so rustoshi downloaded and connected blocks but never relayed them:
/// two Core peers that could only reach each other through rustoshi never
/// converged. Skipped during IBD, like Core.
async fn announce_connected_tip(
    peer_state: &Arc<RwLock<PeerState>>,
    header: &rustoshi_primitives::BlockHeader,
    block_hash: Hash256,
) {
    if !should_announce_tip(header.timestamp, rustoshi_consensus::current_time_secs()) {
        return;
    }
    let ps = peer_state.read().await;
    if let Some(ref pm) = ps.peer_manager {
        pm.announce_block(header.clone(), block_hash).await;
    }
}

/// Fan a freshly connected block into every loaded wallet's UTXO ledger and
/// advance each wallet's persisted rescan watermark.
///
/// This is the P2P/IBD-path equivalent of Bitcoin Core's
/// `CWallet::blockConnected` notification, mirroring the mining/RPC-path scan
/// in `rustoshi-rpc` (`scan_block_all_wallets`). Before this hook existed the
/// node's block-connect loop had ZERO wallet hooks, so funds received via
/// normal sync were never credited until a manual rescan. We clone the shared
/// `WalletRpcState` handle under the RPC read-guard, drop the guard, then scan
/// + persist the watermark without holding the node's RPC lock across the
/// wallet mutation. Best-effort: any wallet error is logged and swallowed so it
/// can never roll back an already-persisted, fully-validated block.
async fn connect_block_into_wallets(
    rpc_state: &Arc<RwLock<RpcState>>,
    txs: &[rustoshi_primitives::Transaction],
    height: u32,
    block_hash: Hash256,
    block_time: u64,
) {
    let ws = {
        let rpc = rpc_state.read().await;
        rpc.wallet_state.clone()
    };
    let Some(ws) = ws else { return };
    let ws_guard = ws.read().await;
    let (credits, debits) =
        ws_guard
            .wallet_manager
            .scan_block_all_wallets(txs, height, block_hash, block_time);
    // Advance every loaded wallet's persisted watermark to this height so a
    // restart resumes reconciliation from here instead of re-scanning. Only
    // advance (never regress) in case a reorg replayed an earlier height.
    for name in ws_guard.wallet_manager.list_wallets() {
        let prior = ws_guard
            .wallet_manager
            .get_wallet_last_synced(&name)
            .unwrap_or(0);
        if height > prior {
            let _ = ws_guard
                .wallet_manager
                .set_wallet_last_synced(&name, height);
        }
    }
    if credits > 0 || debits > 0 {
        tracing::debug!(
            "wallet block-scan @ height {height}: +{credits} credits, -{debits} debits"
        );
    }
}

/// Update the BIP-157/158 BlockFilterIndex for a newly connected block.
///
/// Mirrors `bitcoin-core/src/index/blockfilterindex.cpp::CustomAppend` (fired
/// from `BaseIndex::BlockConnected`).  Must be called after a successful
/// `ChainState::process_block` so that:
///   - The block's basic GCS filter (BIP-158) is built and persisted.
///   - The filter header chain (BIP-157) is extended.
///   - The /rest/blockfilter and /rest/blockfilterheaders REST endpoints can
///     serve light clients.
///
/// W121 BUG-16 P0 (FIX-69): prior to this wiring, the entire ~6500 LOC
/// GCS + index + REST stack in `rustoshi-storage::indexes` was DEAD CODE
/// because no production code path ever called `BlockFilterIndex::index_block`.
/// Light clients querying /rest/blockfilter would get 404 after a full IBD.
///
/// ARCH-2 R-1: writes NOTHING unless `-blockfilterindex` is on (Core
/// `DEFAULT_BLOCKFILTERINDEX "0"`, `index/blockfilterindex.h:28`). When on,
/// the `idx_tip/blockfilter` marker advances after a successful write, only
/// contiguously — a filter written after a gap chains its header from ZERO,
/// so the marker must not vouch for it.
fn write_block_filter_index(
    block_store: &BlockStore,
    enabled: bool,
    block: &rustoshi_primitives::Block,
    height: u32,
    undo: &rustoshi_consensus::validation::UndoData,
) {
    if !enabled {
        return;
    }
    let idx = BlockFilterIndex::new(block_store.db());
    match idx.connect_block(height, block, undo) {
        Ok(_) => {
            if let Err(e) = block_store.advance_index_tip(
                rustoshi_storage::OptionalIndex::BlockFilter,
                height,
                block.block_hash(),
                block.header.prev_block_hash,
            ) {
                tracing::warn!("blockfilterindex marker update failed at height {}: {}", height, e);
            }
        }
        Err(e) => {
            tracing::warn!(
                "BlockFilterIndex update failed for {} at height {}: {}",
                block.block_hash(), height, e
            );
        }
    }
}

/// Maintain the per-height coinstatsindex on the node's PRIMARY block-connect
/// path (blk-file import, stdin import, the foreground IBD validation loop, and
/// the P2P sync-loop connect) — the SAME path that maintains txindex and the
/// block filter index. Prior to this wiring the coinstatsindex was updated ONLY
/// on the `submitblock` RPC path, so a node syncing the chain over P2P/IBD never
/// populated the index and `gettxoutsetinfo <height>` could not answer for any
/// historically-synced height.
///
/// Computes the height-`height` snapshot from the persisted height-`height-1`
/// snapshot (the empty/genesis base when `height == 1`) by inserting the block's
/// new spendable outputs and removing its spent coins via the running
/// `MuHash3072`, then persists it keyed by `height`. Mirrors Bitcoin Core's
/// `CoinStatsIndex::CustomAppend` fired from `BaseIndex::BlockConnected` on every
/// connect (linear and reorg-reconnect). A reconnect at a height a disconnected
/// block previously occupied OVERWRITES the stale snapshot, exactly as Core's
/// per-block index does. No-op unless `-coinstatsindex` was enabled at startup.
///
/// Non-fatal on error: a coinstats write failure must not unwind an
/// already-committed block connect (matches the txindex / block-filter-index
/// paths). Reorg disconnect/rewind of the index is handled on the RPC
/// invalidate/reconsider path (`coinstats_disconnect_above` in rustoshi-rpc),
/// which deletes the stale per-height rows so the reconnect overwrites them.
fn write_coinstats_index(
    block_store: &BlockStore,
    enabled: bool,
    genesis_hash: Hash256,
    block: &rustoshi_primitives::Block,
    height: u32,
    undo: &rustoshi_consensus::validation::UndoData,
) {
    if !enabled {
        return;
    }
    let index = CoinStatsIndex::new(block_store.db());
    // Base = persisted snapshot at height-1. For height 1 the base is the
    // empty genesis snapshot (Core never ingests the genesis coinbase).
    let prev = if height == 0 {
        None
    } else if height == 1 {
        Some(coinstats_genesis_entry(genesis_hash))
    } else {
        match index.get_stats(height - 1) {
            Ok(Some(e)) => Some(e),
            _ => None,
        }
    };
    if prev.is_none() && height > 1 {
        tracing::warn!(
            "coinstatsindex: no base snapshot at height {} for connect of height {}; \
             at-height queries for {} may be unavailable",
            height - 1,
            height,
            height
        );
        return;
    }
    let entry = coinstats_compute_next_entry(prev.as_ref(), block, height, undo);
    if let Err(e) = index.put_stats(&entry) {
        tracing::warn!(
            "coinstatsindex: failed to persist snapshot at height {}: {}",
            height,
            e
        );
    }
}

/// Maintain the txospenderindex on the node's PRIMARY block-connect paths
/// (blk-file import, framed import, IBD/P2P sync) — the SAME paths that
/// maintain txindex and the coinstatsindex. Records (spent outpoint ->
/// spending txid || block hash) for every non-coinbase input, so
/// `gettxspendingprevout` can resolve confirmed spends after a full IBD.
///
/// Counterpart to Core's `TxoSpenderIndex::CustomAppend(BuildSpenderPositions)`
/// fired from `BaseIndex::BlockConnected` (`src/index/txospenderindex.cpp`).
/// Reorg disconnect/rewind of the index is handled on the RPC
/// invalidate/reconsider path (`txospender_disconnect_block` in rustoshi-rpc),
/// matching how the coinstatsindex rewind lives there. No-op unless
/// `-txospenderindex` was enabled at startup.
///
/// Non-fatal on error: a spender-index write failure must not abort an
/// already-committed block connect (matches the txindex / coinstats paths).
fn write_txospender_index(
    block_store: &BlockStore,
    enabled: bool,
    block: &rustoshi_primitives::Block,
    height: u32,
    block_hash: Hash256,
) {
    if !enabled {
        return;
    }
    let index = rustoshi_storage::TxoSpenderIndex::new(block_store.db());
    if let Err(e) = index.write_block(block, height, block_hash) {
        tracing::warn!(
            "txospenderindex: failed to write spends at height {}: {}",
            height,
            e
        );
    }
}

fn resolve_datadir(datadir: &str, params: &ChainParams) -> PathBuf {
    let mut path = resolve_base_datadir(datadir);

    // Append network subdirectory (except mainnet)
    match params.network_id {
        NetworkId::Mainnet => {}
        NetworkId::Testnet3 => {
            path.push("testnet3");
        }
        NetworkId::Testnet4 => {
            path.push("testnet4");
        }
        NetworkId::Signet => {
            path.push("signet");
        }
        NetworkId::Regtest => {
            path.push("regtest");
        }
    }

    path
}

// ============================================================
// PROMETHEUS METRICS SERVER
// ============================================================

/// Idle-client timeout for the metrics listener: a client that has not sent
/// its request (or not drained the reply) by then is dropped. Matches Core's
/// `DEFAULT_HTTP_SERVER_TIMEOUT` (`-rpcservertimeout`, 30 s).
const METRICS_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Concurrent metrics connections. Further clients wait in the kernel accept
/// backlog, which costs no fd in this process, so a flood of idle sockets
/// cannot starve RPC, REST, P2P or RocksDB of file descriptors.
const METRICS_MAX_CONNECTIONS: usize = 16;

/// Start a lightweight HTTP server that serves Prometheus-format metrics.
///
/// Unauthenticated, so it binds `bind` (loopback by default), times out idle
/// clients and caps concurrent connections (security audit C4).
async fn start_metrics_server(
    bind: String,
    port: u16,
    rpc_state: Arc<RwLock<RpcState>>,
    peer_state: Arc<RwLock<PeerState>>,
) {
    if port == 0 {
        return;
    }
    let addr = match bind.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, port),
        Err(e) => {
            tracing::warn!("Metrics server not started: bad --metricsbind {:?}: {}", bind, e);
            return;
        }
    };
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("Metrics server failed to bind to {}: {}", addr, e);
            return;
        }
    };
    tracing::info!("Prometheus metrics server listening on {}", addr);

    let slots = Arc::new(tokio::sync::Semaphore::new(METRICS_MAX_CONNECTIONS));
    loop {
        // Take a slot before accepting so excess clients never get an fd.
        let permit = match slots.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                // EMFILE/ENFILE persist until something closes; retrying at
                // once spins a core (audit C4 saw 211% CPU).
                tracing::warn!("Metrics server accept error: {}", e);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let rpc_state = rpc_state.clone();
        let peer_state = peer_state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(
                METRICS_IO_TIMEOUT,
                serve_metrics_conn(stream, rpc_state, peer_state),
            )
            .await;
        });
    }
}

/// Answer one metrics/health request on `stream`.
async fn serve_metrics_conn(
    mut stream: tokio::net::TcpStream,
    rpc_state: Arc<RwLock<RpcState>>,
    peer_state: Arc<RwLock<PeerState>>,
) {
    // Read the HTTP request line so we can route by path.
    let mut buf = [0u8; 4096];
    let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await
        .unwrap_or(0);
    let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
    // Extract first request line, then the path token.
    let path = req.lines().next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();

    // /health: minimal liveness endpoint for process supervisors.
    // Returns 200 once the node has booted (we're inside the running
    // metrics task, which only starts after RPC is up). Body is
    // small JSON so curl/jq scripts can consume it.
    if path == "/health" || path == "/healthz" || path == "/livez" {
        let height = {
            let state = rpc_state.read().await;
            state.best_height
        };
        let peers = {
            let ps = peer_state.read().await;
            ps.peer_manager.as_ref().map_or(0, |pm| pm.peer_count() as u32)
        };
        let body = format!(
            "{{\"status\":\"ok\",\"height\":{},\"peers\":{}}}\n",
            height, peers
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(), body
        );
        let _ = stream.write_all(response.as_bytes()).await;
        return;
    }

    // Default: Prometheus /metrics body.
    let (height, mempool_size) = {
        let state = rpc_state.read().await;
        (state.best_height, state.mempool.size())
    };
    let peers = {
        let ps = peer_state.read().await;
        ps.peer_manager.as_ref().map_or(0, |pm| pm.peer_count() as u32)
    };

    let script_checks = read_script_checks_total();
    let body = format!(
        "# HELP bitcoin_blocks_total Current block height\n\
         # TYPE bitcoin_blocks_total gauge\n\
         bitcoin_blocks_total {}\n\
         # HELP bitcoin_peers_connected Number of connected peers\n\
         # TYPE bitcoin_peers_connected gauge\n\
         bitcoin_peers_connected {}\n\
         # HELP bitcoin_mempool_size Mempool transaction count\n\
         # TYPE bitcoin_mempool_size gauge\n\
         bitcoin_mempool_size {}\n\
         # HELP bitcoin_script_checks_total Input scripts actually verified (not skipped via assumevalid)\n\
         # TYPE bitcoin_script_checks_total counter\n\
         bitcoin_script_checks_total {}\n",
        height, peers, mempool_size, script_checks,
    );

    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

/// Get the appropriate RPC port for a network.
/// Parse an `--externalip` value: `<ip>`, `<ip>:<port>` or `[<ipv6>]:<port>`.
/// `None` port means "use the P2P listen port" (Core -externalip semantics).
fn parse_external_ip(v: &str) -> Result<(std::net::IpAddr, Option<u16>), String> {
    let v = v.trim();
    if let Ok(ip) = v.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
        return Ok((ip, None));
    }
    match v.parse::<std::net::SocketAddr>() {
        Ok(sa) if sa.port() != 0 => Ok((sa.ip(), Some(sa.port()))),
        Ok(_) => Err("port must be non-zero".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn default_rpc_port(network_id: NetworkId) -> u16 {
    match network_id {
        NetworkId::Mainnet => 8332,
        NetworkId::Testnet3 => 18332,
        NetworkId::Testnet4 => 48332,
        NetworkId::Signet => 38332,
        NetworkId::Regtest => 18443,
    }
}

/// Consensus-required nBits for `header` as a child of our tip at
/// `tip_height` (the `bad-diffbits` gate the header path runs), for
/// [`UnsolicitedBlockView::expected_bits`].
fn tip_child_required_bits(
    block_store: &BlockStore,
    cache: &std::cell::RefCell<rustoshi_storage::HeaderCache>,
    header: &rustoshi_primitives::BlockHeader,
    tip_height: u32,
    params: &ChainParams,
) -> Result<Option<u32>, String> {
    let height = tip_height.saturating_add(1);
    match rustoshi_storage::diffbits_gate_for_header(
        block_store,
        &mut cache.borrow_mut(),
        &header.prev_block_hash,
        header.bits,
        header.timestamp,
        height,
        Some(tip_height),
        params,
    )? {
        rustoshi_storage::DiffBitsGate::Required(bits) => Ok(Some(bits)),
        rustoshi_storage::DiffBitsGate::DegradedSnapshotBase => Ok(None),
    }
}

/// What the chain knows about an unrequested block, for
/// [`unsolicited_block_gate`].
struct UnsolicitedBlockView<H: Fn(&Hash256) -> bool, B: Fn() -> Result<Option<u32>, String>> {
    /// Our active tip.
    tip_hash: Hash256,
    /// The header tree: `true` if a header with this hash is stored.
    have_header: H,
    /// We already hold this block's body (Core `BLOCK_HAVE_DATA`).
    have_body: bool,
    /// The hash is a known-invalid block (Core `BLOCK_FAILED_*`).
    known_invalid: bool,
    /// Consensus-required nBits for a child of our tip (Core
    /// `ContextualCheckBlockHeader` "bad-diffbits"): `Ok(Some(bits))`,
    /// `Ok(None)` for the documented snapshot-base carve-out, `Err` when it
    /// cannot be computed. Called only for a header not on the tree.
    expected_bits: B,
}

/// Admission gate for a body (`block`, or a `cmpctblock` before it is
/// reconstructed) whose hash we neither requested nor are waiting to connect.
/// Mirrors Core's `ChainstateManager::AcceptBlock` (validation.cpp), which
/// runs `AcceptBlockHeader` on the block itself and then the unrequested-block
/// anti-DoS test; header failures are punished through `BlockChecked` ->
/// `MaybePunishNodeForBlock` (net_processing.cpp). Every `misbehaving` call
/// discourages at once (Core #25974 model, `MisbehaviorTracker::add_score`).
///
/// * `Err(None)`, ignore: we already have the body (`fAlreadyHave`), the
///   block is known invalid, or it does not extend our active tip. Core
///   processes an unrequested block only with `fHasMoreOrSameWork &&
///   !fTooFarAhead` and enough work for the anti-DoS threshold; extending
///   the active tip is the case sure to pass all three, and anything else is
///   fetched by getdata once its header is in the download order.
/// * `Err(Some(InvalidBlockHeader))`: a header not on the tree whose PoW
///   fails ("high-hash"), or whose nBits is not the consensus-required value
///   for a child of our tip ("bad-diffbits"), both `BLOCK_INVALID_HEADER`.
/// * `Err(Some(ProtocolViolation("prev-blk-not-found")))`: a header not on
///   the tree whose parent is unknown (`BLOCK_MISSING_PREV`).
/// * `Ok(())`: a body extending our tip whose header is on the tree, or
///   passes the checks above (a block that beat its own header, audit RU-5;
///   a compact block announced before its header). It is buffered, bounded
///   by the downloader's `MAX_UNSOLICITED_BLOCKS` caps.
fn unsolicited_block_gate<H, B>(
    header: &rustoshi_primitives::BlockHeader,
    params: &ChainParams,
    view: &UnsolicitedBlockView<H, B>,
) -> Result<(), Option<MisbehaviorReason>>
where
    H: Fn(&Hash256) -> bool,
    B: Fn() -> Result<Option<u32>, String>,
{
    let hash = header.block_hash();
    if view.have_body || view.known_invalid {
        return Err(None);
    }
    let on_tree = (view.have_header)(&hash);
    if !on_tree {
        if !rustoshi_consensus::check_proof_of_work(hash.as_bytes(), header.bits, params) {
            return Err(Some(MisbehaviorReason::InvalidBlockHeader));
        }
        if !(view.have_header)(&header.prev_block_hash) {
            return Err(Some(MisbehaviorReason::ProtocolViolation(
                "prev-blk-not-found".to_string(),
            )));
        }
    }
    if header.prev_block_hash != view.tip_hash {
        return Err(None);
    }
    if !on_tree {
        match (view.expected_bits)() {
            Ok(Some(bits)) if bits != header.bits => {
                return Err(Some(MisbehaviorReason::InvalidBlockHeader));
            }
            Ok(_) => {}
            Err(_) => return Err(None),
        }
    }
    Ok(())
}

/// Classify a `process_block` validation error into a peer-misbehavior reason,
/// or `None` when the failure is NOT misbehavior and the serving peer must NOT
/// be banned.
///
/// Mirrors Bitcoin Core `MaybePunishNodeForBlock` (net_processing.cpp:1906):
/// `BLOCK_MUTATED` → "mutated-block" (instant discourage), other consensus
/// failures → "bad-blk-*" (instant discourage).
///
/// UNIT A (reorg cluster): `ValidationError::PrevBlockNotFound` is the special
/// case. `chain_state.process_block` returns it for ANY block whose prev hash is
/// not our current active tip (chain_state.rs:477-482) — i.e. every honest
/// competing-branch / fork block. Bitcoin Core never bans the serving peer for
/// this: a competing-branch block whose header connects is accept-and-stored,
/// and only a block whose *header* parent is entirely unknown reaches
/// `BLOCK_MISSING_PREV` (validation.cpp:4217, AcceptBlockHeader), which by
/// headers-first sync is not the fork blocks we would want to reorg onto. So
/// `PrevBlockNotFound` returns `None` (no punishment). Routing the dropped fork
/// block into the attach/reorg path is Units B+C, not done here.
///
/// Gate 6: EXHAUSTIVE (no wildcard), so a new error variant cannot default to
/// a ban; a `SystemFault` (our disk / DB) never punishes; and nothing is
/// punished once AbortNode has latched (Core's `MaybePunishNodeForBlock` acts
/// only on a `BlockValidationResult`, never on `state.Error`).
fn misbehavior_for_block_error(e: &ValidationError) -> Option<MisbehaviorReason> {
    if rustoshi_consensus::fatal::is_aborted() {
        return None;
    }
    match e {
        // Honest competing-branch / unknown-parent block: NOT misbehavior.
        ValidationError::PrevBlockNotFound(_) => None,
        // We lack an ancestor header needed to evaluate a rule (snapshot
        // boot below the header band). Our gap, not the peer's fault, and
        // not a verdict on the block: Core never reaches this state.
        ValidationError::MissingAncestorHeader(_) => None,
        // Gate 6: a local I/O / disk / DB failure is never the peer's fault.
        ValidationError::SystemFault(_) => None,
        // BLOCK_MUTATED: merkle / witness-commitment corruption.
        ValidationError::BadMerkleRoot
        | ValidationError::BadWitnessCommitment
        | ValidationError::BadWitnessNonceSize
        | ValidationError::UnexpectedWitness => Some(MisbehaviorReason::MutatedBlock),
        // Consensus failures of the block's own content: generic invalid block.
        ValidationError::BlockTooLarge(_)
        | ValidationError::BlockLengthTooLarge(_)
        | ValidationError::NoTransactions
        | ValidationError::NoCoinbase
        | ValidationError::MultipleCoinbase
        | ValidationError::BadTxnsDuplicate
        | ValidationError::BadProofOfWork
        | ValidationError::BadDifficulty
        | ValidationError::TimeTooOld
        | ValidationError::TimeTooNew
        | ValidationError::BadVersion(_)
        | ValidationError::TimeTimewarpAttack
        | ValidationError::DuplicateTx(_)
        | ValidationError::TxValidation(_)
        | ValidationError::BadCoinbaseHeight
        | ValidationError::SigopsLimitExceeded(_)
        | ValidationError::BadSubsidy(_, _)
        | ValidationError::FeesOutOfRange(_)
        | ValidationError::WeightExceeded(_)
        | ValidationError::BlockTooFarAhead(_, _)
        | ValidationError::InvalidChain
        | ValidationError::NonFinalTx
        | ValidationError::Bip30DuplicateOutput
        | ValidationError::TooLittleChainwork => Some(MisbehaviorReason::InvalidBlock),
    }
}

/// Send getdata produced by the block downloader. Dead send channels requeue
/// that peer's in-flight blocks immediately (#74).
async fn send_download_requests(
    block_downloader: &mut BlockDownloader,
    peer_state: &RwLock<PeerState>,
    requests: Vec<(rustoshi_network::PeerId, NetworkMessage)>,
) {
    if requests.is_empty() {
        return;
    }
    let ps = peer_state.read().await;
    if let Some(ref pm) = ps.peer_manager {
        for (peer, msg) in requests {
            if !pm.send_to_peer(peer, msg).await {
                block_downloader.remove_peer(peer);
            }
        }
    }
}

/// [`HistoricalBackfill::detect`] running on its own thread after P2P is up.
///
/// The P2P loop polls [`Self::recv`] in its `select!` and arms the backfill
/// when the result arrives. Until then the node runs exactly as with
/// `--no-historical-backfill`. Dropping this (node shutdown) cancels a walk
/// that is still running, so a stop never waits on it. A plain OS thread, not
/// `spawn_blocking`: the tokio runtime waits for blocking tasks when it shuts
/// down.
struct HistoricalBackfillArming {
    rx: Option<tokio::sync::oneshot::Receiver<Result<Option<HistoricalBackfill>, String>>>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    started: std::time::Instant,
}

impl HistoricalBackfillArming {
    fn disabled() -> Self {
        Self {
            rx: None,
            cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            started: std::time::Instant::now(),
        }
    }

    fn spawn(db: Arc<ChainDb>, genesis_hash: Hash256, tip: u32) -> Self {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_t = Arc::clone(&cancel);
        let spawned = std::thread::Builder::new()
            .name("backfill-detect".into())
            .spawn(move || {
                let store = BlockStore::new(&db);
                let res = HistoricalBackfill::detect_cancellable(&store, genesis_hash, tip, &cancel_t)
                    .map_err(|e| e.to_string());
                let _ = tx.send(res);
            });
        let rx = match spawned {
            Ok(_) => Some(rx),
            Err(e) => {
                tracing::warn!("historical backfill: detect thread spawn failed ({e}); backfill stays off");
                None
            }
        };
        Self {
            rx,
            cancel,
            started: std::time::Instant::now(),
        }
    }

    fn pending(&self) -> bool {
        self.rx.is_some()
    }

    fn elapsed_secs(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// Cancel-safe: a `select!` that drops this future leaves the receiver
    /// in place for the next poll.
    async fn recv(&mut self) -> Result<Option<HistoricalBackfill>, String> {
        let Some(rx) = self.rx.as_mut() else {
            return std::future::pending().await;
        };
        let res = rx
            .await
            .unwrap_or_else(|_| Err("detect thread ended without a result".into()));
        self.rx = None;
        res
    }
}

impl Drop for HistoricalBackfillArming {
    fn drop(&mut self) {
        self.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Drive one round of assumeUTXO historical backfill: getheaders from the
/// genesis-side locator and getdata for missing bodies. Historical batches
/// must never enter the forward HeaderSync (that would rewind the snapshot
/// tip to genesis).
///
/// Callers must have already checked [`HistoricalBackfill::may_use_peer`]:
/// this node has one P2P pipeline, so backfill getheaders on a shared peer
/// starves forward header-sync and block download (2026-09-19 snapshot-boot
/// stall: 66,069 backfill lines, zero block requests).
async fn drive_historical_backfill(
    backfill: &mut Option<HistoricalBackfill>,
    store: &BlockStore<'_>,
    peer: Option<rustoshi_network::PeerId>,
    peer_state: &RwLock<PeerState>,
    headers_only: bool,
) {
    let Some(bf) = backfill.as_mut() else {
        return;
    };
    let Some(peer) = peer else {
        return;
    };
    let ps = peer_state.read().await;
    let Some(ref pm) = ps.peer_manager else {
        return;
    };
    if bf.should_request_headers() {
        let msg = NetworkMessage::GetHeaders(GetHeadersMessage {
            version: PROTOCOL_VERSION as u32,
            locator_hashes: bf.locator(),
            hash_stop: bf.hash_stop(),
        });
        if pm.send_to_peer(peer, msg).await {
            bf.note_headers_requested();
        }
    }
    // Headers-only while a forward connect is parked on a missing ancestor
    // header (see `AncestorHeaderWait`): historical BODIES still yield.
    let bodies = if headers_only {
        Ok(Vec::new())
    } else {
        bf.next_body_hashes(store, BACKFILL_BODIES_PER_REQUEST)
    };
    match bodies {
        Ok(hashes) if !hashes.is_empty() => {
            let inv: Vec<InvVector> = hashes
                .iter()
                .map(|(_, h)| InvVector {
                    inv_type: InvType::MsgWitnessBlock,
                    hash: *h,
                })
                .collect();
            tracing::debug!(
                "historical backfill: getdata {} bodies from height {} to peer {} ({} outstanding)",
                hashes.len(),
                hashes[0].0,
                peer.0,
                bf.bodies_outstanding()
            );
            let _ = pm.send_to_peer(peer, NetworkMessage::GetData(inv)).await;
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("historical backfill: body scan failed: {e}"),
    }
    if bf.is_complete() {
        tracing::info!(
            "historical backfill complete: genesis→{} indexed (getblockhash(1) is live)",
            bf.target_floor().saturating_sub(1)
        );
    }
}

fn finish_historical_backfill_if_done(backfill: &mut Option<HistoricalBackfill>) {
    if backfill.as_ref().is_some_and(|b| b.is_complete()) {
        *backfill = None;
    }
}

/// True when historical backfill may occupy the shared peer. False while
/// HeaderSync is downloading headers or the validated tip is behind the
/// header tip — those are the forward-sync states the 2026-09-19
/// `--load-snapshot` stall starved.
fn historical_backfill_may_drive(
    header_sync: &HeaderSync,
    block_downloader: &BlockDownloader,
    validated_tip: u32,
) -> bool {
    HistoricalBackfill::may_use_peer(
        matches!(header_sync.state(), rustoshi_network::SyncState::Idle),
        block_downloader.download_queue_empty() && block_downloader.blocks_in_flight() == 0,
        validated_tip,
        header_sync.best_header_height(),
    )
}

/// What the historical backfill may do on the shared peer now: `None` =
/// nothing, `Some(false)` = headers and bodies, `Some(true)` = headers only.
///
/// Headers-only overrides the forward-sync yield while a forward block is
/// parked on a missing pre-snapshot header ([`AncestorHeaderWait`]): the
/// forward download is then waiting on the backfill, so yielding to it is a
/// deadlock (R4 rung 940000, wedged at 940003). One getheaders is
/// outstanding at a time (`should_request_headers`), the cost the 2026-09-19
/// tight-loop fix already bounds.
fn historical_backfill_drive_mode(
    header_sync: &HeaderSync,
    block_downloader: &BlockDownloader,
    validated_tip: u32,
    ancestor_wait: &AncestorHeaderWait,
) -> Option<bool> {
    if historical_backfill_may_drive(header_sync, block_downloader, validated_tip) {
        Some(false)
    } else if ancestor_wait.waiting_on().is_some() {
        Some(true)
    } else {
        None
    }
}

/// Times one main-loop peer event from dequeue to the end of its handler
/// (including `continue` paths, via `Drop`) and feeds
/// [`rustoshi_network::LoopLatency`], which WARNs (rate-limited) when an
/// event waited >= 30 s in the event lane or took >= 5 s to handle.
struct EventTiming<'a> {
    latency: &'a mut rustoshi_network::LoopLatency,
    start: std::time::Instant,
    kind: &'static str,
    wait: std::time::Duration,
    prio_backlog: usize,
}

impl Drop for EventTiming<'_> {
    fn drop(&mut self) {
        let now = std::time::Instant::now();
        if let Some(line) = self.latency.record(
            now,
            self.kind,
            self.wait,
            now.saturating_duration_since(self.start),
            self.prio_backlog,
        ) {
            tracing::warn!("{line}");
        }
    }
}

/// rustoshi's `InvalidBlockFound` equivalent (issue #5).
///
/// Bitcoin Core's `Chainstate::ConnectTip` calls `InvalidBlockFound`
/// (`bitcoin-core/src/validation.cpp:3043`) the instant `ConnectBlock` fails,
/// which sets `BLOCK_FAILED_VALID` on the block index and drops it from the
/// best-header candidate set so `FindMostWorkChain` adopts the honest sibling.
/// The linear/P2P connect path previously did NEITHER: it logged + dropped the
/// block, leaving the block-downloader to re-pin the invalid block forever
/// (`get_hash_by_height(height)` keeps returning it) and never request the
/// honest sibling — the issue #5 wedge (rustoshi stuck one block behind Core).
///
/// This helper (a) persists a `FAILED_VALIDITY` index entry for the failed
/// block, and (b) when that block was the current best header, rewinds the
/// header chain to its (valid) parent. The rewind is what lets an honest
/// sibling at the same height connect: once `best_header_hash` points at the
/// parent again, the sibling's announcement `prev_block_hash == best_header`
/// connects as a normal extension, `put_height_index` overwrites the invalid
/// block at `height`, and the gap-fill downloader requests the sibling body.
///
/// (c) When the header tip is ABOVE the failed block (all of IBD and
/// catch-up) and descends from it, every header between the failed block and
/// the tip is marked `FAILED_CHILD` and the header chain is taken off the
/// invalid branch, back to the failed block's parent. This is Core's
/// `InvalidBlockFound` -> `InvalidChainFound` -> `SetBlockFailureFlags`
/// (every descendant gets a failure flag; Core v31 writes BLOCK_FAILED_VALID,
/// rustoshi's descendant sites write `FAILED_CHILD`, which every validity
/// check treats the same) + `RecalculateBestHeader` (the best
/// header leaves the invalid branch) (`src/validation.cpp`). Before this only
/// the failed block was flagged: its header-only descendants stayed unflagged
/// and the header tip stayed on the invalid branch, so an honest sibling with
/// less header work than the invalid branch was "not heavier" and ignored.
/// Descent is proven by walking `prev_block_hash` links down from the header
/// tip; if the walk cannot reach the failed block's height on stored headers
/// (or lands on a different block there) nothing beyond the failed block is
/// marked. Descendants on side branches the header tip is not on are not
/// walked: rustoshi tracks one linear header chain.
///
/// Callers must only call this for an invalid-block VERDICT
/// (`connect_error_is_verdict`): a descendant marked on a non-verdict error
/// would turn a valid chain invalid. Returns the height the header chain was
/// rewound to, if any, so the caller can lower the reported RPC header height
/// to match, and the `(child, parent)` pairs it marked `FAILED_CHILD` so the
/// caller can add them to its session caches.
fn mark_connect_failed_block_invalid(
    block_store: &BlockStore,
    header_sync: &mut HeaderSync,
    block_downloader: &mut BlockDownloader,
    block: &rustoshi_primitives::Block,
    block_hash: Hash256,
    height: u32,
) -> ConnectFailMark {
    // (a) Persist a BLOCK_FAILED_VALID-equivalent index entry. The connect
    //     path drops the block before its success-path `put_block_index`, so we
    //     synthesize the entry here (preserving any status bits an earlier
    //     header-store already set).
    let prev_work = if block.header.prev_block_hash != Hash256::ZERO {
        block_store
            .get_block_index(&block.header.prev_block_hash)
            .ok()
            .flatten()
            .map(|e| ChainWork::from_be_bytes(e.chain_work))
            .unwrap_or(ChainWork::ZERO)
    } else {
        ChainWork::ZERO
    };
    let this_work = prev_work.saturating_add(&get_block_proof(block.header.bits));
    let mut status = block_store
        .get_block_index(&block_hash)
        .ok()
        .flatten()
        .map(|e| e.status)
        .unwrap_or_else(BlockStatus::new);
    status.set(BlockStatus::FAILED_VALIDITY);
    let idx_entry = BlockIndexEntry {
        height,
        status,
        n_tx: block.transactions.len() as u32,
        timestamp: block.header.timestamp,
        bits: block.header.bits,
        nonce: block.header.nonce,
        version: block.header.version,
        prev_hash: block.header.prev_block_hash,
        chain_work: this_work.0,
    };
    if let Err(e) = block_store.put_block_index(&block_hash, &idx_entry) {
        tracing::error!(
            "issue #5: failed to persist FAILED_VALIDITY for invalid block {} at height {}: {}",
            block_hash, height, e
        );
    }

    // (b) If the invalid block was the current best header, rewind the header
    //     chain to its valid parent so the honest sibling can connect.
    if block_hash == header_sync.best_header_hash()
        && header_sync.best_header_height() == height
        && height > 0
    {
        let parent_height = height - 1;
        header_sync.set_best_header(parent_height, block.header.prev_block_hash);
        block_downloader.set_best_header_height(parent_height);
        // The failed block bumped `validated_tip_height` inside
        // `next_block_to_validate`; realign it to the real (parent) tip so the
        // gap-fill floors correctly and the honest sibling pops at `height`,
        // not `height + 1` (else the index entry / getblockcount over-report).
        block_downloader.set_validated_tip_height(parent_height);
        tracing::info!(
            "issue #5: invalid block {} was the best header at height {}; rewound header tip to \
             parent {} (height {}) so an honest sibling can connect",
            block_hash, height, block.header.prev_block_hash, parent_height
        );
        return ConnectFailMark {
            rewound_to: Some(parent_height),
            failed_children: Vec::new(),
        };
    }

    // (c) The header tip is above the failed block: flag the descendants the
    //     header chain holds and take the header tip off them.
    let tip_height = header_sync.best_header_height();
    if height > 0 && tip_height > height {
        if let Some(children) = header_chain_descendants(
            block_store,
            header_sync.best_header_hash(),
            tip_height,
            block_hash,
            height,
        ) {
            for (child, _) in &children {
                match block_store.get_block_index(child) {
                    Ok(Some(mut e)) => {
                        e.status.set(BlockStatus::FAILED_CHILD);
                        if let Err(err) = block_store.put_block_index(child, &e) {
                            tracing::error!(
                                "failed to persist FAILED_CHILD for descendant {} of invalid block {}: {}",
                                child, block_hash, err
                            );
                        }
                    }
                    // Not indexed: the caller's session cache holds it.
                    Ok(None) => {}
                    Err(err) => tracing::error!(
                        "get_block_index({}) while marking descendants of {}: {}",
                        child, block_hash, err
                    ),
                }
            }
            let mut invalid: std::collections::HashSet<Hash256> =
                children.iter().map(|(c, _)| *c).collect();
            invalid.insert(block_hash);
            let rewound_to = rewind_headers_off_invalid_branch(
                block_store,
                header_sync,
                block_downloader,
                &invalid,
                (block.header.prev_block_hash, height - 1),
            );
            tracing::warn!(
                "invalid block {} at height {}: marked {} header-chain descendant(s) FAILED_CHILD \
                 up to header tip height {} (Core InvalidChainFound / SetBlockFailureFlags)",
                block_hash,
                height,
                children.len(),
                tip_height
            );
            return ConnectFailMark {
                rewound_to,
                failed_children: children,
            };
        }
    }
    ConnectFailMark {
        rewound_to: None,
        failed_children: Vec::new(),
    }
}

/// What [`mark_connect_failed_block_invalid`] did beyond flagging the failed
/// block itself.
#[derive(Debug, Default)]
struct ConnectFailMark {
    /// Height the header chain was rewound to, if it was.
    rewound_to: Option<u32>,
    /// `(child, parent)` for every header-chain descendant marked
    /// `FAILED_CHILD`, lowest first.
    failed_children: Vec<(Hash256, Hash256)>,
}

/// Session-cache bound shared with `filter_incoming_headers`: the block index
/// stays the source of truth past it.
const FAILED_CHILD_SESSION_CAP: usize = 100_000;

/// Add a [`ConnectFailMark`]'s descendants to the connect loop's session
/// caches, so the header filter drops them in O(1) and `reconsiderblock`'s
/// child -> parent walk can clear them again.
fn note_failed_children(
    mark: &ConnectFailMark,
    invalid_block_hashes: &mut std::collections::HashSet<Hash256>,
    failed_child_parent: &mut std::collections::HashMap<Hash256, Hash256>,
) {
    for (child, parent) in &mark.failed_children {
        if invalid_block_hashes.len() < FAILED_CHILD_SESSION_CAP {
            invalid_block_hashes.insert(*child);
        }
        if failed_child_parent.len() < FAILED_CHILD_SESSION_CAP {
            failed_child_parent.insert(*child, *parent);
        }
    }
}

/// The header-chain blocks above `ancestor` (at `ancestor_height`), as
/// `(child, parent)` pairs ordered lowest first, when the header tip
/// (`tip_hash` at `tip_height`) descends from `ancestor`. Proven by walking
/// stored headers' `prev_block_hash` links down from the tip. `None` when the
/// tip does not descend from `ancestor`, or the walk cannot be completed
/// (missing header, read error): the caller then marks nothing.
fn header_chain_descendants(
    block_store: &BlockStore,
    tip_hash: Hash256,
    tip_height: u32,
    ancestor: Hash256,
    ancestor_height: u32,
) -> Option<Vec<(Hash256, Hash256)>> {
    if tip_height <= ancestor_height {
        return None;
    }
    let mut out = Vec::with_capacity((tip_height - ancestor_height) as usize);
    let (mut walk, mut walk_h) = (tip_hash, tip_height);
    while walk_h > ancestor_height {
        let header = block_store.get_header(&walk).ok().flatten()?;
        out.push((walk, header.prev_block_hash));
        walk = header.prev_block_hash;
        walk_h -= 1;
    }
    if walk != ancestor {
        return None;
    }
    out.reverse();
    Some(out)
}

/// After an attach-and-reorg attempt proved a side branch invalid, take the
/// header chain OFF that branch — rustoshi's analog of Core's
/// `InvalidChainFound` -> `RecalculateBestHeader` plus `ActivateBestChain`
/// settling on the most-work VALID chain.
///
/// rustoshi tracks ONE linear header chain (HeaderSync + the height index,
/// which `validate_and_store` overwrites for every accepted header). When a
/// heavier fork was announced, the header tip and the height index were moved
/// onto it; when the reorg onto it then failed, nothing moved them back. The
/// node was left with (a) a best header ON the invalid branch, so an honest
/// sibling of equal work (B2' vs B2x) was "not heavier" and ignored, (b) the
/// height index naming the invalid blocks at heights the active chain owns, so
/// the header-arrival enqueue kept re-fetching the invalid tip, and (c) block
/// locators built from that index, which made the honest peer's reply look like
/// a lighter/equal fork — the observed wedge (stays on B1', never fetches B2').
///
/// If the current header tip descends from (or is) any block in `invalid`, this
/// restores the height index along the ACTIVE chain, deletes the entries above
/// the active tip that named the invalid branch, re-seats the header tip on the
/// active tip, and realigns the downloader. The active tip is valid by
/// construction and is the most-work valid header rustoshi still knows about;
/// the honest chain re-announces (or extends) on top of it. Also drops the
/// invalid blocks from the download pipeline. Returns the new header height
/// when it rewound.
fn rewind_headers_off_invalid_branch(
    block_store: &BlockStore,
    header_sync: &mut HeaderSync,
    block_downloader: &mut BlockDownloader,
    invalid: &std::collections::HashSet<Hash256>,
    active_tip: (Hash256, u32),
) -> Option<u32> {
    const MAX_WALK: u32 = 2000;
    block_downloader.forget_blocks(invalid);

    let (active_hash, active_height) = active_tip;
    let old_header_height = header_sync.best_header_height();
    let min_invalid_height = invalid
        .iter()
        .filter_map(|h| block_store.get_block_index(h).ok().flatten().map(|e| e.height))
        .min()
        .unwrap_or(0);

    // (1) Does the header tip sit on the invalid branch?
    let mut tainted = false;
    let (mut walk, mut walk_h) = (header_sync.best_header_hash(), old_header_height);
    for _ in 0..MAX_WALK {
        if invalid.contains(&walk) {
            tainted = true;
            break;
        }
        if walk == Hash256::ZERO || walk_h == 0 || walk_h <= min_invalid_height {
            break;
        }
        match block_store.get_header(&walk).ok().flatten() {
            Some(h) => {
                walk = h.prev_block_hash;
                walk_h -= 1;
            }
            None => break,
        }
    }
    if !tainted {
        return None;
    }

    // (2) Height index back onto the active chain at and below its tip.
    let (mut walk, mut walk_h) = (active_hash, active_height);
    for _ in 0..MAX_WALK {
        if block_store.get_hash_by_height(walk_h).ok().flatten() == Some(walk) {
            break; // joined the shared prefix
        }
        if let Err(e) = block_store.put_height_index(walk_h, &walk) {
            tracing::error!("restore height index {} -> {}: {}", walk_h, walk, e);
        }
        if walk_h == 0 {
            break;
        }
        match block_store.get_header(&walk).ok().flatten() {
            Some(h) => {
                walk = h.prev_block_hash;
                walk_h -= 1;
            }
            None => break,
        }
    }
    // (3) Above the active tip the index named only the invalid branch.
    for h in (active_height + 1)..=old_header_height {
        let _ = block_store.delete_height_index(h);
    }

    // (4) Header tip + downloader counters back to the active tip.
    header_sync.set_best_header(active_height, active_hash);
    block_downloader.set_best_header_height(active_height);
    block_downloader.set_validated_tip_height(active_height);
    tracing::warn!(
        "invalid side branch: header tip was on it (height {}); re-seated the header chain on \
         the active tip {} at height {} (Core InvalidChainFound / RecalculateBestHeader)",
        old_header_height, active_hash, active_height
    );
    Some(active_height)
}

/// The connect loop's half of `cs_main` (`rustoshi_rpc::chain_lock`): adopt
/// whatever RPC chainstate writers did since the loop last held the lock.
///
/// Must be called with the chain lock held. The loop owns its own copy of the
/// chainstate -- `ChainState`'s tip, the write-back coin view, the header
/// chain, the downloader -- and an RPC writer (`submitblock`, `generate*`,
/// `invalidateblock`, `reconsiderblock`, `loadtxoutset`, the rollback dance)
/// changes only the coins DB and the block index. Before the 2026-10-07 audit
/// (RU-1) nothing told the loop: after `invalidateblock N` its tip still said
/// N, so the next P2P block N+1 passed `prev == tip` and was connected over
/// the N-1 coins (N's spends resurrected, N's outputs gone) and flushed as tip
/// N+1. Core has one chainstate, so there is nothing to adopt; this is the
/// equivalent: re-read the tip from the coins DB (written atomically with the
/// coins), start a fresh coin view, and realign headers and downloads.
///
/// A writer only runs while the coins DB describes the published tip (it took
/// the lock through `chain_write_coherent`), and the loop publishes only under
/// the chain lock after flushing, so the view being dropped holds no
/// unflushed block. Returns true when anything was adopted.
#[allow(clippy::too_many_arguments)]
async fn adopt_rpc_chain_writes<'s>(
    chain_lock: &rustoshi_rpc::chain_lock::ChainLock,
    seen_epoch: &mut u64,
    block_store: &'s BlockStore<'_>,
    chain_state: &RwLock<ChainState>,
    utxo_view: &mut rustoshi_storage::BlockStoreUtxoView<'s>,
    dbcache_bytes: usize,
    blocks_since_flush: &mut u32,
    header_sync: &mut HeaderSync,
    block_downloader: &mut BlockDownloader,
    invalid_block_hashes: &mut std::collections::HashSet<Hash256>,
    failed_child_parent: &mut std::collections::HashMap<Hash256, Hash256>,
    rpc_state: &RwLock<RpcState>,
) -> bool {
    use rustoshi_rpc::chain_lock::ChainEvent;
    let Some(events) = chain_lock.take_changes(seen_epoch) else {
        return false;
    };
    let mut invalidated: std::collections::HashSet<Hash256> = std::collections::HashSet::new();
    let mut reconsidered: Vec<Hash256> = Vec::new();
    for ev in events {
        match ev {
            ChainEvent::Invalidated(v) => invalidated.extend(v),
            ChainEvent::Reconsidered(v) => reconsidered.extend(v),
        }
    }
    let (old_hash, old_height) = {
        let cs = chain_state.read().await;
        (cs.tip_hash(), cs.tip_height())
    };
    let db_tip = match (block_store.get_best_block_hash(), block_store.get_best_height()) {
        (Ok(Some(h)), Ok(Some(n))) if h != Hash256::ZERO => Some((h, n)),
        _ => None,
    };
    let (new_hash, new_height) = db_tip.unwrap_or((old_hash, old_height));
    let tip_moved = (new_hash, new_height) != (old_hash, old_height);

    if tip_moved || !invalidated.is_empty() {
        if *blocks_since_flush > 0 {
            // Cannot happen: a writer needs the coins DB at the published
            // tip, which the loop reaches only by flushing these. Say so
            // loudly rather than write them over the writer's chainstate.
            tracing::error!(
                "chain lock: {} unflushed connected block(s) in the sync loop while an RPC \
                 writer moved the chainstate; discarding cached coins",
                *blocks_since_flush
            );
        }
        *blocks_since_flush = 0;
        chain_state.write().await.set_tip(new_hash, new_height);
        // Every coin the old view cached describes the pre-write chainstate.
        *utxo_view = block_store.utxo_view_with_cache(dbcache_bytes);

        // Did the writer simply extend our tip (submitblock / generate*)?
        // Then only the blocks it connected leave the download pipeline.
        // Anything else (invalidate, rollback, a reorg) re-orders every
        // queued block against a different tip: start the pipeline over.
        let mut extended: Option<std::collections::HashSet<Hash256>> = None;
        if new_height > old_height && new_height - old_height <= 2000 {
            let mut connected = std::collections::HashSet::new();
            let (mut walk, mut h) = (new_hash, new_height);
            while h > old_height {
                connected.insert(walk);
                match block_store.get_header(&walk).ok().flatten() {
                    Some(hdr) => walk = hdr.prev_block_hash,
                    None => break,
                }
                h -= 1;
            }
            if h == old_height && walk == old_hash {
                extended = Some(connected);
            }
        }
        match extended {
            Some(connected) => {
                block_downloader.forget_blocks(&connected);
                block_downloader.set_validated_tip_height(new_height);
            }
            None => {
                let header_h = header_sync.best_header_height();
                block_downloader.reset_to_tip(new_height);
                block_downloader.set_best_header_height(header_h.max(new_height));
            }
        }
        if header_sync.best_header_height() < new_height {
            header_sync.set_best_header(new_height, new_hash);
            block_downloader.set_best_header_height(new_height);
        }
    }

    if !invalidated.is_empty() {
        // Core InvalidateBlock -> InvalidChainFound / RecalculateBestHeader:
        // never fetch or follow these again, and take the header chain off
        // them if it runs through them.
        invalid_block_hashes.extend(invalidated.iter().copied());
        if let Some(hh) = rewind_headers_off_invalid_branch(
            block_store,
            header_sync,
            block_downloader,
            &invalidated,
            (new_hash, new_height),
        ) {
            let mut rpc = rpc_state.write().await;
            if rpc.header_height > hh {
                rpc.header_height = hh;
            }
        }
    }
    if !reconsidered.is_empty() {
        // Core ReconsiderBlock (ResetBlockFailureFlags) clears the failure
        // flags of the block AND every descendant in the block index --
        // including header-only descendants, which Core stores with
        // BLOCK_FAILED_CHILD. rustoshi drops such a header (its parent was
        // failed) and remembers only its hash here, so walk the remembered
        // child -> parent links from the reconsidered blocks and forget every
        // descendant too. Before this, header N+1 (announced while N was
        // invalidated) stayed refused after reconsiderblock, so a peer serving
        // N+1, N+2 could never move the node past N (INV-RECONSIDER).
        let mut cleared: std::collections::HashSet<Hash256> = reconsidered.iter().copied().collect();
        loop {
            let next: Vec<Hash256> = failed_child_parent
                .iter()
                .filter(|(_, p)| cleared.contains(*p))
                .map(|(c, _)| *c)
                .collect();
            if next.is_empty() {
                break;
            }
            for c in next {
                failed_child_parent.remove(&c);
                cleared.insert(c);
            }
        }
        for h in &cleared {
            invalid_block_hashes.remove(h);
        }
    }

    if !tip_moved && invalidated.is_empty() && reconsidered.is_empty() {
        return false;
    }
    tracing::info!(
        "sync loop adopted RPC chainstate write(s): tip {} at {} -> {} at {} \
         (invalidated {}, reconsidered {}, header tip {})",
        old_hash, old_height, new_hash, new_height,
        invalidated.len(), reconsidered.len(), header_sync.best_header_height()
    );
    true
}

// ============================================================
// COOKIE AUTH HELPERS
// ============================================================

/// Generate a 32-byte random secret and write the Bitcoin Core-style cookie
/// file to `<datadir>/.cookie`.
///
/// The file contains a single line: `__cookie__:<64-hex-chars>`.
/// File permissions are set to 0o600 (owner read/write only) so that only
/// the process owner can read the credentials.
///
/// Returns the raw hex secret (the password half of the cookie string).
fn write_cookie_file(datadir: &std::path::Path) -> anyhow::Result<String> {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let secret = hex::encode(bytes);

    let cookie_content = format!("__cookie__:{}", secret);
    let cookie_path = datadir.join(".cookie");

    std::fs::write(&cookie_path, &cookie_content)?;

    // Restrict to owner read/write (0o600) — same as Bitcoin Core.
    std::fs::set_permissions(&cookie_path, std::fs::Permissions::from_mode(0o600))?;

    tracing::info!("Cookie file written to {}", cookie_path.display());
    Ok(secret)
}

/// Delete the cookie file on shutdown so stale credentials don't linger.
fn delete_cookie_file(datadir: &std::path::Path) {
    let cookie_path = datadir.join(".cookie");
    if let Err(e) = std::fs::remove_file(&cookie_path) {
        // Not fatal — the file may already be gone, or on a read-only FS.
        tracing::warn!("Failed to delete cookie file {}: {}", cookie_path.display(), e);
    } else {
        tracing::debug!("Cookie file deleted: {}", cookie_path.display());
    }
}

// ============================================================
// BLOCK IMPORT FROM BLK*.DAT FILES
// ============================================================

/// Location of a block within a blk*.dat file.
struct BlkLocation {
    file_num: u32,
    offset: u64,
    size: u32,
}

/// Detect the XOR obfuscation key used by Bitcoin Core 28.0+.
/// Returns the 8-byte key (all zeros if no obfuscation is detected).
fn detect_xor_key(blocks_dir: &std::path::Path, expected_magic: &[u8; 4]) -> [u8; 8] {
    use std::io::Read;

    let path = blocks_dir.join("blk00000.dat");
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return [0u8; 8],
    };

    let mut header = [0u8; 8];
    if file.read_exact(&mut header).is_err() {
        return [0u8; 8];
    }

    // Check if already plaintext
    if header[0..4] == *expected_magic {
        return [0u8; 8];
    }

    // Derive key: first 4 bytes XOR'd with magic, next 4 with expected size
    // The genesis block is 285 bytes = 0x011d for mainnet
    // But we can derive the full 8-byte key from just the magic:
    // key[0..4] = file[0..4] XOR magic
    // For bytes 4..8: the block size is a LE uint32, and the key repeats
    // every 8 bytes, so key[4..8] = file[4..8] XOR size_bytes
    // Since we know the genesis block size, derive key[4..8] from that
    let mut key = [0u8; 8];
    for i in 0..4 {
        key[i] = header[i] ^ expected_magic[i];
    }
    // The genesis block size varies by network, but we can derive key[4..8]
    // by recognizing that the XOR key repeats: use first block's size field
    // We'll try decoding with just the first 4 bytes known, and figure out
    // the rest from the pattern (Bitcoin Core uses the same 8-byte key cyclically)
    // Actually, the key is stored in LevelDB, but we can derive all 8 bytes
    // from the file since we know bytes 8..12 must be version=1 (01000000 LE):
    let _more = [0u8; 4];
    // Read bytes 8..12 (first 4 bytes of actual block header after magic+size)
    // but we need bytes 4..8 first. We know key repeats with period 8.
    // Derive from bytes at offset 8: they should be block version (01 00 00 00)
    let mut buf12 = [0u8; 4];
    if file.read_exact(&mut buf12).is_ok() {
        // offset 8..12, after XOR should be version=1 LE = [01, 00, 00, 00]
        let expected_version = [0x01u8, 0x00, 0x00, 0x00];
        // key index at file offset 8 = 8 % 8 = 0, so these use key[0..4]
        // That means file[8..12] XOR key[0..4] should equal version
        // We already have key[0..4], let's verify:
        let decoded_version: Vec<u8> = buf12.iter().zip(key[0..4].iter()).map(|(a, b)| a ^ b).collect();
        if decoded_version == expected_version {
            // Now derive key[4..8] from file[4..8]:
            // file[4..8] XOR key[4..8] = size bytes
            // We need to know the size. But file[12..16] at key offset 4..8
            // should be prev_block_hash[0..4] = 0000...0 for genesis
            let mut buf16 = [0u8; 4];
            if file.read_exact(&mut buf16).is_ok() {
                // file offset 12..16, key offset 12%8=4, so key[4..8]
                // decoded should be prevhash[0..4] = [0,0,0,0]
                key[4..(4 + 4)].copy_from_slice(&buf16); // ^ 0 = buf16[i]
            }
        }
    }

    tracing::info!("Detected XOR obfuscation key: {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]);
    key
}

/// Apply XOR deobfuscation to a buffer, starting at given file offset.
fn xor_deobfuscate(data: &mut [u8], file_offset: u64, key: &[u8; 8]) {
    if *key == [0u8; 8] {
        return;
    }
    for (i, byte) in data.iter_mut().enumerate() {
        let key_idx = ((file_offset + i as u64) % 8) as usize;
        *byte ^= key[key_idx];
    }
}

/// Scan all blk*.dat files in `blocks_dir` and build a hash-to-location index.
fn scan_blk_files(
    blocks_dir: &std::path::Path,
    expected_magic: &[u8; 4],
) -> anyhow::Result<(std::collections::HashMap<rustoshi_primitives::Hash256, BlkLocation>, [u8; 8])> {
    use rustoshi_primitives::{BlockHeader, Decodable};
    use std::io::{Read, Seek, SeekFrom};

    let xor_key = detect_xor_key(blocks_dir, expected_magic);
    let mut index = std::collections::HashMap::new();
    let mut file_num: u32 = 0;

    loop {
        let path = blocks_dir.join(format!("blk{:05}.dat", file_num));
        if !path.exists() {
            break;
        }

        let file = std::fs::File::open(&path)?;
        let file_len = file.metadata()?.len();
        let mut reader = std::io::BufReader::with_capacity(4 * 1024 * 1024, file);
        let mut pos: u64 = 0;
        let mut blocks_in_file = 0u32;

        while pos + 8 <= file_len {
            // Read magic + size
            let mut header = [0u8; 8];
            if reader.read_exact(&mut header).is_err() {
                break;
            }
            xor_deobfuscate(&mut header, pos, &xor_key);

            let magic = &header[0..4];
            let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

            // Check for zero padding at end of file
            if magic == [0, 0, 0, 0] || header == [0u8; 8] {
                break;
            }

            if magic != expected_magic {
                tracing::warn!(
                    "Bad magic at blk{:05}.dat offset {} ({:02x}{:02x}{:02x}{:02x}), skipping",
                    file_num, pos, magic[0], magic[1], magic[2], magic[3]
                );
                break;
            }

            if size == 0 || size > 4_000_000 {
                tracing::warn!(
                    "Invalid block size {} at blk{:05}.dat offset {}",
                    size, file_num, pos
                );
                break;
            }

            let block_offset = pos + 8; // offset of the raw block data

            // Read just the 80-byte header to get the block hash
            let mut header_bytes = [0u8; 80];
            if reader.read_exact(&mut header_bytes).is_err() {
                break;
            }
            xor_deobfuscate(&mut header_bytes, block_offset, &xor_key);
            let block_header = BlockHeader::deserialize(&header_bytes)?;
            let hash = block_header.block_hash();

            // Skip the rest of the block (size - 80 bytes already read)
            let remaining = size as u64 - 80;
            if reader.seek(SeekFrom::Current(remaining as i64)).is_err() {
                break;
            }

            index.insert(hash, BlkLocation {
                file_num,
                offset: block_offset,
                size,
            });

            blocks_in_file += 1;
            pos = block_offset + size as u64;
        }

        tracing::info!(
            "Scanned blk{:05}.dat: {} blocks (total index: {})",
            file_num, blocks_in_file, index.len()
        );
        file_num += 1;
    }

    if file_num == 0 {
        anyhow::bail!("No blk*.dat files found in {}", blocks_dir.display());
    }

    tracing::info!(
        "Block index built: {} blocks from {} files",
        index.len(), file_num
    );
    Ok((index, xor_key))
}

/// Read a single block from a blk*.dat file at the given location.
fn read_block_at(
    blocks_dir: &std::path::Path,
    loc: &BlkLocation,
    xor_key: &[u8; 8],
) -> anyhow::Result<rustoshi_primitives::Block> {
    use rustoshi_primitives::{Block, Decodable};
    use std::io::{Read, Seek, SeekFrom};

    let path = blocks_dir.join(format!("blk{:05}.dat", loc.file_num));
    let mut file = std::fs::File::open(&path)?;
    file.seek(SeekFrom::Start(loc.offset))?;

    let mut buf = vec![0u8; loc.size as usize];
    file.read_exact(&mut buf)?;
    xor_deobfuscate(&mut buf, loc.offset, xor_key);

    let block = Block::deserialize(&buf)?;
    Ok(block)
}

/// Run the block import from blk*.dat files.
/// Reads blocks from disk and feeds them to validation in height order.
fn run_import_from_blk_files(
    blocks_dir: &std::path::Path,
    params: &ChainParams,
    block_store: &BlockStore,
    chain_state: &mut ChainState,
    utxo_view: &mut rustoshi_storage::BlockStoreUtxoView<'_>,
    start_height: u32,
    coinstatsindex_enabled: bool,
    txospenderindex_enabled: bool,
    txindex_enabled: bool,
    blockfilterindex_enabled: bool,
) -> anyhow::Result<u32> {
    let magic = params.network_magic.0;
    tracing::info!("Scanning blk*.dat files in {} ...", blocks_dir.display());
    let (index, xor_key) = scan_blk_files(blocks_dir, &magic)?;

    let mut height = start_height + 1;
    let mut imported = 0u32;
    let import_start = std::time::Instant::now();
    let mut batch_start = std::time::Instant::now();

    loop {
        // Look up the expected block hash at this height from our header chain
        let hash = match block_store.get_hash_by_height(height) {
            Ok(Some(h)) => h,
            _ => {
                tracing::info!(
                    "No header at height {} — end of header chain. Imported {} blocks.",
                    height, imported
                );
                break;
            }
        };

        // Find the block in our blk file index
        let loc = match index.get(&hash) {
            Some(l) => l,
            None => {
                tracing::warn!(
                    "Block {} at height {} not found in blk files. Stopping import.",
                    hash, height
                );
                break;
            }
        };

        // Read and deserialize the block
        let block = read_block_at(blocks_dir, loc, &xor_key)?;

        // Store header
        if let Err(e) = block_store.put_header(&hash, &block.header) {
            tracing::error!("Failed to store header at height {}: {}", height, e);
        }

        // BIP-113: compute the median-time-past of the parent (current tip)
        // for `lock_time_cutoff` in `is_final_tx`.  Returns 0 near genesis
        // (fewer than 11 ancestors), which matches Core's behaviour.
        let prev_block_mtp =
            compute_mtp_via_store(block_store, &chain_state.tip_hash())
                .map_err(|e| anyhow::anyhow!("import aborted (gate 6): {}", e))?
                .unwrap_or(0);

        // Finding 16 (BIP-94 timewarp): real parent timestamp for the gate.
        let prev_timestamp =
            parent_timestamp_for_connect(block_store, &block.header.prev_block_hash)
                .map_err(|e| anyhow::anyhow!("import aborted (gate 6): {}", e))?;

        // Finding 4 (assumevalid): import path has no live header_sync, so
        // we conservatively verify all scripts (correct; faster paths use
        // compute_skip_scripts with a real best_header_hash).
        let skip_scripts = false;

        // Validate and process (f_requested=true: import-from-Core-datadir is
        // a requested/trusted path — no fTooFarAhead guard needed).
        let seq_ctx = rustoshi_storage::StoreSeqLockCtx::new(&block_store);
        // bad-diffbits (Core ContextualCheckBlockHeader, validation.cpp:4088;
        // Core's -loadblock import goes through the same AcceptBlock path).
        // process_block passes expected_bits = None, so without this an
        // imported block's nBits was never compared with GetNextWorkRequired.
        let gate = diffbits_gate_to_validation(
            check_connect_diffbits(block_store, &block.header, params),
            &hash,
            height,
        );
        let undo = match gate.and_then(|()| chain_state.process_block_with_seq_ctx(&block, utxo_view, prev_block_mtp, true, rustoshi_consensus::current_time_secs(), &seq_ctx, skip_scripts, prev_timestamp)) {
            Ok((u, _fees)) => u,
            Err(e) => {
                tracing::error!("Block validation failed at height {}: {}", height, e);
                break;
            }
        };

        // Store block index entry so getblockheader can return correct height/nTx/chainwork.
        {
            let prev_work = if block.header.prev_block_hash != Hash256::ZERO {
                block_store
                    .get_block_index(&block.header.prev_block_hash)
                    .ok()
                    .flatten()
                    .map(|e| ChainWork::from_be_bytes(e.chain_work))
                    .unwrap_or(ChainWork::ZERO)
            } else {
                ChainWork::ZERO
            };
            let this_work = prev_work.saturating_add(&get_block_proof(block.header.bits));
            let mut status = BlockStatus::new();
            status.set(BlockStatus::VALID_SCRIPTS);
            status.set(BlockStatus::HAVE_DATA);
            let entry = BlockIndexEntry {
                height,
                status,
                n_tx: block.transactions.len() as u32,
                timestamp: block.header.timestamp,
                bits: block.header.bits,
                nonce: block.header.nonce,
                version: block.header.version,
                prev_hash: block.header.prev_block_hash,
                chain_work: this_work.0,
            };
            if let Err(e) = block_store.put_block_index(&hash, &entry) {
                tracing::error!("Failed to store block index at height {}: {}", height, e);
            }
        }

        // Pattern C0 (txindex-on-connect): persist tx_index for every tx so
        // that getrawtransaction works post-IBD. See write_tx_index_entries
        // for the Core reference + audit-doc citation.
        write_tx_index_entries(block_store, txindex_enabled, &block, hash, height);

        // BIP-157/158 block filter index — FIX-69 W121 BUG-16.  Build and
        // persist the basic GCS filter + filter header for this block so
        // that /rest/blockfilter, /rest/blockfilterheaders, and (when wired
        // upstream) BIP-157 P2P serving can respond. Mirrors Core
        // `BlockFilterIndex::CustomAppend` fired from BaseIndex::BlockConnected.
        write_block_filter_index(block_store, blockfilterindex_enabled, &block, height, &undo);

        // Coinstatsindex — maintain the per-height running MuHash + UTXO-set
        // counts on the PRIMARY connect path (same as txindex/blockfilterindex)
        // so `gettxoutsetinfo <height>` answers after a blk-file import / IBD.
        // Counterpart to Core's CoinStatsIndex::CustomAppend on BlockConnected.
        write_coinstats_index(
            block_store,
            coinstatsindex_enabled,
            params.genesis_hash,
            &block,
            height,
            &undo,
        );

        // Txospenderindex — record spends on the blk-file import path. See
        // `write_txospender_index` (TxoSpenderIndex::CustomAppend).
        write_txospender_index(
            block_store,
            txospenderindex_enabled,
            &block,
            height,
            hash,
        );

        // Flush UTXO cache if needed
        if utxo_view.needs_flush() {
            let cache_mb = utxo_view.estimated_memory() / (1024 * 1024);
            let entries = utxo_view.cache_len();
            if let Err(e) = utxo_view.flush() {
                // Gate 6: AbortNode has latched; stop instead of importing on
                // top of a chainstate whose last flush did not land.
                anyhow::bail!("import aborted (gate 6): UTXO cache flush failed: {}", e);
            } else {
                tracing::info!(
                    "UTXO cache flushed: {} entries, ~{} MiB at height {}",
                    entries, cache_mb, height
                );
            }
        }

        // Update database tip
        if let Err(e) = block_store.set_best_block(&hash, height) {
            tracing::error!("Failed to update best block: {}", e);
        }

        imported += 1;
        height += 1;

        // Progress logging every 1000 blocks
        if imported.is_multiple_of(1000) {
            let elapsed = batch_start.elapsed();
            let bps = 1000.0 / elapsed.as_secs_f64();
            let total_elapsed = import_start.elapsed();
            tracing::info!(
                "Import progress: height {} ({} blocks imported, {:.0} blocks/sec, {:.0} blocks/min, elapsed {:.1}s)",
                height - 1,
                imported,
                bps,
                bps * 60.0,
                total_elapsed.as_secs_f64(),
            );
            batch_start = std::time::Instant::now();
        }
    }

    let total_elapsed = import_start.elapsed();
    if imported > 0 {
        let bps = imported as f64 / total_elapsed.as_secs_f64();
        tracing::info!(
            "Import complete: {} blocks in {:.1}s ({:.0} blocks/sec, {:.0} blocks/min)",
            imported,
            total_elapsed.as_secs_f64(),
            bps,
            bps * 60.0,
        );
    }

    Ok(imported)
}

/// Run the block import from stdin in framed format.
/// Frame: [4 bytes height LE] [4 bytes size LE] [size bytes raw block data]
fn run_import_from_stdin(
    params: &ChainParams,
    block_store: &BlockStore,
    chain_state: &mut ChainState,
    utxo_view: &mut rustoshi_storage::BlockStoreUtxoView<'_>,
    start_height: u32,
    coinstatsindex_enabled: bool,
    txospenderindex_enabled: bool,
    txindex_enabled: bool,
    blockfilterindex_enabled: bool,
) -> anyhow::Result<u32> {
    use rustoshi_primitives::{Block, Decodable};
    use std::io::Read;

    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::with_capacity(4 * 1024 * 1024, stdin.lock());

    let mut imported = 0u32;
    let import_start = std::time::Instant::now();
    let mut batch_start = std::time::Instant::now();

    tracing::info!("Reading blocks from stdin (framed format) starting after height {} ...", start_height);

    loop {
        // Read frame header: [4B height LE][4B size LE]
        let mut frame_header = [0u8; 8];
        match reader.read_exact(&mut frame_header) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                tracing::info!("End of stdin stream.");
                break;
            }
            Err(e) => return Err(e.into()),
        }

        let frame_height = u32::from_le_bytes([
            frame_header[0], frame_header[1], frame_header[2], frame_header[3],
        ]);
        let frame_size = u32::from_le_bytes([
            frame_header[4], frame_header[5], frame_header[6], frame_header[7],
        ]);

        if frame_size == 0 || frame_size > 4_000_000 {
            anyhow::bail!("Invalid frame size {} at height {}", frame_size, frame_height);
        }

        // Skip blocks we already have
        if frame_height <= start_height {
            // Seek past the block data
            let mut remaining = frame_size as usize;
            let mut skip_buf = [0u8; 8192];
            while remaining > 0 {
                let to_read = std::cmp::min(remaining, skip_buf.len());
                reader.read_exact(&mut skip_buf[..to_read])?;
                remaining -= to_read;
            }
            continue;
        }

        // Read block data
        let mut block_data = vec![0u8; frame_size as usize];
        reader.read_exact(&mut block_data)?;

        let block = Block::deserialize(&block_data)?;
        let hash = block.block_hash();

        // Store header + height index if not already stored
        if let Err(e) = block_store.put_header(&hash, &block.header) {
            tracing::error!("Failed to store header at height {}: {}", frame_height, e);
        }
        if let Err(e) = block_store.put_height_index(frame_height, &hash) {
            tracing::error!("Failed to store height index at height {}: {}", frame_height, e);
        }

        // BIP-113: compute the median-time-past of the parent (current tip)
        // so `is_final_tx` uses the right `lock_time_cutoff` once CSV is
        // active.  Returns 0 near genesis (matches Core).
        let prev_block_mtp =
            compute_mtp_via_store(block_store, &chain_state.tip_hash())
                .map_err(|e| anyhow::anyhow!("import aborted (gate 6): {}", e))?
                .unwrap_or(0);

        // Finding 16 (BIP-94 timewarp): real parent timestamp for the gate.
        let prev_timestamp =
            parent_timestamp_for_connect(block_store, &block.header.prev_block_hash)
                .map_err(|e| anyhow::anyhow!("import aborted (gate 6): {}", e))?;

        // Finding 4 (assumevalid): import path has no live header_sync, so
        // we conservatively verify all scripts.
        let skip_scripts = false;

        // Validate and process (f_requested=true: snapshot-import is a
        // requested/trusted path — no fTooFarAhead guard needed).
        let seq_ctx = rustoshi_storage::StoreSeqLockCtx::new(&block_store);
        // bad-diffbits: same backstop as the blk-file import above.
        let gate = diffbits_gate_to_validation(
            check_connect_diffbits(block_store, &block.header, params),
            &hash,
            frame_height,
        );
        let undo = match gate.and_then(|()| chain_state.process_block_with_seq_ctx(&block, utxo_view, prev_block_mtp, true, rustoshi_consensus::current_time_secs(), &seq_ctx, skip_scripts, prev_timestamp)) {
            Ok((u, _fees)) => u,
            Err(e) => {
                tracing::error!("Block validation failed at height {}: {}", frame_height, e);
                break;
            }
        };

        // Store block index entry so getblockheader can return correct height/nTx/chainwork.
        {
            let prev_work = if block.header.prev_block_hash != Hash256::ZERO {
                block_store
                    .get_block_index(&block.header.prev_block_hash)
                    .ok()
                    .flatten()
                    .map(|e| ChainWork::from_be_bytes(e.chain_work))
                    .unwrap_or(ChainWork::ZERO)
            } else {
                ChainWork::ZERO
            };
            let this_work = prev_work.saturating_add(&get_block_proof(block.header.bits));
            let mut status = BlockStatus::new();
            status.set(BlockStatus::VALID_SCRIPTS);
            status.set(BlockStatus::HAVE_DATA);
            let entry = BlockIndexEntry {
                height: frame_height,
                status,
                n_tx: block.transactions.len() as u32,
                timestamp: block.header.timestamp,
                bits: block.header.bits,
                nonce: block.header.nonce,
                version: block.header.version,
                prev_hash: block.header.prev_block_hash,
                chain_work: this_work.0,
            };
            if let Err(e) = block_store.put_block_index(&hash, &entry) {
                tracing::error!("Failed to store block index at height {}: {}", frame_height, e);
            }
        }

        // Pattern C0 (txindex-on-connect): persist tx_index for every tx in
        // this block so getrawtransaction works post-IBD. See
        // `write_tx_index_entries` for the Core reference + audit-doc citation.
        write_tx_index_entries(block_store, txindex_enabled, &block, hash, frame_height);

        // BIP-157/158 block filter index — FIX-69 W121 BUG-16.
        // See `write_block_filter_index` for the Core reference.
        write_block_filter_index(block_store, blockfilterindex_enabled, &block, frame_height, &undo);

        // Coinstatsindex — PRIMARY connect path (same as txindex/blockfilterindex).
        // See `write_coinstats_index` for the Core reference.
        write_coinstats_index(
            block_store,
            coinstatsindex_enabled,
            params.genesis_hash,
            &block,
            frame_height,
            &undo,
        );

        // Txospenderindex — record spends on the framed-import path. See
        // `write_txospender_index` (TxoSpenderIndex::CustomAppend).
        write_txospender_index(
            block_store,
            txospenderindex_enabled,
            &block,
            frame_height,
            hash,
        );

        // Flush UTXO cache if needed
        if utxo_view.needs_flush() {
            let cache_mb = utxo_view.estimated_memory() / (1024 * 1024);
            let entries = utxo_view.cache_len();
            if let Err(e) = utxo_view.flush() {
                // Gate 6: AbortNode has latched; stop instead of importing on
                // top of a chainstate whose last flush did not land.
                anyhow::bail!("import aborted (gate 6): UTXO cache flush failed: {}", e);
            } else {
                tracing::info!(
                    "UTXO cache flushed: {} entries, ~{} MiB at height {}",
                    entries, cache_mb, frame_height
                );
            }
        }

        // Update database tip
        if let Err(e) = block_store.set_best_block(&hash, frame_height) {
            tracing::error!("Failed to update best block: {}", e);
        }

        imported += 1;

        // Progress logging every 1000 blocks
        if imported.is_multiple_of(1000) {
            let elapsed = batch_start.elapsed();
            let bps = 1000.0 / elapsed.as_secs_f64();
            let total_elapsed = import_start.elapsed();
            tracing::info!(
                "Import progress: height {} ({} blocks imported, {:.0} blocks/sec, {:.0} blocks/min, elapsed {:.1}s)",
                frame_height,
                imported,
                bps,
                bps * 60.0,
                total_elapsed.as_secs_f64(),
            );
            batch_start = std::time::Instant::now();
        }
    }

    let total_elapsed = import_start.elapsed();
    if imported > 0 {
        let bps = imported as f64 / total_elapsed.as_secs_f64();
        tracing::info!(
            "Import complete: {} blocks in {:.1}s ({:.0} blocks/sec, {:.0} blocks/min)",
            imported,
            total_elapsed.as_secs_f64(),
            bps,
            bps * 60.0,
        );
    }

    Ok(imported)
}

// ============================================================
// MAIN ENTRY POINT
// ============================================================

/// Apply settings parsed from `--conf` over an existing `Cli`, but only for
/// values that the user hasn't already set explicitly on the command line.
///
/// We do this by re-parsing the CLI from a synthesized argv where the
/// conf-file values are inserted *before* the user's argv tokens; clap's
/// "later wins" precedence then ensures CLI flags override the config file.
/// Because that approach is fragile across long-flag names, we instead apply
/// each conf field manually below — it's a finite list and matches Bitcoin
/// Core's bitcoind.cpp behavior of merging only specific known keys.
fn apply_conf_to_cli(cli: &mut Cli, conf: &ConfFile, raw_argv: &[String]) {
    fn was_set(argv: &[String], long: &str) -> bool {
        // Crude detector: any token equal to `--<long>`, `--<long>=...`, or
        // bitcoind-style `-<long>`/`-<long>=...`.
        let dd = format!("--{}", long);
        let dd_eq = format!("--{}=", long);
        let single = format!("-{}", long);
        let single_eq = format!("-{}=", long);
        argv.iter().any(|a| {
            a == &dd || a == &single || a.starts_with(&dd_eq) || a.starts_with(&single_eq)
        })
    }

    // Strings
    macro_rules! merge_str {
        ($field:ident, $key:expr) => {
            if !was_set(raw_argv, $key) {
                if let Some(v) = conf.get($key) {
                    cli.$field = v.to_string();
                }
            }
        };
    }
    macro_rules! merge_opt_str {
        ($field:ident, $key:expr) => {
            if !was_set(raw_argv, $key) {
                if let Some(v) = conf.get($key) {
                    cli.$field = Some(v.to_string());
                }
            }
        };
    }
    macro_rules! merge_bool {
        ($field:ident, $key:expr) => {
            if !was_set(raw_argv, $key) {
                if let Some(v) = conf.get_bool($key) {
                    cli.$field = v;
                }
            }
        };
    }

    merge_str!(network, "network");
    merge_str!(datadir, "datadir");
    merge_str!(rpcbind, "rpcbind");
    merge_opt_str!(rpcuser, "rpcuser");
    merge_opt_str!(rpcpassword, "rpcpassword");
    merge_opt_str!(rpc_tls_cert, "rpc-tls-cert");
    merge_opt_str!(rpc_tls_key, "rpc-tls-key");
    merge_bool!(listen, "listen");
    merge_bool!(peerbloomfilters, "peerbloomfilters");
    // FIX-88 W121 G29/G30: conf-file plumbing for the new compact-filter flags.
    if !was_set(raw_argv, "blockfilterindex") {
        if let Some(v) = conf.get("blockfilterindex") {
            cli.blockfilterindex = v.to_string();
        }
    }
    merge_bool!(peerblockfilters, "peerblockfilters");
    if !was_set(raw_argv, "port") {
        if let Some(v) = conf.get("port") {
            if let Ok(p) = v.parse::<u16>() {
                cli.port = Some(p);
            }
        }
    }
    // Core -externalip / -discover from the conf file (CLI wins).
    if !was_set(raw_argv, "externalip") {
        if let Some(v) = conf.get("externalip") {
            cli.externalip = v.split(',').map(|s| s.trim().to_string()).collect();
        }
    }
    if !was_set(raw_argv, "discover") {
        if let Some(v) = conf.get("discover") {
            cli.discover = Some(!matches!(v.trim(), "0" | "false" | "no" | "off"));
        }
    }
    if !was_set(raw_argv, "maxconnections") {
        if let Some(v) = conf.get("maxconnections") {
            if let Ok(n) = v.parse::<usize>() {
                cli.maxconnections = n;
            }
        }
    }
    // `-connect` is repeatable on the CLI (Vec). From a conf file we accept a
    // single `connect=` line, optionally comma-separated, applied only when no
    // CLI `--connect` was given.
    if !was_set(raw_argv, "connect") {
        if let Some(v) = conf.get("connect") {
            cli.connect = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    merge_bool!(nodnsseed, "nodnsseed");
    merge_bool!(nofixedseeds, "nofixedseeds");
    merge_bool!(txindex, "txindex");
    merge_bool!(coinstatsindex, "coinstatsindex");
    merge_str!(loglevel, "loglevel");
    if !was_set(raw_argv, "metrics-port") && !was_set(raw_argv, "metrics_port") {
        if let Some(v) = conf.get("metrics_port") {
            if let Ok(p) = v.parse::<u16>() {
                cli.metrics_port = p;
            }
        }
    }
    merge_str!(metricsbind, "metricsbind");
    if !was_set(raw_argv, "p2p-watchdog-secs") && !was_set(raw_argv, "p2p_watchdog_secs") {
        if let Some(v) = conf.get("p2p_watchdog_secs") {
            if let Ok(n) = v.parse::<u64>() {
                cli.p2p_watchdog_secs = n;
            }
        }
    }
    if !was_set(raw_argv, "prune") {
        if let Some(v) = conf.get("prune") {
            if let Ok(n) = v.parse::<u64>() {
                cli.prune = Some(n);
            }
        }
    }
    merge_bool!(daemon, "daemon");
    merge_bool!(no_historical_backfill, "no-historical-backfill");
    merge_opt_str!(pidfile, "pidfile");
    merge_opt_str!(debug_categories, "debug");
    merge_bool!(printtoconsole, "printtoconsole");
    merge_opt_str!(debuglogfile, "debuglogfile");
    merge_bool!(rest, "rest");
    merge_opt_str!(restbind, "restbind");
    merge_opt_str!(asmap, "asmap");
    // W117 BUG-2 proxy wiring — Bitcoin Core compatible flag names.
    merge_opt_str!(proxy, "proxy");
    merge_opt_str!(onion, "onion");
    merge_opt_str!(i2psam, "i2psam");
    merge_bool!(cjdnsreachable, "cjdnsreachable");
    if !was_set(raw_argv, "par") {
        if let Some(v) = conf.get("par") {
            if let Ok(n) = v.parse::<i32>() {
                cli.par = n;
            }
        }
    }
}

/// Locate a config file path: explicit `--conf`, then `<datadir>/rustoshi.conf`,
/// then `~/.rustoshi/rustoshi.conf`.  Returns `None` if none of the candidates
/// exist (so a missing config file is non-fatal — Core behaves the same).
fn find_conf_file(cli: &Cli) -> Option<PathBuf> {
    if let Some(p) = &cli.conf {
        // Explicit path: require it to exist (mirrors Core's `-conf` strictness)
        let path = PathBuf::from(p);
        return path.exists().then_some(path);
    }
    let datadir = resolve_base_datadir(&cli.datadir);
    let candidate = datadir.join("rustoshi.conf");
    if candidate.exists() {
        return Some(candidate);
    }
    if let Ok(home) = std::env::var("HOME") {
        let alt = PathBuf::from(home).join(".rustoshi").join("rustoshi.conf");
        if alt.exists() {
            return Some(alt);
        }
    }
    None
}

fn main() -> anyhow::Result<()> {
    let raw_argv: Vec<String> = std::env::args().collect();
    let mut cli = Cli::parse();

    // SwiftSync batch pass: a self-contained offline command. It touches no
    // datadir, config file, network or RPC, so it dispatches before any of
    // that is set up.
    if let Some(Commands::SwiftsyncPass(args)) = &cli.command {
        std::process::exit(swiftsync::run(args.clone()));
    }

    // Merge config-file values BEFORE we daemonize / start the runtime, so
    // `-daemon=1` in the conf file works the same as on the CLI.
    if let Some(conf_path) = find_conf_file(&cli) {
        match ConfFile::load(&conf_path) {
            Ok(conf) => {
                apply_conf_to_cli(&mut cli, &conf, &raw_argv);
                // We can't log via tracing yet — buffer this for after init.
                eprintln!("rustoshi: loaded config from {}", conf_path.display());
            }
            Err(e) => {
                eprintln!(
                    "rustoshi: failed to load conf file {}: {}",
                    conf_path.display(),
                    e
                );
            }
        }
    }

    // Daemonize (if requested) BEFORE constructing the tokio runtime; tokio's
    // IO driver does not survive a fork.
    if cli.daemon {
        if let Err(e) = daemonize() {
            eprintln!("rustoshi: -daemon: {}", e);
            std::process::exit(1);
        }
    }

    // Now build the tokio runtime and run the async body.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main(cli))
}

/// Split a single `--dbcache` budget (MiB) into the RocksDB shared block cache
/// and the in-memory coins cache, mirroring blockbrew's RocksDB-aware 80/20
/// split (`blockbrew/cmd/blockbrew/main.go:computeCacheSplit`) and the spirit
/// of Bitcoin Core's `kernel::CacheSizes` ("DB caches get a share, the rest
/// goes to the coins cache", `bitcoin-core/src/kernel/caches.h`). A RocksDB
/// backing store (unlike Core's leveldb) serves hot UTXO reads from its block
/// cache, so the block cache earns a real 20% share rather than Core's tiny
/// fixed caps.
///
/// Returns `(block_cache_bytes, coins_cache_bytes)`, summing to exactly the
/// (clamped) total. Clamped to [4, 65536] MiB so a fat-fingered `--dbcache=0`
/// cannot zero a cache. For the default 2560 MiB: 512 MiB block + 2048 MiB
/// coins — byte-for-byte the prior hardcoded-512-block + 2048-coins behavior.
/// Make the baked assumeUTXO base-tail bands retroactive.
///
/// Snapshot activation persists a band via `put_base_tail_headers`, but that
/// only runs at activation. Datadirs activated before the bands existed have no
/// stored header for their own snapshot base, so
/// `header_context::degrade_at_snapshot_base` resolves its nBits to `None` and
/// (since 2026-08-09) REFUSES the header rather than skipping the difficulty
/// check. Backfilling here gives those datadirs the same ancestry a fresh
/// snapshot boot gets.
///
/// Deliberately conservative — it writes only when BOTH hold:
///   * the height index already maps the base's height to the base's hash, i.e.
///     this base really is on our active chain (never trust the entry alone);
///   * the base's header is genuinely absent.
///
/// Failures are logged, not fatal: an unwritable band leaves the node exactly
/// where it was, and the difficulty gate stays fail-closed either way.
fn backfill_assumeutxo_base_tails(
    block_store: &rustoshi_storage::BlockStore,
    params: &ChainParams,
) {
    for assume in &params.assumeutxo_data {
        if assume.base_tail_headers.is_empty() {
            continue;
        }
        // Is this base on OUR chain?
        match block_store.get_hash_by_height(assume.height) {
            Ok(Some(h)) if h == assume.blockhash => {}
            Ok(Some(_)) => continue, // different chain at that height -- leave it
            Ok(None) => continue,    // we do not have that height at all
            Err(e) => {
                tracing::warn!(
                    "assumeutxo tail backfill: height-index read failed at {}: {}",
                    assume.height,
                    e
                );
                continue;
            }
        }
        // Already have the base's header? Then the band is already in place.
        match block_store.get_header(&assume.blockhash) {
            Ok(Some(_)) => continue,
            Err(e) => {
                tracing::warn!(
                    "assumeutxo tail backfill: header read failed for base {}: {}",
                    assume.blockhash,
                    e
                );
                continue;
            }
            Ok(None) => {}
        }
        match block_store.put_base_tail_headers(assume.height, &assume.base_tail_headers) {
            Ok(()) => tracing::info!(
                "assumeutxo tail backfill: persisted {} headers ending at base {} (height {}) -- \
                 this datadir was snapshot-activated before the bands were baked in, so the \
                 bad-diffbits retarget walk had no pre-base ancestry",
                assume.base_tail_headers.len(),
                assume.blockhash,
                assume.height,
            ),
            Err(e) => tracing::warn!(
                "assumeutxo tail backfill: put_base_tail_headers failed for base {} (height {}): \
                 {} -- continuing; the difficulty gate remains fail-closed",
                assume.blockhash,
                assume.height,
                e
            ),
        }
    }
}

fn split_dbcache(dbcache_mib: usize) -> (usize, usize) {
    let mib = dbcache_mib.clamp(4, 65536);
    let total = mib * 1024 * 1024;
    let block = total / 5; // 20% -> RocksDB shared block cache
    let coins = total - block; // 80% -> in-memory coins cache
    (block, coins)
}

/// The peer config's connection caps for `--maxconnections`: outbound
/// targets, inbound cap, total budget and offline mode, all derived from the
/// one budget as Core's `CConnman::Init` does (net.h:1106-1110). `async_main`
/// builds its `PeerManagerConfig` on top of this. It used to set full-relay
/// to `maxconnections - 2` with maxconnections defaulting to 8 (so mainnet
/// held only 6 full-relay outbound) and left the inbound cap at 114 for
/// every budget.
fn connection_budget_config(cli: &Cli) -> PeerManagerConfig {
    PeerManagerConfig::with_max_connections(cli.maxconnections)
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    // Resolve network early so we can place the debug log under the
    // network-specific data directory.
    let mut params = match cli.network.as_str() {
        "mainnet" | "main" => ChainParams::mainnet(),
        "testnet3" | "testnet" => ChainParams::testnet3(),
        "testnet4" => ChainParams::testnet4(),
        "signet" => ChainParams::signet(),
        "regtest" => ChainParams::regtest(),
        _ => anyhow::bail!("Unknown network: {}", cli.network),
    };

    // HASHHOG_CAMPAIGN_ASSUMEUTXO — hashhog-only campaign snapshot-table
    // extension (NOT a Bitcoin Core mechanism). See
    // receipts/CAMPAIGN-SNAPSHOT-TABLE-SPEC.md (meta-repo) and
    // `rustoshi_consensus::campaign_assumeutxo` for the full contract.
    // Unset/empty (the default, production case): `load_and_merge` returns
    // `Ok(None)` after a single `env::var` call -- no file I/O, no mutation
    // of `params.assumeutxo_data`. This keeps the flag mainnet-inert.
    match rustoshi_consensus::campaign_assumeutxo::load_and_merge(&mut params) {
        Ok(Some(loaded)) => {
            // Loud, greppable startup banner -- fleet-monitor alerts if this
            // ever shows up in a production log (spec's "Security note" item 3).
            let heights: Vec<String> =
                loaded.entries.iter().map(|e| e.height.to_string()).collect();
            eprintln!(
                "[CAMPAIGN-ASSUMEUTXO] loaded {} entries from {} heights=[{}]",
                loaded.entries.len(),
                loaded.path,
                heights.join(",")
            );
        }
        Ok(None) => {}
        Err(e) => {
            // Malformed/unreadable campaign file, or a collision with a
            // built-in entry: refuse to start rather than silently running
            // with a partial or untrusted table.
            anyhow::bail!("HASHHOG_CAMPAIGN_ASSUMEUTXO: refusing to start: {e}");
        }
    }

    // `--assumevalid=<hex|0>` override (mainnet-history replay harness /
    // full-history script verification). `=0` disables the assumevalid skip so
    // the faithful 5-condition gate always returns false (full verify).
    if let Some(ref av) = cli.assumevalid {
        apply_assumevalid_override(&mut params, av)?;
    }

    // Resolve datadirs eagerly so we can write the PID file + debug log.
    let base_datadir = resolve_base_datadir(&cli.datadir);
    std::fs::create_dir_all(&base_datadir)?;
    let datadir = resolve_datadir(&cli.datadir, &params);
    std::fs::create_dir_all(&datadir)?;

    // ---------- LOGGING SETUP ----------
    //
    // Build an EnvFilter from `loglevel`, then layer `-debug=<cat>` directives
    // on top.  `RUST_LOG` (if present) wins over both, matching the original
    // behavior.
    // Track the debug categories enabled at startup (from `-debug=<cat>`), so
    // we can seed the live `logging` RPC active-category set with them. Honor
    // Core's `0`/`none` reset: those tokens clear the set even if other
    // categories appear in the same `-debug` spec.
    let mut startup_categories: Vec<String> = Vec::new();
    let base_filter = match std::env::var("RUST_LOG") {
        Ok(env) => EnvFilter::try_new(env)
            .unwrap_or_else(|_| EnvFilter::new(&cli.loglevel)),
        Err(_) => {
            let mut spec = cli.loglevel.clone();
            if let Some(ref dbg) = cli.debug_categories {
                let (extra, unknown) = debug_categories_to_directives(dbg);
                if !extra.is_empty() {
                    spec.push(',');
                    spec.push_str(&extra);
                }
                for cat in &unknown {
                    eprintln!("rustoshi: -debug: unknown category '{}'", cat);
                }
                // Record the recognized startup categories for the logging RPC.
                // A `0`/`none`/`false`/`off` token resets to empty (Core idiom),
                // matching `debug_categories_to_directives` returning no
                // directives for that case.
                let mut reset_all = false;
                for tok in dbg.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let lc = tok.to_ascii_lowercase();
                    if matches!(lc.as_str(), "0" | "none" | "false" | "off") {
                        reset_all = true;
                    } else if rustoshi_rpc::logging::is_all_token(&lc) {
                        startup_categories =
                            rustoshi_rpc::logging::LOG_CATEGORIES
                                .iter()
                                .map(|s| s.to_string())
                                .collect();
                    } else if rustoshi_rpc::logging::is_known_category(&lc)
                        && !startup_categories.contains(&lc)
                    {
                        startup_categories.push(lc);
                    }
                }
                if reset_all {
                    startup_categories.clear();
                }
            }
            EnvFilter::try_new(&spec).unwrap_or_else(|_| EnvFilter::new(&cli.loglevel))
        }
    };

    let log_file_path = match &cli.debuglogfile {
        Some(p) => PathBuf::from(p),
        None => datadir.join("debug.log"),
    };
    let log_file = ReopenableLogFile::new(log_file_path.clone())
        .map_err(|e| anyhow::anyhow!("open debug log {}: {}", log_file_path.display(), e))?;

    // Wrap the env-filter in a reload layer so the `logging` RPC can toggle
    // debug categories at runtime (Core parity: mutating
    // `BCLog::Logger::m_categories` in place — the toggle actually starts/stops
    // that category's logs, no restart, no snapshot). The reload handle's
    // subscriber type parameter is unnameable here, so we erase it behind a
    // closure handed to `EnvFilterReloadControl`.
    let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(base_filter);

    // Compose stdout + file layers.  We use registry+layers so we can add a
    // file writer on top of the optional stdout writer.
    let file_layer = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(false)
        .with_writer(log_file.clone());
    let registry = tracing_subscriber::registry()
        .with(filter_layer)
        .with(file_layer);
    if cli.printtoconsole && !cli.daemon {
        let stdout_layer = tracing_subscriber::fmt::layer()
            .with_target(false);
        registry.with(stdout_layer).init();
    } else {
        registry.init();
    }

    // Install the live-log-control hook for the `logging` RPC: rebuilds the
    // EnvFilter from the active-category set and reloads it into the running
    // subscriber on each toggle. Seed the active set with the `-debug` startup
    // categories so `logging` (no args) reports them as already-on.
    {
        let base_loglevel = cli.loglevel.clone();
        let reload = move |filter: EnvFilter| {
            // A reload failure means the subscriber was dropped (shutdown); in
            // that case the toggle is moot, so swallow the error.
            let _ = reload_handle.reload(filter);
        };
        let control = ops::EnvFilterReloadControl::new(
            base_loglevel,
            Box::new(reload),
        );
        rustoshi_rpc::logging::install_control(Box::new(control), &startup_categories);
    }

    tracing::info!("Rustoshi v{}", env!("CARGO_PKG_VERSION"));
    tracing::info!("Debug log: {}", log_file_path.display());
    if cli.daemon {
        tracing::info!("Running as daemon (forked, stdio detached)");
    }

    tracing::info!("Network: {:?}", params.network_id);
    tracing::info!("Genesis: {}", params.genesis_hash);

    // `--par=<n>`: size the process-wide script-check pool before any
    // ConnectBlock. Core logs extra workers (`worker_threads_num`); we do the
    // same (total threads minus the master/caller slot).
    let script_threads = init_script_check_threads(cli.par);
    tracing::info!(
        "Script verification uses {} additional threads (--par={})",
        script_threads.saturating_sub(1),
        cli.par
    );

    // ---------- SCRIPTS-ON EVIDENCE BANNER ----------
    //
    // Read off the EFFECTIVE `params` -- the very binding the connect loop
    // hands to `compute_skip_scripts` (see the two call sites in the
    // validation-interval and P2P-drain arms below), which forwards it to
    // `rustoshi_consensus::should_skip_scripts`. That gate's condition 1
    // returns `false` the moment either `assumed_valid_block` or
    // `assumed_valid_height` is `None`, so with both cleared EVERY connected
    // block has all of its input scripts verified. `params` is never rebuilt
    // after `apply_assumevalid_override` ran above; the clones handed to
    // `ChainState::new`, `RpcState`, and `PeerManager::new_with_netgroup` all
    // carry the cleared fields.
    //
    // The `cli.assumevalid.is_some()` conjunct is what makes this line
    // DISCRIMINATING rather than decorative: regtest has no built-in
    // assumevalid at all, so the effective-params test alone would print on a
    // plain regtest run and prove nothing. Both halves together say "the flag
    // was supplied AND it reached the params the gate reads".
    //
    // Consumed by the boundary campaign's ack check:
    // tools/lib/campaign-impl-lib.sh `_campaign_scripts_on_ack_re` (meta-repo).
    if cli.assumevalid.is_some()
        && params.assumed_valid_block.is_none()
        && params.assumed_valid_height.is_none()
    {
        tracing::info!(
            "assumevalid DISABLED (--assumevalid=0): verifying ALL scripts from genesis"
        );
    }

    // ---------- PID FILE ----------
    let pid_path = match &cli.pidfile {
        Some(p) => PathBuf::from(p),
        None => datadir.join("rustoshi.pid"),
    };
    if let Err(e) = write_pid_file(&pid_path) {
        tracing::warn!("Failed to write PID file {}: {}", pid_path.display(), e);
    } else {
        tracing::info!("PID {} written to {}", std::process::id(), pid_path.display());
    }

    // Handle subcommands
    if let Some(cmd) = &cli.command {
        match cmd {
            Commands::Reindex => {
                // HONEST PROGRESS: full block-index rebuild from blk*.dat is
                // out of scope for this op-parity pass.  We still parse the
                // flag, log what would happen, and exit cleanly — same as
                // before, but with operator-visible context so it doesn't
                // look like a successful no-op reindex.
                tracing::warn!(
                    "Reindex requested. NOT YET IMPLEMENTED: rustoshi does not currently \
                     rebuild the block index from blk*.dat. To resync from scratch use \
                     `rustoshi resync` (also stubbed) or stop the node, delete the \
                     `chainstate` directory under `{}`, and restart. \
                     Tracking issue: rustoshi#TODO-reindex.",
                    datadir.display()
                );
                remove_pid_file(&pid_path);
                return Ok(());
            }
            Commands::Resync => {
                tracing::warn!("Resync requested - not yet implemented");
                remove_pid_file(&pid_path);
                return Ok(());
            }
            // Dispatched (and exited) at the top of `main`.
            Commands::SwiftsyncPass(_) => unreachable!("swiftsync-pass dispatches in main"),
        }
    }

    // (datadir + base_datadir already resolved above for PID/log setup)
    tracing::info!("Data directory: {}", datadir.display());

    // Open database with IBD-tuned RocksDB settings:
    //   - 512 MiB shared block cache (vs the 64 MiB default in `ChainDb::open`)
    //   - 64 MiB write buffer per CF, 128 MiB for CF_UTXO
    //   - 4 background jobs (parallel compaction)
    //   - level_compaction_dynamic_level_bytes for better space-amp on a
    //     growing UTXO set
    //
    // `ChainDb::open_optimized` was added in March 2026 (commit e8c9ec2,
    // "rocksdb performance tuning for IBD workloads") but never wired in.
    // The unoptimized defaults (64 MiB block cache vs ~14 GB chainstate at
    // height 367k, 1 background job for compaction) caused IBD pace to
    // decay from ~430 blocks/min → ~30 blocks/min between days 1 and 2
    // of the 2026-05-26 re-IBD: each 2,000-block flush grew from ~2 min
    // (h=170k) to ~87 min (h=367k) as the cache filled with 11M entries
    // and every UTXO lookup missed the 64 MiB cache. Mirrors Bitcoin
    // Core's default of `DEFAULT_KERNEL_CACHE = 450 MiB` in
    // `bitcoin-core/src/kernel/caches.h`.
    let db_path = datadir.join("chainstate");

    // `--dbcache` is the TOTAL cache budget. Split it (blockbrew-style 80/20,
    // RocksDB-aware) into the RocksDB shared block cache and the in-memory
    // coins cache; the block share replaces the formerly-hardcoded 512 MiB
    // block cache so a single knob trades total RAM for fewer disk reads.
    // `dbcache_bytes` (the coins share) is computed once and used at every
    // `utxo_view` construction below; the block share is handed to RocksDB at
    // open time. The default 2560 MiB splits to 2048 coins + 512 block, exactly
    // the prior runtime behavior.
    let (block_cache_bytes, dbcache_bytes) = split_dbcache(cli.dbcache);
    let db = Arc::new(ChainDb::open_optimized(&db_path, block_cache_bytes)?);
    db.set_network_magic(&params.network_magic);
    let block_store = BlockStore::new(&db);

    tracing::info!(
        "cache split: {} MiB total -> {} MiB coins + {} MiB RocksDB block cache (--dbcache)",
        cli.dbcache,
        dbcache_bytes / (1024 * 1024),
        block_cache_bytes / (1024 * 1024)
    );

    // Note: if the DB contains stale block data from a previous run that stored
    // full blocks in CF_BLOCKS, stop the node and run with --cleanup-blocks to
    // reclaim space. Don't run compaction during normal operation as it inflates
    // RSS while processing hundreds of GB of data.

    // Initialize with genesis block
    block_store.init_genesis(&params)?;

    // Backfill baked assumeUTXO base-tail headers.
    //
    // `put_base_tail_headers` is otherwise called ONLY from snapshot activation
    // (see the `--load-snapshot` path below). A datadir activated BEFORE the
    // bands were baked into chainparams therefore has NO stored header for its
    // own snapshot base -- confirmed on the live mainnet node, whose chainstate
    // was activated at base 944183: `getblockhash(944183)` returns the right
    // hash while `getblockheader` on it answers "Block not found".
    //
    // That leaves such a datadir in the one state the bad-diffbits work does
    // not help: `degrade_at_snapshot_base` still resolves the base's nBits to
    // `None` and now REFUSES, so the node gains no protection and carries a
    // wedge risk if any retarget walk ever reaches back that far. Backfilling
    // at startup makes the bands retroactive, which is the whole point of
    // baking them.
    //
    // Idempotent and cheap: it writes only when the base is genuinely on OUR
    // chain (the height index already maps its height to its hash) AND its
    // header is genuinely absent. It never invents chain data -- if the height
    // index disagrees with the entry's blockhash, this is a different chain and
    // we leave it alone.
    backfill_assumeutxo_base_tails(&block_store, &params);

    // Chain work is a pure function of the header chain (Core:
    // nChainWork = pprev->nChainWork + GetBlockProof). A snapshot activation
    // seeds the base with `minimum_chain_work` because the genesis→base
    // headers are not there yet; once the historical backfill has stored
    // them, recompute the base and every entry above it from the node's own
    // headers. Runs before any chain state is built in memory. (This gap used
    // to be papered over by asking a live Bitcoin Core for `chainwork`.)
    {
        let snapshot_base = rustoshi_storage::read_snapshot_blockhash(&datadir)
            .ok()
            .flatten();
        match rustoshi_storage::reconcile_chain_work(&block_store, snapshot_base) {
            Ok(rustoshi_storage::ChainWorkReconcile::Clean) => {}
            Ok(rustoshi_storage::ChainWorkReconcile::NotReady { gap_above }) => tracing::info!(
                "chain work above the snapshot base is still seeded from minimum_chain_work: \
                 no header below height {} yet (historical backfill incomplete); \
                 it is recomputed from the header chain on the first restart after the backfill completes",
                gap_above + 1
            ),
            Ok(rustoshi_storage::ChainWorkReconcile::Reconciled {
                from_height,
                rewritten,
                created,
                orphaned,
            }) => tracing::info!(
                "chain work reconciled from own header chain above height {}: \
                 {} entries rewritten, {} tail-band entries created, {} orphaned entries skipped",
                from_height.saturating_sub(1),
                rewritten,
                created,
                orphaned
            ),
            Err(e) => tracing::warn!("chain work reconcile failed: {e}"),
        }
    }

    // BIP-157/158: index the GENESIS block's basic filter + filter header at
    // startup. Bitcoin Core's `BlockFilterIndex` indexes every connected block
    // INCLUDING genesis (`BaseIndex` walks from height 0), so the genesis
    // filter header is the FIRST link of the BIP-157 header chain — height 1's
    // header is `SHA256d(SHA256d(filter_1) || genesis_filter_header)`, NOT
    // `... || 0x00..00`. Without indexing genesis, `connect_block` for height 1
    // would fall back to a ZERO prev-header and the ENTIRE header chain would
    // diverge from Core by exactly one (genesis) link, even though every
    // per-block `filter` body still matched byte-for-byte. The genesis block
    // has only a coinbase (no spent inputs), so its undo is empty. Idempotent:
    // `connect_block` overwrites the same key, and `init_genesis` itself is a
    // no-op on restart, so re-running this is harmless.
    //
    // ARCH-2 R-1: only when `-blockfilterindex` is on — with the flag off Core
    // has no filter index and writes nothing (`DEFAULT_BLOCKFILTERINDEX "0"`).
    let blockfilterindex_on = !matches!(
        cli.blockfilterindex.to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "off" | "no"
    );
    {
        let genesis_filter_index = BlockFilterIndex::new(block_store.db());
        if blockfilterindex_on
            && !genesis_filter_index
                .has_filter(&params.genesis_hash)
                .unwrap_or(false)
        {
            let empty_undo = rustoshi_consensus::validation::UndoData {
                spent_coins: Vec::new(),
            };
            if let Err(e) =
                genesis_filter_index.connect_block(0, &params.genesis_block, &empty_undo)
            {
                tracing::warn!(
                    "BlockFilterIndex: failed to index genesis filter for {}: {} \
                     (BIP-157 header chain will be off by the genesis link until reindex)",
                    params.genesis_hash, e
                );
            }
        }
    }

    // ARCH-2 R-1: per-index built-through markers (`idx_tip/tx`,
    // `idx_tip/blockfilter`, rustoshi_storage::index_tip). One-time migration
    // for a datadir written before the markers existed: every earlier binary
    // indexed unconditionally, so it is indexed through its stored tip. Then
    // say where each index stands, loudly when an enabled one has a gap —
    // Core's BaseIndex would sync it from its locator; rustoshi does not yet
    // backfill, so the gap stays visible in getindexinfo (synced:false) and
    // the "still being indexed" RPC errors until a reindex.
    {
        let genesis_filter_indexed = BlockFilterIndex::new(block_store.db())
            .has_filter(&params.genesis_hash)
            .unwrap_or(false);
        let snapshot_based = rustoshi_storage::read_snapshot_blockhash(&datadir)
            .ok()
            .flatten()
            .is_some();
        match block_store.migrate_index_tips(params.genesis_hash, genesis_filter_indexed, snapshot_based) {
            Ok(written) => {
                for (kind, tip) in written {
                    tracing::info!("index marker migration: {} built-through set to {:?}", kind.name(), tip);
                }
            }
            Err(e) => tracing::warn!("index marker migration failed: {}", e),
        }
        let stored_tip = block_store.get_best_height().ok().flatten().unwrap_or(0);
        for (kind, on) in [
            (rustoshi_storage::OptionalIndex::Tx, cli.txindex),
            (rustoshi_storage::OptionalIndex::BlockFilter, blockfilterindex_on),
        ] {
            let tip = block_store.get_index_tip(kind).ok().flatten();
            let marker_h = tip.and_then(|t| t.height());
            if !on {
                tracing::info!(
                    "{} disabled: not written on connect (built through {:?})",
                    kind.name(), marker_h
                );
            } else if marker_h.map(|h| h < stored_tip).unwrap_or(true) {
                tracing::warn!(
                    "{} ENABLED but built only through {:?} of stored tip {}: the index has a gap \
                     (it was off, or the chain came from a snapshot). rustoshi does not backfill \
                     an index yet (Core's BaseIndex would sync it from its locator), so it stays \
                     synced:false; only a datadir synced with the flag on has a complete index.",
                    kind.name(), marker_h, stored_tip
                );
            }
        }
    }

    // Load chain state.
    // The stored best_height may be a stale cumulative counter from a bug in
    // earlier versions. Derive the actual height from the block index instead.
    //
    // `best_hash` / `best_height` are intentionally mutable: when an
    // assumeUTXO snapshot is loaded below (`--load-snapshot=<path>`), the
    // snapshot's tip becomes the new chain tip and these values must be
    // re-pointed at it BEFORE we wire `ChainState`, `HeaderSync`, and
    // `BlockDownloader` (otherwise foreground IBD silently runs from
    // genesis and never catches up to the snapshot tip — that was the
    // 2026-05-03 mainnet wedge: tip claimed h=944,183 via RPC while the
    // single foreground chain state was grinding `Connected block ...
    // at height 245,000` from genesis).
    let mut best_hash = block_store.get_best_block_hash()?.unwrap();
    let stored_height = block_store.get_best_height()?.unwrap();

    // Take the tip height from the best hash's own block-index entry, as Core's
    // `Chainstate::LoadChainTip` does (validation.cpp: the height comes from
    // the coins tip's CBlockIndex, never from a cap or a guess). The legacy
    // height-index scan below is kept only as a fallback for a datadir whose
    // tip has no block-index entry; it used to run unconditionally and, with
    // its scans capped at 1,000,000, re-derived a wrong height for every real
    // tip above 1,000,000 and wrote it back to disk.
    // A read or decode error aborts boot (as LoadChainTip fails the load):
    // treating it as "no entry" would send a real tip back into the capped
    // legacy scan and write its wrong height to disk.
    let index_height = block_store
        .get_block_index(&best_hash)?
        .map(|entry| entry.height);
    let mut best_height = if let Some(h) = index_height {
        h
    } else {
        let mut found = stored_height;
        // Scan backwards from stored height to find the hash
        for h in (0..=std::cmp::min(stored_height, 1_000_000)).rev() {
            if let Ok(Some(hash)) = block_store.get_hash_by_height(h) {
                if hash == best_hash {
                    found = h;
                    break;
                }
            }
            // Only scan 10000 heights to avoid long startup
            if stored_height > h + 10000 {
                break;
            }
        }
        // If stored height is unreasonably high (>1M and hash not found),
        // it's the cumulative counter bug. Reset to 0.
        if found == stored_height && stored_height > 1_000_000 {
            tracing::warn!("Stored height {} looks like cumulative counter, scanning for actual height", stored_height);
            // Binary search to find the highest height with data in the
            // height index. This is O(log n) instead of scanning all heights.
            let mut lo = 0u32;
            let mut hi = 1_000_000u32;
            // First, find the highest height that has any stored hash
            while lo < hi {
                let mid = lo + (hi - lo).div_ceil(2);
                if block_store.get_hash_by_height(mid).ok().flatten().is_some() {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            let highest_stored = lo;
            // Now scan from highest_stored down to find the best_hash
            let mut actual = 0u32;
            if highest_stored > 0 {
                for h in (0..=highest_stored).rev() {
                    if let Ok(Some(hash)) = block_store.get_hash_by_height(h) {
                        if hash == best_hash {
                            actual = h;
                            break;
                        }
                    }
                    // Don't scan more than 10000 heights
                    if highest_stored.saturating_sub(h) > 10000 {
                        break;
                    }
                }
            }
            if actual > 0 {
                tracing::info!("Found actual height: {} (highest stored: {})", actual, highest_stored);
                actual
            } else if highest_stored > 0 {
                // best_hash not found in height index near tip; use highest
                // stored height as best approximation and update best_hash
                tracing::warn!(
                    "Best hash not found in height index, using highest stored height {} as tip",
                    highest_stored
                );
                highest_stored
            } else {
                // No data in height index at all
                tracing::warn!("Could not determine actual height, defaulting to 0");
                0
            }
        } else {
            found
        }
    };

    // Fix the stored height
    if best_height != stored_height {
        tracing::info!("Correcting stored height from {} to {}", stored_height, best_height);
        block_store.set_best_block(&best_hash, best_height)?;
    }

    tracing::info!("Chain tip: {} (height {})", best_hash, best_height);

    // ============================================================
    // BLOCK IMPORT MODE (--import-blocks)
    // ============================================================
    if let Some(ref import_path) = cli.import_blocks {
        tracing::info!("Block import mode enabled: {}", import_path);

        let mut chain_state = ChainState::new(best_hash, best_height, params.clone());
        let mut utxo_view = block_store.utxo_view_with_cache(dbcache_bytes);

        let imported = if import_path == "-" {
            run_import_from_stdin(&params, &block_store, &mut chain_state, &mut utxo_view, best_height, cli.coinstatsindex, cli.txospenderindex, cli.txindex, blockfilterindex_on)?
        } else {
            let path = std::path::PathBuf::from(import_path);
            if path.is_dir() {
                run_import_from_blk_files(&path, &params, &block_store, &mut chain_state, &mut utxo_view, best_height, cli.coinstatsindex, cli.txospenderindex, cli.txindex, blockfilterindex_on)?
            } else {
                anyhow::bail!(
                    "--import-blocks path must be a directory containing blk*.dat files, or \"-\" for stdin"
                );
            }
        };

        // Final UTXO flush
        if utxo_view.cache_len() > 0 {
            let entries = utxo_view.cache_len();
            let mem_mb = utxo_view.estimated_memory() / (1024 * 1024);
            match utxo_view.flush() {
                Ok(()) => tracing::info!("Final UTXO flush: {} entries, ~{} MiB", entries, mem_mb),
                // Gate 6: never advance the tip pointer over coins that did
                // not land.
                Err(e) => anyhow::bail!("Final UTXO flush failed (gate 6 abort): {}", e),
            }
        }

        // Flush chain state
        let _ = block_store.set_best_block(&chain_state.tip_hash(), chain_state.tip_height());
        tracing::info!(
            "Import finished: {} blocks imported, tip at height {}",
            imported, chain_state.tip_height()
        );

        remove_pid_file(&pid_path);
        return Ok(());
    }

    // NOTE: `ChainState` initialization is intentionally deferred until
    // AFTER the optional `--load-snapshot` block below. With assumeUTXO
    // we may bump `best_hash` / `best_height` from genesis to the
    // snapshot tip (e.g. h=944,183 on the 2026-05-03 mainnet snapshot),
    // and `ChainState::new` must observe those bumped values — otherwise
    // the foreground IBD path runs `process_block` from genesis forward
    // forever and never extends past the snapshot tip. See the
    // ASSUMEUTXO TIP ACTIVATION block (a few hundred lines below) for
    // the full rationale.

    // Determine RPC bind address with appropriate port
    let rpc_bind = if cli.rpcbind == "127.0.0.1:8332" {
        // Use default, adjust port based on network
        format!("127.0.0.1:{}", default_rpc_port(params.network_id))
    } else {
        cli.rpcbind.clone()
    };

    // Initialize RPC state.
    //
    // BIP-159 / Core-parity: when `--prune=N` is set, route through
    // `with_prune_config` so `getblockchaininfo` reports `pruned: true`
    // (and `pruneheight` / `prune_target_size`), and so the
    // `pruneblockchain` RPC handler (and the auto-prune trigger in the
    // connect-block loop below) actually fire. `prune_target_bytes`
    // mirrors Core's `nPruneTarget` (bytes, not MiB):
    //   - None / Some(0)   → 0          → pruning disabled
    //   - Some(1)          → 1          → manual-only sentinel
    //   - Some(N) ≥ 550    → N * MiB    → auto-prune target
    //   - Some(2..=549)    → 1          → defensive collapse to manual
    let prune_target_bytes: u64 = match cli.prune {
        None | Some(0) => 0,
        Some(1) => rustoshi_storage::PRUNE_MANUAL_SENTINEL,
        Some(n) if n < 550 => rustoshi_storage::PRUNE_MANUAL_SENTINEL,
        Some(n) => n.saturating_mul(1024 * 1024),
    };
    let mut rpc_state_inner = if prune_target_bytes > 0 {
        rustoshi_rpc::RpcState::with_prune_config(db.clone(), params.clone(), prune_target_bytes)
    } else {
        RpcState::new(db.clone(), params.clone())
    };
    rpc_state_inner.data_dir = Some(datadir.clone());
    rpc_state_inner.coinstatsindex_enabled = cli.coinstatsindex;
    rpc_state_inner.txospenderindex_enabled = cli.txospenderindex;
    // getindexinfo must report txindex / the basic block filter index ONLY when
    // the operator actually enabled them at startup (Core gates on its
    // `g_txindex` / `g_filter_indexes` globals). rustoshi maintains those CFs
    // forward unconditionally, so the handler can no longer probe for rows — it
    // reads these startup flags instead. `--blockfilterindex` accepts
    // 0/false/off/no/"" => off, anything else (1/true/basic) => on, matching the
    // canonical parse below (`blockfilterindex_enabled`).
    if cli.acceptnonstdtxn {
        if params.network_id == NetworkId::Mainnet {
            anyhow::bail!("acceptnonstdtxn is not currently supported for main chain");
        }
        rpc_state_inner.mempool.set_require_standard(false);
    }
    if let Some(ref amount) = cli.minrelaytxfee {
        let mut sat_kvb = parse_btc_kvb_to_sats(amount)?;
        // Core raises minrelaytxfee up to incrementalrelayfee when the
        // operator sets it lower (mempool_args.cpp).
        let incremental = rpc_state_inner.mempool.incremental_relay_feerate_kvb();
        if sat_kvb < incremental {
            sat_kvb = incremental;
        }
        rpc_state_inner.mempool.set_min_relay_feerate_kvb(sat_kvb);
    }
    rpc_state_inner.wallet_fallback_fee_sat_kvb = fallback_fee_sat_kvb(cli.fallbackfee.as_deref())?;
    rpc_state_inner.txindex_enabled = cli.txindex;
    rpc_state_inner.blockfilterindex_enabled =
        !matches!(cli.blockfilterindex.to_ascii_lowercase().as_str(), "" | "0" | "false" | "off" | "no");
    // Core init.cpp: `-maxmempool` is megabytes, minimum 5, stored as
    // `max_size_bytes = megabytes * 1_000_000` and reported by getmempoolinfo.
    if cli.maxmempool < 5 {
        anyhow::bail!("Error: -maxmempool must be at least 5 MB");
    }
    rpc_state_inner
        .mempool
        .set_max_size_bytes((cli.maxmempool as usize).saturating_mul(1_000_000));
    rpc_state_inner.init_from_db().map_err(|e| anyhow::anyhow!(e))?;

    // If `--load-snapshot=<path>` was provided, ingest the Core-format UTXO
    // snapshot before any P2P/RPC services come up. Mirrors Core's
    // `-loadsnapshot` initial-block-download fast path. We deliberately do
    // this BEFORE binding the RPC port so external clients can never observe
    // a half-loaded UTXO set.
    if let Some(ref snap_path) = cli.load_snapshot {
        let path = if std::path::Path::new(snap_path).is_absolute() {
            std::path::PathBuf::from(snap_path)
        } else {
            datadir.join(snap_path)
        };
        tracing::info!("Loading UTXO snapshot from {}", path.display());
        let file = std::fs::File::open(&path)
            .map_err(|e| anyhow::anyhow!("open snapshot {}: {}", path.display(), e))?;
        let reader = rustoshi_storage::SnapshotReader::open(file, &params.network_magic)
            .map_err(|e| anyhow::anyhow!("snapshot header parse: {}", e))?;

        let blockhash = reader.metadata().base_blockhash;
        // HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: development-only escape from the
        // chainparams assumeutxo whitelist. Core (and this node by default)
        // only accepts snapshots whose base blockhash is a hardcoded trust
        // anchor, because loadtxoutset is a trust shortcut for end users.
        // Setting this variable to the snapshot's base height accepts ANY
        // snapshot and takes that height on faith -- it exists so the fleet
        // can validate arbitrary block ranges in parallel from a locally
        // generated snapshot ladder, where correctness is established by
        // checking the range's OUTPUT utxo hash against an independent
        // commitment, not by trusting the input. ONLY the whitelist
        // membership requirement and its paired hardcoded `hash_serialized`
        // comparison are bypassed; snapshot format, magic, coin count,
        // per-coin parsing and the trailing-data guard all still run.
        // Unset (the default, and what ships) = unchanged Core-equivalent
        // behaviour.
        let unsafe_snapshot_height = std::env::var("HASHHOG_UNSAFE_SNAPSHOT_HEIGHT").ok();
        let whitelisted = params.assumeutxo_for_blockhash(&blockhash).cloned();
        let whitelist_bypassed = whitelisted.is_none() && unsafe_snapshot_height.is_some();
        let assume = match (whitelisted, unsafe_snapshot_height.as_deref()) {
            (Some(entry), _) => entry,
            (None, Some(raw)) => {
                let height: u32 = raw.trim().parse().map_err(|e| {
                    anyhow::anyhow!(
                        "HASHHOG_UNSAFE_SNAPSHOT_HEIGHT={:?} is not a block height: {}",
                        raw,
                        e
                    )
                })?;
                tracing::warn!(
                    "*** UNVERIFIED SNAPSHOT ACCEPTED *** HASHHOG_UNSAFE_SNAPSHOT_HEIGHT={} \
                     bypassed the assumeutxo whitelist: base blockhash {} is NOT a chainparams \
                     trust anchor, so its hardcoded hash_serialized commitment does not exist \
                     and was NOT checked. Base height {} is taken on faith from the \
                     environment. DEVELOPMENT ONLY -- never enable this in production.",
                    height,
                    blockhash.to_hex(),
                    height
                );
                rustoshi_consensus::AssumeutxoData {
                    height,
                    blockhash,
                    // No trust anchor exists for this base; the comparison
                    // below is skipped via `whitelist_bypassed`.
                    hash_serialized: rustoshi_consensus::AssumeutxoHash(Hash256::ZERO),
                    chain_tx_count: 0,
                    base_mtp: None,
                    base_tail_headers: Vec::new(),
                }
            }
            (None, None) => {
                return Err(anyhow::anyhow!(
                    "snapshot blockhash {} not in chainparams.assumeutxo_data",
                    blockhash.to_hex()
                ));
            }
        };
        let coins_total = reader.metadata().coins_count;
        tracing::info!(
            "Snapshot recognized: height={} coins={} expected_hash={}",
            assume.height,
            coins_total,
            assume.hash_serialized.0.to_hex()
        );

        // G8: wire base_height now that assume.height is known; read_coin will
        // reject any coin whose recorded height exceeds the snapshot tip.
        // Mirrors Core validation.cpp::PopulateAndValidateSnapshot L5814-5819.
        let mut reader = reader.with_base_height(assume.height);

        let store = BlockStore::new(&db);
        // Core `ActivateSnapshot` (validation.cpp:5611-5615) refuses a
        // snapshot whose base header is not known, before touching the coins
        // DB. Known = stored in CF_HEADERS or supplied by the entry's verified
        // base-tail band. Activating without it wrote a base index entry with
        // `prev_hash = ZERO` and `bits = 0` (mainnet 2026-09-28: chain work one
        // block short from the base up; a98809af/ee4e28f9 repair that later).
        let base_header = rustoshi_storage::known_snapshot_base_header(
            &store,
            &blockhash,
            &assume.base_tail_headers,
        )
        .map_err(|e| anyhow::anyhow!("snapshot base header lookup: {}", e))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Unable to load UTXO snapshot: {}. ({})",
                rustoshi_storage::snapshot_base_header_unknown_message(&blockhash),
                path.display()
            )
        })?;
        use sha2::Digest as _;
        // Maintain TWO hash accumulators in parallel, mirroring the RPC
        // `loadtxoutset` path in `crates/rpc/src/server.rs::load_tx_outset`.
        //
        //   1. `legacy_hasher` — pre-Core rustoshi-only TxOutSer-shaped layout
        //      (preserved so historical snapshots produced by old `dumptxoutset`
        //      still validate against legacy-form `assumeutxo` entries).
        //   2. `core_hasher`  — Core's `kernel/coinstats.cpp::TxOutSer`:
        //        outpoint || u32_LE((height<<1)|coinbase) || i64_LE(value)
        //        || CompactSize(script.len()) || script
        //      This is what `AssumeutxoData::hash_serialized` is anchored to in
        //      Bitcoin Core and what every other hashhog impl + the canonical
        //      `tools/compute-snapshot-hash.py` produce.
        //
        // We accept either form so existing pinned hashes keep working AND
        // fresh Core-compatible snapshots load. Without this fan-out the CLI
        // load path would only ever match the legacy form, which is what
        // caused the 2026-05-03 mainnet `loadtxoutset` failure
        // (computed 566fbadc… vs expected 2eaf7172… — the Core-form anchor).
        let mut legacy_hasher = sha2::Sha256::new();
        let mut core_hasher = sha2::Sha256::new();
        let mut loaded: u64 = 0;
        while let Some((outpoint, coin)) = reader
            .read_coin()
            .map_err(|e| anyhow::anyhow!("snapshot body parse: {}", e))?
        {
            // Legacy rustoshi layout (NOT Core-compatible).
            let mut legacy_bytes =
                Vec::with_capacity(32 + 4 + 4 + 1 + 8 + coin.tx_out.script_pubkey.len());
            legacy_bytes.extend_from_slice(outpoint.txid.as_bytes());
            legacy_bytes.extend_from_slice(&outpoint.vout.to_le_bytes());
            legacy_bytes.extend_from_slice(&coin.height.to_le_bytes());
            legacy_bytes.push(if coin.is_coinbase { 1 } else { 0 });
            legacy_bytes.extend_from_slice(&coin.tx_out.value.to_le_bytes());
            legacy_bytes.extend_from_slice(&coin.tx_out.script_pubkey);
            legacy_hasher.update(&legacy_bytes);

            // Core HASH_SERIALIZED layout (kernel/coinstats.cpp::TxOutSer).
            let script_len = coin.tx_out.script_pubkey.len() as u64;
            let mut core_bytes =
                Vec::with_capacity(32 + 4 + 4 + 8 + 9 + coin.tx_out.script_pubkey.len());
            core_bytes.extend_from_slice(outpoint.txid.as_bytes());
            core_bytes.extend_from_slice(&outpoint.vout.to_le_bytes());
            let code: u32 = (coin.height << 1) | (coin.is_coinbase as u32);
            core_bytes.extend_from_slice(&code.to_le_bytes());
            core_bytes.extend_from_slice(&(coin.tx_out.value as i64).to_le_bytes());
            if script_len < 0xFD {
                core_bytes.push(script_len as u8);
            } else if script_len <= 0xFFFF {
                core_bytes.push(0xFD);
                core_bytes.extend_from_slice(&(script_len as u16).to_le_bytes());
            } else if script_len <= 0xFFFF_FFFF {
                core_bytes.push(0xFE);
                core_bytes.extend_from_slice(&(script_len as u32).to_le_bytes());
            } else {
                core_bytes.push(0xFF);
                core_bytes.extend_from_slice(&script_len.to_le_bytes());
            }
            core_bytes.extend_from_slice(&coin.tx_out.script_pubkey);
            core_hasher.update(&core_bytes);

            let entry = coin.to_entry();
            store
                .put_utxo(&outpoint, &entry)
                .map_err(|e| anyhow::anyhow!("put_utxo: {}", e))?;
            loaded += 1;
            if loaded % 1_000_000 == 0 {
                tracing::info!(
                    "snapshot import progress: {} / {} coins ({:.1}%)",
                    loaded,
                    coins_total,
                    (loaded as f64 / coins_total.max(1) as f64) * 100.0
                );
            }
        }
        if loaded != coins_total {
            return Err(anyhow::anyhow!(
                "snapshot coins_count mismatch: header={} body={}",
                coins_total,
                loaded
            ));
        }
        // G8 trailing-bytes guard: reject snapshot files with appended garbage.
        // Mirrors Bitcoin Core validation.cpp::PopulateAndValidateSnapshot L5872-5883:
        //   "Snapshot file has trailing data"
        reader
            .verify_complete()
            .map_err(|e| anyhow::anyhow!("snapshot trailing data check: {}", e))?;
        let finalize_sha256d = |h: sha2::Sha256| -> rustoshi_primitives::Hash256 {
            let first = h.finalize();
            let mut second = sha2::Sha256::new();
            second.update(first);
            let final_hash = second.finalize();
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&final_hash);
            rustoshi_primitives::Hash256(bytes)
        };
        let computed_legacy = finalize_sha256d(legacy_hasher);
        let computed_core = finalize_sha256d(core_hasher);
        let expected = assume.hash_serialized.0;
        // The hardcoded `hash_serialized` comparison is the other half of the
        // whitelist trust anchor, so it is skipped -- and only it -- when
        // HASHHOG_UNSAFE_SNAPSHOT_HEIGHT accepted a non-whitelisted base.
        if !whitelist_bypassed && computed_legacy != expected && computed_core != expected {
            return Err(anyhow::anyhow!(
                "snapshot txoutset_hash mismatch: computed {} (core form; legacy form was {}) expected {}",
                computed_core.to_hex(),
                computed_legacy.to_hex(),
                expected.to_hex()
            ));
        }
        rpc_state_inner.best_hash = blockhash;
        rpc_state_inner.best_height = assume.height;
        if rpc_state_inner.header_height < assume.height {
            rpc_state_inner.header_height = assume.height;
        }
        let _ = rustoshi_storage::write_snapshot_blockhash(&datadir, &blockhash);

        // ============================================================
        // ASSUMEUTXO TIP ACTIVATION
        // ============================================================
        //
        // After the snapshot's UTXO set has been ingested into the DB,
        // we must also (1) jump the chain-state machinery to the snapshot
        // tip and (2) persist that tip so a subsequent restart loads it.
        // Without this block the prior CLI snapshot path was a half-fix:
        // the UTXO set was correct but every other tip-tracking
        // structure (`ChainState`, `HeaderSync`, `BlockDownloader`,
        // persisted `META_BEST_BLOCK_HASH/HEIGHT`) still pointed at
        // genesis, so foreground IBD silently re-validated from height 1
        // upward and never reached the snapshot tip — observed live on
        // mainnet 2026-05-03 (rustoshi RPC reported `blocks=944,183`
        // while the foreground chain state was at h~245,000 and growing
        // at <1k blk/hr from genesis, ~17h after snapshot load).
        //
        // We mirror Core's `validation.cpp::ActivateSnapshot` effects
        // (`Chainstate::m_chain.SetTip`, plus the persisted "best block"
        // pointer in the leveldb meta column). The snapshot chainstate is
        // the active tip immediately. A second, background path
        // (`HistoricalBackfill`) then downloads genesis→base headers and
        // bodies into the height/header/block indexes so historical RPCs
        // work and `getblockchaininfo` returns `pruned: false` once the
        // hole closes — Core's dual-chainstate IBD, minus a RAM-backed
        // 166M-coin UTXO replay (that would OOM; `ChainstateManager` still
        // does the small-chain replay used by `loadtxoutset` tests).
        //
        // chain_work for the snapshot tip is set to `minimum_chain_work`
        // from chainparams. We don't have the real cumulative work
        // without scanning history, but the snapshot tip is hardcoded as
        // trustworthy in `assumeutxo_data`, so accepting it as crossing
        // the minimum-work threshold is correct by construction. The
        // first foreground block past the snapshot then accumulates
        // `minimum_chain_work + block_proof(snapshot+1)` and onward.
        let snapshot_chain_work = ChainWork::from_be_bytes(params.minimum_chain_work);

        // The base header was required above, so every header-derived
        // field of the BlockIndexEntry is real. Only n_tx (needs the block
        // body) and chain_work (placeholder, see above) are not.
        let mut snap_status = BlockStatus::new();
        snap_status.set(BlockStatus::VALID_HEADER);
        snap_status.set(BlockStatus::VALID_TREE);
        snap_status.set(BlockStatus::VALID_TRANSACTIONS);
        snap_status.set(BlockStatus::VALID_CHAIN);
        snap_status.set(BlockStatus::VALID_SCRIPTS);
        snap_status.set(BlockStatus::HAVE_DATA);
        let snap_index_entry = BlockIndexEntry {
            height: assume.height,
            status: snap_status,
            n_tx: 0, // unknown without the block body
            timestamp: base_header.timestamp,
            bits: base_header.bits,
            nonce: base_header.nonce,
            version: base_header.version,
            prev_hash: base_header.prev_block_hash,
            chain_work: snapshot_chain_work.0,
        };
        if let Err(e) = block_store.put_block_index(&blockhash, &snap_index_entry) {
            return Err(anyhow::anyhow!(
                "snapshot activation: put_block_index failed: {}", e
            ));
        }
        if let Err(e) = block_store.put_height_index(assume.height, &blockhash) {
            return Err(anyhow::anyhow!(
                "snapshot activation: put_height_index failed: {}", e
            ));
        }
        // Persist the real pre-base header band (if the campaign entry
        // supplied one) into the header + height index. Fixes
        // M2-RUST-MTP / M2-RUST-POW-PANIC (receipts/PORTER-WAVE-NODE-BUGS.md):
        // without this, MTP for blocks in [base+1, base+11] sees only a
        // partial post-snapshot window (false `time-too-old`), and the
        // difficulty-retarget ancestor walk at the next adjustment boundary
        // can find no ancestor at all -- panicking before this fix, now a
        // typed `PowError` even in the worst case. No-op when the entry
        // carries no tail headers.
        //
        // NOTE (2026-08-09): every built-in MAINNET entry now bakes a 2027-
        // header band (`consensus::assumeutxo_tails`), so this is no longer
        // mainnet-inert — it is the path that gives a fresh snapshot boot real
        // pre-base ancestry. Datadirs activated BEFORE the bands existed are
        // handled separately by `backfill_assumeutxo_base_tails` at startup,
        // because this branch only runs at activation time.
        if !assume.base_tail_headers.is_empty() {
            if let Err(e) =
                block_store.put_base_tail_headers(assume.height, &assume.base_tail_headers)
            {
                return Err(anyhow::anyhow!(
                    "snapshot activation: put_base_tail_headers failed: {}", e
                ));
            }
            tracing::info!(
                "Persisted {} base-tail headers ({}..{}) for post-snapshot MTP/retarget correctness",
                assume.base_tail_headers.len(),
                assume.height.saturating_sub(assume.base_tail_headers.len() as u32 - 1),
                assume.height,
            );
        }
        if let Err(e) = block_store.set_best_block(&blockhash, assume.height) {
            return Err(anyhow::anyhow!(
                "snapshot activation: set_best_block failed: {}", e
            ));
        }

        // Re-point the local `best_hash` / `best_height` so the
        // `ChainState`, `HeaderSync`, `BlockDownloader` constructors that
        // run after this block see the snapshot tip rather than genesis.
        best_hash = blockhash;
        best_height = assume.height;

        let backfill_env = std::env::var(HISTORICAL_BACKFILL_DISABLE_ENV).ok();
        let backfill_note = if historical_backfill_is_enabled(
            cli.no_historical_backfill,
            backfill_env.as_deref(),
        ) {
            format!(
                "background backfill will download genesis→{} headers/bodies",
                assume.height
            )
        } else {
            "historical backfill disabled; forward sync owns the peer".to_string()
        };
        tracing::info!(
            "Snapshot loaded + activated: {} coins, tip {} at height {} \
             (chain_work=minimum_chain_work; foreground IBD extends past this \
             point; {})",
            loaded,
            blockhash.to_hex(),
            assume.height,
            backfill_note,
        );
        rpc_state_inner.chainstate_manager.activate_snapshot_with_commitment(
            blockhash,
            assume.height,
            assume.hash_serialized,
        );
        rpc_state_inner
            .chainstate_manager
            .start_background_validation(Arc::as_ptr(&db) as usize);
    }

    // Load persisted fee estimates if available
    let fee_estimates_path = datadir.join("fee_estimates.json");
    let loaded_estimator = FeeEstimator::load(&fee_estimates_path);
    if loaded_estimator.current_height() > 0 {
        tracing::info!("Loaded fee estimates from disk (height {})", loaded_estimator.current_height());
    }
    rpc_state_inner.fee_estimator = loaded_estimator;

    // Load persisted mempool from `mempool.dat` (Core-format, byte-compatible).
    // Failures here are non-fatal: a missing or corrupt file just means we
    // start with an empty mempool, exactly like Bitcoin Core.
    let mempool_dat_path = datadir.join("mempool.dat");
    rpc_state_inner.mempool_dat_path = Some(mempool_dat_path.clone());
    if mempool_dat_path.exists() {
        let db_for_lookup = db.clone();
        let utxo_lookup = move |outpoint: &OutPoint| {
            let store = BlockStore::new(&db_for_lookup);
            store
                .get_utxo(outpoint)
                .ok()
                .flatten()
                .map(|c| rustoshi_consensus::validation::CoinEntry {
                    height: c.height,
                    is_coinbase: c.is_coinbase,
                    value: c.value,
                    script_pubkey: c.script_pubkey,
                })
        };
        match load_mempool(&mut rpc_state_inner.mempool, &mempool_dat_path, &utxo_lookup) {
            Ok(stats) => tracing::info!(
                "Loaded mempool from disk: {} accepted, {} failed, {} expired/skipped, {} unbroadcast (file v{})",
                stats.accepted,
                stats.failed,
                stats.total.saturating_sub(stats.accepted + stats.failed),
                stats.unbroadcast,
                stats.version,
            ),
            Err(e) => tracing::warn!(
                "Failed to load mempool from {}: {}. Continuing anyway.",
                mempool_dat_path.display(),
                e,
            ),
        }
    }

    // Force-flush handshake between the RPC handlers and this loop, which
    // owns the only write-back UTXO cache. `gettxoutsetinfo` / `dumptxoutset`
    // read `CF_UTXO` off disk, so they need the cache down first — Bitcoin
    // Core does the same with `ForceFlushStateToDisk(/*wipe_cache=*/false)`
    // (`rpc/blockchain.cpp:1075`, and `:3257` in `PrepareUTXOSnapshot`).
    // Armed just before the event loop starts servicing it.
    let flush_signal = Arc::new(rustoshi_storage::ChainstateFlushSignal::new());
    rpc_state_inner.chainstate_flush = flush_signal.clone();

    // RPC `stop` (Core `rpc/server.cpp` stop -> StartShutdown()). The handler
    // takes this sender and fires it; the main event loop below breaks on the
    // receiver exactly as it does on SIGTERM, so `stop` and SIGTERM run the
    // same graceful-shutdown path. The field existed but was never installed,
    // so `stop` answered "stopping" and the node kept running.
    let (rpc_stop_tx, mut rpc_stop_rx) = tokio::sync::oneshot::channel::<()>();
    rpc_state_inner.shutdown_tx = Some(rpc_stop_tx);

    let rpc_state = Arc::new(RwLock::new(rpc_state_inner));

    // Build the prune coordinator config once. Re-used by every
    // auto-prune trigger in the connect-block loop below. The
    // assumeutxo floor mirrors Core's `m_chainman.GetSnapshotBaseHeight()`
    // — we never delete data above the highest configured snapshot base
    // height, because the background-validation chain may need to
    // rendezvous against it.
    let assumeutxo_floor: u32 = params
        .assumeutxo_data
        .iter()
        .map(|d| d.height)
        .max()
        .unwrap_or(0);
    let prune_cfg = rustoshi_storage::PruneCoordConfig::from_mib(cli.prune, assumeutxo_floor);
    if prune_cfg.is_prune_mode() {
        tracing::info!(
            "Prune mode enabled: target={}B (manual_only={}, auto={}), assumeutxo_floor={}",
            prune_cfg.target_bytes,
            prune_cfg.is_manual_only(),
            prune_cfg.auto_prune_enabled(),
            prune_cfg.assumeutxo_height,
        );
    }

    // Initialize peer state (empty for now, will be updated)
    let peer_state = Arc::new(RwLock::new(PeerState::default()));

    // Generate cookie file for RPC auth (Bitcoin Core pattern).
    // The cookie is always written so that tools like bitcoin-cli can
    // authenticate without needing --rpcuser/--rpcpassword on the CLI.
    let cookie_secret = write_cookie_file(&base_datadir)?;

    // Start RPC server
    let rpc_config = RpcConfig {
        bind_address: rpc_bind.clone(),
        auth_user: cli.rpcuser.clone(),
        auth_password: cli.rpcpassword.clone(),
        cookie_secret: Some(cookie_secret),
        tls_cert: cli.rpc_tls_cert.clone().map(PathBuf::from),
        tls_key: cli.rpc_tls_key.clone().map(PathBuf::from),
    };
    let tls_enabled = rpc_config.tls_cert.is_some() && rpc_config.tls_key.is_some();
    let rpc_handle = start_rpc_server(rpc_config, rpc_state.clone(), peer_state.clone()).await?;
    if tls_enabled {
        tracing::info!("RPC server listening on https://{} (TLS)", rpc_bind);
    } else {
        tracing::info!("RPC server listening on http://{}", rpc_bind);
    }

    // Start unauthenticated REST HTTP server (Bitcoin Core `-rest`).
    // Default off, matching Core's `DEFAULT_REST_ENABLE = false`. When enabled,
    // we bind axum on `--restbind` (or `<rpc_ip>:<rpc_port + 100>` if not set)
    // and serve the same `/rest/*` URI surface as Core. Held in `_rest_handle`
    // so the listener task keeps running for the lifetime of `main`.
    let _rest_handle = if cli.rest {
        let restbind = match cli.restbind.clone() {
            Some(addr) => addr,
            None => {
                // Default: same IP as RPC bind, port+100 (so 8332→8432, 48332→48432)
                let (ip, port) = rpc_bind
                    .rsplit_once(':')
                    .map(|(i, p)| (i.to_string(), p.parse::<u16>().unwrap_or(0)))
                    .unwrap_or_else(|| ("127.0.0.1".to_string(), 8432));
                format!("{}:{}", ip, port.saturating_add(100))
            }
        };
        let rest_cfg = RestConfig {
            bind_address: restbind.clone(),
        };
        match start_rest_server(rest_cfg, rpc_state.clone()).await {
            Ok(handle) => {
                tracing::info!("REST server listening on {}", restbind);
                Some(handle)
            }
            Err(e) => {
                tracing::error!("Failed to start REST server on {}: {}", restbind, e);
                None
            }
        }
    } else {
        None
    };

    // Start Prometheus metrics server
    tokio::spawn(start_metrics_server(
        cli.metricsbind.clone(),
        cli.metrics_port,
        rpc_state.clone(),
        peer_state.clone(),
    ));

    // Load ASMap for AS-based IP bucketing (anti-eclipse) — `-asmap=<file>`.
    //
    // Mirrors Bitcoin Core's `src/init.cpp:1591-1628` asmap loading + hash log.
    // If the path is relative, it is resolved relative to the network datadir.
    // A failed load (bad path, oversized, or sanity-check failure) is non-fatal:
    // the node continues with /16 subnet-based bucketing (the default).
    //
    // MAX_ASMAP_FILESIZE = 8 MiB (enforced inside decode_asmap).
    let asmap_data: Vec<u8> = if let Some(ref asmap_arg) = cli.asmap {
        let asmap_path = {
            let p = PathBuf::from(asmap_arg);
            if p.is_absolute() {
                p
            } else {
                datadir.join(&p) // relative → prepend network datadir
            }
        };
        let data = asmap_mod::decode_asmap(&asmap_path);
        if !data.is_empty() {
            // Log file path + first 8 hex chars of SHA256 — mirrors Core's startup log.
            let version_hex = asmap_mod::asmap_version_hex(&data);
            tracing::info!(
                "Using asmap version {} for IP bucketing ({})",
                version_hex,
                asmap_path.display()
            );
        }
        data
    } else {
        Vec::new()
    };

    // Build NetGroupManager: with asmap if loaded, otherwise random-key only.
    let netgroup_manager = if !asmap_data.is_empty() {
        NetGroupManager::with_asmap(rand::random(), asmap_data)
    } else {
        NetGroupManager::new()
    };

    // W117 BUG-2 proxy wiring: parse -proxy / -onion / -i2psam socket addrs.
    // Bitcoin Core accepts both `host:port` and `[ipv6]:port` forms; we
    // delegate to Rust's `SocketAddr::FromStr` which handles both. A bad
    // value is fatal — better to refuse to start than silently fall back
    // to direct TCP and leak the operator's clearnet IP.
    fn parse_proxy_arg(name: &str, val: Option<&String>) -> Option<std::net::SocketAddr> {
        val.map(|s| {
            s.parse::<std::net::SocketAddr>().unwrap_or_else(|e| {
                tracing::error!("Invalid --{} value '{}': {}", name, s, e);
                std::process::exit(1);
            })
        })
    }
    let tor_proxy = parse_proxy_arg("proxy", cli.proxy.as_ref());
    let onion_proxy = parse_proxy_arg("onion", cli.onion.as_ref());
    let i2p_sam = parse_proxy_arg("i2psam", cli.i2psam.as_ref());
    if tor_proxy.is_some() {
        tracing::info!("Clearnet SOCKS5 proxy: {}", tor_proxy.unwrap());
    }
    if onion_proxy.is_some() {
        tracing::info!("Tor onion SOCKS5 proxy: {}", onion_proxy.unwrap());
    }
    if i2p_sam.is_some() {
        tracing::info!("I2P SAM bridge: {}", i2p_sam.unwrap());
    }
    if cli.cjdnsreachable {
        tracing::info!("CJDNS reachability enabled (fc00::/8 native routing)");
    }

    // FIX-88 W121 G29/G30: parse the `-blockfilterindex` flag and enforce the
    // `-peerblockfilters REQUIRES -blockfilterindex` precondition.
    //
    // Mirrors Core init.cpp:992-999.  Accepted values for
    // `--blockfilterindex`: `0`/`false`/`""` => off; everything else
    // (including `1`, `true`, `basic`) => on.  rustoshi only supports the
    // BIP-158 basic filter type today.
    let blockfilterindex_enabled = match cli.blockfilterindex.to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "off" | "no" => false,
        _ => true,
    };
    if cli.peerblockfilters && !blockfilterindex_enabled {
        tracing::error!(
            "-peerblockfilters requires -blockfilterindex (matches Core init.cpp:994-996)"
        );
        std::process::exit(1);
    }
    if blockfilterindex_enabled {
        tracing::info!(
            "BIP-157/158 block filter index ENABLED (peerblockfilters={})",
            cli.peerblockfilters
        );
    }

    // Configure peer manager
    let peer_config = PeerManagerConfig {
        listen_port: cli.port.unwrap_or(params.default_port),
        listen: cli.listen,
        peer_bloom_filters: cli.peerbloomfilters,
        // FIX-88 W121 G29/G30 plumb: enable filter index + peer-serving gate.
        // FIX-71 wired `should_advertise_compact_filters` to gate NODE_COMPACT_FILTERS
        // on both flags being true.  FIX-82 set BIP157_P2P_HANDLERS_REGISTERED=true.
        // FIX-88 finally exposes the operator-facing knobs so the gate can flip.
        block_filter_index_enabled: blockfilterindex_enabled,
        peer_block_filters: cli.peerblockfilters,
        // BIP-159: advertise NODE_NETWORK_LIMITED when prune is enabled so peers
        // know not to request blocks below the recent-288 keep window.
        prune_mode: cli.prune.map(|n| n > 0).unwrap_or(false),
        data_dir: datadir.clone(),
        // W117: wire BIP-155 proxy infrastructure into the peer manager.
        tor_proxy,
        onion_proxy,
        i2p_sam,
        cjdns_reachable: cli.cjdnsreachable,
        // Bitcoin Core `-connect=<ip:port>` peer pinning: parse each address
        // now so a bad value fails fast at startup. A non-empty list makes the
        // peer manager pin to ONLY these peers (no DNS seeds, no anchors, no
        // addrman auto-outbound) — see PeerManagerConfig::connect_peers.
        connect_peers: cli
            .connect
            .iter()
            .map(|s| {
                s.parse::<std::net::SocketAddr>()
                    .unwrap_or_else(|e| panic!("Invalid --connect address {s:?}: {e}"))
            })
            .collect(),
        // Bitcoin Core `-nodnsseed`: suppress DNS-seed resolution. `-connect`
        // already implies this, so OR the two so a connect list also reports
        // DNS as disabled.
        no_dns_seed: cli.nodnsseed || !cli.connect.is_empty(),
        // Bitcoin Core `-fixedseeds=0`: disable the fixed-seed bootstrap
        // fallback. Default false = enabled (Core DEFAULT_FIXEDSEEDS=true).
        no_fixed_seeds: cli.nofixedseeds,
        // Core -discover: default on, soft-set off by -externalip (init.cpp:815).
        discover: cli.discover.unwrap_or(cli.externalip.is_empty()),
        ..connection_budget_config(&cli)
    };
    let mut peer_manager = PeerManager::new_with_netgroup(peer_config, params.clone(), netgroup_manager);
    // Core -externalip: our own address(es) at LOCAL_MANUAL score.
    for s in cli.externalip.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let (ip, port) = parse_external_ip(s)
            .unwrap_or_else(|e| panic!("Invalid --externalip {s:?}: {e}"));
        if peer_manager.add_external_ip(ip, port) {
            tracing::info!("externalip: advertising {}", s);
        } else {
            tracing::warn!(
                "--externalip={} is not publicly routable or we are not listening; ignored",
                s
            );
        }
    }
    peer_manager.set_start_height(best_height as i32);

    // ASMap startup health check — log cardinality summary when an asmap is loaded.
    // AddrMan is empty at this point so mapped/unmapped counts are 0; the useful
    // numbers appear in the first periodic health check (after peers accumulate).
    if let Some(stats) = peer_manager.asmap_health_check(5) {
        tracing::info!("{}", stats.summary_line());
    }

    // `-connect` peer pinning is handled inside the peer manager via
    // `PeerManagerConfig::connect_peers` (set above): `start()` dials only the
    // pinned peers and skips DNS seeds / anchors / addrman auto-outbound, and
    // `fill_outbound_connections` re-dials dropped pins. Nothing to do here.
    if !cli.connect.is_empty() {
        tracing::info!(
            "-connect: pinning to {} peer(s); DNS seeds + auto-outbound disabled",
            cli.connect.len()
        );
    }

    // Take event receiver out of peer manager so we can poll it independently
    // without holding a lock on the peer manager.
    let mut event_rx = peer_manager
        .take_event_receiver()
        .expect("event receiver already taken");

    // Initialize chain state for local block processing.
    //
    // This is intentionally deferred until AFTER the optional snapshot
    // load so that `best_hash` / `best_height` reflect the snapshot tip
    // (when one was loaded) rather than the pre-snapshot persisted tip.
    // See the assumeUTXO activation block above for the full rationale.
    let chain_state = Arc::new(RwLock::new(ChainState::new(
        best_hash,
        best_height,
        params.clone(),
    )));

    // Initialize header sync and block download.
    //
    // For the assumeUTXO case both of these MUST start at the snapshot
    // tip — not at genesis — otherwise:
    //   * `HeaderSync` would build locators rooted at genesis and
    //     re-walk every header from height 1, wasting bandwidth and
    //     never marking the snapshot tip as known.
    //   * `BlockDownloader::new(0, 0)` would treat block 1 as the next
    //     block to validate, re-validating from genesis indefinitely.
    let mut header_sync = HeaderSync::new(params.genesis_hash);
    header_sync.set_best_header(best_height, best_hash);
    let per_peer_in_flight = resolve_blocks_in_flight_per_peer(cli.connect.len());
    let mut block_downloader =
        BlockDownloader::with_per_peer_cap(best_height, best_height, per_peer_in_flight);
    if cli.connect.len() == 1 {
        tracing::info!(
            "single --connect peer: per-peer in-flight cap {} (HASHHOG_BLOCKS_IN_FLIGHT_PER_PEER overrides)",
            per_peer_in_flight
        );
    }

    // Issue #5: session-local set of block hashes that failed to connect on the
    // linear/P2P path (marked FAILED_VALIDITY in the block index). Used to
    // filter such blocks out of incoming header batches so a peer that keeps
    // announcing / re-serving the invalid block cannot re-adopt it as the best
    // header (Core drops BLOCK_FAILED_VALID blocks from the candidate set;
    // rustoshi's linear header index would otherwise re-pin it). The durable
    // source of truth is the FAILED_VALIDITY flag; this is an O(1) fast-path.
    // Seed from the block index so a restart still rejects headers that
    // descend from a BLOCK_FAILED_VALID / BLOCK_FAILED_CHILD block. The
    // session set alone is empty after process start.
    let mut invalid_block_hashes: std::collections::HashSet<Hash256> =
        std::collections::HashSet::new();
    if let Ok(iter) = block_store.iter_block_index() {
        for (hash, entry) in iter {
            if entry.status.has(BlockStatus::FAILED_VALIDITY)
                || entry.status.has(BlockStatus::FAILED_CHILD)
            {
                invalid_block_hashes.insert(hash);
            }
        }
    }
    // child -> parent for every header dropped because its parent was failed
    // (Core keeps those in the block index as BLOCK_FAILED_CHILD), so
    // reconsiderblock can clear the descendants it never stored.
    let mut failed_child_parent: std::collections::HashMap<Hash256, Hash256> =
        std::collections::HashMap::new();
    // Peer that delivered each side-branch block stored without a reorg
    // (try_attach_and_reorg -> Ok(false)). Core keeps `mapBlockSource` for a
    // stored-but-not-connected block until it is checked, so when a LATER
    // block makes that branch heavier and the reorg fails on the stored block,
    // `BlockChecked` punishes the peer that delivered the INVALID block, not
    // the one that delivered the trigger. Bounded: cleared past 1024 entries
    // (a lost entry only forgoes a punishment, never a validity decision).
    let mut side_branch_source: std::collections::HashMap<Hash256, rustoshi_network::PeerId> =
        std::collections::HashMap::new();

    // AssumeUTXO hole: genesis + tail band, nothing in 1..floor-1. If
    // bodies for those heights are already in CF_BLOCKS (index rebuild,
    // not a 600 G download), restore the height→hash rows first so
    // getblockhash / pruneheight see them before we arm P2P backfill.
    //
    // Only when the hole is actually there (height 1 unindexed; O(log n) to
    // tell). The rebuild walks the whole block index, ~970k entries on
    // mainnet, and once the hole is indexed it can never find anything:
    // running it on every boot put another O(history) pass in front of P2P.
    // `prune_report_floor` gates its own call the same way.
    match block_store.snapshot_index_floor(best_height) {
        Ok(Some(_)) => match block_store.rebuild_height_index_from_bodies() {
            Ok(n) if n > 0 => tracing::info!(
                "rebuilt {n} height-index rows from stored block bodies"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!("height-index rebuild from bodies failed: {e}"),
        },
        Ok(None) => {}
        Err(e) => tracing::warn!("snapshot index floor check failed: {e}"),
    }

    // AssumeUTXO hole: genesis + tail band, nothing in 1..floor-1. Arm a
    // background header/body backfill that talks to the same peers as
    // forward sync but NEVER feeds those headers into HeaderSync (that
    // would rewind the snapshot tip to genesis). Resumes across restart
    // via META_HISTORICAL_BACKFILL_FLOOR. Operator kill-switch:
    // `--no-historical-backfill` or HASHHOG_DISABLE_HISTORICAL_BACKFILL=1
    // skips detect entirely so a campaign `--load-snapshot` boot does not
    // persist the floor or send genesis getheaders on the shared peer.
    let backfill_env = std::env::var(HISTORICAL_BACKFILL_DISABLE_ENV).ok();
    if !historical_backfill_is_enabled(cli.no_historical_backfill, backfill_env.as_deref()) {
        tracing::info!(
            "historical backfill disabled (--no-historical-backfill / {HISTORICAL_BACKFILL_DISABLE_ENV}); \
             snapshot hole is left in place so forward sync owns the peer"
        );
    }
    //
    // `detect` is NOT run here. It can walk the stored history (the first
    // time on a datadir without progress markers, or after a crash that
    // lost them), and it used to run right here, on the main task, before
    // P2P started: 2026-10-01 mainnet, 20+ min off-network after a restart
    // (gdb: main thread in HistoricalBackfill::detect -> rocksdb pread).
    // Bitcoin Core never makes startup wait on history: availability is
    // the per-entry nStatus BLOCK_HAVE_DATA bit, and background-chainstate
    // download starts after the network is up. So detect runs on a
    // blocking thread once P2P is started, and the backfill stays unarmed
    // (exactly the `--no-historical-backfill` state) until its result
    // reaches the select! loop below. See `HistoricalBackfillArming`.
    let mut historical_backfill: Option<HistoricalBackfill> = None;

    // Historical body writes run on their own OS thread (bounded queue) so
    // the P2P loop below never blocks on backfill disk I/O. Completions come
    // back on `backfill_done_rx`. `_backfill_done_keepalive` keeps that
    // channel open when no writer exists, so its select! arm just stays
    // pending. The writer is spawned when the backfill is armed.
    let (backfill_done_tx, mut backfill_done_rx) =
        tokio::sync::mpsc::unbounded_channel::<BodyWriteDone>();
    let _backfill_done_keepalive = backfill_done_tx.clone();
    let mut backfill_writer: Option<BodyWriter> = None;
    let mut loop_latency = rustoshi_network::LoopLatency::default();

    // Start peer connections (including TCP listener for inbound)
    peer_manager.start().await;

    // Move peer manager into peer_state so RPC handlers can access it
    {
        let mut ps = peer_state.write().await;
        ps.peer_manager = Some(peer_manager);
    }

    tracing::info!("Node started. Waiting for peers...");

    // Historical backfill detect, off the boot critical path (see above).
    let mut backfill_arming = if historical_backfill_is_enabled(
        cli.no_historical_backfill,
        backfill_env.as_deref(),
    ) {
        HistoricalBackfillArming::spawn(Arc::clone(&db), params.genesis_hash, best_height)
    } else {
        HistoricalBackfillArming::disabled()
    };

    // ---------- SIGHUP HANDLER (log reopen for logrotate) ----------
    // Bitcoin Core reopens the debug log on SIGHUP so logrotate can move
    // the file out from under a running daemon. We do the same: spawn a
    // detached task that listens for SIGHUP and calls reopen() on the
    // ReopenableLogFile we created above.
    {
        use tokio::signal::unix::{signal, SignalKind};
        let log_file_for_hup = log_file.clone();
        match signal(SignalKind::hangup()) {
            Ok(mut hup) => {
                tokio::spawn(async move {
                    while hup.recv().await.is_some() {
                        match log_file_for_hup.reopen() {
                            Ok(()) => tracing::info!(
                                "SIGHUP received: reopened debug log {}",
                                log_file_for_hup.path().display()
                            ),
                            Err(e) => tracing::error!(
                                "SIGHUP: failed to reopen debug log {}: {}",
                                log_file_for_hup.path().display(),
                                e
                            ),
                        }
                    }
                });
            }
            Err(e) => tracing::warn!("Failed to install SIGHUP handler: {}", e),
        }
    }

    // ---------- READINESS SIGNAL (sd_notify-style) ----------
    // Tell our supervisor (systemd / runit / start_mainnet.sh / etc.) that
    // startup completed.  Best-effort: failures here are logged but not
    // fatal — the node is still operating.
    if let Some(fd) = cli.ready_fd {
        match notify_ready(fd) {
            Ok(()) => tracing::info!("Wrote READY=1 to fd {}", fd),
            Err(e) => tracing::warn!("Failed to notify readiness on fd {}: {}", fd, e),
        }
    }

    // UTXO cache for block validation, bounded to the --dbcache budget.
    let mut utxo_view = block_store.utxo_view_with_cache(dbcache_bytes);

    // Durability bookkeeping for the connect loop.
    //
    // The persisted best-block (tip) pointer must NEVER advance ahead of
    // the durably-flushed UTXO set.  Previously the connect loop wrote the
    // tip pointer eagerly on every block (`set_best_block`) but only
    // flushed the UTXO cache when it hit 2 GiB — so a SIGKILL/OOM/crash in
    // that window left the tip pointing past coins that were never written
    // to disk, permanently wedging the node on restart (mainnet froze at
    // height 948,304 on 2026-05-07 — `missing input` on every block past
    // the un-flushed tip).
    //
    // Fix: `utxo_view.flush_with_tip()` writes the coin mutations and the
    // tip pointer in ONE atomic RocksDB batch (Core's `CCoinsViewDB::
    // BatchWrite` semantics).  We commit that batch on a block boundary
    // either when the cache hits its memory cap OR every
    // `UTXO_FLUSH_INTERVAL_BLOCKS` connected blocks, whichever comes
    // first.  Between commits the persisted tip simply lags the in-memory
    // tip; on restart the gap (persisted_tip+1 .. header_tip) is
    // re-downloaded and re-validated, which is already idempotent.
    //
    // 2000 blocks ≈ a few hundred MB of churn at mainnet sizes — small
    // enough that a crash re-validates only minutes of work, large enough
    // that the per-batch overhead is negligible during IBD.
    const UTXO_FLUSH_INTERVAL_BLOCKS: u32 = 2000;
    // Count of blocks connected since the last durable flush+tip commit.
    let mut blocks_since_flush: u32 = 0;

    // ============================================================
    // CACHE-PRESSURE FLUSH SCHEDULING (Core parity, follow-up to
    // CORE-PARITY-AUDIT/_rustoshi-ibd-pace-decay-2026-05-27.md)
    // ============================================================
    //
    // The interval-only schedule above had a pathological corner: once
    // the in-memory UTXO cache crossed the 2 GiB cap (around h=364k on
    // mainnet), `needs_flush()` returned `true` on every subsequent
    // block — and each flush then carried the *full* ~11 M-entry batch
    // (43-87 min wall-clock). We had to wait for `blocks_since_flush`
    // to reset on every single block until the saw-tooth stabilised,
    // which it never did.
    //
    // Core avoids this by using a three-level cache-state signal
    // (`bitcoin-core/src/validation.h:509-516` — Ok/Large/Critical)
    // plus a 50-70 min periodic flush window
    // (`validation.cpp:96-97`, `DATABASE_WRITE_INTERVAL_MIN/MAX`).
    // When the cache enters the LARGE band (≥ 90 % of cap) Core
    // flushes opportunistically on the next periodic tick, draining
    // the cache while it is still small enough to flush quickly. The
    // hard CRITICAL gate is only reached after a sustained burst.
    //
    // We mirror that here: flush when ANY of the following is true:
    //   - the cache is CRITICAL (existing `needs_flush()` semantics —
    //     must drain before the next block to bound RSS),
    //   - the cache is LARGE AND at least
    //     `UTXO_FLUSH_INTERVAL_LARGE_BLOCKS` blocks have been
    //     connected since the last flush (drain early, while the
    //     batch is still small enough to flush in ≪ 1 min, before
    //     the cache climbs into CRITICAL),
    //   - `blocks_since_flush >= UTXO_FLUSH_INTERVAL_BLOCKS` (the
    //     pre-existing safety floor — bounds crash re-validation),
    //   - at least `UTXO_FLUSH_INTERVAL_SECS` of wall-clock has
    //     elapsed since the last flush AND the cache is non-empty
    //     (the time-based ceiling, mirrors Core's
    //     `DATABASE_WRITE_INTERVAL_MIN`).
    //
    // We pick 60 min for the time interval — the midpoint of Core's
    // 50-70 min window. We do not need Core's uniform-random jitter
    // because we are a single node, not a fleet that needs to avoid
    // synchronised disk writes.
    const UTXO_FLUSH_INTERVAL_SECS: u64 = 60 * 60;
    // Cadence when the cache is in the LARGE band (above the 90 % rung
    // but still below the hard cap). Empirically the 2 GiB cap holds
    // ~11 M entries, so the 90 % rung sits around ~10 M entries —
    // ~5x larger than the cache at h=350k where flushes were still
    // sub-2-minute. Flushing every 200 blocks while LARGE drains the
    // cache to 0 about every ~5 % of one full IBD-cap-fill cycle,
    // which keeps the per-flush batch well under 1 M entries even at
    // h>=400k. Picked to be ≪ UTXO_FLUSH_INTERVAL_BLOCKS (2000) so
    // LARGE actually shortens the cadence, but ≫ 1 so we never
    // collapse into per-block flushes.
    const UTXO_FLUSH_INTERVAL_LARGE_BLOCKS: u32 = 200;
    let mut last_flush_instant = std::time::Instant::now();

    // ============================================================
    // REORG-RETENTION: persist block body + undo for the reorg window
    // (Unit B — DEPLOY-BLOCKING, durability + on-disk footprint)
    // ============================================================
    //
    // The linear P2P/IBD connect path used to write only `put_header` +
    // `put_block_index`, deliberately SKIPPING `put_block`/`put_undo` to
    // avoid the ~500 GB full-block-archive footprint. The cost: a reorg
    // arriving over P2P physically could not run — `chain_state.reorganize`
    // needs the body + undo of every block it disconnects, and they were
    // never on disk (only the submitblock RPC persisted them, which is why
    // reorg worked there but not from P2P).
    //
    // Fix: persist block body + undo for at least the reorg window, staged
    // into the SAME atomic `flush_with_tip` batch as the UTXO + tip writes,
    // and prune bodies/undo that have fallen below the retention floor so
    // we keep only a bounded window (NOT the full ~500 GB archive).
    //
    // Retention floor = `tip - REORG_RETENTION_BLOCKS`. We use Core's
    // `MIN_BLOCKS_TO_KEEP` (288) which is a comfortable superset of
    // rustoshi's `MAX_REORG_DEPTH` (288, `server.rs`): any reorg the node
    // will attempt is bounded by 288 blocks, so 288 blocks of bodies/undo
    // is exactly enough to disconnect back to the deepest fork point.
    // 288 mainnet blocks ≈ 1 GB of bodies — bounded,
    // and dwarfed by the chainstate itself.
    //
    // Crash safety: the body + undo for a block are committed in the same
    // batch that advances the tip past that block, so the persisted tip can
    // never name a block whose body/undo is missing within the window. The
    // retention prune deletes only blocks strictly below the floor, which
    // are already buried far deeper than any reorg can reach.
    //
    // `REORG_RETENTION_BLOCKS` is a module-level const (single source of
    // truth shared with the prune planner + its regression test). Block bodies
    // and undo records are written once per connected block directly to
    // append-only `blk*.dat` / `rev*.dat` flat files (`fdatasync`ed inside
    // `try_write_batch` before `META_BEST_BLOCK_HASH` commits), so no cloned
    // `Block` or `UndoData` structs are buffered in RAM between flushes.

    // ============================================================
    // MAIN EVENT LOOP
    // ============================================================
    //
    // The event_rx was taken from PeerManager before it was moved into PeerState.
    // We poll event_rx directly here without holding any locks. When we need to
    // interact with the peer manager (send_to_peer, handle_event), we briefly
    // acquire the peer_state lock.
    // In-flight partial blocks keyed by (peer_id, block_hash).
    //
    // When the cmpctblock handler cannot fully reconstruct a block from the
    // mempool it sends getblocktxn to the peer and stores the PartiallyDownloadedBlock
    // here.  The blocktxn handler looks the entry up by (peer_id, block_hash),
    // calls fill_block() with the provided transactions, and submits the
    // completed block to the chain via block_downloader.block_received().
    //
    // Keyed by peer id ONLY, holding (block_hash, partial): at most one
    // partial block per peer, so the map is bounded by the peer count. It used
    // to be keyed by (peer, block_hash), which let one peer stream distinct
    // made-up headers and park a near-full block for each (audit C3). A newer
    // cmpctblock from the same peer replaces the older partial.
    let mut inflight_partial_blocks: std::collections::HashMap<
        u64,
        (rustoshi_primitives::Hash256, rustoshi_network::PartiallyDownloadedBlock),
    > = std::collections::HashMap::new();

    // getdata items not yet served, per peer (audit H4): drained as each
    // peer's send queue frees up, on getdata arrival and every validation tick.
    let mut getdata_queue = rustoshi_network::GetDataQueue::new();

    let mut block_retry_interval = tokio::time::interval(std::time::Duration::from_secs(10));
    block_retry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Fast validation timer — fires every 100ms to process buffered blocks.
    // This ensures block validation is never starved by a stream of peer
    // messages in the select loop.  The 10s retry timer handles download
    // retries and timeouts; this timer handles validation throughput.
    let mut validation_interval = tokio::time::interval(std::time::Duration::from_millis(100));
    validation_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // P2P maintenance tick — fires every 45s (Bitcoin Core's
    // EXTRA_PEER_CHECK_INTERVAL).  Drives stalled-peer eviction,
    // outbound-fill top-up, and re-issues `getheaders` if header sync
    // got stuck on a half-dead peer.  Without this tick the
    // peer_manager's StalePeerDetector + fill_outbound_connections
    // are never called outside the initial start() / Disconnected
    // events, so a peer that completes the version handshake and
    // then goes silent at the TCP layer wedges sync indefinitely
    // (observed 2026-05-07: 6+ hour freeze with one zombie peer).
    let mut maintenance_interval = tokio::time::interval(std::time::Duration::from_secs(45));
    maintenance_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // FEELER timer (Core net.h:61 FEELER_INTERVAL=2min). Every ~120s the
    // maintenance tick opens ONE short-lived feeler to a NEW-table address,
    // handshakes, promotes it NEW->TRIED, then disconnects — keeping TRIED
    // fresh as the primary eclipse-attack mitigation. Driven off the 45s
    // maintenance cadence (which already holds the peer_manager write lock)
    // via a wall-clock gate, mirroring blockbrew's feelerTicker + nextFeeler
    // poisson gate rather than spawning a separate interval. Exponentially
    // jittered each fire to de-synchronise feelers across the fleet.
    let mut next_feeler = std::time::Instant::now() + rustoshi_network::FEELER_INTERVAL;

    // ASMap health-check tick — fires every 3600 s (1 hour).
    // Logs ASN diversity stats (total entries, mapped/unmapped, unique ASNs,
    // top-N ASNs) to aid operators in detecting stale or low-coverage asmap
    // files.  No-ops when no asmap is loaded.
    let mut asmap_health_interval = tokio::time::interval(std::time::Duration::from_secs(3600));
    // Skip is correct: if the node is behind, we do not need to catch up on
    // health-check ticks — just fire on the next natural 3600 s boundary.
    asmap_health_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick so the first real fire is at t+3600 s
    // (the startup log above already covers t=0).
    asmap_health_interval.tick().await;

    // Periodic addrman (peers.dat) dump — Core DumpAddresses parity
    // (scheduler.scheduleEvery(DumpAddresses, DUMP_PEERS_INTERVAL=900s)). The
    // address table was persisted ONLY in the graceful-shutdown block below, so
    // a SIGKILL/OOM/power-loss lost every address learned since boot. (The
    // peer_manager.rs:4570 docstring already CLAIMED this periodic wiring; it was
    // only ever wired into the shutdown path.) save_addrman is atomic (temp+
    // rename) + best-effort, so calling it live every 900 s is crash-safe.
    let mut addrman_dump_interval = tokio::time::interval(std::time::Duration::from_secs(900));
    addrman_dump_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    addrman_dump_interval.tick().await; // consume the immediate t=0 tick

    // ---------- P2P LIVENESS WATCHDOG (dedicated OS thread) ----------
    // Self-heals the async task-scheduling stall (lost wakeup / silent
    // producer-task death) that froze the deployed node on 2026-07-24 (all
    // threads idle, RPC live, P2P dead — see
    // receipts/rustoshi-live-p2p-hang-2026-07-24.md). A std::thread (which
    // survives a fully-wedged tokio runtime — a tokio-task watchdog could
    // itself be starved by the same lost wakeup) watches an AtomicU64 inbound-
    // P2P heartbeat bumped in the event_rx arm below. If it flatlines for
    // --p2p-watchdog-secs while >=1 peer is connected it logs loudly and
    // exit(1)s for a crash-only systemd restart (the connect loop already
    // flushes UTXO+tip atomically, so resuming from the last flush is safe).
    let p2p_heartbeat = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let watchdog_peer_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    if cli.p2p_watchdog_secs > 0 {
        let hb = Arc::clone(&p2p_heartbeat);
        let pc = Arc::clone(&watchdog_peer_count);
        let db_wd = Arc::clone(&db);
        let paused = rpc_state.read().await.block_submission_paused.clone();
        ops::spawn_p2p_watchdog(hb, pc, paused, cli.p2p_watchdog_secs, move || {
            BlockStore::new(&db_wd).get_best_height().ok().flatten()
        });
        tracing::info!(
            "P2P liveness watchdog armed: exit(1) after {}s of flat inbound P2P activity with >=1 peer",
            cli.p2p_watchdog_secs
        );
    }

    // Header-window cache for the bad-diffbits gate (Core validation.cpp:4088).
    // The gate now fires on EVERY header, so its ancestor walk is live code for
    // the first time: 1 header for 2015 of every 2016 on mainnet, 2016 at each
    // retarget boundary, up to 2015 on the testnet4 min-difficulty walk-back.
    // This keeps those windows in RAM so a boundary costs point lookups only
    // once. `RefCell` because the `process_headers` validate-and-store closure
    // borrows it mutably while sibling closures in the same call borrow
    // `block_store` immutably.
    let header_diffbits_cache = std::cell::RefCell::new(rustoshi_storage::HeaderCache::default());

    // From here on this loop services force-flush requests from the RPC
    // handlers (see the `flush_signal` declaration above). Arming after every
    // fallible setup step means a node that never reaches the loop leaves the
    // signal unarmed, and the RPC-side wait degrades to a no-op instead of
    // blocking for its full timeout.
    flush_signal.arm();

    // cs_main (crates/rpc/src/chain_lock.rs). The loop takes it with
    // `try_lock` only -- around each block's connect -> flush -> publish and
    // around the force-flush service -- so an RPC chainstate writer (a long
    // rollback included) defers block connection instead of freezing this
    // event loop. `chain_epoch_seen` is how it notices that a writer ran.
    let chain_lock = rpc_state.read().await.chain_lock.clone();
    let submission_paused = rpc_state.read().await.block_submission_paused.clone();
    let mut chain_epoch_seen = chain_lock.epoch();
    // The maintenance tick's last mempool min-fee reading (see there).
    let mut last_mempool_min_fee: u64 = 0;

    // Shutdown signal streams are created ONCE, here, and only `.recv()`ed
    // inside the select! below.
    //
    // They used to be constructed inside the loop — `signal::ctrl_c()` and a
    // fresh `signal(SignalKind::terminate())` per iteration. tokio::select!
    // DROPS the futures of every branch that did not win, so a signal
    // delivered while another branch was running was thrown away with its
    // future, and the next iteration subscribed anew and never saw it. While
    // the node was connecting blocks another branch won essentially every
    // time, so SIGTERM was silently and permanently lost: measured six
    // SIGTERMs over 220s ignored on a syncing node, with the handler
    // demonstrably installed (SigCgt bit 15 set). The same node exits in
    // 1-4s on the first SIGTERM once idle.
    //
    // The cost was not just an awkward stop: tools/stop_mainnet.sh sends
    // SIGTERM, waits 30s, then SIGKILLs, so every restart of a syncing
    // rustoshi took the SIGKILL path and discarded the graceful shutdown
    // flush. Same failure class as the beamchain W10 SIGTERM incident
    // recorded in CLAUDE.md.
    //
    // Held across iterations, a Signal stream latches delivery, so a signal
    // arriving mid-iteration is still pending at the next select!.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| anyhow::anyhow!("failed to install SIGTERM handler: {e}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| anyhow::anyhow!("failed to install SIGINT handler: {e}"))?;

    // Gate 6: one retry per block for a system fault, then AbortNode.
    let mut system_fault_retry = SystemFaultRetry::default();
    // A forward block parked on a missing pre-snapshot ancestor header.
    let mut ancestor_wait = AncestorHeaderWait::default();

    loop {
        // Gate 6 (AbortNode): a failed chainstate write/read latched the
        // process-wide fatal flag. Stop here: no more connects, no verdicts,
        // and (below) no shutdown flush of a possibly-torn cache.
        if rustoshi_consensus::fatal::is_aborted() {
            tracing::error!(
                "AbortNode latched ({}); leaving the main loop to shut down",
                rustoshi_consensus::fatal::abort_reason().unwrap_or_default()
            );
            break;
        }
        tokio::select! {
            // Fast validation tick — process buffered blocks frequently.
            // Checked with equal priority to peer events via random select.
            // Even if peer events dominate, this will statistically fire
            // ~50% of the time when both are ready.
            _ = validation_interval.tick() => {
                for peer in getdata_queue.peers() {
                    serve_queued_getdata(
                        &mut getdata_queue,
                        peer,
                        &block_store,
                        &rpc_state,
                        &peer_state,
                    )
                    .await;
                }
                // ============================================================
                // FORCE-FLUSH SERVICE (Core `ForceFlushStateToDisk`)
                // ============================================================
                //
                // Serviced HERE, at the top of the tick and before any block is
                // connected, because this is a point where `utxo_view`
                // and `chain_state` are mutually consistent:
                // no connect is half-done and no lock is held. The 100 ms tick
                // bounds the latency an RPC caller sees.
                //
                // The scheduled flush triggers below (cache CRITICAL/LARGE,
                // every UTXO_FLUSH_INTERVAL_BLOCKS blocks, every
                // UTXO_FLUSH_INTERVAL_SECS, or on reaching the announced header
                // tip) are tuned for IBD throughput and deliberately let coins
                // sit in RAM. That is invisible to a node's own operation but
                // NOT to `gettxoutsetinfo` / `dumptxoutset`, which iterate
                // `CF_UTXO` off disk: on ladder range 91,795 -> 91,825
                // (2026-09-05) none of the triggers fired — 30 blocks is far
                // short of the block/time/size thresholds, and `at_header_tip`
                // could not fire because the replay peer serves headers for the
                // whole chain, so the header tip stayed ~866k blocks ahead —
                // and the RPC answered with the 91,795 coin set under a 91,825
                // tip.
                // F0 (crates/rpc/src/coins_coherence.rs): coin readers outside
                // this loop request a flush whenever the coins DB lags the
                // published tip, then re-check under the RpcState lock. After a
                // flush that actually wrote something, connect nothing more this
                // tick, so that re-check finds the tip it just made durable
                // instead of chasing blocks connected a moment later.
                let mut flush_serviced_with_work = false;
                // cs_main for the flush service, and the point where RPC
                // chainstate writes are adopted between blocks. A writer that
                // holds the lock right now defers both to a later tick.
                let cs_main_tick = chain_lock.try_lock();
                if cs_main_tick.is_some() {
                    adopt_rpc_chain_writes(
                        &chain_lock,
                        &mut chain_epoch_seen,
                        &block_store,
                        &chain_state,
                        &mut utxo_view,
                        dbcache_bytes,
                        &mut blocks_since_flush,
                        &mut header_sync,
                        &mut block_downloader,
                        &mut invalid_block_hashes,
                        &mut failed_child_parent,
                        &rpc_state,
                    )
                    .await;
                }
                if let Some(flush_seq) = flush_signal.pending().filter(|_| cs_main_tick.is_some()) {
                    let (mut tip_hash, mut tip_height) = {
                        let cs = chain_state.read().await;
                        (cs.tip_hash(), cs.tip_height())
                    };
                    // NEVER REGRESS the durable tip — same guard, and the same
                    // reason, as the shutdown flush: blocks connected through
                    // the RPC path (submitblock / generate*) persist their own
                    // coins + tip pointer and do not advance this loop's
                    // `chain_state`, so writing this view's tip unconditionally
                    // would clobber a newer one.
                    if let Ok(Some(persisted_height)) = block_store.get_best_height() {
                        if persisted_height > tip_height {
                            if let Ok(Some(persisted_hash)) = block_store.get_best_block_hash() {
                                tip_hash = persisted_hash;
                                tip_height = persisted_height;
                            }
                        }
                    }
                    let entries = utxo_view.cache_len();
                    let had_work = entries > 0 || blocks_since_flush > 0;
                    // Nothing buffered: the coins DB already holds everything
                    // this loop connected, so there is nothing to write -- and
                    // rewriting the tip pointer could only clobber one that the
                    // RPC path (submitblock / generate* / reorg) set since.
                    if !had_work {
                        flush_signal.complete(flush_seq);
                    } else {
                        flush_serviced_with_work = true;
                        // No retention prune on this path: it is demand-driven and
                        // must stay cheap and predictable. `None` leaves the prune
                        // watermark untouched so the contiguous sweep resumes
                        // correctly on the next scheduled flush.
                        // Every coins-DB write happens under the RpcState
                        // write lock, so a coherent reader that holds the lock
                        // never sees the DB move under it (audit RU-2).
                        let flush_rpc_guard = rpc_state.write().await;
                        let flush_res = utxo_view.flush_with_tip_and_blocks(
                            &tip_hash,
                            tip_height,
                            &[],
                            &[],
                            None,
                        );
                        drop(flush_rpc_guard);
                        match flush_res {
                            Ok(()) => {
                                if had_work {
                                    tracing::info!(
                                        "force-flush (RPC request): {} entries + {} blocks committed atomically with tip {} at height {}",
                                        entries, blocks_since_flush, tip_hash, tip_height
                                    );
                                }
                                blocks_since_flush = 0;
                                last_flush_instant = std::time::Instant::now();
                            }
                            Err(e) => {
                                // Do NOT reset the flush accounting — the scheduled path retries.
                                tracing::error!("force-flush (RPC request) failed: {}", e);
                            }
                        }
                        // Complete even on error: the caller labels its answer with
                        // the coins DB's own best block, so it reports a coherent
                        // (older) triple rather than hanging until its timeout.
                        flush_signal.complete(flush_seq);
                    }
                }
                drop(cs_main_tick);

                const MAX_BLOCKS_VALIDATE: usize = 8;
                let mut blocks_validated = 0usize;

                while !flush_serviced_with_work && blocks_validated < MAX_BLOCKS_VALIDATE {
                    // Gate 6: nothing is connected after AbortNode.
                    if rustoshi_consensus::fatal::is_aborted() {
                        break;
                    }
                    // cs_main across this block's connect -> flush -> publish
                    // (audit RU-1/RU-2). Held by an RPC writer: connect later.
                    let Some(_cs_main) = chain_lock.try_lock() else {
                        break;
                    };
                    // dumptxoutset rollback in progress (Core NetworkDisable).
                    if submission_paused.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    adopt_rpc_chain_writes(
                        &chain_lock,
                        &mut chain_epoch_seen,
                        &block_store,
                        &chain_state,
                        &mut utxo_view,
                        dbcache_bytes,
                        &mut blocks_since_flush,
                        &mut header_sync,
                        &mut block_downloader,
                        &mut invalid_block_hashes,
                        &mut failed_child_parent,
                        &rpc_state,
                    )
                    .await;
                    // A parked block waits for its ancestor header window.
                    if !ancestor_wait.ready(&block_store) {
                        break;
                    }
                    let block = match block_downloader.next_block_to_validate() {
                        Some(b) => b,
                        None => break,
                    };
                    let block_hash = block.block_hash();
                    let height = block_downloader.validated_tip_height();
                    rustoshi_rpc::test_hooks::pause_before_connect(height).await;

                    if let Err(e) = block_store.put_header(&block_hash, &block.header) {
                        tracing::error!("Failed to store header {}: {}", block_hash, e);
                    }

                    // Validate the block. If validation fails we MUST NOT persist
                    // the block index entry, advance set_best_block, or update
                    // RPC state — doing so would corrupt the persisted tip
                    // pointer to reference an unconnected block, and on the
                    // next restart ChainState::new would load that hash as
                    // tip even though no UTXO updates were applied. That
                    // bug previously broke rustoshi mainnet for ~21 days
                    // (first failure h=944601 on 2026-04-11; debug.log
                    // shows zero "Connected block" lines despite tip
                    // hash advancing across every restart).
                    // Issue #5: set when a block that EXTENDS our tip fails a
                    // late consensus gate (value/script/sigops). Acted on after
                    // the `cs`/`utxo_view` borrow ends to mark the block invalid
                    // and (if it was the header tip) rewind so an honest sibling
                    // can connect. See `mark_connect_failed_block_invalid`.
                    let mut connect_invalid = false;
                    // Gate 6: set when the connect hit a local system fault;
                    // the block was requeued and this tick stops validating.
                    let mut system_fault_hit = false;
                    // Set when the block was parked on a missing ancestor
                    // header (requeued; connects pause until it arrives).
                    let mut ancestor_parked = false;
                    let connected_undo: Option<rustoshi_consensus::validation::UndoData> = {
                        let mut cs = chain_state.write().await;
                        // BIP-113: compute parent MTP for `is_final_tx`'s
                        // `lock_time_cutoff`.  Without this, every tx with
                        // a timestamp-based `nLockTime > 0` is rejected
                        // post-CSV (mainnet h>=419,328) — wedged rustoshi's
                        // post-snapshot IBD at h=944,184 on 2026-05-02.
                        //
                        // `mtp_for_connect` (not `compute_mtp_via_store`)
                        // so the FIRST block past an assumeUTXO snapshot
                        // base — whose parent header was never downloaded
                        // — uses the trusted `base_mtp` chainparams
                        // constant instead of collapsing the cutoff to 0
                        // and rejecting every time-locked tx as
                        // `bad-txns-nonfinal` (mainnet wedge 2026-05-20:
                        // block 944,184).
                        //
                        // Gate 6 (audit F5): a header READ ERROR is a
                        // SystemFault, never MTP 0 (which waived time-too-old
                        // and made time-locked txs a nonfinal verdict).
                        // Finding 16 (BIP-94 timewarp): real parent timestamp.
                        let time_inputs = connect_time_inputs(
                            &block_store,
                            &cs.tip_hash(),
                            &block.header.prev_block_hash,
                            &params,
                        );
                        let (prev_block_mtp, prev_timestamp) =
                            time_inputs.as_ref().map(|t| *t).unwrap_or((0, 0));
                        // Finding 4 (assumevalid): faithful 5-condition gate.
                        let skip_scripts = compute_skip_scripts(
                            &block_hash,
                            height,
                            block.header.bits,
                            &block.header.prev_block_hash,
                            header_sync.best_header_hash(),
                            &block_store,
                            &params,
                        );
                        // Issue #5: connect this block inside a per-block
                        // savepoint (Core ConnectTip's CreateResetGuard,
                        // validation.cpp:3035) so a late-gate reject cannot
                        // poison the long-lived write-back UTXO view. Committed
                        // only on success; discarded on failure.
                        utxo_view.begin_savepoint();
                        // bad-diffbits backstop (Core validation.cpp:4088).
                        // `process_block` -> `contextual_check_block_header` is
                        // called with `expected_bits = None` (ChainState holds no
                        // header chain), so without this the nBits-equals-required
                        // comparison never runs on the connect path. See
                        // `check_connect_diffbits`.
                        let connect_res = time_inputs
                            .map(|_| ())
                            .and_then(|()| {
                                diffbits_gate_to_validation(
                                    check_connect_diffbits(&block_store, &block.header, &params),
                                    &block_hash,
                                    height,
                                )
                            })
                            .and_then(|()| {
                                // f_requested=true: blocks from the IBD block downloader
                                // are actively requested via getdata — no fTooFarAhead guard.
                                cs.process_block_with_seq_ctx(&block, &mut utxo_view, prev_block_mtp, true, rustoshi_consensus::current_time_secs(), &rustoshi_storage::StoreSeqLockCtx::new(&block_store), skip_scripts, prev_timestamp)
                            });
                        match connect_res {
                            Ok((undo, _fees)) => {
                                utxo_view.commit_savepoint();
                                Some(undo)
                            }
                            Err(e) => {
                                // Discard the failed block's UTXO mutations —
                                // the poison fix (issue #5). Without this the
                                // spend at validation.rs:2338 outlives the reject.
                                utxo_view.rollback_savepoint();
                                tracing::warn!(
                                    "Block validation failed at height {}: {}",
                                    height, e
                                );
                                // CHAINSTATE-CORRUPTION SIGNAL.
                                //
                                // A block that extends our tip and fails ONLY
                                // because its inputs are missing from our UTXO
                                // set is ambiguous: either the block really is
                                // invalid, or OUR chainstate is wrong. We cannot
                                // tell from here — but staying silent about the
                                // second possibility is how a node ends up
                                // serving a stale tip for hours while answering
                                // getblockchaininfo as if healthy.
                                //
                                // 2026-08-04: exactly that happened. A disk-full
                                // left the UTXO set inconsistent with the stored
                                // tip; block 960959 — carried on the main chain by
                                // bitcoin-core and six other fleet nodes — was
                                // rejected here as bad-txns-inputs-missingorspent
                                // and marked invalid. The node then reported a
                                // healthy tip of 960958 for 20+ hours, with no
                                // error, indistinguishable from merely being
                                // behind. See
                                // receipts/rustoshi-block-gap-wedge-2026-08-04.md.
                                //
                                // Core never reaches this state: it validates
                                // chainstate consistency at LOAD (node/chainstate.cpp
                                // -> "Corrupted block database detected",
                                // ChainstateLoadStatus::FAILURE) and refuses to
                                // start. We have no such gate, so this is the
                                // earliest point the condition is observable.
                                //
                                // We still mark the block invalid below (DoS
                                // protection: a peer must not be able to make us
                                // retry a bad block forever), but the operator is
                                // told loudly which of the two it might be.
                                if matches!(
                                    e,
                                    rustoshi_consensus::validation::ValidationError::TxValidation(
                                        rustoshi_consensus::validation::TxValidationError::MissingInput(_, _)
                                    )
                                ) {
                                    tracing::error!(
                                        "POSSIBLE CHAINSTATE CORRUPTION: block at height {} \
                                         extends our tip but its inputs are missing from our \
                                         UTXO set (bad-txns-inputs-missingorspent). Either the \
                                         block is invalid, or this node's UTXO set does not \
                                         match its own tip. If the rest of the network carries \
                                         this block, the chainstate is corrupt and must be \
                                         rebuilt — the tip will not advance and this node is \
                                         NOT healthy despite what getblockchaininfo reports.",
                                        height
                                    );
                                }
                                // A block that EXTENDS our tip but fails a
                                // consensus gate is invalid — mark it so the
                                // downloader stops re-pinning it. PrevBlockNotFound
                                // is a fork/side-branch candidate, not an invalid
                                // block, so it is excluded (IBD is sequential, so
                                // it should not arise here, but stay conservative).
                                // MissingAncestorHeader is "cannot decide yet"
                                // (fail closed), never an invalid verdict.
                                // BLOCK_MUTATED results are not verdicts
                                // either (Core InvalidBlockFound skips them).
                                if e.is_system_fault() || rustoshi_consensus::fatal::is_aborted() {
                                    // Gate 6: a local system fault (or any
                                    // result after AbortNode latched) is NOT
                                    // a verdict -- no mark, no ban. Retry the
                                    // block once on the next tick; a second
                                    // fault halts (the storage layer latches
                                    // AbortNode on a failed read/write).
                                    tracing::error!(
                                        "block {} at height {} NOT connected: {} \
                                         (system fault, not a verdict)",
                                        block_hash, height, e
                                    );
                                    if !system_fault_retry.note(block_hash) {
                                        rustoshi_consensus::fatal::abort_node(&format!(
                                            "block {} at height {} failed twice on a system fault: {}",
                                            block_hash, height, e
                                        ));
                                    }
                                    block_downloader.requeue_block_for_validation(block.clone());
                                    system_fault_hit = true;
                                } else if let rustoshi_consensus::validation::ValidationError::MissingAncestorHeader(need) = e {
                                    // No verdict, no mark, no ban: park the
                                    // block (body kept) until the backfill
                                    // stores the header window it needs.
                                    // Dropping it wedged R4 slices at 940003.
                                    block_downloader.requeue_block_for_validation(block.clone());
                                    park_on_missing_ancestor(
                                        &mut ancestor_wait,
                                        historical_backfill.is_some(),
                                        block_hash,
                                        height,
                                        need,
                                    );
                                    ancestor_parked = true;
                                } else if connect_error_is_verdict(&e) {
                                    connect_invalid = true;
                                } else if !matches!(
                                    e,
                                    rustoshi_consensus::validation::ValidationError::PrevBlockNotFound(_)
                                ) {
                                    // BLOCK_MUTATED: not marked; realign the
                                    // validated-tip counter next_block_to_validate
                                    // bumped for a block that did not connect.
                                    block_downloader.set_validated_tip_height(cs.tip_height());
                                }
                                None
                            }
                        }
                    };

                    if system_fault_hit || ancestor_parked {
                        break;
                    }

                    // Issue #5: InvalidBlockFound-equivalent. Mark the failed
                    // block invalid and (if it was the header tip) rewind so an
                    // honest sibling connects instead of the downloader
                    // re-pinning the invalid block forever.
                    if connect_invalid {
                        invalid_block_hashes.insert(block_hash);
                        let mark = mark_connect_failed_block_invalid(
                            &block_store,
                            &mut header_sync,
                            &mut block_downloader,
                            &block,
                            block_hash,
                            height,
                        );
                        note_failed_children(
                            &mark,
                            &mut invalid_block_hashes,
                            &mut failed_child_parent,
                        );
                        if let Some(parent_height) = mark.rewound_to {
                            let mut rpc = rpc_state.write().await;
                            if rpc.header_height > parent_height {
                                rpc.header_height = parent_height;
                            }
                        }
                    }

                    if let Some(undo) = connected_undo {
                        // Write block body and undo record once to append-only
                        // blk*.dat / rev*.dat flat files (`fdatasync`ed before
                        // any tip batch commits) so no Block/UndoData clones sit
                        // in RAM between flushes.
                        if let Err(e) = block_store.put_block_at_height(&block_hash, &block, height) {
                            tracing::error!("Failed to write flat-file block at height {}: {}", height, e);
                            rustoshi_consensus::fatal::abort_node(&format!(
                                "flat-file block write failed at height {}: {}",
                                height, e
                            ));
                            break;
                        }
                        let storage_undo = connect_undo_to_storage(&undo);
                        if let Err(e) = block_store.put_undo(&block_hash, &storage_undo) {
                            tracing::error!("Failed to write flat-file undo at height {}: {}", height, e);
                            rustoshi_consensus::fatal::abort_node(&format!(
                                "flat-file undo write failed at height {}: {}",
                                height, e
                            ));
                            break;
                        }
                        drop(storage_undo);

                        // Store block index entry so getblockheader returns height/nTx/chainwork.
                        {
                            let prev_work = if block.header.prev_block_hash != Hash256::ZERO {
                                block_store
                                    .get_block_index(&block.header.prev_block_hash)
                                    .ok()
                                    .flatten()
                                    .map(|e| ChainWork::from_be_bytes(e.chain_work))
                                    .unwrap_or(ChainWork::ZERO)
                            } else {
                                ChainWork::ZERO
                            };
                            let this_work = prev_work.saturating_add(&get_block_proof(block.header.bits));
                            let mut status = BlockStatus::new();
                            status.set(BlockStatus::VALID_SCRIPTS);
                            status.set(BlockStatus::HAVE_DATA);
                            if height > 0 {
                                status.set(BlockStatus::HAVE_UNDO);
                            }
                            let idx_entry = BlockIndexEntry {
                                height,
                                status,
                                n_tx: block.transactions.len() as u32,
                                timestamp: block.header.timestamp,
                                bits: block.header.bits,
                                nonce: block.header.nonce,
                                version: block.header.version,
                                prev_hash: block.header.prev_block_hash,
                                chain_work: this_work.0,
                            };
                            if let Err(e) = block_store.put_block_index(&block_hash, &idx_entry) {
                                tracing::error!("Failed to store block index at height {}: {}", height, e);
                            }
                        }

                        // Pattern C0 (txindex-on-connect): persist tx_index for
                        // every tx in this block so getrawtransaction works
                        // post-IBD. See `write_tx_index_entries`.
                        write_tx_index_entries(&block_store, cli.txindex, &block, block_hash, height);

                        // BIP-157/158 block filter index — FIX-69 W121 BUG-16.
                        // See `write_block_filter_index` for the Core reference.
                        write_block_filter_index(&block_store, blockfilterindex_enabled, &block, height, &undo);

                        // Coinstatsindex — PRIMARY P2P/IBD connect path (same as
                        // txindex/blockfilterindex). See `write_coinstats_index`
                        // for the Core reference (CoinStatsIndex::CustomAppend).
                        write_coinstats_index(
                            &block_store,
                            cli.coinstatsindex,
                            params.genesis_hash,
                            &block,
                            height,
                            &undo,
                        );

                        // Txospenderindex — PRIMARY P2P/IBD connect path (same
                        // as txindex/coinstatsindex). See `write_txospender_index`
                        // for the Core reference (TxoSpenderIndex::CustomAppend).
                        write_txospender_index(
                            &block_store,
                            cli.txospenderindex,
                            &block,
                            height,
                            block_hash,
                        );

                        // Durability: advance the persisted tip pointer ONLY
                        // as part of an atomic UTXO flush, never as a separate
                        // eager write.  Commit when the cache hits the
                        // Core-parity LARGE/CRITICAL bands OR every
                        // UTXO_FLUSH_INTERVAL_BLOCKS blocks OR every
                        // UTXO_FLUSH_INTERVAL_SECS wall-clock seconds. See
                        // the `flush_with_tip` doc comment and
                        // `blocks_since_flush` declaration for the wedge
                        // this prevents (mainnet froze at h=948,304 on
                        // 2026-05-07), and `UTXO_FLUSH_INTERVAL_SECS` for
                        // why we added the LARGE+time triggers (the
                        // 2026-05-27 IBD pace decay).
                        blocks_since_flush += 1;
                        let cache_state = utxo_view.cache_state();
                        let time_since_flush = last_flush_instant.elapsed();
                        // CRITICAL: must drain before next block (Core
                        // `IF_NEEDED`, validation.cpp:2766). LARGE +
                        // block-count: shortens the flush cadence so we
                        // empty the cache before it climbs into CRITICAL
                        // territory and starts per-block-flushing (the
                        // 2026-05-27 saw-tooth). Time- and block-count
                        // triggers: pre-existing safety floors.
                        // At-tip trigger: mirror of the P2P-block connect path
                        // (see the matching `at_header_tip` site in the
                        // NetworkMessage::Block branch for the full rationale) —
                        // once the connected block reaches the announced header
                        // tip, flush the accumulated coin delta + bodies/undo
                        // atomically with the tip advance so the durable
                        // (RPC-visible) UTXO set stays coherent with the reported
                        // tip. Prevents the post-reorg tip-block delta from being
                        // stranded in the write-back cache. Fires once on
                        // catch-up, not per bulk-IBD block.
                        let at_header_tip = utxo_view.cache_len() > 0
                            && block_hash == header_sync.best_header_hash();
                        let should_flush = cache_state == UtxoCacheState::Critical
                            || (cache_state == UtxoCacheState::Large
                                && blocks_since_flush >= UTXO_FLUSH_INTERVAL_LARGE_BLOCKS)
                            || blocks_since_flush >= UTXO_FLUSH_INTERVAL_BLOCKS
                            || at_header_tip
                            || (time_since_flush.as_secs() >= UTXO_FLUSH_INTERVAL_SECS
                                && utxo_view.cache_len() > 0);
                        // The flush and the tip publish below happen under ONE RpcState
                        // write guard (and under cs_main): a coherent coin reader holds
                        // that lock, so it can never see this block's coins on disk under
                        // the previous published tip (2026-10-07 audit RU-2 -- the flush
                        // used to run before the lock was taken).
                        let publish_guard = rpc_state.write().await;
                        if should_flush {
                            let cache_mb = utxo_view.estimated_memory() / (1024 * 1024);
                            let entries = utxo_view.cache_len();
                            // Unit B: compute the reorg-retention prune plan so
                            // the flush batch also drops bodies/undo that fell
                            // below `tip - REORG_RETENTION_BLOCKS`. The pruner
                            // resumes from the persisted watermark and sweeps
                            // the CONTIGUOUS range up to the floor, so the prune
                            // is cadence-independent (no fixed scan window that
                            // a fast/large flush could skip over).
                            //
                            // Core-parity retention (2026-07): run the
                            // reorg-retention prune ONLY in PRUNE mode. In
                            // archive mode (default) we RETAIN the full
                            // body+undo history so a deep (>288) reorg to a
                            // higher-work chain always has the undo it needs —
                            // matching Bitcoin Core's archive node, which never
                            // prunes. This is what makes gating off the
                            // `MAX_REORG_DEPTH` cap in archive mode (server.rs)
                            // safe: the undo the deep disconnect needs is there.
                            //
                            // Gated on the SIZE-TARGET mode (`--prune>=550`),
                            // not on any prune mode: `--prune=1` is Core's
                            // manual mode, which never prunes on its own and
                            // only drops data through `pruneblockchain`.
                            let prune_plan = if prune_cfg.auto_prune_enabled() {
                                reorg_retention_prune_targets(
                                    &block_store,
                                    height,
                                    REORG_RETENTION_BLOCKS,
                                )
                            } else {
                                ReorgPrunePlan {
                                    targets: Vec::new(),
                                    new_watermark: None,
                                }
                            };
                            match utxo_view.flush_with_tip_and_blocks(
                                &block_hash,
                                height,
                                &[],
                                &prune_plan.targets,
                                prune_plan.new_watermark,
                            ) {
                                Ok(()) => {
                                    tracing::info!(
                                        "UTXO+tip+{}blk flushed atomically: {} entries, ~{} MiB at height {} (state={:?}, blocks={}, age={}s, pruned={}, wm={:?})",
                                        blocks_since_flush, entries, cache_mb, height, cache_state,
                                        blocks_since_flush, time_since_flush.as_secs(),
                                        prune_plan.targets.len(), prune_plan.new_watermark,
                                    );
                                    blocks_since_flush = 0;
                                    last_flush_instant = std::time::Instant::now();
                                }
                                Err(e) => {
                                    // Do NOT reset blocks_since_flush — retry
                                    // on the next block so a transient I/O error
                                    // cannot strand the tip behind.
                                    tracing::error!("UTXO+tip+blocks atomic flush failed: {}", e);
                                }
                            }
                        }

                        let mut tip_advanced = false;
                        {
                            let mut rpc = publish_guard;
                            if height > rpc.best_height {
                                rpc.best_height = height;
                                rpc.best_hash = block_hash;
                                // Wake the wait-family RPCs on this IBD/foreground
                                // block-connect tip advance (Core blockTip).
                                rpc.notify_tip_changed();
                                tip_advanced = true;
                            }

                            // Drop confirmed/conflicting txs from the mempool,
                            // then run per-block housekeeping. This foreground
                            // IBD path previously skipped the mempool entirely
                            // (it is normally empty during IBD), but a tx can
                            // land via P2P relay while catch-up is still in
                            // progress, so keep it consistent with the P2P
                            // sync-loop block-connect path below.
                            let block_txids: Vec<Hash256> =
                                block.transactions.iter().map(|tx| tx.txid()).collect();
                            let block_spent: Vec<OutPoint> = block
                                .transactions
                                .iter()
                                .flat_map(|tx| {
                                    tx.inputs.iter().map(|i| i.previous_output.clone())
                                })
                                .collect();
                            rpc.mempool.remove_for_block(&block_txids, &block_spent);
                            // DoS-vector parity (audit w14z8m3zc, findings 2 + 3):
                            // arm the rolling-min-fee decay + expire stale txs.
                            rpc.mempool.on_block_connected(
                                rustoshi_consensus::mempool::current_unix_seconds(),
                            );

                            // Wire fee estimator: notify it of the newly connected
                            // block so confirmed_within buckets are populated.
                            // Skips coinbase (index 0) to match Core's
                            // processTransaction filter for coinbase txs.
                            let confirmed_txids: Vec<Hash256> = block
                                .transactions
                                .iter()
                                .skip(1)
                                .map(|tx| tx.txid())
                                .collect();
                            rpc.fee_estimator.process_block(height, &confirmed_txids);
                        }

                        // BUG-11: relay the new tip to peers (Core
                        // PeerManagerImpl::UpdatedBlockTip -> SendMessages).
                        if tip_advanced {
                            announce_connected_tip(&peer_state, &block.header, block_hash).await;
                        }

                        // Wallet UTXO ledger: fan this connected block into
                        // every loaded wallet (credit wallet-owned outputs incl.
                        // coinbase, debit spent wallet coins), advancing each
                        // wallet's persisted rescan watermark. Mirrors Core's
                        // CWallet::blockConnected and the mining-path scan at
                        // rpc/server.rs (scan_block_all_wallets). Without this
                        // hook the wallet only ever saw blocks via the RPC
                        // mining path, so funds received during normal P2P/IBD
                        // sync were never credited until a manual rescan.
                        // Best-effort: a wallet failure must never roll back a
                        // fully-validated, already-persisted block.
                        connect_block_into_wallets(
                            &rpc_state,
                            &block.transactions,
                            height,
                            block_hash,
                            block.header.timestamp as u64,
                        )
                        .await;

                        // Auto-prune trigger (BIP-159 / Core parity).
                        // Only fires under `-prune=N` size mode (NOT under
                        // `-prune=1` manual-only); throttled to once per
                        // 100 connected blocks to avoid re-walking the
                        // index every block during IBD. See
                        // `bitcoin-core/src/validation.cpp::FlushStateToDisk`'s
                        // `fFlushForPrune` cadence.
                        if prune_cfg.auto_prune_enabled()
                            && (height.is_multiple_of(100) || height == prune_cfg.assumeutxo_height)
                        {
                            if let Err(e) = rustoshi_storage::auto_prune(&block_store, &prune_cfg, height) {
                                tracing::warn!("auto-prune failed at height {}: {}", height, e);
                            }
                        }

                        if height.is_multiple_of(10000) {
                            tracing::info!(
                                "Synced to height {} ({:.1}%) cache={} MiB",
                                height,
                                block_downloader.progress(),
                                utxo_view.estimated_memory() / (1024 * 1024),
                            );
                        }
                    }

                    blocks_validated += 1;
                    tokio::task::yield_now().await;
                }

                // Request more blocks if validation freed up received_blocks
                if blocks_validated > 0 {
                    let requests = block_downloader.assign_requests();
                    if !requests.is_empty() {
                        let ps = peer_state.read().await;
                        if let Some(ref pm) = ps.peer_manager {
                            for (peer, msg) in requests {
                                if !pm.send_to_peer(peer, msg).await {
                                    // #74: send channel dead — requeue immediately.
                                    block_downloader.remove_peer(peer);
                                }
                            }
                        }
                    }
                }
            }

            // Handle peer events (polled without holding any locks)
            event = event_rx.recv() => {
                // P2P liveness heartbeat: bump on every processed peer message/
                // event (this mpsc is the single inbound-P2P funnel — every
                // Connected/Message/Disconnected/Misbehaving drains through here
                // exactly once). Skip the None (channel closed / shutdown) case.
                // Flatlines under BOTH observed wedge modes: lost wakeup (this
                // arm stops being polled) and silent producer-task death (recv
                // stays Pending forever). Watched by the OS-thread watchdog
                // armed above. Relaxed is sufficient: single-writer bump here,
                // single-reader compare in the watchdog.
                if event.is_some() {
                    p2p_heartbeat.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let _event_timing = event.as_ref().map(|ev| EventTiming {
                    kind: rustoshi_network::event_kind(ev),
                    wait: event_rx.last_wait(),
                    prio_backlog: event_rx.priority_backlog(),
                    start: std::time::Instant::now(),
                    latency: &mut loop_latency,
                });
                match event {
                    Some(PeerEvent::Connected(peer_id, info, stats)) => {
                        // Register inbound peer handle in PeerManager
                        {
                            let mut ps = peer_state.write().await;
                            if let Some(ref mut pm) = ps.peer_manager {
                                pm.handle_event(PeerEvent::Connected(
                                    peer_id,
                                    info.clone(),
                                    std::sync::Arc::clone(&stats),
                                )).await;
                            }
                        }

                        tracing::info!(
                            "Peer {} connected: {} ({})",
                            peer_id.0, info.addr, info.user_agent
                        );
                        header_sync.register_peer(peer_id, info.start_height);
                        // Only witness-capable peers may serve blocks (Core
                        // CanServeWitnesses): inbound peers are now accepted
                        // down to MIN_PEER_PROTO_VERSION (31800) with any
                        // services, and a non-witness peer would hand back
                        // witness-stripped blocks.
                        if info.supports_witness {
                            block_downloader.add_peer(peer_id);
                        }
                        // Keep the watchdog's lock-free connected-peer mirror in
                        // sync (== getpeerinfo view) so its >=1 anti-restart-loop
                        // gate is accurate.
                        watchdog_peer_count.store(
                            header_sync.peer_count(),
                            std::sync::atomic::Ordering::Relaxed,
                        );

                        // Start header sync if we need to catch up
                        let sync_target = match header_sync.start_sync(|h| {
                            block_store.get_hash_by_height(h).ok().flatten()
                        }) {
                            Some((target_peer, msg)) => {
                                tracing::info!("Sending getheaders to peer {}", target_peer.0);
                                let ps = peer_state.read().await;
                                if let Some(ref pm) = ps.peer_manager {
                                    let ok = pm.send_to_peer(target_peer, msg).await;
                                    tracing::info!("getheaders send result: {}", ok);
                                }
                                Some(target_peer)
                            }
                            None => {
                                tracing::info!("No sync peer found (our height={}, peers={})",
                                    header_sync.best_header_height(),
                                    header_sync.peer_count());
                                None
                            }
                        };
                        // Near the tip, ask this peer too (Core's initial
                        // getheaders goes to every block-serving peer once the
                        // best header is under 24h old). A plain getheaders
                        // from our header tip: it does not move the active
                        // sync peer, and a reply that extends our tip is
                        // processed as an unsolicited announcement.
                        if sync_target != Some(peer_id) {
                            let best_header_time = block_store
                                .get_header(&header_sync.best_header_hash())
                                .ok()
                                .flatten()
                                .map(|h| h.timestamp);
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            if initial_getheaders_to_peer(best_header_time, now, info.services) {
                                let gh = NetworkMessage::GetHeaders(header_sync.make_getheaders(
                                    |h| block_store.get_hash_by_height(h).ok().flatten(),
                                ));
                                tracing::info!(
                                    "Sending initial getheaders to peer {} (header tip {} is recent)",
                                    peer_id.0,
                                    header_sync.best_header_height()
                                );
                                let ps = peer_state.read().await;
                                if let Some(ref pm) = ps.peer_manager {
                                    pm.try_send_to_peer(peer_id, gh);
                                }
                            }
                        }
                        if historical_backfill.is_some() {
                            let chain_tip = {
                                let cs = chain_state.read().await;
                                cs.tip_height()
                            };
                            if let Some(bf_headers_only) = historical_backfill_drive_mode(&header_sync, &block_downloader, chain_tip, &ancestor_wait) {
                                drive_historical_backfill(
                                    &mut historical_backfill,
                                    &block_store,
                                    Some(peer_id),
                                    &peer_state,
                                    bf_headers_only,
                                )
                                .await;
                                finish_historical_backfill_if_done(&mut historical_backfill);
                            }
                        }
                    }

                    Some(PeerEvent::Message(peer_id, msg)) => {
                        // Bulk (tx/addr) events travel on their own lane, so a
                        // peer's Disconnected (priority lane) can overtake them.
                        // Once a peer is gone its leftover tx relay is noise:
                        // relaying on its behalf, getdata to a dead task, orphans
                        // charged to a peer whose orphans were already erased.
                        if !header_sync.has_peer(peer_id)
                            && rustoshi_network::is_bulk_message(&msg)
                        {
                            continue;
                        }
                        // Core UpdateBlockAvailability: note what this peer
                        // announced (last header / block inv / cmpctblock)
                        // so chain-sync eviction sees a peer that keeps up
                        // with our tip. Before this, the best-known height
                        // it reads stayed at 0 on the live node and every
                        // outbound peer was dropped ~23 min after connecting.
                        let announced = rustoshi_network::announced_block_hashes(&msg);
                        if !announced.is_empty() {
                            let mut ps = peer_state.write().await;
                            if let Some(ref mut pm) = ps.peer_manager {
                                for hash in announced {
                                    pm.update_block_availability(peer_id, hash, |h| {
                                        block_store.get_height(h).ok().flatten()
                                    });
                                }
                            }
                        }
                        match msg {
                            NetworkMessage::Headers(headers) => {
                                // Issue #5: drop any header whose block already
                                // failed to connect (marked FAILED_VALIDITY).
                                // Otherwise a peer that keeps announcing / re-
                                // serving the invalid block lets rustoshi's
                                // linear header index re-adopt it as the best
                                // header — undoing the connect-fail rewind and
                                // re-pinning the invalid block. Core drops
                                // BLOCK_FAILED_VALID blocks from the best-header
                                // candidate set (FindMostWorkChain skips them);
                                // this is the linear-index analog. The honest
                                // sibling (a DIFFERENT hash) is never filtered,
                                // so it still connects and advances the tip.
                                //
                                // A header whose PARENT failed is dropped (and
                                // remembered) too -- Core AcceptBlockHeader's
                                // BLOCK_FAILED_MASK parent check ("bad-prevblk",
                                // BLOCK_FAILED_CHILD). Without it, after an
                                // `invalidateblock N` the peers' N+1, N+2 headers
                                // were taken on as the header chain again.
                                let headers = filter_incoming_headers(
                                    headers,
                                    &mut invalid_block_hashes,
                                    &mut failed_child_parent,
                                    |hash| block_store.is_block_invalid(hash).unwrap_or(false),
                                );
                                let is_historical = historical_backfill
                                    .as_ref()
                                    .map(|bf| bf.is_backfill_batch(&block_store, &headers))
                                    .unwrap_or(false);
                                if is_historical {
                                    if let Some(ref mut bf) = historical_backfill {
                                        match bf.accept_headers(&headers, &block_store, &params) {
                                            Ok(n) => tracing::info!(
                                                "historical backfill: stored {} headers, genesis_tip={}/{}",
                                                n,
                                                bf.genesis_tip(),
                                                bf.target_floor().saturating_sub(1)
                                            ),
                                            Err(e) => tracing::warn!(
                                                "historical backfill: header batch rejected: {e}"
                                            ),
                                        }
                                    }
                                    let chain_tip = {
                                        let cs = chain_state.read().await;
                                        cs.tip_height()
                                    };
                                    if let Some(bf_headers_only) = historical_backfill_drive_mode(&header_sync, &block_downloader, chain_tip, &ancestor_wait) {
                                        drive_historical_backfill(
                                            &mut historical_backfill,
                                            &block_store,
                                            Some(peer_id),
                                            &peer_state,
                                            bf_headers_only,
                                        )
                                        .await;
                                        finish_historical_backfill_if_done(&mut historical_backfill);
                                    }
                                } else {
                                let header_count = headers.len();
                                let current_header_height = header_sync.best_header_height();
                                // BIP-113 / Core ContextualCheckBlockHeader:
                                // header timestamp must NOT exceed wall-clock + 7200s.
                                // Captured once per Headers message so the check runs
                                // against a stable wall-clock reference for the whole
                                // batch.
                                let now_secs = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let need_more = header_sync.process_headers(
                                    peer_id,
                                    headers,
                                    &mut |header, height| {
                                        // Canonical header-validation gates: bad-diffbits
                                        // (gate 0, Core's FIRST gate — now enforced via the
                                        // expected_bits below), 7200-future (gate 3), BIP-94
                                        // timewarp (gate 2, mainnet no-op), outdated-version
                                        // BIP-34/65/66 (gate 4). Routes through
                                        // contextual_check_block_header — the same helper
                                        // wired into chain_state::process_block
                                        // (rustoshi commit 630166f). Closes the header-side
                                        // half of G7/BUG-11. Until 2026-05-25 the
                                        // future-time check was inlined here as a workaround
                                        // for "audit Bug 0a" because the helper was dead
                                        // code; now it's not.
                                        //
                                        // We use StubChainContext (MTP=0) so gate 1 is a
                                        // no-op here; the REAL MTP enforcement stays inline
                                        // below where we have block_store access to walk
                                        // ancestors via compute_mtp_via_store. Of prev_entry
                                        // only `timestamp` is read, by gate 2 (BIP-94
                                        // timewarp, testnet4): it MUST be the parent's real
                                        // time (Core pindexPrev->GetBlockTime()). The old 0
                                        // placeholder made `block_time < 0 - 600` always
                                        // false, so the timewarp gate never fired on P2P
                                        // headers. The parent header is stored before its
                                        // child is processed (store_validated_header). A
                                        // header whose parent is unknown reads 0 here, and the
                                        // fail-closed diffbits gate below refuses it anyway.
                                        let parent_timestamp = parent_timestamp_for_connect(
                                            &block_store,
                                            &header.prev_block_hash,
                                        )?;
                                        let prev_entry = rustoshi_consensus::BlockIndexEntry {
                                            height: 0,
                                            timestamp: parent_timestamp,
                                            bits: 0,
                                            prev_hash: rustoshi_primitives::Hash256::ZERO,
                                            chain_work: [0u8; 32],
                                        };
                                        // Core CheckBlockHeader (validation.cpp:4197 →
                                        // pow.cpp::CheckProofOfWorkImpl/DeriveTarget) runs
                                        // BEFORE the contextual gates. HeaderSync already ran
                                        // `validate_pow_against_declared_target`, but that is
                                        // params-free: it compares the hash to the target the
                                        // header DECLARES and never bounds that target by
                                        // `pow_limit`. Without this line a peer can declare
                                        // nBits easier than the network minimum
                                        // (mainnet 0x1d00ffff) and mine the header trivially —
                                        // the block-body path enforces it (validation.rs
                                        // check_block_with_pow) but the header path did not.
                                        // Reference: bitcoin-core/src/pow.cpp
                                        //   `if (fNegative || bnTarget == 0 || fOverflow ||`
                                        //   `    bnTarget > UintToArith256(params.powLimit))`
                                        if !rustoshi_consensus::check_proof_of_work(
                                            header.block_hash().as_bytes(),
                                            header.bits,
                                            &params,
                                        ) {
                                            return Err("high-hash".to_string());
                                        }

                                        // bad-diffbits (Core's FIRST contextual header gate,
                                        // validation.cpp:4088): recompute GetNextWorkRequired
                                        // over the stored ancestor chain and require the
                                        // header's nBits to match.
                                        //
                                        // FAIL CLOSED. Until 2026-08-09 this resolved the
                                        // parent's height through `BlockStore::get_height`
                                        // (CF_BLOCK_INDEX), which headers-first sync NEVER
                                        // populates for a header-only parent — so the helper
                                        // returned None on essentially every header and the
                                        // caller read None as "no check". The gate ran at most
                                        // once per session and the ancestor walk behind it was
                                        // dead code. `diffbits_gate_for_header` resolves the
                                        // window by prev_block_hash POINTERS ONLY (never the
                                        // poisonable height→hash index) and returns an error
                                        // instead of a silent skip; the sole carve-out is a
                                        // hard-coded assumeUTXO snapshot base, which downgrades
                                        // to Core's PermittedDifficultyTransition and logs at
                                        // WARN.
                                        //
                                        // The height hint is pointer-derived and safe: HeaderSync
                                        // is re-seeded from the CONNECTED BLOCK TIP at startup
                                        // (set_best_header below) and every step of the batch is
                                        // chain-verified by prev-hash, so `height` is
                                        // validated_tip_height + pointer steps. See
                                        // rustoshi_storage::header_context for the full invariant.
                                        let expected_bits = {
                                            let mut cache = header_diffbits_cache.borrow_mut();
                                            match rustoshi_storage::diffbits_gate_for_header(
                                                &block_store,
                                                &mut cache,
                                                &header.prev_block_hash,
                                                header.bits,
                                                header.timestamp,
                                                height,
                                                Some(height.saturating_sub(1)),
                                                &params,
                                            ) {
                                                Ok(rustoshi_storage::DiffBitsGate::Required(b)) => {
                                                    Some(b)
                                                }
                                                Ok(rustoshi_storage::DiffBitsGate::DegradedSnapshotBase) => {
                                                    // Already checked + logged inside the gate.
                                                    None
                                                }
                                                Err(reason) => {
                                                    // Log declared-vs-required, parent hash and
                                                    // resolved height so a FALSE-REJECT (the
                                                    // dominant risk now that this gate fires on
                                                    // every header instead of ~never) is
                                                    // diagnosable from one line.
                                                    tracing::warn!(
                                                        "header {} at height {} rejected: {} \
                                                         (declared nBits {:#010x}, parent {})",
                                                        header.block_hash(),
                                                        height,
                                                        reason,
                                                        header.bits,
                                                        header.prev_block_hash,
                                                    );
                                                    return Err(reason);
                                                }
                                            }
                                        };
                                        rustoshi_consensus::contextual_check_block_header(
                                            header,
                                            height,
                                            &prev_entry,
                                            &rustoshi_consensus::StubChainContext,
                                            &params,
                                            now_secs,
                                            expected_bits,
                                        )
                                        .map_err(|e| format!("{:?}", e))?;
                                        // BIP-113 MTP check: reject headers whose timestamp
                                        // is <= the median-time-past of the previous 11
                                        // blocks. Walks ancestors via block_store.
                                        // Skipped for the very first connection (genesis-
                                        // adjacent) where MTP=0 by convention.
                                        // Gate 6: a header READ error is a tagged
                                        // system fault (`?`), never "skip the check".
                                        if let Some(mtp) = compute_mtp_via_store(
                                            &block_store,
                                            &header.prev_block_hash,
                                        )? {
                                            if header.timestamp <= mtp {
                                                return Err(format!(
                                                    "time-too-old: header timestamp {} <= MTP {}",
                                                    header.timestamp, mtp
                                                ));
                                            }
                                        }
                                        // Gate 6 (audit F12): a failed header WRITE
                                        // (disk full) is our fault, not the peer's.
                                        // It used to come back as a bare string and
                                        // land in the "genuinely invalid content"
                                        // branch below, banning EVERY peer that sent
                                        // headers while the disk was full. Tagged as a
                                        // system fault (ChainDb has latched AbortNode).
                                        store_validated_header(&block_store, header, height)
                                    },
                                    &|hash| {
                                        header_chain_height_of(
                                            &block_store,
                                            hash,
                                            current_header_height,
                                        )
                                    },
                                    // Reorg Unit E (E2): our current header chain's
                                    // nBits at `height`, for the heavier-fork work
                                    // compare. None when the height isn't in our
                                    // index (the work-gate treats it as zero work).
                                    &|height| {
                                        block_store
                                            .get_hash_by_height(height)
                                            .ok()
                                            .flatten()
                                            .and_then(|h| block_store.get_header(&h).ok().flatten())
                                            .map(|hdr| hdr.bits)
                                    },
                                );

                                match need_more {
                                    Ok(true) => {
                                        // Update RPC header height during ongoing sync
                                        let hh = header_sync.best_header_height();
                                        {
                                            let mut rpc = rpc_state.write().await;
                                            if hh > rpc.header_height {
                                                rpc.header_height = hh;
                                            }
                                        }
                                        // Advance the downloader's header tip on every full
                                        // batch, not only on Ok(false) (caught up). Waiting
                                        // for caught-up left best_header_height stuck at the
                                        // snapshot base after 3×2000 headers, so the 10s
                                        // gap-fill saw no gap and never issued getdata —
                                        // the 2026-09-19 `--load-snapshot` stall.
                                        block_downloader.set_best_header_height(hh);
                                        block_downloader.clear_stalling();
                                        if hh > current_header_height {
                                            let mut blocks_to_download = Vec::new();
                                            for h in (current_header_height + 1)..=hh {
                                                if let Ok(Some(hash)) =
                                                    block_store.get_hash_by_height(h)
                                                {
                                                    blocks_to_download.push((hash, h));
                                                }
                                            }
                                            if !blocks_to_download.is_empty() {
                                                tracing::info!(
                                                    "Enqueueing {} blocks for download during header sync (heights {}..={})",
                                                    blocks_to_download.len(),
                                                    current_header_height + 1,
                                                    hh
                                                );
                                                block_downloader.enqueue_blocks(blocks_to_download);
                                                let requests = block_downloader.assign_requests();
                                                if !requests.is_empty() {
                                                    let ps = peer_state.read().await;
                                                    if let Some(ref pm) = ps.peer_manager {
                                                        for (peer, msg) in &requests {
                                                            if !pm.send_to_peer(*peer, msg.clone()).await {
                                                                block_downloader.remove_peer(*peer);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        // Request more headers
                                        if let Some((target, msg)) = header_sync.start_sync(|h| {
                                            block_store.get_hash_by_height(h).ok().flatten()
                                        }) {
                                            let ps = peer_state.read().await;
                                            if let Some(ref pm) = ps.peer_manager {
                                                let _ = pm.send_to_peer(target, msg).await;
                                            }
                                        }
                                    }
                                    Ok(false) => {
                                        // Reorg Unit E (E1): if this batch was a peer
                                        // announcing a chain that does NOT connect to our
                                        // header tip (a competing fork, which by definition
                                        // can't connect), send that peer a getheaders with a
                                        // locator from our active chain and promote it to the
                                        // active header-sync peer, so its fork reply reaches
                                        // the rewind path (an unsolicited unconnecting reply
                                        // would otherwise be ignored). Without this, a
                                        // competing chain is never requested over passive P2P
                                        // and the reorg arm (Units A–C) can never fire.
                                        // Reorg Unit E (review fix 2): only act on the
                                        // discovery hint when we are NOT mid header-sync, so
                                        // an unconnecting announcement from another peer can't
                                        // hijack an in-progress IBD's sync peer (request_..._from
                                        // would overwrite the active DownloadingHeaders state).
                                        // The announcing peer re-announces on its next block,
                                        // so the fork is still discovered once we settle to
                                        // Idle — matching the inv-discovery Idle gate below.
                                        let discovery_peer = header_sync.take_getheaders_hint();
                                        if matches!(header_sync.state(), rustoshi_network::SyncState::Idle) {
                                            if let Some(hint_peer) = discovery_peer {
                                                let gh = header_sync.request_headers_from(
                                                    hint_peer,
                                                    |h| block_store.get_hash_by_height(h).ok().flatten(),
                                                );
                                                tracing::info!(
                                                    "Reorg Unit E: peer {} announced an unconnecting chain; sending discovery getheaders",
                                                    hint_peer.0
                                                );
                                                let ps = peer_state.read().await;
                                                if let Some(ref pm) = ps.peer_manager {
                                                    let _ = pm.send_to_peer(hint_peer, gh).await;
                                                }
                                            }
                                        }
                                        let new_best = header_sync.best_header_height();
                                        if header_count > 0 {
                                            tracing::info!(
                                                "Headers caught up to height {}",
                                                new_best
                                            );
                                        }
                                        // Update RPC header height so getblockchaininfo
                                        // reports the correct value.
                                        {
                                            let mut rpc = rpc_state.write().await;
                                            if new_best > rpc.header_height {
                                                rpc.header_height = new_best;
                                            }
                                        }
                                        // Begin block download for blocks above our actual
                                        // validated chainstate tip.
                                        //
                                        // GAP-FILL: floor `old_best` at `chain_state.tip_height()`
                                        // — NOT at `block_downloader.best_header_height()` /
                                        // `validated_tip_height()`.  Both downloader counters
                                        // advance unconditionally:
                                        //   * `validated_tip_height` is incremented inside
                                        //     `next_block_to_validate()` even when the
                                        //     subsequent `process_block` fails.
                                        //   * `best_header_height` is bumped to `new_best`
                                        //     here (set_best_header_height a few lines down)
                                        //     regardless of whether we actually download
                                        //     and validate those blocks.
                                        // If we used either of those as the floor, a single
                                        // failed block would leave a permanent gap: the
                                        // failure removes the block from
                                        // pending_hashes/received_blocks, the downloader
                                        // counters keep advancing, and every subsequent
                                        // header arrival enqueues only the new tip's height
                                        // (e.g. just block N+3580 when we're stuck at N).
                                        // The next block then fails with "previous block
                                        // not found" because its parent never gets
                                        // re-requested, and the node wedges.
                                        //
                                        // Trusting `chain_state.tip_height()` ensures the
                                        // entire gap (chainstate_tip+1 .. header_tip) is
                                        // re-enqueued on every header arrival.  The
                                        // BlockDownloader's own per-hash dedup
                                        // (in_flight / received_blocks / pending_set)
                                        // prevents duplicate downloads of blocks already
                                        // in the pipeline, so this is cheap in the healthy
                                        // case where chainstate is keeping up.
                                        //
                                        // Live-reproduced 2026-05-03: snapshot loaded at
                                        // h=944,183, headers caught up to h=947,763, but
                                        // block 944,184 failed validation.  Subsequent
                                        // header arrivals (947,761, 947,762, 947,763) each
                                        // enqueued only their own height, the gap
                                        // 944,184..947,760 was never re-requested, and
                                        // every downloaded block failed with
                                        // "previous block not found".
                                        let chainstate_tip = {
                                            let cs = chain_state.read().await;
                                            cs.tip_height()
                                        };
                                        // Reorg Unit E (E3): if process_headers rewound the
                                        // header tip to a heavier fork (header_sync set a
                                        // pending_rewind), drop the enqueue floor to that
                                        // fork point so the fork's bodies BELOW our active
                                        // tip get requested — those are exactly what the
                                        // reorg arm (Units A–C) needs and what the old
                                        // chainstate_tip floor skipped (the Unit D finding).
                                        // No rewind ⇒ floor == chainstate_tip, so the
                                        // GAP-FILL invariant for normal sync is byte-for-byte
                                        // unchanged. min() keeps the floor no higher than the
                                        // normal GAP-FILL floor.
                                        let old_best = match header_sync.take_pending_rewind() {
                                            Some(fork_height) => {
                                                let floor = std::cmp::min(chainstate_tip, fork_height);
                                                tracing::info!(
                                                    "Reorg Unit E: heavier-fork rewind to height {}; lowering block-download floor {}->{} to fetch competing-branch bodies",
                                                    fork_height, chainstate_tip, floor
                                                );
                                                floor
                                            }
                                            None => chainstate_tip,
                                        };
                                        block_downloader.set_best_header_height(new_best);

                                        // Receiving headers means peers are responsive —
                                        // clear any stall flags so they can serve blocks.
                                        block_downloader.clear_stalling();

                                        // Enqueue blocks we need to download.
                                        //
                                        // IMPORTANT: We chunk the enumeration into batches of
                                        // 1000 heights with yield points between each batch.
                                        // Previously this was a single loop over all heights
                                        // (e.g. 131K iterations on mainnet) doing synchronous
                                        // RocksDB reads, which blocked the tokio event loop for
                                        // minutes.  During that time no peer events, timers, or
                                        // retry logic could fire — peers disconnected, and the
                                        // node appeared permanently stuck at the tip with
                                        // "0 getdata requests" after the initial header sync.
                                        if new_best > old_best {
                                            const ENQUEUE_CHUNK_SIZE: u32 = 1000;
                                            let total = new_best - old_best;
                                            tracing::info!(
                                                "Enqueueing {} blocks for download (heights {}..={}), chunked by {}",
                                                total, old_best + 1, new_best, ENQUEUE_CHUNK_SIZE
                                            );

                                            let mut chunk_start = old_best + 1;
                                            while chunk_start <= new_best {
                                                let chunk_end = std::cmp::min(
                                                    chunk_start + ENQUEUE_CHUNK_SIZE - 1,
                                                    new_best,
                                                );
                                                let mut blocks_to_download = Vec::new();
                                                for h in chunk_start..=chunk_end {
                                                    if let Ok(Some(hash)) = block_store.get_hash_by_height(h) {
                                                        blocks_to_download.push((hash, h));
                                                    }
                                                }
                                                if !blocks_to_download.is_empty() {
                                                    // A small batch is a new-tip
                                                    // announcement: ask the peer that
                                                    // sent it (Core HeadersDirectFetchBlocks).
                                                    if total as usize == blocks_to_download.len() {
                                                        block_downloader.note_announcer(peer_id, &blocks_to_download);
                                                    }
                                                    block_downloader.enqueue_blocks(blocks_to_download);
                                                }

                                                // Send getdata requests for this chunk so
                                                // downloads start immediately while we
                                                // continue enqueuing.
                                                let requests = block_downloader.assign_requests();
                                                if !requests.is_empty() {
                                                    let ps = peer_state.read().await;
                                                    if let Some(ref pm) = ps.peer_manager {
                                                        for (peer, msg) in &requests {
                                                            if !pm.send_to_peer(*peer, msg.clone()).await {
                                                                // #74: send channel dead — requeue now.
                                                                block_downloader.remove_peer(*peer);
                                                            }
                                                        }
                                                    }
                                                }

                                                chunk_start = chunk_end + 1;

                                                // Yield to the tokio executor between chunks
                                                // so peer events, timers, and other tasks can
                                                // make progress.
                                                tokio::task::yield_now().await;
                                            }

                                            tracing::info!("Block download: enqueue complete, queue_len={}",
                                                block_downloader.download_queue_len());
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!("Header sync error from peer {}: {}", peer_id.0, e);

                                        // Classify the error: unconnecting-headers vs
                                        // genuinely-invalid-content (PoW, bad version, etc.).
                                        // Gate 6 (audit F12): a local system fault
                                        // (disk full, DB read/write error) while
                                        // validating/storing the headers -- or anything
                                        // after AbortNode latched -- is never the
                                        // peer's fault. Core's MaybePunishNodeForBlock
                                        // only acts on a BlockValidationResult.
                                        let action = header_error_action(&e);
                                        let is_unconnecting = action == HeaderErrorAction::Unconnecting;

                                        if action == HeaderErrorAction::SystemFault {
                                            tracing::error!(
                                                "headers from peer {} not processed: local system fault \
                                                 (NOT the peer's fault, not punished): {}",
                                                peer_id.0, e
                                            );
                                        } else if is_unconnecting {
                                            // Core (net_processing.cpp::ProcessHeadersMessage)
                                            // tolerates up to MAX_NUM_UNCONNECTING_HEADERS_MSGS=10
                                            // unconnecting-headers messages from a single peer
                                            // before disconnecting.  Until that bound is reached
                                            // we send `getheaders` to try to find a common
                                            // ancestor instead of banning.  This avoids tripping
                                            // honest peers caught in a transient reorg.
                                            let exceeded = header_sync.note_unconnecting_headers(peer_id);
                                            if exceeded {
                                                tracing::warn!(
                                                    "Peer {} exceeded MAX_NUM_UNCONNECTING_HEADERS_MSGS=10, disconnecting",
                                                    peer_id.0
                                                );
                                                let mut ps = peer_state.write().await;
                                                if let Some(ref mut pm) = ps.peer_manager {
                                                    pm.misbehaving(peer_id, MisbehaviorReason::HeadersDontConnect).await;
                                                }
                                            } else {
                                                // Re-issue getheaders with a full block locator
                                                // so the peer can find our fork point
                                                // (Core's FindForkInGlobalIndex behavior).
                                                tracing::info!(
                                                    "Re-requesting headers from peer {} with block locator to find fork point",
                                                    peer_id.0
                                                );
                                                if let Some((target, msg)) = header_sync.start_sync(|h| {
                                                    block_store.get_hash_by_height(h).ok().flatten()
                                                }) {
                                                    let ps = peer_state.read().await;
                                                    if let Some(ref pm) = ps.peer_manager {
                                                        let _ = pm.send_to_peer(target, msg).await;
                                                    }
                                                }
                                            }
                                        } else {
                                            // Any other header error (bad PoW, bad version,
                                            // timestamp in future/past, too many headers, etc.)
                                            // is genuinely invalid content — ban immediately.
                                            // Mirrors Bitcoin Core MaybePunishNodeForBlock:
                                            //   BLOCK_INVALID_HEADER → Misbehaving(peer, "bad-header")
                                            // W99 G17: previously only PoW errors reached this
                                            // branch; all other invalid-header errors were
                                            // silently ignored (no Misbehaving call).
                                            let mut ps = peer_state.write().await;
                                            if let Some(ref mut pm) = ps.peer_manager {
                                                pm.misbehaving(peer_id, MisbehaviorReason::InvalidBlockHeader).await;
                                            }
                                        }
                                    }
                                }
                                } // else: not a historical-backfill header batch
                            }

                            NetworkMessage::Block(block) => {
                                let hist_hash = block.block_hash();
                                let is_historical_block = historical_backfill
                                    .as_ref()
                                    .map(|bf| bf.wants_hash(&block_store, &hist_hash))
                                    .unwrap_or(false);
                                if is_historical_block {
                                    if let Some(ref mut bf) = historical_backfill {
                                        // Bookkeeping here; the body write runs on
                                        // the backfill-writer thread so this loop
                                        // (lifecycle events, tip headers) never
                                        // waits on historical disk I/O.
                                        match (bf.admit_body(&hist_hash, &block_store), &backfill_writer) {
                                            (Ok(BodyAdmission::Store(entry)), Some(w)) => {
                                                let height = entry.height;
                                                let job = BodyWriteJob {
                                                    hash: hist_hash,
                                                    block,
                                                    entry,
                                                    tag: peer_id.0,
                                                };
                                                if w.try_submit(job).is_err() {
                                                    tracing::warn!(
                                                        "historical backfill: writer queue unavailable; \
                                                         body {hist_hash} will be re-requested"
                                                    );
                                                    if let Err(e) = bf.body_written(&hist_hash, height, false, &block_store) {
                                                        tracing::warn!("historical backfill: {e}");
                                                    }
                                                }
                                            }
                                            (Ok(BodyAdmission::Store(entry)), None) => {
                                                // No writer thread (spawn failed): write inline.
                                                let height = entry.height;
                                                let res = HistoricalBackfill::write_body(&block_store, &hist_hash, &block, entry, &params);
                                                if let Err(rustoshi_storage::historical_backfill::BackfillError::InvalidBody { err, .. }) = &res {
                                                    if let Some(reason) = misbehavior_for_block_error(err) {
                                                        let mut ps = peer_state.write().await;
                                                        if let Some(ref mut pm) = ps.peer_manager {
                                                            pm.misbehaving(peer_id, reason).await;
                                                        }
                                                    }
                                                }
                                                let ok = res
                                                    .map_err(|e| tracing::warn!("historical backfill: body write failed: {e}"))
                                                    .is_ok();
                                                if let Err(e) = bf.body_written(&hist_hash, height, ok, &block_store) {
                                                    tracing::warn!("historical backfill: {e}");
                                                }
                                            }
                                            (Ok(BodyAdmission::Duplicate), _) => {}
                                            (Err(e), _) => tracing::warn!(
                                                "historical backfill: body rejected: {e}"
                                            ),
                                        }
                                    }
                                    let chain_tip = {
                                        let cs = chain_state.read().await;
                                        cs.tip_height()
                                    };
                                    if let Some(bf_headers_only) = historical_backfill_drive_mode(&header_sync, &block_downloader, chain_tip, &ancestor_wait) {
                                        drive_historical_backfill(
                                            &mut historical_backfill,
                                            &block_store,
                                            Some(peer_id),
                                            &peer_state,
                                            bf_headers_only,
                                        )
                                        .await;
                                        finish_historical_backfill_if_done(&mut historical_backfill);
                                    }
                                } else {
                                // Unrequested bodies pass Core's AcceptBlockHeader
                                // gate (PoW, known parent) and its unrequested-block
                                // test before they may take a buffer slot; header
                                // failures are punished as Core's
                                // MaybePunishNodeForBlock does.
                                let admit = if block_downloader.is_solicited(&hist_hash) {
                                    true
                                } else {
                                    let (tip_hash, tip_height) = {
                                        let cs = chain_state.read().await;
                                        (cs.tip_hash(), cs.tip_height())
                                    };
                                    let view = UnsolicitedBlockView {
                                        tip_hash,
                                        have_header: |h: &Hash256| {
                                            matches!(block_store.get_header(h), Ok(Some(_)))
                                        },
                                        have_body: block_store.has_block(&hist_hash).unwrap_or(false),
                                        known_invalid: invalid_block_hashes.contains(&hist_hash),
                                        expected_bits: || {
                                            tip_child_required_bits(
                                                &block_store,
                                                &header_diffbits_cache,
                                                &block.header,
                                                tip_height,
                                                &params,
                                            )
                                        },
                                    };
                                    match unsolicited_block_gate(&block.header, &params, &view) {
                                        Ok(()) => true,
                                        Err(None) => {
                                            tracing::debug!(
                                                "ignoring unrequested block {hist_hash} from peer {}",
                                                peer_id.0
                                            );
                                            false
                                        }
                                        Err(Some(reason)) => {
                                            tracing::debug!(
                                                "dropping unrequested block {hist_hash} from peer {}: {reason}",
                                                peer_id.0
                                            );
                                            let mut ps = peer_state.write().await;
                                            if let Some(ref mut pm) = ps.peer_manager {
                                                pm.misbehaving(peer_id, reason).await;
                                            }
                                            false
                                        }
                                    }
                                };
                                if admit {
                                    block_downloader.block_received(peer_id, block);
                                }
                                // Refill in-flight now — do not wait for the 10s retry
                                // tick or the post-validation assign_requests below.
                                // The 128-cap A/B was quantized in whole batches because
                                // the scheduler drained between ticks.
                                let refill = block_downloader.take_refill_requests();
                                send_download_requests(
                                    &mut block_downloader,
                                    &peer_state,
                                    refill,
                                )
                                .await;

                                // Process blocks in order, but cap the number validated per
                                // event-loop iteration to prevent starving timers and peer I/O.
                                // Without this cap, the while-let loop runs synchronous RocksDB
                                // I/O (put_header, UTXO lookups, flush) inside the tokio runtime,
                                // blocking the entire executor.  The 10-second retry timer and
                                // peer event processing cannot fire until validation yields.
                                //
                                // At mainnet heights (800k+), each block has hundreds of txns
                                // with UTXO lookups that hit RocksDB synchronously.  Processing
                                // even a handful of blocks can block for seconds, causing the
                                // observed deadlock: no timer fires, no new getdata is sent,
                                // and the node appears hung.
                                const MAX_BLOCKS_PER_ITERATION: usize = 8;
                                let mut blocks_validated = 0usize;

                                while blocks_validated < MAX_BLOCKS_PER_ITERATION {
                                    // Gate 6: nothing is connected after AbortNode.
                                    if rustoshi_consensus::fatal::is_aborted() {
                                        break;
                                    }
                                    // cs_main across this block's connect -> flush
                                    // -> publish, the attach-and-reorg path included
                                    // (audit RU-1/RU-2). Held by an RPC writer: the
                                    // body stays buffered and the validation tick
                                    // connects it once the writer is done.
                                    let Some(_cs_main) = chain_lock.try_lock() else {
                                        break;
                                    };
                                    // dumptxoutset rollback in progress (Core
                                    // NetworkDisable): connect nothing over the
                                    // rewound coins.
                                    if submission_paused.load(std::sync::atomic::Ordering::SeqCst) {
                                        break;
                                    }
                                    adopt_rpc_chain_writes(
                                        &chain_lock,
                                        &mut chain_epoch_seen,
                                        &block_store,
                                        &chain_state,
                                        &mut utxo_view,
                                        dbcache_bytes,
                                        &mut blocks_since_flush,
                                        &mut header_sync,
                                        &mut block_downloader,
                                        &mut invalid_block_hashes,
                                        &mut failed_child_parent,
                                        &rpc_state,
                                    )
                                    .await;
                                    // A parked block waits for its ancestor header window.
                                    if !ancestor_wait.ready(&block_store) {
                                        break;
                                    }
                                    let block = match block_downloader.next_block_to_validate() {
                                        Some(b) => b,
                                        None => break,
                                    };
                                    let block_hash = block.block_hash();
                                    let height = block_downloader.validated_tip_height();
                                    rustoshi_rpc::test_hooks::pause_before_connect(height).await;

                                    // Skip storing full blocks in RocksDB during IBD —
                                    // they're enormous (~500GB for mainnet) and inflate
                                    // RocksDB memory. Only store headers and UTXO data.
                                    // Blocks can be retrieved from peers if needed.
                                    if let Err(e) = block_store.put_header(&block_hash, &block.header) {
                                        tracing::error!("Failed to store header {}: {}", block_hash, e);
                                    }

                                    // Validate block and update UTXO set. If validation
                                    // fails we MUST NOT persist the block index entry,
                                    // advance set_best_block, or update RPC state — see
                                    // the matching site in the validation_interval branch
                                    // above for the full rationale.
                                    // Unit C (reorg cluster): set when `process_block`
                                    // rejects the block with `PrevBlockNotFound` — i.e. it
                                    // does NOT extend our active tip. Such a block is a
                                    // competing-branch / fork candidate; instead of dropping
                                    // it (the post-Unit-A behaviour) we route it into the
                                    // shared attach-and-reorg entry below. Captured here, acted
                                    // on AFTER the `chain_state` / `utxo_view` borrow ends so we
                                    // can flush + re-borrow cleanly.
                                    let mut reorg_candidate = false;
                                    // Issue #5: set when a block that EXTENDS our
                                    // tip fails a late consensus gate. Acted on
                                    // after the borrow ends to mark the block
                                    // invalid + rewind the header tip so an honest
                                    // sibling can connect (InvalidBlockFound).
                                    let mut connect_invalid = false;
                                    // Gate 6: the connect hit a local system
                                    // fault; the block was requeued.
                                    let mut system_fault_hit = false;
                                    // Parked on a missing ancestor header.
                                    let mut ancestor_parked = false;
                                    let connected_undo: Option<rustoshi_consensus::validation::UndoData> = {
                                        let mut cs = chain_state.write().await;
                                        // BIP-113: compute parent MTP for
                                        // `is_final_tx`'s `lock_time_cutoff`.
                                        // See validation_interval branch
                                        // above for full rationale, including
                                        // the assumeUTXO snapshot-base case
                                        // that `mtp_for_connect` handles.
                                        // Gate 6: read errors are SystemFault, not MTP 0.
                                        let time_inputs = connect_time_inputs(
                                            &block_store,
                                            &cs.tip_hash(),
                                            &block.header.prev_block_hash,
                                            &params,
                                        );
                                        let (prev_block_mtp, prev_timestamp) =
                                            time_inputs.as_ref().map(|t| *t).unwrap_or((0, 0));
                                        // Finding 4 (assumevalid): faithful 5-condition gate.
                                        let skip_scripts = compute_skip_scripts(
                                            &block_hash,
                                            height,
                                            block.header.bits,
                                            &block.header.prev_block_hash,
                                            header_sync.best_header_hash(),
                                            &block_store,
                                            &params,
                                        );
                                        // Issue #5: per-block savepoint (Core
                                        // ConnectTip CreateResetGuard) so a failed
                                        // connect on this shared long-lived view
                                        // never poisons it. Commit on success,
                                        // discard on failure.
                                        utxo_view.begin_savepoint();
                                        // bad-diffbits backstop (Core validation.cpp:4088) —
                                        // see the matching site in the validation_interval
                                        // branch above and `check_connect_diffbits`.
                                        let connect_res = time_inputs
                                            .map(|_| ())
                                            .and_then(|()| {
                                                diffbits_gate_to_validation(
                                                    check_connect_diffbits(&block_store, &block.header, &params),
                                                    &block_hash,
                                                    height,
                                                )
                                            })
                                            .and_then(|()| {
                                                // f_requested=true: blocks from the P2P block downloader
                                                // are actively requested via getdata — no fTooFarAhead guard.
                                                cs.process_block_with_seq_ctx(&block, &mut utxo_view, prev_block_mtp, true, rustoshi_consensus::current_time_secs(), &rustoshi_storage::StoreSeqLockCtx::new(&block_store), skip_scripts, prev_timestamp)
                                            });
                                        match connect_res {
                                            Ok((undo, _fees)) => {
                                                utxo_view.commit_savepoint();
                                                Some(undo)
                                            }
                                            Err(e) => {
                                                // Issue #5 poison fix: roll back
                                                // the failed block's UTXO mutations
                                                // (the spend at validation.rs:2338
                                                // ran before this reject) so U stays
                                                // spendable for the honest sibling.
                                                utxo_view.rollback_savepoint();
                                                tracing::warn!(
                                                    "Block validation failed at height {}: {}",
                                                    height, e
                                                );
                                                // DoS: peer sent us an invalid block.
                                                // `misbehavior_for_block_error` distinguishes
                                                // BLOCK_MUTATED (merkle/witness corruption) and
                                                // generic invalid-block (both 100-pt instant bans,
                                                // matching Bitcoin Core MaybePunishNodeForBlock),
                                                // from PrevBlockNotFound — an honest competing-branch
                                                // / fork block, which Core never bans (Unit A). See
                                                // that fn for the full Core reference. A None reason
                                                // means do NOT punish the serving peer.
                                                //
                                                // Gate-6 audit D1: punish the peer that
                                                // DELIVERED this block (Core mapBlockSource),
                                                // not the sender of the message that happened
                                                // to run this loop. Unknown deliverer: nobody.
                                                let punish = misbehavior_for_block_error(&e).and_then(|r| {
                                                    block_downloader.take_block_source(&block_hash).map(|p| (p, r))
                                                });
                                                if let Some((culprit, reason)) = punish {
                                                    let mut ps = peer_state.write().await;
                                                    if let Some(ref mut pm) = ps.peer_manager {
                                                        pm.misbehaving(culprit, reason).await;
                                                    }
                                                }
                                                // Unit C: a `PrevBlockNotFound` block is a
                                                // fork/side-branch candidate (chain_state.rs:477-482).
                                                // Flag it for the attach-and-reorg trigger below.
                                                // Any OTHER error means the block extends our tip
                                                // but is invalid (issue #5) — mark it so the
                                                // downloader adopts the honest sibling.
                                                if e.is_system_fault() || rustoshi_consensus::fatal::is_aborted() {
                                                    // Gate 6: our disk / DB failed, not the
                                                    // block. No mark, no ban (misbehavior_for_
                                                    // block_error returned None above). Requeue
                                                    // and retry once; a second fault halts.
                                                    tracing::error!(
                                                        "block {} at height {} NOT connected: {} \
                                                         (system fault, not a verdict)",
                                                        block_hash, height, e
                                                    );
                                                    if !system_fault_retry.note(block_hash) {
                                                        rustoshi_consensus::fatal::abort_node(&format!(
                                                            "block {} at height {} failed twice on a system fault: {}",
                                                            block_hash, height, e
                                                        ));
                                                    }
                                                    block_downloader.requeue_block_for_validation(block.clone());
                                                    system_fault_hit = true;
                                                } else if matches!(
                                                    e,
                                                    rustoshi_consensus::validation::ValidationError::PrevBlockNotFound(_)
                                                ) {
                                                    reorg_candidate = true;
                                                } else if let rustoshi_consensus::validation::ValidationError::MissingAncestorHeader(need) = e {
                                                    // Fail closed: we lack the ancestor
                                                    // header a consensus rule needs (a
                                                    // coin below the snapshot header band).
                                                    // No invalid mark, no peer punishment.
                                                    // Park the block (body kept) until the
                                                    // backfill stores that header window —
                                                    // dropping it wedged R4 slices at 940003.
                                                    block_downloader.requeue_block_for_validation(block.clone());
                                                    park_on_missing_ancestor(
                                                        &mut ancestor_wait,
                                                        historical_backfill.is_some(),
                                                        block_hash,
                                                        height,
                                                        need,
                                                    );
                                                    ancestor_parked = true;
                                                } else if connect_error_is_verdict(&e) {
                                                    connect_invalid = true;
                                                } else {
                                                    // BLOCK_MUTATED (bad merkle / witness
                                                    // malleation): the peer was punished
                                                    // above, but the block is NOT marked
                                                    // failed — the honest block with this
                                                    // header may still arrive (Core
                                                    // InvalidBlockFound's BLOCK_MUTATED
                                                    // guard). Realign the downloader's
                                                    // validated-tip counter, which
                                                    // next_block_to_validate bumped for a
                                                    // block that did not connect.
                                                    block_downloader.set_validated_tip_height(cs.tip_height());
                                                }
                                                None
                                            }
                                        }
                                    };

                                    if system_fault_hit || ancestor_parked {
                                        break;
                                    }

                                    // Issue #5: InvalidBlockFound-equivalent
                                    // (Core validation.cpp:3043). Mark the failed
                                    // tip-extending block invalid and, if it was
                                    // the best header, rewind the header chain to
                                    // its valid parent so the honest sibling's
                                    // announcement connects and gets requested —
                                    // instead of the downloader re-pinning the
                                    // invalid block forever.
                                    if connect_invalid {
                                        invalid_block_hashes.insert(block_hash);
                                        let mark = mark_connect_failed_block_invalid(
                                            &block_store,
                                            &mut header_sync,
                                            &mut block_downloader,
                                            &block,
                                            block_hash,
                                            height,
                                        );
                                        note_failed_children(
                                            &mark,
                                            &mut invalid_block_hashes,
                                            &mut failed_child_parent,
                                        );
                                        if let Some(parent_height) = mark.rewound_to {
                                            let mut rpc = rpc_state.write().await;
                                            if rpc.header_height > parent_height {
                                                rpc.header_height = parent_height;
                                            }
                                        }
                                    }

                                    // Unit C (reorg cluster): TRIGGER. A block that does not
                                    // extend the active tip was just dropped by the connect path
                                    // (Unit A stopped banning the peer for it). Route it into the
                                    // SAME attach-and-reorg machinery `submitblock` uses so a
                                    // heavier competing branch delivered over P2P actually
                                    // reorganizes the live node. `try_attach_and_reorg`:
                                    //   * stores the block on its side-branch (Core keeps side
                                    //     branches) and returns Ok(false) when the active tip
                                    //     still has >= work — NO tip change;
                                    //   * runs `chain_state.reorganize()` inside one atomic
                                    //     Pattern-D WriteBatch and returns Ok(true) when the new
                                    //     branch is strictly heavier, driving the identical
                                    //     best_hash / best_height / header_height / mempool /
                                    //     txindex / coinstats / txospender / filter updates as
                                    //     submitblock (single shared impl — they cannot diverge);
                                    //   * rejects (Err) a reorg deeper than MAX_REORG_DEPTH=288
                                    //     rather than attempting a non-atomic split.
                                    //
                                    // Unit B interaction: Unit B persists block+undo only on the
                                    // SUCCESSFUL connect path (the `if let Some(undo)` block
                                    // below). This arm runs ONLY when `connected_undo` is None
                                    // (process_block returned `PrevBlockNotFound`), so the two
                                    // paths are mutually exclusive — there is no double-store.
                                    // `try_attach_and_reorg` performs its OWN persistence
                                    // (put_header/put_block/put_block_index + the atomic reorg
                                    // batch). One atomic batch wins; no torn state.
                                    //
                                    // Cache coherency: `utxo_view` is a write-back cache over
                                    // RocksDB. `try_attach_and_reorg` builds a FRESH view from
                                    // `state.db`, so we MUST flush our cache to disk first (else
                                    // the reorg reads stale DB state) and recreate our view after
                                    // (else our stale cache would clobber the reorg on its next
                                    // flush). We also re-point the in-memory `chain_state` tip so
                                    // the next block's `prev_block_hash == tip` check is correct.
                                    if reorg_candidate {
                                        // Flush any pending connect-path UTXO mutations + bodies
                                        // so the reorg's fresh view + the on-disk tip are coherent
                                        // before we hand off. Mirrors the connect loop's atomic
                                        // flush_with_tip_and_blocks, minus the tip advance (the
                                        // dropped block did NOT connect).
                                        // Coins-DB writes only under the RpcState
                                        // write lock (audit RU-2).
                                        let pre_reorg_guard = rpc_state.write().await;
                                        if blocks_since_flush > 0 {
                                            let (prev_view_tip, prev_view_h) = {
                                                let cs = chain_state.read().await;
                                                (cs.tip_hash(), cs.tip_height())
                                            };
                                            if let Err(e) = utxo_view.flush_with_tip_and_blocks(
                                                &prev_view_tip,
                                                prev_view_h,
                                                &[],
                                                &[],
                                                None,
                                            ) {
                                                tracing::error!(
                                                    "Unit C: pre-reorg flush failed: {}", e
                                                );
                                            } else {
                                                blocks_since_flush = 0;
                                                last_flush_instant = std::time::Instant::now();
                                            }
                                        } else if let Err(e) = utxo_view.flush() {
                                            tracing::error!(
                                                "Unit C: pre-reorg UTXO flush failed: {}", e
                                            );
                                        }
                                        drop(pre_reorg_guard);
                                        // Gate 6 (audit F2 tail): a failed pre-reorg flush
                                        // used to fall through and run the reorg against a
                                        // stale on-disk UTXO set. The flush failure has
                                        // latched AbortNode; do not reorg, stop validating.
                                        if rustoshi_consensus::fatal::is_aborted() {
                                            break;
                                        }

                                        let block_hash_for_reorg = block_hash;
                                        // Gate-6 audit D1: the deliverer, not the
                                        // current message's sender.
                                        let deliverer = block_downloader
                                            .take_block_source(&block_hash_for_reorg)
                                            .unwrap_or(peer_id);
                                        let reorg_result = {
                                            let mut rpc = rpc_state.write().await;
                                            rustoshi_rpc::server::try_attach_and_reorg_detailed(
                                                &mut rpc,
                                                &block,
                                                &block_hash_for_reorg,
                                            )
                                        };
                                        match reorg_result {
                                            Ok(true) => {
                                                // Reorg fired. Re-sync our in-memory consensus
                                                // state to the new tip the reorg committed: the
                                                // ChainState tip (so the next connect extends the
                                                // right block) and a fresh UTXO view (the old
                                                // cache is now stale — the reorg wrote the new
                                                // chain's coins straight to RocksDB).
                                                let (new_hash, new_height) = {
                                                    let rpc = rpc_state.read().await;
                                                    (rpc.best_hash, rpc.best_height)
                                                };
                                                {
                                                    let mut cs = chain_state.write().await;
                                                    cs.set_tip(new_hash, new_height);
                                                }
                                                utxo_view = block_store.utxo_view_with_cache(dbcache_bytes);
                                                // Reorg cluster Unit E follow-up: realign the
                                                // downloader's validated-tip counter to the reorg
                                                // tip. next_block_to_validate bumped it past the
                                                // real tip for every competing-fork block that
                                                // failed to connect sequentially before this arm
                                                // fired; left stale, the validation loop derives
                                                // `best_height` from it and getblockcount
                                                // over-reports (10 disconnected + N connected
                                                // instead of N). The fork bodies still pending
                                                // (heights new_height+1..) then connect with
                                                // correct heights.
                                                block_downloader.set_validated_tip_height(new_height);
                                                tracing::info!(
                                                    "Unit C: P2P-delivered block {} triggered reorg \
                                                     — new tip {} at height {}",
                                                    block_hash_for_reorg, new_hash, new_height
                                                );
                                            }
                                            Ok(false) => {
                                                // Stored on a side-branch but the active tip still
                                                // has the most work — no tip change. `state.db`
                                                // holds the block for a later overtake; our
                                                // in-memory tip + UTXO view are unchanged and stay
                                                // valid. Mirrors Core's "store but do not activate".
                                                tracing::debug!(
                                                    "Unit C: stored side-branch block {} (not best work)",
                                                    block_hash_for_reorg
                                                );
                                                if side_branch_source.len() >= 1024 {
                                                    side_branch_source.clear();
                                                }
                                                side_branch_source.insert(block_hash_for_reorg, deliverer);
                                                // next_block_to_validate bumped the validated-tip
                                                // counter for this block although it did not
                                                // connect. Left stale it labels the NEXT connected
                                                // block with a too-high height (index entry,
                                                // filter index, and the diffbits window walk,
                                                // which then rejects an honest block as
                                                // bad-diffbits and bans its sender — observed in
                                                // the invalid-block-over-P2P 'after' run).
                                                let tip_h = chain_state.read().await.tip_height();
                                                block_downloader.set_validated_tip_height(tip_h);
                                            }
                                            Err(e) => {
                                                // Same counter realign as the Ok(false) arm.
                                                let tip_h = chain_state.read().await.tip_height();
                                                block_downloader.set_validated_tip_height(tip_h);
                                                // Our tip + UTXO view are untouched: the
                                                // reorg batch is only written on success.
                                                tracing::warn!(
                                                    "Unit C: attach-and-reorg declined block {}: {}",
                                                    block_hash_for_reorg, e.reason
                                                );
                                                if let Some(inv) = e.invalid {
                                                    // An invalid-block VERDICT on the branch
                                                    // (Core InvalidBlockFound/InvalidChainFound;
                                                    // the index flags were set by the callee).
                                                    // (1) BlockChecked -> MaybePunishNodeForBlock:
                                                    //     punish whoever delivered the FAILED
                                                    //     block — this peer if it is this block,
                                                    //     else the recorded side-branch source.
                                                    let source = if inv.failed == block_hash_for_reorg {
                                                        Some(deliverer)
                                                    } else {
                                                        side_branch_source.get(&inv.failed).copied()
                                                    };
                                                    let new_invalid: std::collections::HashSet<Hash256> =
                                                        inv.invalidated.iter().copied().collect();
                                                    for h in &inv.invalidated {
                                                        side_branch_source.remove(h);
                                                        invalid_block_hashes.insert(*h);
                                                    }
                                                    if let Some(src) = source {
                                                        let mut ps = peer_state.write().await;
                                                        if let Some(ref mut pm) = ps.peer_manager {
                                                            pm.misbehaving(src, MisbehaviorReason::InvalidBlock).await;
                                                        }
                                                    }
                                                    // (2) Never fetch them again, and take the
                                                    //     header chain off the branch so the
                                                    //     valid competitor is followed.
                                                    let active = {
                                                        let cs = chain_state.read().await;
                                                        (cs.tip_hash(), cs.tip_height())
                                                    };
                                                    if let Some(hh) = rewind_headers_off_invalid_branch(
                                                        &block_store,
                                                        &mut header_sync,
                                                        &mut block_downloader,
                                                        &new_invalid,
                                                        active,
                                                    ) {
                                                        let mut rpc = rpc_state.write().await;
                                                        if rpc.header_height > hh {
                                                            rpc.header_height = hh;
                                                        }
                                                    } else {
                                                        // Header tip not on the branch: still
                                                        // realign the counter that
                                                        // next_block_to_validate bumped.
                                                        block_downloader.set_validated_tip_height(active.1);
                                                    }
                                                } else {
                                                    // Non-verdict (unknown parent, depth cap,
                                                    // storage error, missing ancestor header,
                                                    // BLOCK_MUTATED): nothing marked, nobody
                                                    // punished (Unit A).
                                                }
                                            }
                                        }
                                    }

                                    if let Some(undo) = connected_undo {
                                        // Write block body and undo record once to append-only
                                        // blk*.dat / rev*.dat flat files (`fdatasync`ed before
                                        // any tip batch commits) so no Block/UndoData clones sit
                                        // in RAM between flushes.
                                        if let Err(e) = block_store.put_block_at_height(&block_hash, &block, height) {
                                            tracing::error!("Failed to write flat-file block at height {}: {}", height, e);
                                            rustoshi_consensus::fatal::abort_node(&format!(
                                                "flat-file block write failed at height {}: {}",
                                                height, e
                                            ));
                                            break;
                                        }
                                        let storage_undo = connect_undo_to_storage(&undo);
                                        if let Err(e) = block_store.put_undo(&block_hash, &storage_undo) {
                                            tracing::error!("Failed to write flat-file undo at height {}: {}", height, e);
                                            rustoshi_consensus::fatal::abort_node(&format!(
                                                "flat-file undo write failed at height {}: {}",
                                                height, e
                                            ));
                                            break;
                                        }
                                        drop(storage_undo);

                                        // Store block index entry so getblockheader returns height/nTx/chainwork.
                                        {
                                            let prev_work = if block.header.prev_block_hash != Hash256::ZERO {
                                                block_store
                                                    .get_block_index(&block.header.prev_block_hash)
                                                    .ok()
                                                    .flatten()
                                                    .map(|e| ChainWork::from_be_bytes(e.chain_work))
                                                    .unwrap_or(ChainWork::ZERO)
                                            } else {
                                                ChainWork::ZERO
                                            };
                                            let this_work = prev_work.saturating_add(&get_block_proof(block.header.bits));
                                            let mut status = BlockStatus::new();
                                            status.set(BlockStatus::VALID_SCRIPTS);
                                            status.set(BlockStatus::HAVE_DATA);
                                            if height > 0 {
                                                status.set(BlockStatus::HAVE_UNDO);
                                            }
                                            let idx_entry = BlockIndexEntry {
                                                height,
                                                status,
                                                n_tx: block.transactions.len() as u32,
                                                timestamp: block.header.timestamp,
                                                bits: block.header.bits,
                                                nonce: block.header.nonce,
                                                version: block.header.version,
                                                prev_hash: block.header.prev_block_hash,
                                                chain_work: this_work.0,
                                            };
                                            if let Err(e) = block_store.put_block_index(&block_hash, &idx_entry) {
                                                tracing::error!("Failed to store block index at height {}: {}", height, e);
                                            }
                                        }

                                        // Pattern C0 (txindex-on-connect): persist tx_index for
                                        // every tx in this block so getrawtransaction works
                                        // post-IBD. See `write_tx_index_entries`.
                                        write_tx_index_entries(&block_store, cli.txindex, &block, block_hash, height);

                                        // BIP-157/158 block filter index — FIX-69 W121 BUG-16.
                                        // See `write_block_filter_index` for the Core reference.
                                        write_block_filter_index(&block_store, blockfilterindex_enabled, &block, height, &undo);

                                        // Coinstatsindex — PRIMARY P2P sync-loop
                                        // connect path (same as txindex/
                                        // blockfilterindex). See
                                        // `write_coinstats_index` for the Core
                                        // reference (CoinStatsIndex::CustomAppend).
                                        write_coinstats_index(
                                            &block_store,
                                            cli.coinstatsindex,
                                            params.genesis_hash,
                                            &block,
                                            height,
                                            &undo,
                                        );

                                        // Txospenderindex — PRIMARY P2P
                                        // sync-loop connect path (same as
                                        // txindex/coinstatsindex). See
                                        // `write_txospender_index` for the Core
                                        // reference (TxoSpenderIndex::CustomAppend).
                                        write_txospender_index(
                                            &block_store,
                                            cli.txospenderindex,
                                            &block,
                                            height,
                                            block_hash,
                                        );

                                        // Durability: advance the persisted tip
                                        // pointer ONLY as part of an atomic UTXO
                                        // flush. Multi-trigger Core-parity
                                        // schedule (CRITICAL / LARGE / block-
                                        // count / wall-clock) — see the
                                        // `UTXO_FLUSH_INTERVAL_SECS` block
                                        // declaration above for the full
                                        // rationale. Earlier (interval-only)
                                        // scheduler caused the 2026-05-27 IBD
                                        // pace decay; eager-tip pattern caused
                                        // the 2026-05-07 wedge at h=948,304.
                                        blocks_since_flush += 1;
                                        let cache_state = utxo_view.cache_state();
                                        let time_since_flush = last_flush_instant.elapsed();
                                        // At-tip trigger (P2P-reorg UTXO corruption fix):
                                        // when the block we just connected IS the current
                                        // best header, we have caught up to the announced
                                        // tip — there are no more bodies in flight. rustoshi's
                                        // gettxout/gettxoutsetinfo read RocksDB directly (not
                                        // this in-memory write-back cache), while the RPC tip
                                        // pointer advances eagerly per connected block below.
                                        // Under the block-count/time/size triggers alone, a
                                        // short post-reorg tail (the reorg's fresh view resets
                                        // the flush accounting, then a handful of follow-up
                                        // blocks connect) leaves the tip block's coin delta
                                        // stranded in the cache: the RPC tip says height N but
                                        // the durable UTXO set still reflects the last flushed
                                        // block, so newly-created outputs read as absent and
                                        // freshly-spent coins read as still-present. Flushing
                                        // the whole accumulated delta + bodies/undo atomically
                                        // with the tip advance the instant we reach the header
                                        // tip keeps the durable (RPC-visible) UTXO set coherent
                                        // with the reported tip — Core's ConnectTip likewise
                                        // keeps its CCoinsViewCache (which gettxout reads)
                                        // consistent with the active tip. It fires once on
                                        // catch-up, not per bulk-IBD block, so it does not
                                        // reintroduce the per-block-flush pace decay.
                                        let at_header_tip = utxo_view.cache_len() > 0
                                            && block_hash == header_sync.best_header_hash();
                                        let should_flush = cache_state == UtxoCacheState::Critical
                                            || (cache_state == UtxoCacheState::Large && blocks_since_flush > 0)
                                            || blocks_since_flush >= UTXO_FLUSH_INTERVAL_BLOCKS
                                            || at_header_tip
                                            || (time_since_flush.as_secs() >= UTXO_FLUSH_INTERVAL_SECS
                                                && utxo_view.cache_len() > 0);
                                        // The flush and the tip publish below happen under ONE RpcState
                                        // write guard (and under cs_main): a coherent coin reader holds
                                        // that lock, so it can never see this block's coins on disk under
                                        // the previous published tip (2026-10-07 audit RU-2 -- the flush
                                        // used to run before the lock was taken).
                                        let publish_guard = rpc_state.write().await;
                                        if should_flush {
                                            let cache_mb = utxo_view.estimated_memory() / (1024 * 1024);
                                            let entries = utxo_view.cache_len();
                                            // Unit B: drop bodies/undo below the
                                            // retention floor in the same batch.
                                            // Watermark-resumed contiguous sweep
                                            // (cadence-independent).
                                            //
                                            // Core-parity retention (2026-07):
                                            // prune ONLY in PRUNE mode; archive
                                            // mode retains the full body+undo
                                            // history so a deep (>288) reorg has
                                            // its undo (see server.rs cap gate).
                                            // Size-target mode only: `--prune=1`
                                            // (Core manual mode) never prunes
                                            // on its own, only via
                                            // `pruneblockchain`.
                                            let prune_plan = if prune_cfg.auto_prune_enabled() {
                                                reorg_retention_prune_targets(
                                                    &block_store,
                                                    height,
                                                    REORG_RETENTION_BLOCKS,
                                                )
                                            } else {
                                                ReorgPrunePlan {
                                                    targets: Vec::new(),
                                                    new_watermark: None,
                                                }
                                            };
                                            match utxo_view.flush_with_tip_and_blocks(
                                                &block_hash,
                                                height,
                                                &[],
                                                &prune_plan.targets,
                                                prune_plan.new_watermark,
                                            ) {
                                                Ok(()) => {
                                                    tracing::info!(
                                                        "UTXO+tip+{}blk flushed atomically: {} entries, ~{} MiB at height {} (state={:?}, blocks={}, age={}s, pruned={}, wm={:?})",
                                                        blocks_since_flush, entries, cache_mb, height, cache_state,
                                                        blocks_since_flush, time_since_flush.as_secs(),
                                                        prune_plan.targets.len(), prune_plan.new_watermark,
                                                    );
                                                    blocks_since_flush = 0;
                                                    last_flush_instant = std::time::Instant::now();
                                                }
                                                Err(e) => {
                                                    // Do NOT reset the counter — retry on the next block.
                                                    tracing::error!("UTXO+tip+blocks atomic flush failed: {}", e);
                                                }
                                            }
                                        }

                                        // Update RPC state and clean mempool
                                        let mut tip_advanced = false;
                                        {
                                            let mut rpc = publish_guard;
                                            if height > rpc.best_height {
                                                rpc.best_height = height;
                                                rpc.best_hash = block_hash;
                                                // Wake the wait-family RPCs on this
                                                // post-IBD P2P block-connect tip
                                                // advance (Core blockTip).
                                                rpc.notify_tip_changed();
                                                tip_advanced = true;
                                            }

                                            // Remove confirmed transactions from mempool
                                            let block_txids: Vec<Hash256> = block
                                                .transactions
                                                .iter()
                                                .map(|tx| tx.txid())
                                                .collect();
                                            let block_spent: Vec<OutPoint> = block
                                                .transactions
                                                .iter()
                                                .flat_map(|tx| {
                                                    tx.inputs.iter().map(|i| i.previous_output.clone())
                                                })
                                                .collect();
                                            rpc.mempool
                                                .remove_for_block(&block_txids, &block_spent);

                                            // DoS-vector parity (audit w14z8m3zc,
                                            // findings 2 + 3): per-block mempool
                                            // housekeeping — arm the rolling-min-fee
                                            // decay AND expire entries older than the
                                            // 2-week TTL. Mirrors Core's
                                            // ConnectTip → expiry sweep +
                                            // blockSinceLastRollingFeeBump = true.
                                            let expired = rpc
                                                .mempool
                                                .on_block_connected(
                                                    rustoshi_consensus::mempool::current_unix_seconds(),
                                                );
                                            if expired > 0 {
                                                tracing::debug!(
                                                    "Mempool expiry swept {} stale tx(s) at height {}",
                                                    expired, height
                                                );
                                            }

                                            // Wire fee estimator: notify it of the confirmed
                                            // block. Skip coinbase (index 0) to match Core's
                                            // processTransaction filter.
                                            let non_cb_txids: Vec<Hash256> = block
                                                .transactions
                                                .iter()
                                                .skip(1)
                                                .map(|tx| tx.txid())
                                                .collect();
                                            rpc.fee_estimator
                                                .process_block(height, &non_cb_txids);

                                            // Same housekeeping for the
                                            // orphan tx pool: drop orphans
                                            // that are now invalid (parent
                                            // outpoint spent) or that the
                                            // block already includes.
                                            rpc.orphanage
                                                .erase_for_block(&block_txids, &block_spent);

                                            // Clear recently-rejected filter -- rejection reasons
                                            // may no longer apply after a new block
                                            rpc.recently_rejected.clear();
                                        }

                                        // BUG-11: relay the new tip to peers (Core
                                        // PeerManagerImpl::UpdatedBlockTip ->
                                        // SendMessages block-announcement loop).
                                        if tip_advanced {
                                            announce_connected_tip(&peer_state, &block.header, block_hash).await;
                                        }

                                        // Wallet UTXO ledger: fan this connected
                                        // block into every loaded wallet,
                                        // advancing each wallet's persisted
                                        // rescan watermark. Mirrors Core's
                                        // CWallet::blockConnected. See the
                                        // matching call in the foreground IBD
                                        // path above for the full rationale.
                                        connect_block_into_wallets(
                                            &rpc_state,
                                            &block.transactions,
                                            height,
                                            block_hash,
                                            block.header.timestamp as u64,
                                        )
                                        .await;

                                        // Auto-prune trigger (BIP-159 / Core parity).
                                        // Mirrors the trigger in the foreground IBD
                                        // path above. Throttled to 1-in-100 connected
                                        // blocks to avoid re-walking the index every
                                        // block.
                                        if prune_cfg.auto_prune_enabled()
                                            && (height.is_multiple_of(100) || height == prune_cfg.assumeutxo_height)
                                        {
                                            if let Err(e) = rustoshi_storage::auto_prune(&block_store, &prune_cfg, height) {
                                                tracing::warn!("auto-prune failed at height {}: {}", height, e);
                                            }
                                        }

                                        // Progress logging
                                        if height.is_multiple_of(10000) {
                                            tracing::info!(
                                                "Synced to height {} ({:.1}%) cache={} MiB",
                                                height,
                                                block_downloader.progress(),
                                                utxo_view.estimated_memory() / (1024 * 1024),
                                            );
                                        }
                                    }

                                    blocks_validated += 1;

                                    // Yield to the tokio executor between blocks so that
                                    // timers, peer messages, and other tasks can make
                                    // progress.  This is critical because the RocksDB
                                    // calls above are synchronous and block the runtime.
                                    tokio::task::yield_now().await;
                                }

                                // Request more blocks
                                let requests = block_downloader.assign_requests();
                                if !requests.is_empty() {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        for (peer, msg) in requests {
                                            if !pm.send_to_peer(peer, msg).await {
                                                // #74: the getdata never left — requeue this
                                                // peer's in-flight blocks now, not after the
                                                // block timeout (the blockbrew-wedge shape).
                                                block_downloader.remove_peer(peer);
                                            }
                                        }
                                    }
                                }
                                } // else: not a historical-backfill body
                            }

                            NetworkMessage::Inv(inv_items) => {
                                // Handle new block/transaction announcements
                                let mut tx_requests = Vec::new();
                                // Reorg Unit E (E1/Gap-3): set when a peer announces a
                                // block (via inv) whose header we don't have — a new tip
                                // or a competing chain. Core replies with getheaders (never
                                // a direct getdata) to discover it headers-first. Gated on
                                // SyncState::Idle below so IBD (where unknown-block invs are
                                // normal noise and the headers pipeline already drives
                                // download) isn't disrupted.
                                let mut block_discovery_peer = None;
                                // LAG-4: an unknown-block inv that arrives while
                                // header sync is NOT idle (DownloadingHeaders
                                // from some other — possibly dead — peer) used to
                                // be dropped on the floor. Core answers every
                                // unknown-block inv with a getheaders to THAT
                                // peer (net_processing.cpp INV handler ->
                                // MaybeSendGetHeaders), whatever it is syncing
                                // from. The reply connects to our header tip and
                                // is processed as an unsolicited announcement.
                                let mut block_announce_peer = None;
                                for item in &inv_items {
                                    match item.inv_type {
                                        InvType::MsgBlock | InvType::MsgWitnessBlock => {
                                            let have_header = block_store
                                                .get_header(&item.hash)
                                                .ok()
                                                .flatten()
                                                .is_some();
                                            if !have_header {
                                                if matches!(
                                                    header_sync.state(),
                                                    rustoshi_network::SyncState::Idle
                                                ) {
                                                    block_discovery_peer = Some(peer_id);
                                                } else {
                                                    block_announce_peer = Some(peer_id);
                                                }
                                            }
                                            tracing::debug!(
                                                "Block announced by peer {}: {} (have_header={})",
                                                peer_id.0, item.hash, have_header
                                            );
                                        }
                                        InvType::MsgTx | InvType::MsgWitnessTx => {
                                            // New transaction -- request if not in mempool
                                            // and not recently rejected
                                            let rpc = rpc_state.read().await;
                                            if !rpc.mempool.contains(&item.hash)
                                                && !rpc.recently_rejected.contains(&item.hash)
                                            {
                                                tx_requests.push(item.clone());
                                            }
                                        }
                                        InvType::MsgWtx => {
                                            // BIP 339: a wtxidrelay peer announces a tx by
                                            // its wtxid. `item.hash` is a WTXID, so dedup
                                            // against the mempool's wtxid index (not the
                                            // txid index). The recently-rejected set is
                                            // keyed by txid, so it cannot short-circuit a
                                            // wtxid inv — that's fine (Core also tracks
                                            // rejected wtxids separately; a redundant
                                            // getdata is harmless). We echo the same
                                            // MsgWtx type back in the getdata so the peer
                                            // serves the tx keyed by wtxid.
                                            let rpc = rpc_state.read().await;
                                            if !rpc.mempool.contains_wtxid(&item.hash) {
                                                tx_requests.push(item.clone());
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                if !tx_requests.is_empty() {
                                    let ps = peer_state.read().await;
                                    // Non-blocking (Core fPauseSend): an awaited send
                                    // on a peer that stopped reading would park the
                                    // main loop, with peer_state held, for up to
                                    // PEER_SEND_TIMEOUT. A dropped tx getdata is
                                    // harmless; the tx is re-announced.
                                    if let Some(ref pm) = ps.peer_manager {
                                        let _ = pm.try_send_to_peer(
                                            peer_id,
                                            NetworkMessage::GetData(tx_requests),
                                        );
                                    }
                                }
                                // Reorg Unit E (E1/Gap-3): discover an inv-announced chain
                                // headers-first by getheaders + promoting the peer to active
                                // sync (so its reply, which may be a competing fork that
                                // doesn't connect to our tip, reaches the rewind path).
                                if let Some(disc_peer) = block_discovery_peer {
                                    let gh = header_sync.request_headers_from(
                                        disc_peer,
                                        |h| block_store.get_hash_by_height(h).ok().flatten(),
                                    );
                                    tracing::info!(
                                        "Reorg Unit E: peer {} inv'd an unknown block; sending discovery getheaders",
                                        disc_peer.0
                                    );
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        let _ = pm.send_to_peer(disc_peer, gh).await;
                                    }
                                } else if let Some(ann_peer) = block_announce_peer {
                                    // Plain getheaders from our header tip; does
                                    // not move the active sync peer.
                                    let gh = NetworkMessage::GetHeaders(header_sync.make_getheaders(
                                        |h| block_store.get_hash_by_height(h).ok().flatten(),
                                    ));
                                    tracing::info!(
                                        "Peer {} inv'd an unknown block while header sync is {:?}; sending getheaders",
                                        ann_peer.0, header_sync.state()
                                    );
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_send_to_peer(ann_peer, gh);
                                    }
                                }
                            }

                            NetworkMessage::Tx(tx)
                                if submission_paused.load(std::sync::atomic::Ordering::SeqCst) =>
                            {
                                // dumptxoutset rollback in progress: the coins DB
                                // is rewound, so admitting against it would let a
                                // tx spending coins the real tip already spent into
                                // the mempool. Core's NetworkDisable stops relay
                                // outright; drop it (the peer re-announces).
                                tracing::debug!(
                                    "tx {} from peer {} ignored: chainstate rollback in progress",
                                    tx.txid(), peer_id.0
                                );
                            }
                            NetworkMessage::Tx(tx) => {
                                let txid = tx.txid();
                                let wtxid = tx.wtxid();
                                // Capture the wire size up front so we can
                                // bound the orphanage entry without
                                // re-serializing.  Falls back to a rough
                                // upper bound on encode failure (shouldn't
                                // happen for a tx that just decoded).
                                let tx_size = {
                                    let mut buf = Vec::new();
                                    tx.encode(&mut buf).map(|_| buf.len()).unwrap_or(usize::MAX)
                                };
                                let mut rpc = rpc_state.write().await;
                                // Refresh tip snapshot for IsFinalTx / coinbase-maturity checks.
                                //
                                // Gate 6 (audit tier 3): a header read error used to
                                // become MTP 0, so every time-locked tx was "non-final"
                                // and landed in recently_rejected. Now the tx is simply
                                // not processed (not rejected, not cached, sender not
                                // scored); the read error has latched AbortNode.
                                let tip_mtp = {
                                    let h = rpc.best_height;
                                    match compute_mtp_via_store(&block_store, &rpc.best_hash) {
                                        Ok(m) => {
                                            rpc.mempool.notify_new_tip(h, m.unwrap_or(0) as i64);
                                            true
                                        }
                                        Err(e) => {
                                            tracing::error!(
                                                "tx {} from peer {} not processed: {} (system fault)",
                                                txid, peer_id.0, e
                                            );
                                            false
                                        }
                                    }
                                };
                                if !tip_mtp || rustoshi_consensus::fatal::is_aborted() {
                                    continue;
                                }
                                // F0: resolve prevouts through THIS loop's coin view
                                // (write-back cache, then disk) -- Core's
                                // CCoinsViewMemPool over CoinsTip(). The bare store
                                // lags every block connected since the last flush,
                                // so a coin those blocks spent read as UNSPENT and
                                // a tx re-spending it was admitted.
                                let result = rpc.mempool.add_transaction(tx.clone(), &|outpoint| {
                                    rustoshi_consensus::validation::UtxoView::get_utxo(
                                        &utxo_view, outpoint,
                                    )
                                });
                                match result {
                                    Ok(_) => {
                                        tracing::debug!("Added tx {} to mempool", txid);

                                        // Track for fee estimation (P2P inbound path).
                                        // Mirrors the sendrawtransaction wiring in server.rs.
                                        // Called while holding the rpc write-lock, same as
                                        // the RPC path.
                                        let fee_rate = rpc
                                            .mempool
                                            .get(&txid)
                                            .map(|e| e.fee_rate)
                                            .unwrap_or(0.0);
                                        if fee_rate > 0.0 {
                                            rpc.fee_estimator.track_transaction(txid, fee_rate);
                                        }

                                        // Lookup-and-promote: any orphan
                                        // whose inputs reference this txid
                                        // may now be admittable.  Walk the
                                        // orphanage, retry, and erase
                                        // unconditionally (success ⇒ done;
                                        // failure ⇒ don't retry on every
                                        // future parent arrival).
                                        let children = rpc.orphanage.find_children(&txid);
                                        for entry in children {
                                            let child_txid = entry.tx.txid();
                                            let admit = rpc.mempool.add_transaction(
                                                (*entry.tx).clone(),
                                                &|outpoint| {
                                                    // F0: same coin view as above.
                                                    rustoshi_consensus::validation::UtxoView::get_utxo(
                                                        &utxo_view, outpoint,
                                                    )
                                                },
                                            );
                                            match admit {
                                                Ok(_) => {
                                                    tracing::debug!(
                                                        "Promoted orphan tx {} to mempool",
                                                        child_txid
                                                    );
                                                }
                                                Err(e) => {
                                                    tracing::debug!(
                                                        "Orphan promotion failed for {}: {}",
                                                        child_txid, e
                                                    );
                                                }
                                            }
                                            rpc.orphanage.erase(&child_txid);
                                        }

                                        drop(rpc);
                                        // Relay to all peers except the source.
                                        // BIP 339: announce by wtxid+MsgWtx to peers that
                                        // negotiated wtxidrelay, else by txid+MsgTx.
                                        // Non-blocking per peer (relay_tx_to_peers): the
                                        // old inline loop awaited each peer's 32-slot
                                        // command channel while holding peer_state.read(),
                                        // so one non-reading peer stalled relay to every
                                        // later peer and this whole loop for up to the
                                        // 120 s writer timeout per tx (Core never blocks
                                        // one peer on another's socket, net.cpp).
                                        let ps = peer_state.read().await;
                                        if let Some(ref pm) = ps.peer_manager {
                                            let out = pm.relay_tx_to_peers(peer_id, txid, wtxid);
                                            if out.dropped_full > 0 {
                                                tracing::debug!(
                                                    "tx {} relay: {} peer(s) skipped (send queue full), {} queued",
                                                    txid, out.dropped_full, out.queued
                                                );
                                            }
                                        }
                                    }
                                    Err(rustoshi_consensus::MempoolError::MissingInput(_, _)) => {
                                        // Orphan: parent UTXO not yet
                                        // visible.  Cache for a future
                                        // arrival, capped per Core
                                        // (MAX_ORPHAN_*).  Per-peer +
                                        // global limits are enforced by
                                        // TxOrphanage::add.
                                        if rpc.orphanage.contains(&txid) {
                                            tracing::trace!("Already in orphanage: {}", txid);
                                        } else {
                                            match rpc.orphanage.add(
                                                std::sync::Arc::new(tx),
                                                peer_id.0,
                                                tx_size,
                                            ) {
                                                Ok(()) => tracing::debug!(
                                                    "Stored orphan tx {} (size={}, peer={})",
                                                    txid, tx_size, peer_id.0
                                                ),
                                                Err(e) => tracing::debug!(
                                                    "Orphanage refused {}: {:?}",
                                                    txid, e
                                                ),
                                            }
                                        }
                                    }
                                    Err(e) if rustoshi_consensus::fatal::is_aborted() => {
                                        // Gate 6: a coin read failed during admission
                                        // (AbortNode latched). Not a reject: no cache.
                                        tracing::error!(
                                            "tx {} not judged (system fault after AbortNode): {}",
                                            txid, e
                                        );
                                    }
                                    Err(e) => {
                                        tracing::debug!("Rejected tx {}: {}", txid, e);
                                        // Add to recently-rejected filter to avoid re-requesting
                                        if rpc.recently_rejected.len() < 50_000 {
                                            rpc.recently_rejected.insert(txid);
                                        }
                                    }
                                }
                            }

                            NetworkMessage::GetHeaders(gh_msg) => {
                                // Rate-limit header serving during IBD to prioritize
                                // block downloads. Skip if we're far behind tip.
                                let our_height = {
                                    let rpc = rpc_state.read().await;
                                    rpc.best_height
                                };
                                let best_header = header_sync.best_header_height();

                                // During IBD, rate-limit header serving to avoid
                                // starving block downloads and bloating memory.
                                // Also rate-limit at startup before our own headers
                                // are synced (best_header == 0 means we haven't
                                // finished our own header sync yet).
                                // (Not when best_header == 0: that skipped 9 of 10
                                // getheaders from a peer on a fresh chain, and the
                                // answer there is an empty/one-header reply that
                                // costs nothing — see the always-reply note below.)
                                if best_header > our_height + 1000 {
                                    // Only serve headers occasionally during IBD
                                    // Skip most getheaders to free bandwidth for blocks
                                    static IBD_HEADER_COUNTER: std::sync::atomic::AtomicU64
                                        = std::sync::atomic::AtomicU64::new(0);
                                    let count = IBD_HEADER_COUNTER.fetch_add(1,
                                        std::sync::atomic::Ordering::Relaxed);
                                    if !count.is_multiple_of(10) {
                                        // Skip 9 out of 10 getheaders during IBD
                                        continue;
                                    }
                                }

                                // Find the fork point from the locator — Core's
                                // FindForkInGlobalIndex: the highest locator entry
                                // that is on OUR active chain (at or below our
                                // connected tip). Walk our chain down from the tip
                                // and stop at the first height whose hash the
                                // locator names.
                                //
                                // The old code took the FIRST locator entry whose
                                // HEADER we had, scanned 2000 heights for it, and
                                // on a miss gave up with height 0. A peer's tip is
                                // routinely a header we have but have not yet
                                // CONNECTED (exactly when we are behind), so the
                                // scan missed and we served headers 1..=2000 from
                                // genesis — and a Core peer answers a full batch of
                                // 2000 with a continuation getheaders, which hit
                                // the same miss: 48 genesis batches in 30 minutes
                                // on mainnet 2026-09-26 23:30-00:00, each a few
                                // thousand cold RocksDB reads on the event loop.
                                let start_height = {
                                    let wanted: std::collections::HashSet<_> =
                                        gh_msg.locator_hashes.iter().copied().collect();
                                    let floor = our_height.saturating_sub(2000);
                                    let mut found_height = 0u32;
                                    if !wanted.is_empty() {
                                        let mut h = our_height;
                                        loop {
                                            match block_store.get_hash_by_height(h) {
                                                Ok(Some(hh)) if wanted.contains(&hh) => {
                                                    found_height = h;
                                                    break;
                                                }
                                                Ok(Some(_)) => {}
                                                _ => break,
                                            }
                                            if h == floor || h == 0 {
                                                break;
                                            }
                                            h -= 1;
                                        }
                                    }
                                    found_height
                                };

                                // Send up to 2000 headers
                                let end_height = std::cmp::min(
                                    start_height + 2000,
                                    our_height,
                                );
                                let mut headers = Vec::new();
                                for h in (start_height + 1)..=end_height {
                                    if let Ok(Some(hash)) = block_store.get_hash_by_height(h) {
                                        if let Ok(Some(header)) = block_store.get_header(&hash) {
                                            headers.push(header);
                                        } else {
                                            break;
                                        }
                                    } else {
                                        break;
                                    }
                                }
                                if !headers.is_empty() {
                                    tracing::info!(
                                        "Serving {} headers (heights {}..={}) to peer {}",
                                        headers.len(), start_height + 1,
                                        start_height + headers.len() as u32,
                                        peer_id.0
                                    );
                                }
                                // Always answer — with an EMPTY headers message when
                                // the peer already has our tip. Core's GETHEADERS
                                // handler (net_processing.cpp:4306-4385) always pushes
                                // HEADERS. Silence is not neutral: the requester only
                                // clears m_last_getheaders_timestamp on a HEADERS
                                // reply, so MaybeSendGetHeaders (:2829) refuses its
                                // next getheaders for HEADERS_RESPONSE_TIME (2 min)
                                // and every inv announcement in that window is lost.
                                {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        // Use try_send for header serving — it's bulk
                                        // data that can be dropped without harm.
                                        pm.try_send_to_peer(
                                            peer_id,
                                            NetworkMessage::Headers(headers),
                                        );
                                    }
                                }
                            }

                            NetworkMessage::GetData(items) => {
                                tracing::info!("Received getdata with {} items from peer {}", items.len(), peer_id.0);
                                // Queued and served as the peer drains its send
                                // queue, not all in this pass (audit H4; see
                                // serve_queued_getdata).
                                let dropped = getdata_queue.push(peer_id, items);
                                if dropped > 0 {
                                    tracing::debug!(
                                        "getdata from peer {}: {} items past the per-peer queue cap dropped",
                                        peer_id.0, dropped
                                    );
                                }
                                serve_queued_getdata(
                                    &mut getdata_queue,
                                    peer_id,
                                    &block_store,
                                    &rpc_state,
                                    &peer_state,
                                )
                                .await;
                            }

                            // ============================================================
                            // BIP-157 P2P handlers (FIX-82 / W121 BUG-7..BUG-13 closure)
                            //
                            // Mirror Core's net_processing.cpp ProcessGetCFilters /
                            // ProcessGetCFHeaders / ProcessGetCFCheckPt + the shared
                            // PrepareBlockFilterRequest DoS gate (lines 3262-3422).
                            //
                            // Each handler:
                            //   1. Validates filter_type == BASIC + NODE_COMPACT_FILTERS
                            //      advertised; otherwise peer.disconnect (Core
                            //      fDisconnect=true).
                            //   2. Resolves stop_hash → height + walks the active chain
                            //      to confirm the hash is on our best chain (matches
                            //      Core's BlockRequestAllowed via the height-index
                            //      mirror).
                            //   3. Enforces start_height <= stop_height + per-message
                            //      range cap (MAX_GETCFILTERS_SIZE / MAX_GETCFHEADERS_SIZE
                            //      / unbounded for getcfcheckpt).
                            //   4. Reads BlockFilterIndex via lookup_filter_range /
                            //      lookup_filter_hash_range / per-checkpoint
                            //      get_filter_header. Defensive return-without-sending
                            //      if a row is missing (matches Core's bool return).
                            //   5. Pushes the response back to the peer.
                            //
                            // The handler-presence is announced via NODE_COMPACT_FILTERS
                            // gated by `should_advertise_compact_filters` (FIX-82 flips
                            // BIP157_P2P_HANDLERS_REGISTERED → true; the bit is
                            // advertised when both `-blockfilterindex` and
                            // `-peerblockfilters` are set).
                            // ============================================================
                            NetworkMessage::GetCFilters(req) => {
                                // (1) Service-bit + filter-type gate. Our local services
                                //     come straight from the PeerManager — if the operator
                                //     hasn't enabled both -blockfilterindex and
                                //     -peerblockfilters, the bit is unset and we MUST
                                //     disconnect any peer that sends getcfilters.
                                let local_services = {
                                    let ps = peer_state.read().await;
                                    ps.peer_manager
                                        .as_ref()
                                        .map(|pm| pm.local_services())
                                        .unwrap_or(0)
                                };
                                let serves_cf = local_services & NODE_COMPACT_FILTERS != 0;
                                if !serves_cf || req.filter_type != 0 {
                                    tracing::debug!(
                                        "peer {} sent getcfilters with unsupported filter \
                                         type {} (serves_cf={}) — disconnect",
                                        peer_id.0,
                                        req.filter_type,
                                        serves_cf
                                    );
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                // (2) stop_hash lookup + active-chain validation.
                                let stop_index = match block_store.get_block_index(&req.stop_hash) {
                                    Ok(Some(e)) => e,
                                    _ => {
                                        tracing::debug!(
                                            "peer {} sent getcfilters with unknown stop_hash {} — disconnect",
                                            peer_id.0, req.stop_hash
                                        );
                                        let ps = peer_state.read().await;
                                        if let Some(ref pm) = ps.peer_manager {
                                            pm.try_disconnect_peer(peer_id);
                                        }
                                        continue;
                                    }
                                };
                                // The stop_hash must be on the active chain. Mirrors
                                // Core's BlockRequestAllowed (which checks
                                // !pindexBestHeader->GetAncestor(h) failure).
                                if block_store
                                    .get_hash_by_height(stop_index.height)
                                    .ok()
                                    .flatten()
                                    != Some(req.stop_hash)
                                {
                                    tracing::debug!(
                                        "peer {} sent getcfilters for non-active-chain block — disconnect",
                                        peer_id.0
                                    );
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                let stop_height = stop_index.height;
                                // (3) Range bounds. Core uses "diff >= max" (i.e.
                                //     stop-start+1 > max) to disconnect.
                                if req.start_height > stop_height {
                                    tracing::debug!(
                                        "peer {} sent getcfilters with start>stop ({} > {}) — disconnect",
                                        peer_id.0, req.start_height, stop_height
                                    );
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                if stop_height - req.start_height >= MAX_GETCFILTERS_SIZE {
                                    tracing::debug!(
                                        "peer {} requested too many cfilters: {} > {} — disconnect",
                                        peer_id.0,
                                        stop_height - req.start_height + 1,
                                        MAX_GETCFILTERS_SIZE
                                    );
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                // (4) Read filters via the range API.
                                let idx = BlockFilterIndex::new(block_store.db());
                                let filters = match idx.lookup_filter_range(
                                    req.start_height,
                                    stop_height,
                                    |h| block_store.get_hash_by_height(h).ok().flatten(),
                                ) {
                                    Ok(Some(f)) => f,
                                    _ => {
                                        // Defensive: index lagging or missing row;
                                        // return without sending. Matches Core
                                        // ProcessGetCFilters lines 3334-3337.
                                        tracing::debug!(
                                            "BlockFilterIndex lookup_filter_range failed for peer {} (start={}, stop={})",
                                            peer_id.0, req.start_height, stop_height
                                        );
                                        continue;
                                    }
                                };
                                // (5) Push each filter as a cfilter response.
                                let ps = peer_state.read().await;
                                if let Some(ref pm) = ps.peer_manager {
                                    for f in filters {
                                        let msg = NetworkMessage::CFilter(CFilterMessage {
                                            filter_type: 0,
                                            block_hash: f.block_hash,
                                            filter_bytes: f.encoded_filter,
                                        });
                                        pm.try_send_to_peer(peer_id, msg);
                                    }
                                }
                            }

                            NetworkMessage::GetCFHeaders(req) => {
                                let local_services = {
                                    let ps = peer_state.read().await;
                                    ps.peer_manager
                                        .as_ref()
                                        .map(|pm| pm.local_services())
                                        .unwrap_or(0)
                                };
                                let serves_cf = local_services & NODE_COMPACT_FILTERS != 0;
                                if !serves_cf || req.filter_type != 0 {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                let stop_index = match block_store.get_block_index(&req.stop_hash) {
                                    Ok(Some(e)) => e,
                                    _ => {
                                        let ps = peer_state.read().await;
                                        if let Some(ref pm) = ps.peer_manager {
                                            pm.try_disconnect_peer(peer_id);
                                        }
                                        continue;
                                    }
                                };
                                if block_store
                                    .get_hash_by_height(stop_index.height)
                                    .ok()
                                    .flatten()
                                    != Some(req.stop_hash)
                                {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                let stop_height = stop_index.height;
                                if req.start_height > stop_height {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                if stop_height - req.start_height >= MAX_GETCFHEADERS_SIZE {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                // Resolve prev_filter_header (zero when start_height == 0).
                                let idx = BlockFilterIndex::new(block_store.db());
                                let prev_filter_header = if req.start_height == 0 {
                                    rustoshi_primitives::Hash256::ZERO
                                } else {
                                    match idx.lookup_filter_header_at_height(req.start_height - 1) {
                                        Ok(Some(h)) => h,
                                        _ => {
                                            // FIX-79 ouroboros pattern: defensive
                                            // return-without-sending when the previous
                                            // header row is missing. Matches Core
                                            // net_processing.cpp:3361-3370.
                                            tracing::debug!(
                                                "peer {} getcfheaders: prev_filter_header at {} missing — defensive return",
                                                peer_id.0, req.start_height - 1
                                            );
                                            continue;
                                        }
                                    }
                                };
                                // Collect per-height filter hashes.
                                let filter_hashes = match idx.lookup_filter_hash_range(
                                    req.start_height,
                                    stop_height,
                                    |h| block_store.get_hash_by_height(h).ok().flatten(),
                                ) {
                                    Ok(Some(v)) => v,
                                    _ => {
                                        tracing::debug!(
                                            "peer {} getcfheaders: lookup_filter_hash_range failed",
                                            peer_id.0
                                        );
                                        continue;
                                    }
                                };
                                let msg = NetworkMessage::CFHeaders(CFHeadersMessage {
                                    filter_type: 0,
                                    stop_hash: req.stop_hash,
                                    previous_filter_header: prev_filter_header,
                                    filter_hashes,
                                });
                                let ps = peer_state.read().await;
                                if let Some(ref pm) = ps.peer_manager {
                                    pm.try_send_to_peer(peer_id, msg);
                                }
                            }

                            NetworkMessage::GetCFCheckpt(req) => {
                                let local_services = {
                                    let ps = peer_state.read().await;
                                    ps.peer_manager
                                        .as_ref()
                                        .map(|pm| pm.local_services())
                                        .unwrap_or(0)
                                };
                                let serves_cf = local_services & NODE_COMPACT_FILTERS != 0;
                                if !serves_cf || req.filter_type != 0 {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                let stop_index = match block_store.get_block_index(&req.stop_hash) {
                                    Ok(Some(e)) => e,
                                    _ => {
                                        let ps = peer_state.read().await;
                                        if let Some(ref pm) = ps.peer_manager {
                                            pm.try_disconnect_peer(peer_id);
                                        }
                                        continue;
                                    }
                                };
                                if block_store
                                    .get_hash_by_height(stop_index.height)
                                    .ok()
                                    .flatten()
                                    != Some(req.stop_hash)
                                {
                                    let ps = peer_state.read().await;
                                    if let Some(ref pm) = ps.peer_manager {
                                        pm.try_disconnect_peer(peer_id);
                                    }
                                    continue;
                                }
                                let stop_height = stop_index.height;
                                // Walk every CFCHECKPT_INTERVAL height up to
                                // stop_height / CFCHECKPT_INTERVAL. Matches Core
                                // ProcessGetCFCheckPt (net_processing.cpp:3403-3417).
                                let idx = BlockFilterIndex::new(block_store.db());
                                let count = (stop_height / CFCHECKPT_INTERVAL) as usize;
                                let mut filter_headers: Vec<rustoshi_primitives::Hash256> =
                                    Vec::with_capacity(count);
                                let mut ok = true;
                                for i in 0..count {
                                    let height = ((i + 1) as u32) * CFCHECKPT_INTERVAL;
                                    // Active-chain walk: stop_index's ancestor at
                                    // `height` is the height-index entry only when
                                    // stop_hash is on the active chain, which we
                                    // already verified above.
                                    let _ancestor_hash = match block_store
                                        .get_hash_by_height(height)
                                        .ok()
                                        .flatten()
                                    {
                                        Some(h) => h,
                                        None => {
                                            ok = false;
                                            break;
                                        }
                                    };
                                    match idx.lookup_filter_header_at_height(height) {
                                        Ok(Some(h)) => filter_headers.push(h),
                                        _ => {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                                if !ok {
                                    tracing::debug!(
                                        "peer {} getcfcheckpt: header walk failed at stop_height={}",
                                        peer_id.0, stop_height
                                    );
                                    continue;
                                }
                                let msg = NetworkMessage::CFCheckpt(CFCheckptMessage {
                                    filter_type: 0,
                                    stop_hash: req.stop_hash,
                                    filter_headers,
                                });
                                let ps = peer_state.read().await;
                                if let Some(ref pm) = ps.peer_manager {
                                    pm.try_send_to_peer(peer_id, msg);
                                }
                            }

                            // BIP 35: Respond to a peer's `mempool` request with the full
                            // set of in-mempool txids (or wtxids when the peer negotiated
                            // BIP 339 wtxid relay), chunked into inv messages of
                            // MAX_INV_SIZE entries.  Mirrors Bitcoin Core's handler in
                            // `net_processing.cpp` (search for `NetMsgType::MEMPOOL`).
                            NetworkMessage::MemPool => {
                                use rustoshi_network::message::MAX_INV_SIZE;

                                // Gate: drop + disconnect if we did not advertise NODE_BLOOM.
                                // Core: `if (!(peer.m_our_services & NODE_BLOOM) && !pfrom.HasPermission(...))
                                //       { ... pfrom.fDisconnect = true; }`
                                let (bloom_enabled, peer_supports_wtxid, has_pm) = {
                                    let ps = peer_state.read().await;
                                    match ps.peer_manager.as_ref() {
                                        Some(pm) => (
                                            pm.peer_bloom_filters_enabled(),
                                            pm.get_peer_info(peer_id)
                                                .map(|i| i.supports_wtxid_relay)
                                                .unwrap_or(false),
                                            true,
                                        ),
                                        None => (false, false, false),
                                    }
                                };

                                if !has_pm {
                                    // Peer manager unavailable — nothing to do.
                                } else if !bloom_enabled {
                                    tracing::debug!(
                                        "mempool request from peer {} with bloom filters disabled, disconnecting",
                                        peer_id.0
                                    );
                                    let mut ps = peer_state.write().await;
                                    if let Some(ref mut pm) = ps.peer_manager {
                                        pm.disconnect_peer(peer_id).await;
                                    }
                                } else {
                                    // Walk the mempool and build inv vectors.
                                    let entries: Vec<(Hash256, Hash256)> = {
                                        let rpc = rpc_state.read().await;
                                        rpc.mempool.collect_txid_wtxid()
                                    };

                                    if entries.is_empty() {
                                        tracing::debug!(
                                            "mempool request from peer {}: empty mempool, no inv to send",
                                            peer_id.0
                                        );
                                    } else {
                                        let inv_type = if peer_supports_wtxid {
                                            InvType::MsgWitnessTx
                                        } else {
                                            InvType::MsgTx
                                        };
                                        let mut invs: Vec<InvVector> = entries
                                            .into_iter()
                                            .map(|(txid, wtxid)| InvVector {
                                                inv_type,
                                                hash: if peer_supports_wtxid { wtxid } else { txid },
                                            })
                                            .collect();

                                        tracing::debug!(
                                            "mempool request from peer {}: sending {} inv entries (wtxid={})",
                                            peer_id.0, invs.len(), peer_supports_wtxid
                                        );

                                        // Chunk into MAX_INV_SIZE-sized inv messages.
                                        let ps = peer_state.read().await;
                                        if let Some(ref pm) = ps.peer_manager {
                                            while !invs.is_empty() {
                                                let take = invs.len().min(MAX_INV_SIZE);
                                                let chunk: Vec<InvVector> = invs.drain(..take).collect();
                                                pm.try_send_to_peer(
                                                    peer_id,
                                                    NetworkMessage::Inv(chunk),
                                                );
                                            }
                                        }
                                    }
                                }
                            }

                            // BIP 152: Handle compact block relay messages
                            NetworkMessage::SendCmpct(sc) => {
                                tracing::debug!(
                                    "Peer {} supports compact blocks: version={}, announce={}",
                                    peer_id.0, sc.version, sc.announce
                                );
                                // Record peer's compact block preferences (forwarded to peer manager)
                                let mut ps = peer_state.write().await;
                                if let Some(ref mut pm) = ps.peer_manager {
                                    pm.handle_event(PeerEvent::Message(peer_id, NetworkMessage::SendCmpct(sc))).await;
                                }
                            }

                            NetworkMessage::CmpctBlock(data) => {
                                // BIP 152: Reconstruct block from compact block + mempool
                                use rustoshi_network::{CmpctBlock, PartiallyDownloadedBlock, BlockTxnRequest};
                                match CmpctBlock::decode(&mut std::io::Cursor::new(&data)) {
                                    Ok(cmpct) => {
                                        let block_hash = cmpct.block_hash();
                                        let parent_known = block_store
                                            .has_header(&cmpct.header.prev_block_hash)
                                            .unwrap_or(false);
                                        let accepted = match cmpctblock_header_gate(&cmpct.header, parent_known, &params) {
                                            CmpctHeaderGate::Accept => true,
                                            CmpctHeaderGate::UnknownParent => {
                                                // Core: MaybeSendGetHeaders and return.
                                                tracing::debug!(
                                                    "cmpctblock {} from peer {} has unknown parent {}; sending getheaders",
                                                    block_hash, peer_id.0, cmpct.header.prev_block_hash
                                                );
                                                let gh = NetworkMessage::GetHeaders(header_sync.make_getheaders(
                                                    |h| block_store.get_hash_by_height(h).ok().flatten(),
                                                ));
                                                let ps = peer_state.read().await;
                                                if let Some(ref pm) = ps.peer_manager {
                                                    pm.try_send_to_peer(peer_id, gh);
                                                }
                                                false
                                            }
                                            CmpctHeaderGate::HighHash => {
                                                tracing::warn!(
                                                    "cmpctblock {} from peer {} fails proof of work",
                                                    block_hash, peer_id.0
                                                );
                                                let mut ps = peer_state.write().await;
                                                if let Some(ref mut pm) = ps.peer_manager {
                                                    pm.misbehaving(
                                                        peer_id,
                                                        MisbehaviorReason::InvalidBlockHeader,
                                                    )
                                                    .await;
                                                }
                                                false
                                            }
                                        };
                                        // A compact block we did not ask for takes a buffer
                                        // slot only under the same rules as an unrequested
                                        // `block` (blocktxn completes only partials started
                                        // here, so this covers it too).
                                        let accepted = accepted
                                            && (block_downloader.is_solicited(&block_hash) || {
                                                let (tip_hash, tip_height) = {
                                                    let cs = chain_state.read().await;
                                                    (cs.tip_hash(), cs.tip_height())
                                                };
                                                let view = UnsolicitedBlockView {
                                                    tip_hash,
                                                    have_header: |h: &Hash256| {
                                                        block_store.has_header(h).unwrap_or(false)
                                                    },
                                                    have_body: block_store.has_block(&block_hash).unwrap_or(false),
                                                    known_invalid: invalid_block_hashes.contains(&block_hash),
                                                    expected_bits: || {
                                                        tip_child_required_bits(
                                                            &block_store,
                                                            &header_diffbits_cache,
                                                            &cmpct.header,
                                                            tip_height,
                                                            &params,
                                                        )
                                                    },
                                                };
                                                match unsolicited_block_gate(&cmpct.header, &params, &view) {
                                                    Ok(()) => true,
                                                    Err(None) => {
                                                        tracing::debug!(
                                                            "ignoring unrequested cmpctblock {block_hash} from peer {}",
                                                            peer_id.0
                                                        );
                                                        false
                                                    }
                                                    Err(Some(reason)) => {
                                                        tracing::debug!(
                                                            "dropping unrequested cmpctblock {block_hash} from peer {}: {reason}",
                                                            peer_id.0
                                                        );
                                                        let mut ps = peer_state.write().await;
                                                        if let Some(ref mut pm) = ps.peer_manager {
                                                            pm.misbehaving(peer_id, reason).await;
                                                        }
                                                        false
                                                    }
                                                }
                                            });
                                        if accepted {
                                            let (init, segwit_active) = {
                                                let rpc = rpc_state.read().await;
                                                let seg = rpc.params.is_segwit_active(rpc.best_height);
                                                let init = PartiallyDownloadedBlock::init_data_with(
                                                    &cmpct, rpc.mempool.iter_by_wtxid(), &[],
                                                );
                                                (init, seg)
                                            };
                                            match init {
                                                Ok(mut partial) => {
                                                    let missing = partial.get_missing_indices();
                                                    let (prefilled, from_mempool, _extra) = partial.stats();
                                                    if missing.is_empty() {
                                                        match partial.fill_block(vec![], segwit_active) {
                                                            Ok(block) => {
                                                                tracing::info!(
                                                                    "Compact block {} reconstructed (prefilled={}, mempool={})",
                                                                    block_hash, prefilled, from_mempool
                                                                );
                                                                block_downloader.block_received(peer_id, block);
                                                                let refill = block_downloader.take_refill_requests();
                                                                send_download_requests(
                                                                    &mut block_downloader,
                                                                    &peer_state,
                                                                    refill,
                                                                )
                                                                .await;
                                                            }
                                                            Err(_) => {
                                                                tracing::warn!("Compact block {} merkle mismatch, requesting full block", block_hash);
                                                                let inv = InvVector { inv_type: InvType::MsgWitnessBlock, hash: block_hash };
                                                                let ps = peer_state.read().await;
                                                                if let Some(ref pm) = ps.peer_manager {
                                                                    let _ = pm.send_to_peer(peer_id, NetworkMessage::GetData(vec![inv])).await;
                                                                }
                                                            }
                                                        }
                                                    } else {
                                                        let miss_pct = missing.len() as f64 / cmpct.block_tx_count() as f64 * 100.0;
                                                        if miss_pct > 50.0 {
                                                            tracing::info!("Compact block {} missing {:.0}% txns, requesting full block", block_hash, miss_pct);
                                                            let inv = InvVector { inv_type: InvType::MsgWitnessBlock, hash: block_hash };
                                                            let ps = peer_state.read().await;
                                                            if let Some(ref pm) = ps.peer_manager {
                                                                let _ = pm.send_to_peer(peer_id, NetworkMessage::GetData(vec![inv])).await;
                                                            }
                                                        } else {
                                                            tracing::info!("Compact block {} missing {} txns (mempool_hits={}), sending getblocktxn", block_hash, missing.len(), from_mempool);
                                                            let req = BlockTxnRequest::new(block_hash, missing);
                                                            // Store the PartiallyDownloadedBlock so the
                                                            // blocktxn handler can complete reconstruction.
                                                            // Key: peer_id — one in-flight partial per peer;
                                                            // this replaces any older one (audit C3). The
                                                            // replaced block is not dropped: ask the peer
                                                            // for it in full, as the other fallbacks do.
                                                            let replaced = inflight_partial_blocks
                                                                .insert(peer_id.0, (block_hash, partial))
                                                                .map(|(hash, _)| hash)
                                                                .filter(|hash| *hash != block_hash);
                                                            let ps = peer_state.read().await;
                                                            if let Some(ref pm) = ps.peer_manager {
                                                                if let Some(hash) = replaced {
                                                                    let inv = InvVector { inv_type: InvType::MsgWitnessBlock, hash };
                                                                    pm.try_send_to_peer(peer_id, NetworkMessage::GetData(vec![inv]));
                                                                }
                                                                if !pm.send_to_peer(peer_id, NetworkMessage::GetBlockTxn(req.serialize())).await {
                                                                    // #74: getblocktxn never left — free the
                                                                    // one-per-peer partial-block slot instead of
                                                                    // stranding it until remove_peer.
                                                                    inflight_partial_blocks.remove(&peer_id.0);
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                Err(status) => {
                                                    tracing::warn!("Compact block init failed ({:?}), requesting full block", status);
                                                    let block_hash = rustoshi_crypto::sha256d(&data[..80]);
                                                    let inv = InvVector { inv_type: InvType::MsgWitnessBlock, hash: block_hash };
                                                    let ps = peer_state.read().await;
                                                    if let Some(ref pm) = ps.peer_manager {
                                                        let _ = pm.send_to_peer(peer_id, NetworkMessage::GetData(vec![inv])).await;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!("Failed to decode cmpctblock from peer {} ({} bytes): {}", peer_id.0, data.len(), e);
                                        // DoS: malformed compact block. 100-pt
                                        // instant ban (Bitcoin Core: bad-cmpctblk).
                                        let mut ps = peer_state.write().await;
                                        if let Some(ref mut pm) = ps.peer_manager {
                                            pm.misbehaving(
                                                peer_id,
                                                MisbehaviorReason::InvalidCompactBlock,
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }

                            NetworkMessage::GetBlockTxn(data) => {
                                use rustoshi_network::{BlockTxnRequest, BlockTxn};
                                match BlockTxnRequest::deserialize(&data) {
                                    Ok(req) => {
                                        // DoS parity (Finding 8, Core net_processing.cpp:4266-4303):
                                        // only serve a targeted `blocktxn` for a block within
                                        // MAX_BLOCKTXN_DEPTH (10) of the active tip. For anything
                                        // deeper, send the FULL block instead of a small blocktxn —
                                        // exactly Core's fallback (it queues a getdata
                                        // MSG_WITNESS_BLOCK; we serve the block directly via the same
                                        // path the getdata handler uses). This stops a single inbound
                                        // peer from cheaply forcing repeated deep full-block disk
                                        // reads for a tiny response (I/O + CPU amplification): the
                                        // attacker now has to receive the whole block over the wire.
                                        let tip_height = {
                                            let rpc = rpc_state.read().await;
                                            rpc.best_height
                                        };
                                        match block_store.get_height(&req.block_hash) {
                                            Ok(Some(block_height)) if blocktxn_within_depth(block_height, tip_height) => {
                                                // Near tip: serve the small targeted blocktxn.
                                                if let Ok(Some(block)) = block_store.get_block(&req.block_hash) {
                                                    match blocktxn_transactions(&block, &req.indices) {
                                                        Some(txns) => {
                                                            let resp = BlockTxn::from_arcs(req.block_hash, txns);
                                                            let ps = peer_state.read().await;
                                                            if let Some(ref pm) = ps.peer_manager {
                                                                // Non-blocking, like the full-block fallback below.
                                                                pm.try_send_to_peer(peer_id, NetworkMessage::BlockTxn(resp.serialize()));
                                                            }
                                                        }
                                                        None => {
                                                            tracing::warn!(
                                                                "peer {} sent getblocktxn with out-of-bounds tx indices for {}",
                                                                peer_id.0, req.block_hash
                                                            );
                                                            let mut ps = peer_state.write().await;
                                                            if let Some(ref mut pm) = ps.peer_manager {
                                                                pm.misbehaving(
                                                                    peer_id,
                                                                    MisbehaviorReason::ProtocolViolation(
                                                                        "getblocktxn with out-of-bounds tx indices".to_string(),
                                                                    ),
                                                                )
                                                                .await;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            Ok(Some(_deep)) => {
                                                // Too deep: send the FULL block instead of a
                                                // targeted blocktxn (Core net_processing.cpp:4292-4302).
                                                tracing::debug!(
                                                    "peer {} sent getblocktxn for a block > {} deep — sending full block instead",
                                                    peer_id.0, MAX_BLOCKTXN_DEPTH
                                                );
                                                if let Ok(Some(block)) = block_store.get_block(&req.block_hash) {
                                                    let ps = peer_state.read().await;
                                                    if let Some(ref pm) = ps.peer_manager {
                                                        pm.try_send_to_peer(peer_id, NetworkMessage::Block(block));
                                                    }
                                                }
                                            }
                                            _ => {
                                                // We have no index for this block: don't read from
                                                // disk. Core returns silently here
                                                // (net_processing.cpp:4271-4274).
                                                tracing::debug!(
                                                    "peer {} sent getblocktxn for a block we don't have ({})",
                                                    peer_id.0, req.block_hash
                                                );
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::debug!("Failed to decode getblocktxn from peer {}: {}", peer_id.0, e);
                                    }
                                }
                            }

                            NetworkMessage::BlockTxn(data) => {
                                // BIP-152: Complete compact block reconstruction.
                                //
                                // Core flow (net_processing.cpp:4276-4326):
                                //   1. Look up the in-flight PartiallyDownloadedBlock for
                                //      this (peer, block_hash) pair.
                                //   2. Call FillBlock(block, resp.txn).
                                //   3a. READ_STATUS_OK  → ProcessNewBlock (validate + connect).
                                //   3b. READ_STATUS_FAILED (merkle mismatch / wrong tx count)
                                //       → Misbehaving(peer, 100) + fall back to full block via
                                //         getdata MSG_WITNESS_BLOCK.
                                use rustoshi_network::BlockTxn;
                                match BlockTxn::deserialize(&data) {
                                    Ok(blocktxn) => {
                                        tracing::debug!(
                                            "Received blocktxn for {} from peer {} ({} txns)",
                                            blocktxn.block_hash, peer_id.0, blocktxn.transactions.len()
                                        );

                                        let inflight = match inflight_partial_blocks.get(&peer_id.0) {
                                            Some((hash, _)) if *hash == blocktxn.block_hash => {
                                                inflight_partial_blocks.remove(&peer_id.0).map(|(_, p)| p)
                                            }
                                            _ => None,
                                        };
                                        match inflight {
                                            None => {
                                                // No in-flight partial block for this hash + peer.
                                                // Could be a duplicate response or arrived after a
                                                // fallback getdata — ignore silently (Core does the
                                                // same at net_processing.cpp:4280-4282).
                                                tracing::debug!(
                                                    "blocktxn from peer {} for unknown in-flight block {} — ignoring",
                                                    peer_id.0, blocktxn.block_hash
                                                );
                                            }
                                            Some(mut partial) => {
                                                let segwit_active = {
                                                    let rpc = rpc_state.read().await;
                                                    rpc.params.is_segwit_active(rpc.best_height)
                                                };

                                                match partial.fill_block(
                                                    blocktxn.transactions,
                                                    segwit_active,
                                                ) {
                                                    Ok(block) => {
                                                        tracing::info!(
                                                            "Compact block {} reconstructed via blocktxn from peer {}",
                                                            blocktxn.block_hash, peer_id.0
                                                        );
                                                        block_downloader
                                                            .block_received(peer_id, block);
                                                        let refill = block_downloader.take_refill_requests();
                                                        send_download_requests(
                                                            &mut block_downloader,
                                                            &peer_state,
                                                            refill,
                                                        )
                                                        .await;
                                                    }
                                                    Err(rustoshi_network::compact_blocks::ReadStatus::Failed) => {
                                                        // Merkle mismatch or wrong tx count —
                                                        // likely a short-ID collision survivor.
                                                        // 100-pt Misbehaving (Core net_processing.cpp:4310)
                                                        // + fall back to requesting the full block.
                                                        tracing::warn!(
                                                            "blocktxn from peer {} for {} caused merkle mismatch — misbehaving + requesting full block",
                                                            peer_id.0, blocktxn.block_hash
                                                        );
                                                        {
                                                            let mut ps = peer_state.write().await;
                                                            if let Some(ref mut pm) = ps.peer_manager {
                                                                pm.misbehaving(
                                                                    peer_id,
                                                                    MisbehaviorReason::InvalidCompactBlock,
                                                                )
                                                                .await;
                                                            }
                                                        }
                                                        let inv = InvVector {
                                                            inv_type: InvType::MsgWitnessBlock,
                                                            hash: blocktxn.block_hash,
                                                        };
                                                        let ps = peer_state.read().await;
                                                        if let Some(ref pm) = ps.peer_manager {
                                                            let _ = pm.send_to_peer(
                                                                peer_id,
                                                                NetworkMessage::GetData(vec![inv]),
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                    Err(_) => {
                                                        // ReadStatus::Invalid — wrong tx count
                                                        // supplied (our own bug or DoS).  Log and
                                                        // fall back to full block without misbehaving.
                                                        tracing::warn!(
                                                            "fill_block returned Invalid for {} from peer {} — requesting full block",
                                                            blocktxn.block_hash, peer_id.0
                                                        );
                                                        let inv = InvVector {
                                                            inv_type: InvType::MsgWitnessBlock,
                                                            hash: blocktxn.block_hash,
                                                        };
                                                        let ps = peer_state.read().await;
                                                        if let Some(ref pm) = ps.peer_manager {
                                                            let _ = pm.send_to_peer(
                                                                peer_id,
                                                                NetworkMessage::GetData(vec![inv]),
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        tracing::debug!("Failed to decode blocktxn from peer {}: {}", peer_id.0, e);
                                        // Malformed compact-block follow-up.
                                        // 100-pt ban — Core treats this the
                                        // same as a bad cmpctblock.
                                        let mut ps = peer_state.write().await;
                                        if let Some(ref mut pm) = ps.peer_manager {
                                            pm.misbehaving(
                                                peer_id,
                                                MisbehaviorReason::InvalidCompactBlock,
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }

                            // Forward other messages to peer manager for internal handling
                            _ => {
                                let mut ps = peer_state.write().await;
                                if let Some(ref mut pm) = ps.peer_manager {
                                    pm.handle_event(PeerEvent::Message(peer_id, msg)).await;
                                }
                            }
                        }
                    }

                    Some(PeerEvent::Disconnected(peer_id, reason)) => {
                        tracing::info!("Peer {} disconnected: {:?}", peer_id.0, reason);
                        header_sync.remove_peer(peer_id);
                        block_downloader.remove_peer(peer_id);
                        getdata_queue.remove_peer(peer_id);
                        // Re-sync the watchdog peer mirror so the gate drops to 0
                        // when the node becomes isolated (a legitimately peerless
                        // node must not restart-loop).
                        watchdog_peer_count.store(
                            header_sync.peer_count(),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        // Discard any in-flight partial block for this peer —
                        // the blocktxn response will never arrive.
                        inflight_partial_blocks.remove(&peer_id.0);
                        // Drop any orphans this peer announced — they're
                        // unverifiable now that the source is gone, so
                        // freeing the slot benefits other peers.
                        {
                            let mut rpc = rpc_state.write().await;
                            let n = rpc.orphanage.erase_for_peer(peer_id.0);
                            if n > 0 {
                                tracing::debug!(
                                    "Cleared {} orphan(s) from disconnected peer {}",
                                    n, peer_id.0
                                );
                            }
                        }
                        let mut ps = peer_state.write().await;
                        if let Some(ref mut pm) = ps.peer_manager {
                            pm.handle_event(PeerEvent::Disconnected(peer_id, reason)).await;
                        }
                    }

                    // Forward misbehavior signals from spawned read/write tasks
                    // (run_inbound_peer / run_outbound_peer / run_message_loop)
                    // into the peer manager's MisbehaviorTracker + BanManager.
                    Some(PeerEvent::Misbehaving(peer_id, reason)) => {
                        let mut ps = peer_state.write().await;
                        if let Some(ref mut pm) = ps.peer_manager {
                            pm.handle_event(PeerEvent::Misbehaving(peer_id, reason)).await;
                        }
                    }

                    None => {
                        tracing::warn!("Peer event channel closed");
                        break;
                    }
                }
            }

            // Periodic block download retry — picks up enqueued blocks that
            // couldn't be assigned on the first try (e.g. no peers available yet).
            // Historical body persisted by the backfill-writer thread:
            // bookkeeping only, then top the window back up on the peer
            // that delivered it (if still usable).
            // Background `HistoricalBackfill::detect` finished: arm the
            // backfill now (it was deliberately kept off the boot path).
            res = backfill_arming.recv(), if backfill_arming.pending() => {
                let secs = backfill_arming.elapsed_secs();
                match res {
                    Ok(Some(bf)) => {
                        tracing::info!(
                            "historical backfill armed after {secs:.1}s background detect: \
                             genesis-side tip {} → floor {}, first missing body at {} \
                             (P2P headers+bodies; yields while forward header-sync or block \
                             download needs the peer; HeaderSync stays at the snapshot tip)",
                            bf.genesis_tip(),
                            bf.target_floor(),
                            bf.next_body_height()
                        );
                        {
                            let mut rpc = rpc_state.write().await;
                            if !rpc.chainstate_manager.is_snapshot_active() {
                                if let Ok(Some(base)) = rustoshi_storage::read_snapshot_blockhash(&datadir) {
                                    let (height, commitment) = match params.assumeutxo_for_blockhash(&base) {
                                        Some(au) => (au.height, au.hash_serialized),
                                        None => (
                                            bf.target_floor(),
                                            rustoshi_consensus::AssumeutxoHash(Hash256::ZERO),
                                        ),
                                    };
                                    rpc.chainstate_manager.activate_snapshot_with_commitment(
                                        base, height, commitment,
                                    );
                                    rpc.chainstate_manager
                                        .start_background_validation(std::sync::Arc::as_ptr(&db) as usize);
                                }
                            }
                        }
                        if backfill_writer.is_none() {
                            let tx = backfill_done_tx.clone();
                            match BodyWriter::spawn(Arc::clone(&db), params.clone(), move |done| {
                                let _ = tx.send(done);
                            }) {
                                Ok(w) => backfill_writer = Some(w),
                                Err(e) => tracing::warn!(
                                    "historical backfill: writer thread spawn failed ({e}); writing bodies inline"
                                ),
                            }
                        }
                        historical_backfill = Some(bf);
                    }
                    Ok(None) => tracing::info!(
                        "historical backfill: no snapshot hole to fill (detect {secs:.1}s)"
                    ),
                    Err(e) => tracing::warn!("historical backfill detect failed after {secs:.1}s: {e}"),
                }
            }

            Some(done) = backfill_done_rx.recv() => {
                if let Some(invalid) = done.invalid.as_ref() {
                    // A mutated/invalid historical body: Core's
                    // MaybePunishNodeForBlock, same as the forward path.
                    if let Some(reason) = misbehavior_for_block_error(invalid) {
                        let mut ps = peer_state.write().await;
                        if let Some(ref mut pm) = ps.peer_manager {
                            pm.misbehaving(rustoshi_network::PeerId(done.tag), reason).await;
                        }
                    }
                }
                if let Some(bf) = historical_backfill.as_mut() {
                    let ok = match &done.result {
                        Ok(()) => true,
                        Err(e) => {
                            tracing::warn!(
                                "historical backfill: body write failed for {} (height {}): {e}",
                                done.hash, done.height
                            );
                            false
                        }
                    };
                    if let Err(e) = bf.body_written(&done.hash, done.height, ok, &block_store) {
                        tracing::warn!("historical backfill: body cursor advance failed: {e}");
                    }
                }
                if historical_backfill.is_some() {
                    let chain_tip = {
                        let cs = chain_state.read().await;
                        cs.tip_height()
                    };
                    if let Some(bf_headers_only) = historical_backfill_drive_mode(&header_sync, &block_downloader, chain_tip, &ancestor_wait) {
                        let bf_peer = {
                            let ps = peer_state.read().await;
                            ps.peer_manager.as_ref().and_then(|pm| {
                                let tagged = rustoshi_network::PeerId(done.tag);
                                if header_sync.has_peer(tagged) && pm.peer_channel_open(tagged) {
                                    Some(tagged)
                                } else {
                                    header_sync.first_peer_where(|p| pm.peer_channel_open(p))
                                }
                            })
                        };
                        drive_historical_backfill(
                            &mut historical_backfill,
                            &block_store,
                            bf_peer,
                            &peer_state,
                            bf_headers_only,
                        )
                        .await;
                        finish_historical_backfill_if_done(&mut historical_backfill);
                    }
                }
            }

            _ = block_retry_interval.tick() => {
                // Check for timed-out block requests FIRST — this frees
                // blocks_in_flight slots so assign_requests can use them.
                let timed_out = block_downloader.check_timeouts();

                // Disconnect peers that are stalling the block download —
                // Core's "Peer is stalling block download" path sets
                // fDisconnect and nothing else (net_processing.cpp
                // SendMessages). It does NOT discourage/ban: a slow or
                // briefly congested peer is not misbehaving. This used to call
                // misbehaving(BlockDownloadStall), which put ~57 honest
                // mainnet nodes on the 24h ban list on 2026-09-26 (combined
                // with a stall detector that fired on a leaked counter; see
                // BlockDownloader::check_timeouts). `check_timeouts` already
                // re-queued the peer's blocks and stopped assigning to it.
                if !timed_out.is_empty() {
                    let ps = peer_state.read().await;
                    if let Some(ref pm) = ps.peer_manager {
                        for stalled_peer in &timed_out {
                            tracing::info!(
                                "Peer {} is stalling block download, disconnecting",
                                stalled_peer.0
                            );
                            pm.try_disconnect_peer(*stalled_peer);
                        }
                    }
                }

                let queue_len = block_downloader.download_queue_len();
                let in_flight = block_downloader.in_flight_count();
                let peer_count = block_downloader.peer_count();
                let tip = block_downloader.validated_tip_height();

                if queue_len > 0 || in_flight > 0 || !timed_out.is_empty() {
                    tracing::info!(
                        "Retry tick: queue={}, in_flight={}, peers={}, tip={}, timed_out={}, received={}, pending={}",
                        queue_len, in_flight, peer_count, tip, timed_out.len(),
                        block_downloader.received_blocks_count(),
                        block_downloader.pending_hashes_count()
                    );
                }

                // LEVEL-TRIGGERED GAP FILL — Core's FindNextBlocksToDownload.
                //
                // The only non-test caller of `enqueue_blocks` is the `headers`
                // handler, gated on `new_best > old_best`: block download is
                // EDGE-TRIGGERED on header arrival. Once we reach the header tip
                // peers stop sending headers, so if a body is never delivered
                // nothing re-enqueues it. The queue drains to empty, the retry
                // below finds nothing to retry, and the node sits behind a hole
                // with healthy peers and zero getdata for as long as it is left
                // running — observed 2026-08-24, 9h at height 963853 with 7-9
                // peers all at the tip.
                //
                // Core does not remember an earlier download decision; it
                // recomputes the needed set from the header chain on every
                // SendMessages tick. Do the same: whenever we are behind the best
                // header with nothing queued and nothing in flight, rebuild the
                // request set from the height index.
                if queue_len == 0 && in_flight == 0 {
                    let best_header = block_downloader.best_header_height();
                    const GAP_FILL_MAX: u32 = 1000;

                    // Which repair is needed depends on whether our active tip is
                    // ON the header chain or on a losing fork beside it — and that
                    // question has an O(1) answer here, but NOT the obvious one.
                    //
                    // The height index CANNOT be read as "the active chain",
                    // despite what block_store's doc comments used to say. Header
                    // sync calls put_height_index for EVERY accepted header
                    // (see validate_and_store in the headers handler), so the
                    // index tracks the HEADER chain. Above a fork it names the
                    // COMPETING branch, not ours.
                    //
                    // That is exactly what makes this check work: if the header
                    // chain has a DIFFERENT block at our own tip height, we are on
                    // a losing fork. Verified against the live wedged node on
                    // 2026-08-25 — active tip …ec5e4ceb at 963853, while
                    // getblockhash(963853) returned Core's …0258f8.
                    //
                    // Deciding this BEFORE the by-height fill matters. On a losing
                    // fork the competing branch's upper bodies are often missing
                    // too, so the by-height fill returns work and looks healthy —
                    // while the one body the reorg actually needs sits at our own
                    // tip height on the other branch, where a `tip + 1 ..` window
                    // can never look. Gating the fork walk on "the by-height fill
                    // came back empty" would leave the node re-requesting the
                    // upper branch every 10s, forever, and still wedged.
                    let (active_hash, active_height) = {
                        let cs = chain_state.read().await;
                        (cs.tip_hash(), cs.tip_height())
                    };
                    let on_losing_fork = block_store
                        .get_hash_by_height(active_height)
                        .ok()
                        .flatten()
                        .map_or(false, |h| h != active_hash);

                    if on_losing_fork {
                        // Bound the prev-walk so a deep or unresolvable fork
                        // cannot burn the tick. 2000 is one headers batch and
                        // ~7x MAX_REORG_DEPTH (288) — any fork we could actually
                        // reorg onto is far inside it.
                        const FORK_FILL_MAX_WALK: u32 = 2000;
                        let fork = rustoshi_network::block_download::compute_fork_branch_fill(
                            (header_sync.best_header_hash(), header_sync.best_header_height()),
                            (active_hash, active_height),
                            FORK_FILL_MAX_WALK,
                            |hash| {
                                block_store
                                    .get_header(hash)
                                    .ok()
                                    .flatten()
                                    .map(|hdr| hdr.prev_block_hash)
                            },
                            |hash| block_store.has_block(hash).unwrap_or(false),
                        );
                        if fork.truncated {
                            // No fork point within the walk bound (or a hole in
                            // the header store). The hashes we did collect are
                            // the TOP of the branch and cannot connect to
                            // anything we hold, so requesting them would only
                            // stall the pending queue. Report instead.
                            tracing::warn!(
                                "Gap fill: losing-fork signature (behind by {}, tip {} vs best header {}), \
                                 but the header walk from {} did not reach a fork point with our tip {} \
                                 within {} steps — not requesting a partial branch",
                                best_header.saturating_sub(tip), tip, best_header,
                                header_sync.best_header_hash(), active_hash, FORK_FILL_MAX_WALK
                            );
                        } else if !fork.to_request.is_empty() {
                            tracing::warn!(
                                "Fork-aware fill: losing fork detected (our tip {} at {}, header tip {} at {}, \
                                 fork@{:?}) — requesting {} competing-branch body(ies) BY HASH ({} already stored)",
                                active_hash, active_height,
                                header_sync.best_header_hash(), header_sync.best_header_height(),
                                fork.fork_height, fork.to_request.len(), fork.already_stored
                            );
                            block_downloader.enqueue_blocks(fork.to_request);
                        } else {
                            // The header walk found nothing to fetch: either the
                            // header tip is on our own chain after all, or every
                            // competing-branch body is already on disk. Either
                            // way the blocker is not download — it is the
                            // reorg itself failing to fire, and more getdata
                            // cannot help. Say which, so the next hop is clear.
                            tracing::warn!(
                                "Gap fill: losing-fork signature (behind by {}, tip {} vs best header {}), \
                                 fork@{:?}, header walk found {} competing-branch block(s) and every one \
                                 is already stored — NOT a download problem; the reorg is not firing",
                                best_header.saturating_sub(tip), tip, best_header,
                                fork.fork_height, fork.already_stored
                            );
                        }
                    } else if tip < best_header {
                        // Ordinary case: our tip IS on the header chain, just
                        // behind it. Rebuild the missing set by height.
                        let gap = rustoshi_network::block_download::compute_gap_fill(
                            tip,
                            best_header,
                            GAP_FILL_MAX,
                            |h| block_store.get_hash_by_height(h).ok().flatten(),
                            |hash| block_store.has_block(hash).unwrap_or(false),
                        );
                        let mut replayed_local = 0u32;
                        if gap.already_stored > 0 && !block_downloader.has_next_block() {
                            // After an uncommitted crash, flat files may already hold
                            // pre-written active-chain blocks above the last committed
                            // UTXO+tip batch. Enqueue and load the contiguous stored
                            // prefix first so it connects in chain order before any
                            // network gap-fill requests.
                            let to = std::cmp::min(best_header, tip.saturating_add(32));
                            for h in (tip + 1)..=to {
                                let Some(hash) = block_store.get_hash_by_height(h).ok().flatten() else {
                                    break;
                                };
                                if block_downloader.is_in_received(&hash) {
                                    block_downloader.enqueue_blocks(vec![(hash, h)]);
                                    continue;
                                }
                                let Some(blk) = block_store.get_block(&hash).ok().flatten() else {
                                    break;
                                };
                                block_downloader.enqueue_blocks(vec![(hash, h)]);
                                let _ = block_downloader.block_received(rustoshi_network::PeerId(0), blk);
                                let _ = block_downloader.take_refill_requests();
                                replayed_local += 1;
                            }
                            if replayed_local > 0 {
                                tracing::info!(
                                    "Gap fill: loaded {} pre-stored flat-file block(s) above tip {} for local replay",
                                    replayed_local, tip
                                );
                            }
                        }
                        if !gap.to_request.is_empty() {
                            tracing::warn!(
                                "Gap fill: {} block(s) missing above validated tip {} (best header {}) — re-enqueueing",
                                gap.to_request.len(), tip, best_header
                            );
                            block_downloader.enqueue_blocks(gap.to_request);
                        } else if gap.already_stored > 0 && replayed_local == 0 {
                            // On the header chain, behind it, and every body in
                            // the window is already on disk. Downloading cannot
                            // help — the connect side is not consuming them.
                            tracing::warn!(
                                "Gap fill: behind by {} (tip {} vs best header {}) but every body in the \
                                 window is already stored — NOT a download problem; the connect path is stalled",
                                best_header.saturating_sub(tip), tip, best_header
                            );
                        }
                    }
                }

                if !block_downloader.download_queue_empty() {
                    let requests = block_downloader.assign_requests();
                    if !requests.is_empty() {
                        tracing::info!("Periodic retry: {} getdata requests", requests.len());
                        let ps = peer_state.read().await;
                        if let Some(ref pm) = ps.peer_manager {
                            for (peer, msg) in requests {
                                if !pm.send_to_peer(peer, msg).await {
                                    // #74: send channel dead — requeue immediately.
                                    block_downloader.remove_peer(peer);
                                }
                            }
                        }
                    }
                }
            }

            // P2P maintenance tick: drive stalled-peer eviction, outbound
            // fill, and header-sync recovery.  Mirrors Bitcoin Core's
            // PeerManagerImpl::CheckForStaleTipAndEvictPeers + the
            // ThreadOpenConnections fill-outbound loop, except condensed
            // into one 45s tick because rustoshi has a single main loop
            // rather than Core's per-thread structure.
            //
            // Without this tick the StalePeerDetector and
            // fill_outbound_connections never run outside of startup +
            // reactive disconnects, so a peer that goes silent post-
            // handshake (TCP alive but no application messages) wedges
            // sync indefinitely (observed 2026-05-07: rustoshi froze
            // for 6+ hours at h=948271 with one zombie peer).
            _ = maintenance_interval.tick() => {
                // DoS-vector parity (audit w14z8m3zc, finding 3): periodic
                // orphan-pool TTL sweep. `TxOrphanage::expire_orphans` had no
                // live caller, so orphan txs whose missing parent never
                // arrived sat in the bounded orphan pool until evicted by
                // capacity pressure — a slow memory/relay DoS. Mirrors Core's
                // periodic `TxOrphanage::LimitOrphans` time sweep. The 45s
                // maintenance cadence is well under the 20-min ORPHAN_TX
                // expiry, satisfying the "~1 min" sweep requested by the audit.
                // try_write: this tick must never park the event loop behind a
                // long RpcState holder (audit RU-3 -- a waiting writer also
                // queues every later reader, and the P2P watchdog then fired).
                // A busy lock just defers the sweep one tick.
                if let Ok(mut rpc) = rpc_state.try_write() {
                    let evicted = rpc.orphanage.expire_orphans(std::time::Instant::now());
                    if evicted > 0 {
                        tracing::debug!("Orphan TTL sweep evicted {} stale orphan(s)", evicted);
                    }
                }

                let validated_tip = block_downloader.validated_tip_height();
                let in_flight = block_downloader.in_flight_count();

                // 1. Run the stale-peer / chain-sync-timeout detector,
                //    refresh fill-outbound to the configured target,
                //    and snapshot peer count for sync-recovery logic.
                // BIP-133 IBD signal: we are in IBD while our validated tip
                // trails the best header we know about. While in IBD the
                // feefilter we advertise is MAX_MONEY ("don't send me txs"),
                // because inbound tx-INVs are discarded during IBD anyway.
                // best_header == 0 means we have no headers yet → still IBD.
                let best_header = header_sync.best_header_height();
                let is_ibd = best_header == 0 || validated_tip < best_header;

                // Node's current dynamic mempool minimum fee (sat/kvB), matching
                // Core's m_mempool.GetMinFee().GetFeePerK(). get_min_fee takes
                // &mut self (it decays the rolling minimum), so grab it under the
                // rpc_state write lock.
                let mempool_min_fee = match rpc_state.try_write() {
                    Ok(mut rpc) => {
                        let f = rpc.mempool.get_min_fee();
                        last_mempool_min_fee = f;
                        f
                    }
                    // Busy (see the orphan sweep above): reuse last tick's.
                    Err(_) => last_mempool_min_fee,
                };

                // FEELER gate: at most one short-lived NEW-table probe per
                // ~FEELER_INTERVAL, jittered. Computed before taking the lock so
                // the (cheap) jitter draw doesn't extend lock hold time.
                let feeler_due = std::time::Instant::now() >= next_feeler;
                if feeler_due {
                    // Exponential-ish jitter around FEELER_INTERVAL so feelers
                    // de-sync (Core rand_exp_duration; we approximate with a
                    // uniform 0.5x-1.5x spread, cheap and dependency-free).
                    let jitter = rand::random::<f64>() + 0.5; // [0.5, 1.5)
                    let secs = (rustoshi_network::FEELER_INTERVAL.as_secs_f64() * jitter).max(1.0);
                    next_feeler =
                        std::time::Instant::now() + std::time::Duration::from_secs_f64(secs);
                }

                let (stale_result, peer_count) = {
                    let mut ps = peer_state.write().await;
                    if let Some(ref mut pm) = ps.peer_manager {
                        pm.update_tip_height(validated_tip);
                        // Core ProcessBlockAvailability: resolve announced
                        // blocks whose headers have landed since.
                        pm.process_block_availability(|h| {
                            block_store.get_height(h).ok().flatten()
                        });
                        let stale = pm.check_for_stale_peers(in_flight).await;
                        // Core ConsiderEviction's getheaders from the
                        // benchmark tip's parent, so an in-sync peer can
                        // prove it before the 2-minute deadline.
                        pm.send_chain_sync_getheaders(&stale.send_getheaders_to, |h| {
                            block_store.get_hash_by_height(h).ok().flatten()
                        });
                        pm.fill_outbound_connections().await;
                        if feeler_due {
                            pm.maybe_open_feeler().await;
                        }
                        // BIP-133 periodic feefilter re-broadcast (Core
                        // MaybeSendFeefilter cadence: rand_exp 10-min avg,
                        // 5-min snap-forward on significant change, per-peer
                        // timer, skip block-relay-only / pre-70013 peers).
                        pm.maybe_send_feefilters(mempool_min_fee, is_ibd).await;
                        // Self-address advertisement (Core MaybeSendAddr):
                        // per-peer Poisson re-announce (24h mean), and the
                        // deferred first send once IBD has ended.
                        pm.maybe_send_local_addrs(is_ibd).await;
                        (stale, pm.peer_count())
                    } else {
                        (Default::default(), 0)
                    }
                };

                let _: rustoshi_network::StalePeerCheckResult = stale_result;

                // 2. Disconnect notifications for peers the stale
                //    detector evicted are delivered via the normal
                //    PeerEvent::Disconnected path; header_sync /
                //    block_downloader peer state is cleaned up there.
                //    Here we only need to recover header sync if the
                //    chosen sync peer was the one that just got
                //    evicted, OR if we were never syncing because
                //    the prior peer was a zombie.
                let header_sync_idle = matches!(
                    header_sync.state(),
                    rustoshi_network::SyncState::Idle
                );
                if peer_count > 0 && header_sync_idle {
                    if let Some((target, msg)) = header_sync.start_sync(|h| {
                        block_store.get_hash_by_height(h).ok().flatten()
                    }) {
                        tracing::info!(
                            "Maintenance: re-issuing getheaders to peer {} (idle sync)",
                            target.0
                        );
                        let ps = peer_state.read().await;
                        if let Some(ref pm) = ps.peer_manager {
                            let _ = pm.send_to_peer(target, msg).await;
                        }
                    }
                }
                if historical_backfill.is_some() {
                    if let Some(bf) = historical_backfill.as_mut() {
                        // Retry only requests unanswered for a full tick;
                        // clearing every marker here re-requested bodies
                        // still on the wire and defeated the window.
                        let expired = bf.expire_in_flight();
                        if expired > 0 {
                            tracing::info!(
                                "historical backfill: {expired} body request(s) unanswered for a tick; \
                                 re-requesting ({} outstanding)",
                                bf.bodies_outstanding()
                            );
                        }
                        bf.clear_getheaders_cooldown();
                    }
                    if let Some(bf_headers_only) = historical_backfill_drive_mode(&header_sync, &block_downloader, validated_tip, &ancestor_wait) {
                        // Only a peer whose task is still alive: a dead one
                        // stays registered until its Disconnected is drained.
                        let bf_peer = {
                            let ps = peer_state.read().await;
                            ps.peer_manager.as_ref().and_then(|pm| {
                                header_sync.first_peer_where(|p| pm.peer_channel_open(p))
                            })
                        };
                        drive_historical_backfill(
                            &mut historical_backfill,
                            &block_store,
                            bf_peer,
                            &peer_state,
                            bf_headers_only,
                        )
                        .await;
                        finish_historical_backfill_if_done(&mut historical_backfill);
                    }
                }
            }

            // ASMap health-check tick — fires every 3600 s (1 hour).
            // Logs ASN diversity stats over all known AddrMan entries so operators
            // can detect stale or low-coverage asmap files.  No-ops (skips the
            // log entirely) when no asmap is loaded.
            _ = asmap_health_interval.tick() => {
                let ps = peer_state.read().await;
                if let Some(ref pm) = ps.peer_manager {
                    if let Some(stats) = pm.asmap_health_check(5) {
                        tracing::info!("{}", stats.summary_line());
                        if !stats.top_asns.is_empty() {
                            let top_str: Vec<String> = stats
                                .top_asns
                                .iter()
                                .map(|(asn, cnt)| format!("AS{}:{}", asn, cnt))
                                .collect();
                            tracing::info!("ASMap top ASNs: {}", top_str.join(", "));
                        }
                    }
                }
            }

            _ = addrman_dump_interval.tick() => {
                // Periodic addrman dump (Core DumpAddresses). Mirrors the
                // graceful-shutdown save below; save_addrman is atomic
                // (temp+rename) + best-effort, so it is safe to call live.
                let ps = peer_state.read().await;
                if let Some(pm) = &ps.peer_manager {
                    pm.save_addrman(&datadir);
                }
            }

            // Handle shutdown signal (Ctrl+C in foreground; SIGTERM under
            // daemon mode / supervisor).  Both produce a graceful shutdown.
            _ = sigint.recv() => {
                tracing::info!("Received shutdown signal (SIGINT/Ctrl+C)");
                break;
            }
            _ = sigterm.recv() => {
                tracing::info!("Received shutdown signal (SIGTERM)");
                break;
            }
            // RPC `stop`: same exit as SIGTERM. `Ok(())` only — if the sender
            // were ever dropped unsent, the branch disables instead of
            // shutting the node down.
            Ok(()) = &mut rpc_stop_rx => {
                tracing::info!("Received shutdown request (RPC stop)");
                // Let the handler's "stopping" reply reach the client before
                // the RPC server is torn down (Core answers before exiting).
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                break;
            }
        }
    }

    // ============================================================
    // GRACEFUL SHUTDOWN
    // ============================================================
    tracing::info!("Shutting down...");
    // Stop a background detect walk that is still running (it only reads,
    // plus progress-marker writes that are safe to cut off at any point).
    drop(backfill_arming);

    // Stop RPC server
    rpc_handle.stop()?;
    tracing::debug!("RPC server stopped");

    // Delete the cookie file so stale credentials don't linger after shutdown.
    delete_cookie_file(&base_datadir);

    // Save fee estimates to disk
    {
        let state = rpc_state.read().await;
        match state.fee_estimator.save(&fee_estimates_path) {
            Ok(()) => tracing::info!("Fee estimates saved to {}", fee_estimates_path.display()),
            Err(e) => tracing::error!("Failed to save fee estimates: {}", e),
        }
    }

    // task #12: persist learned peer state so it survives the restart. The
    // bucketed addrman (peers.dat) and block-relay anchors had save methods that
    // were never called by the daemon, so the address table + anchors were lost
    // on every restart. Mirrors Core's shutdown peers.dat dump + DumpAnchors.
    // peer_manager was moved into PeerState (line ~2714), so reach it via the
    // shared lock.
    {
        let ps = peer_state.read().await;
        if let Some(pm) = &ps.peer_manager {
            pm.save_addrman(&datadir);
            pm.save_anchors();
            tracing::info!("Saved peer addrman + anchors under {}", datadir.display());
        }
    }

    // Dump mempool to `mempool.dat` (Core-format, byte-compatible). Same
    // best-effort posture as fee-estimate persistence: log and continue
    // on any I/O failure.
    {
        let state = rpc_state.read().await;
        match dump_mempool(&state.mempool, &mempool_dat_path) {
            Ok(stats) => tracing::info!(
                "Mempool dumped to {} ({} txs, {} bytes)",
                mempool_dat_path.display(),
                stats.txs,
                stats.bytes,
            ),
            Err(e) => tracing::error!("Failed to dump mempool: {}", e),
        }
    }

    // Flush the UTXO cache AND advance the persisted tip pointer in a
    // single atomic batch.  This is the same `flush_with_tip` invariant
    // the connect loop uses: the durable tip must never point past the
    // durable UTXO set.  Doing the flush and the `set_best_block` as two
    // separate writes here (the old behaviour) reintroduced the wedge
    // window if the process died between them.
    //
    // NB: a graceful shutdown reaches this code, but a SIGKILL / OOM /
    // crash does NOT — that is exactly why the connect loop now also
    // flushes atomically every UTXO_FLUSH_INTERVAL_BLOCKS blocks. This
    // shutdown flush is the best-effort fast path for clean exits.
    {
        // cs_main, then adopt any RPC chainstate write the loop has not seen
        // yet: after an `invalidateblock` the loop's tip is ABOVE the coins
        // DB's, and the never-regress guard below would otherwise write that
        // stale tip over the rewound coins (audit RU-1).
        let _cs_main = chain_lock.lock().await;
        adopt_rpc_chain_writes(
            &chain_lock,
            &mut chain_epoch_seen,
            &block_store,
            &chain_state,
            &mut utxo_view,
            dbcache_bytes,
            &mut blocks_since_flush,
            &mut header_sync,
            &mut block_downloader,
            &mut invalid_block_hashes,
            &mut failed_child_parent,
            &rpc_state,
        )
        .await;
        // Coins-DB writes only under the RpcState write lock (audit RU-2).
        let _shutdown_rpc_guard = rpc_state.write().await;
        let cs = chain_state.read().await;
        let mut tip_hash = cs.tip_hash();
        let mut tip_height = cs.tip_height();
        drop(cs);
        // P1.6 fix (2026-07-21): NEVER REGRESS the durable tip. Blocks
        // connected via the RPC path (submitblock / generate*) persist
        // UTXOs + the best-block pointer synchronously through their own
        // store view (crates/rpc/src/server.rs submit_block ->
        // utxo_view.flush() + set_best_block) and do NOT advance this
        // loop's `chain_state` (the P2P sync view). Writing the stale
        // P2P-view tip here unconditionally CLOBBERED the RPC-persisted
        // pointer: on regtest, a clean SIGTERM after a 110-block
        // submitblock feed rewrote the tip to genesis, and the node
        // rebooted at height 0 with a wedged datadir (re-feeding the same
        // blocks returns "duplicate" without re-connecting; SIGKILL —
        // which skips this flush — preserved the chain, so graceful
        // shutdown was strictly worse than a crash). Bitcoin Core cannot
        // hit this because it has a single chainstate: submitblock ->
        // ProcessNewBlock -> ActivateBestChain (validation.cpp:4398) and
        // the DB_BEST_BLOCK write (txdb.cpp BatchWrite) always flush the
        // one authoritative tip. Mirror that invariant here: if the
        // persisted tip is AHEAD of this loop's view, keep the persisted
        // tip in the atomic batch instead of regressing it. (If the two
        // views ever diverge onto different forks at the same height the
        // pre-existing dual-view hazard remains — this guard only removes
        // the regression, it does not attempt cross-view reconciliation.)
        if let Ok(Some(persisted_height)) = block_store.get_best_height() {
            if persisted_height > tip_height {
                if let Ok(Some(persisted_hash)) = block_store.get_best_block_hash() {
                    tracing::info!(
                        "shutdown flush: persisted tip {} (height {}) is ahead of the sync-loop tip {} (height {}) — keeping the persisted (RPC-connected) tip",
                        persisted_hash, persisted_height, tip_hash, tip_height
                    );
                    tip_hash = persisted_hash;
                    tip_height = persisted_height;
                }
            }
        }
        let entries = utxo_view.cache_len();
        let mem_mb = utxo_view.estimated_memory() / (1024 * 1024);
        // Gate 6 (AbortNode): after a failed chainstate write or read the
        // in-memory view is not trusted to be what the disk should hold, so
        // it is NOT flushed (Core does not write the chainstate after
        // AbortNode). The durable state is the last successful atomic batch;
        // the restart replays from there.
        let skip_flush = rustoshi_consensus::fatal::is_aborted();
        if skip_flush {
            tracing::error!(
                "shutdown flush SKIPPED: AbortNode latched ({}); {} cached UTXO entries ({} \
                 blocks since flush) discarded, restart resumes from the last durable tip",
                rustoshi_consensus::fatal::abort_reason().unwrap_or_default(),
                entries,
                blocks_since_flush
            );
        }
        // Final atomic UTXO + tip flush on clean shutdown (`blk*.dat` and
        // `rev*.dat` are `fdatasync`ed inside `try_write_batch` before the tip
        // commits). No retention prune on shutdown — keep the exit path minimal.
        match if skip_flush {
            Ok(())
        } else {
            utxo_view.flush_with_tip_and_blocks(
                &tip_hash,
                tip_height,
                &[],
                &[],
                None,
            )
        } {
            Ok(()) if skip_flush => {}
            Ok(()) => {
                tracing::info!(
                    "UTXO+tip+{}blk flushed atomically on shutdown: {} entries, ~{} MiB, tip {} at height {}",
                    blocks_since_flush, entries, mem_mb, tip_hash, tip_height
                );
            }
            Err(e) => tracing::error!("Failed to flush UTXO+tip+blocks on shutdown: {}", e),
        }
    }

    // A background compaction outlives "Shutdown complete" unless RocksDB is
    // told to stop: on a scratch copy of mainnet (2026-10-03) the process sat
    // in `PosixEnv::JoinThreadsOnExit` at exit for 320 s+ while an L0
    // compaction of the blocks CF ran to completion, and the stop grace
    // SIGKILL'd it. Set shutting_down (running compactions abort at their next
    // key), fsync the WAL, and skip `rocksdb_close`'s join. The next open
    // recovers an abandoned compaction the same way it recovers a crash.
    if let Err(e) = block_store.db().cancel_background_compactions() {
        tracing::error!(
            "Failed to fsync WAL before skipping the compaction join: {}",
            e
        );
    }

    // Remove PID file so a subsequent supervisor restart sees a clean state.
    remove_pid_file(&pid_path);

    tracing::info!("Shutdown complete");

    // Gate 6: exit NON-ZERO after AbortNode so the supervisor
    // (systemd Restart=on-failure) restarts the node on its durable state.
    if rustoshi_consensus::fatal::is_aborted() {
        anyhow::bail!(
            "aborted: {}",
            rustoshi_consensus::fatal::abort_reason().unwrap_or_default()
        );
    }

    Ok(())
}

// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests {
    /// The boot path hands `detect` to `HistoricalBackfillArming`, which runs
    /// it on its own thread and delivers the result to the P2P loop later
    /// (2026-10-01: detect on the boot path kept mainnet off P2P 20+ min).
    #[tokio::test]
    async fn historical_backfill_arming_delivers_detect_off_the_boot_path() {
        use super::{Arc, ChainDb, Hash256, HistoricalBackfillArming};
        use rustoshi_consensus::ChainParams;
        use rustoshi_storage::BlockStore;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(ChainDb::open(dir.path()).unwrap());
        let params = ChainParams::regtest();
        {
            let store = BlockStore::new(&db);
            store.init_genesis(&params).unwrap();
            for h in 10..=20u32 {
                store.put_height_index(h, &Hash256([h as u8; 32])).unwrap();
            }
        }
        let mut arming = HistoricalBackfillArming::spawn(Arc::clone(&db), params.genesis_hash, 20);
        assert!(arming.pending());
        let bf = tokio::time::timeout(std::time::Duration::from_secs(30), arming.recv())
            .await
            .expect("detect result arrives")
            .expect("detect ok")
            .expect("snapshot hole found");
        assert_eq!(bf.target_floor(), 10);
        assert!(!arming.pending(), "one result, then the select! arm is disabled");

        // Kill-switch: never resolves, so its select! arm stays idle.
        let mut off = HistoricalBackfillArming::disabled();
        assert!(!off.pending());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), off.recv())
                .await
                .is_err()
        );
    }

    /// Core AcceptBlockHeader inserts a CBlockIndex for a headers-only block:
    /// height, nChainWork = parent + proof, nTx 0, VALID_TREE, no HAVE_DATA.
    /// Without that entry getblockheader reports height 0 and getchaintips
    /// omits the tip. A block that already has an index entry is left alone.
    #[test]
    fn p2p_header_is_indexed_like_accept_block_header() {
        use super::{store_validated_header, BlockStore, ChainDb, ChainParams};
        use rustoshi_consensus::{get_block_proof, ChainWork};
        use rustoshi_primitives::BlockHeader;
        use rustoshi_storage::block_store::BlockStatus;

        let dir = tempfile::tempdir().unwrap();
        let db = ChainDb::open(dir.path()).unwrap();
        let params = ChainParams::regtest();
        let store = BlockStore::new(&db);
        store.init_genesis(&params).unwrap();
        let parent = store
            .get_block_index(&params.genesis_hash)
            .unwrap()
            .unwrap();
        let header = BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: params.genesis_hash,
            merkle_root: Hash256::ZERO,
            timestamp: parent.timestamp.saturating_add(1),
            bits: 0x207f_ffff,
            nonce: 1,
        };
        store_validated_header(&store, &header, 1).unwrap();
        let entry = store
            .get_block_index(&header.block_hash())
            .unwrap()
            .expect("P2P header must be in the block index");
        assert_eq!(entry.height, 1);
        assert_eq!(entry.n_tx, 0);
        assert!(entry.status.has(BlockStatus::VALID_TREE));
        assert!(!entry.status.has(BlockStatus::HAVE_DATA));
        assert_eq!(entry.prev_hash, params.genesis_hash);
        let expect = ChainWork::from_be_bytes(parent.chain_work)
            .saturating_add(&get_block_proof(header.bits));
        assert_eq!(entry.chain_work, expect.0);

        let mut connected = entry.clone();
        connected.n_tx = 7;
        connected.status.set(BlockStatus::HAVE_DATA);
        store
            .put_block_index(&header.block_hash(), &connected)
            .unwrap();
        store_validated_header(&store, &header, 1).unwrap();
        let kept = store
            .get_block_index(&header.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(kept.n_tx, 7, "a connected index entry must survive a re-announce");
    }

    #[test]
    fn bug11_should_announce_tip_follows_core_max_tip_age() {
        let now = 1_800_000_000u64;
        // Fresh tip (just mined): relay.
        assert!(super::should_announce_tip(now as u32, now));
        // Exactly at the 24h boundary: still relay (Core: IBD iff age > max).
        assert!(super::should_announce_tip((now - 24 * 3600) as u32, now));
        // Older than DEFAULT_MAX_TIP_AGE: node is in IBD, Core does not relay.
        assert!(!super::should_announce_tip((now - 24 * 3600 - 1) as u32, now));
        // Header time slightly in the future (allowed up to 2h): relay.
        assert!(super::should_announce_tip((now + 600) as u32, now));
    }

    use super::*;

    /// The backfill must be RETROACTIVE but never inventive.
    ///
    /// A datadir snapshot-activated before the tail bands were baked into
    /// chainparams has no stored header for its own base (confirmed live:
    /// rustoshi at base 944183 answers getblockhash but "Block not found" for
    /// getblockheader). Without a backfill the bands help only fresh boots,
    /// and the now-refusing `degrade_at_snapshot_base` arm gets no ancestry on
    /// exactly the node we are deploying to.
    ///
    /// Asserts both directions, so it cannot pass by always-writing:
    ///   * base on our chain + header missing  -> band written;
    ///   * height index maps to a DIFFERENT hash -> nothing written.
    #[test]
    fn test_backfill_assumeutxo_base_tails() {
        use rustoshi_primitives::Hash256;
        let params = ChainParams::mainnet();
        let assume = params
            .assumeutxo_data
            .iter()
            .find(|a| !a.base_tail_headers.is_empty())
            .expect("mainnet entries carry baked bands");

        // --- case 1: base IS on our chain and its header is absent.
        let dir = tempfile::tempdir().expect("tempdir");
        let db = std::sync::Arc::new(
            rustoshi_storage::ChainDb::open(dir.path()).expect("open db"),
        );
        let store = rustoshi_storage::BlockStore::new(&db);
        store
            .put_height_index(assume.height, &assume.blockhash)
            .expect("seed height index");
        assert!(
            store.get_header(&assume.blockhash).expect("read").is_none(),
            "precondition: base header absent"
        );

        backfill_assumeutxo_base_tails(&store, &params);

        let hdr = store
            .get_header(&assume.blockhash)
            .expect("read")
            .expect("backfill must persist the base header");
        assert_eq!(hdr.block_hash(), assume.blockhash);
        assert_ne!(hdr.bits, 0, "backfilled base must carry REAL bits");

        // The pre-base ancestor the next retarget needs must be there too.
        let older = assume.height - (assume.base_tail_headers.len() as u32 - 1);
        assert!(
            store.get_hash_by_height(older).expect("read").is_some(),
            "band must extend back {} blocks",
            assume.base_tail_headers.len()
        );

        // --- case 2: the height index names a DIFFERENT block. Not our chain;
        // the backfill must not overwrite or invent anything.
        let dir2 = tempfile::tempdir().expect("tempdir");
        let db2 = std::sync::Arc::new(
            rustoshi_storage::ChainDb::open(dir2.path()).expect("open db"),
        );
        let store2 = rustoshi_storage::BlockStore::new(&db2);
        let foreign = Hash256([0x11u8; 32]);
        store2
            .put_height_index(assume.height, &foreign)
            .expect("seed foreign height index");

        backfill_assumeutxo_base_tails(&store2, &params);

        assert!(
            store2.get_header(&assume.blockhash).expect("read").is_none(),
            "backfill must NOT write a band onto a chain that disagrees at that height"
        );
        assert_eq!(
            store2.get_hash_by_height(assume.height).expect("read"),
            Some(foreign),
            "backfill must not clobber the existing height index"
        );
    }

    /// Finding 8 (DoS parity): the getblocktxn depth gate. A targeted blocktxn
    /// is served ONLY for blocks within MAX_BLOCKTXN_DEPTH (10) of the tip;
    /// deeper blocks fall through to the full-block path. Mirrors Core
    /// net_processing.cpp:4276. Asserts both sides of the boundary so the test
    /// can't pass by always-true / always-false.
    #[test]
    fn test_getblocktxn_depth_gate() {
        let tip = 1000u32;
        // Exactly at the boundary (tip - 10) → still served (Core uses `>=`).
        assert!(blocktxn_within_depth(tip - MAX_BLOCKTXN_DEPTH, tip));
        // Within the window → served.
        assert!(blocktxn_within_depth(tip, tip));
        assert!(blocktxn_within_depth(tip - 1, tip));
        assert!(blocktxn_within_depth(tip - 9, tip));
        // One deeper than the window → NOT served (full-block fallback).
        assert!(!blocktxn_within_depth(tip - MAX_BLOCKTXN_DEPTH - 1, tip));
        assert!(!blocktxn_within_depth(0, tip));
        assert!(!blocktxn_within_depth(500, tip));
        // Near genesis (tip within MAX_BLOCKTXN_DEPTH of 0): saturating_sub → 0,
        // so any block height is within depth — matches Core's negative RHS.
        assert!(blocktxn_within_depth(0, 5));
        assert!(blocktxn_within_depth(5, 5));
    }

    /// Audit C2: getblocktxn with an index past the block's tx count is
    /// refused (the caller Misbehaves, Core SendBlockTransactions); in-range
    /// requests come back in request order.
    #[test]
    fn sec_c2_getblocktxn_out_of_bounds_index_is_refused() {
        let block = cmpct_test_block();
        let got = blocktxn_transactions(&block, &[0, 2]).expect("in range");
        assert_eq!(got.len(), 2);
        assert_eq!(*got[1], block.transactions[2]);
        assert!(blocktxn_transactions(&block, &[3]).is_none());
        assert!(blocktxn_transactions(&block, &[0, 1, 65_535]).is_none());
        assert_eq!(blocktxn_transactions(&block, &[]).map(|v| v.len()), Some(0));
    }

    /// Audits C3/H1: a cmpctblock is reconstructed only once its parent header
    /// is known and its own header passes PoW against pow_limit (Core:
    /// unknown parent → getheaders; bad PoW → punish).
    #[test]
    fn sec_c3_h1_cmpctblock_header_gate() {
        let params = ChainParams::regtest();
        let mut header = cmpct_test_block().header;
        // Grind a nonce that meets regtest's 0x207fffff target.
        while !rustoshi_consensus::check_proof_of_work(
            header.block_hash().as_bytes(),
            header.bits,
            &params,
        ) {
            header.nonce += 1;
        }
        assert_eq!(cmpctblock_header_gate(&header, true, &params), CmpctHeaderGate::Accept);
        assert_eq!(
            cmpctblock_header_gate(&header, false, &params),
            CmpctHeaderGate::UnknownParent
        );

        // nBits easier than regtest's pow_limit: high-hash even if the hash
        // meets the declared target.
        let mut easy = header.clone();
        easy.bits = 0x2100ffff;
        assert_eq!(cmpctblock_header_gate(&easy, true, &params), CmpctHeaderGate::HighHash);

        // A mainnet-difficulty header with an ordinary hash fails PoW.
        let mainnet = ChainParams::mainnet();
        let mut hard = header.clone();
        hard.bits = 0x1d00ffff;
        assert_eq!(cmpctblock_header_gate(&hard, true, &mainnet), CmpctHeaderGate::HighHash);
    }

    /// Three-transaction block used by the compact-block serving tests.
    fn cmpct_test_block() -> rustoshi_primitives::Block {
        use rustoshi_primitives::{Block, BlockHeader, Hash256, OutPoint, Transaction, TxIn, TxOut};
        let mk = |n: u8| Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: Hash256([n; 32]), vout: 0 },
                script_sig: vec![n],
                sequence: 0xffff_fffe,
                witness: vec![],
            }],
            outputs: vec![TxOut { value: 1000, script_pubkey: vec![0x51] }],
            lock_time: 0,
        };
        Block {
            header: BlockHeader {
                version: 1,
                prev_block_hash: Hash256([0; 32]),
                merkle_root: Hash256([7; 32]),
                timestamp: 1,
                bits: 0x207fffff,
                nonce: 3,
            },
            transactions: vec![mk(1), mk(2), mk(3)],
        }
    }

    /// Index entry at `height` carrying the given status flags.
    fn cmpct_test_index(height: u32, flags: &[u32]) -> BlockIndexEntry {
        let mut status = BlockStatus::new();
        for f in flags {
            status.set(*f);
        }
        BlockIndexEntry {
            height,
            status,
            n_tx: 3,
            timestamp: 1,
            bits: 0x207fffff,
            nonce: 3,
            version: 1,
            prev_hash: rustoshi_primitives::Hash256::ZERO,
            chain_work: [0; 32],
        }
    }

    /// Wall clock used by the compact-block tests; the tip is one block old.
    const CMPCT_NOW: u64 = 1_800_000_000;
    const CMPCT_FRESH_TIP: Option<u32> = Some(CMPCT_NOW as u32 - 600);

    /// Compact-block serving: getdata(MSG_CMPCT_BLOCK) within MAX_CMPCTBLOCK_DEPTH
    /// is answered with a cmpctblock (Core ProcessGetBlockData); deeper, or for
    /// MSG_BLOCK/MSG_WITNESS_BLOCK, with the full block.
    #[test]
    fn test_getdata_cmpctblock_serve() {
        use rustoshi_network::CmpctBlock;
        let block = cmpct_test_block();
        let valid = [BlockStatus::VALID_SCRIPTS, BlockStatus::HAVE_DATA];
        let tip = 100u32;
        // Within depth, MSG_CMPCT_BLOCK -> cmpctblock with coinbase prefilled.
        for h in [tip, tip - MAX_CMPCTBLOCK_DEPTH] {
            let idx = cmpct_test_index(h, &valid);
            match block_getdata_reply(
                InvType::MsgCmpctBlock, block.clone(), Some(&idx), tip, CMPCT_FRESH_TIP, CMPCT_NOW, 42,
            ) {
                NetworkMessage::CmpctBlock(data) => {
                    let cb = CmpctBlock::decode(&mut std::io::Cursor::new(&data)).unwrap();
                    assert_eq!(cb.block_hash(), block.header.block_hash());
                    assert_eq!(cb.nonce, 42);
                    assert_eq!(cb.prefilled_txn.len(), 1);
                    assert_eq!(cb.short_ids.len(), 2);
                    assert_eq!(cb.short_ids[0], cb.get_short_id(&block.transactions[1].wtxid()));
                }
                _ => panic!("expected cmpctblock at height {h}"),
            }
        }
        // One deeper than the window, or no index entry -> full block.
        let deep = cmpct_test_index(tip - MAX_CMPCTBLOCK_DEPTH - 1, &valid);
        let genesis = cmpct_test_index(0, &valid);
        for idx in [Some(&deep), Some(&genesis), None] {
            assert!(matches!(
                block_getdata_reply(
                    InvType::MsgCmpctBlock, block.clone(), idx, tip, CMPCT_FRESH_TIP, CMPCT_NOW, 42,
                ),
                NetworkMessage::Block(_)
            ));
        }
        // Plain block requests are never compacted.
        let at_tip = cmpct_test_index(tip, &valid);
        for t in [InvType::MsgBlock, InvType::MsgWitnessBlock] {
            assert!(matches!(
                block_getdata_reply(t, block.clone(), Some(&at_tip), tip, CMPCT_FRESH_TIP, CMPCT_NOW, 42),
                NetworkMessage::Block(_)
            ));
        }
    }

    /// Core's ProcessGetBlockData only reaches the cmpctblock arm for a block
    /// that BlockRequestAllowed passes (on the active chain, or
    /// BLOCK_VALID_SCRIPTS) and that has BLOCK_HAVE_DATA. A block whose
    /// connect failed (`persist_failed_connect` stores it with HAVE_DATA |
    /// FAILED_VALIDITY at best_height + 1, inside the depth window), a
    /// descendant of one (FAILED_CHILD), and a side-branch block stored with
    /// HAVE_DATA but never script-validated must not be compacted.
    #[test]
    fn test_getdata_cmpctblock_not_for_unvalidated_block() {
        let block = cmpct_test_block();
        let tip = 100u32;
        let cases = [
            ("failed connect", cmpct_test_index(tip + 1, &[BlockStatus::HAVE_DATA, BlockStatus::FAILED_VALIDITY])),
            (
                "failed with stale VALID_SCRIPTS",
                cmpct_test_index(
                    tip,
                    &[BlockStatus::VALID_SCRIPTS, BlockStatus::HAVE_DATA, BlockStatus::FAILED_VALIDITY],
                ),
            ),
            (
                "failed child",
                cmpct_test_index(tip, &[BlockStatus::VALID_SCRIPTS, BlockStatus::HAVE_DATA, BlockStatus::FAILED_CHILD]),
            ),
            ("side branch, tree only", cmpct_test_index(tip, &[BlockStatus::VALID_TREE, BlockStatus::HAVE_DATA])),
            ("side branch, chain only", cmpct_test_index(tip, &[BlockStatus::VALID_CHAIN, BlockStatus::HAVE_DATA])),
            ("header only", cmpct_test_index(tip, &[BlockStatus::VALID_SCRIPTS])),
        ];
        for (name, idx) in cases {
            let reply = block_getdata_reply(
                InvType::MsgCmpctBlock, block.clone(), Some(&idx), tip, CMPCT_FRESH_TIP, CMPCT_NOW, 42,
            );
            assert!(
                !matches!(reply, NetworkMessage::CmpctBlock(_)),
                "{name}: block that is not fully validated was served as cmpctblock"
            );
        }
    }

    /// Core gates the cmpctblock arm on CanDirectFetch(): the active tip's time
    /// must be later than now - 20 * nPowTargetSpacing. With a stale tip a block
    /// inside MAX_CMPCTBLOCK_DEPTH is answered with the full block.
    #[test]
    fn test_getdata_cmpctblock_requires_fresh_tip() {
        let block = cmpct_test_block();
        let tip = 100u32;
        let idx = cmpct_test_index(tip, &[BlockStatus::VALID_SCRIPTS, BlockStatus::HAVE_DATA]);
        let window = 20 * rustoshi_consensus::params::TARGET_BLOCK_TIME as u64;
        let reply = |tip_time: Option<u32>| {
            block_getdata_reply(InvType::MsgCmpctBlock, block.clone(), Some(&idx), tip, tip_time, CMPCT_NOW, 42)
        };
        // Strictly newer than now - window: direct fetch, cmpctblock.
        assert!(matches!(reply(Some((CMPCT_NOW - window + 1) as u32)), NetworkMessage::CmpctBlock(_)));
        // Exactly at the boundary (Core compares with `>`), older, or unknown: full block.
        for (name, t) in [
            ("boundary", Some((CMPCT_NOW - window) as u32)),
            ("a day old", Some((CMPCT_NOW - 86_400) as u32)),
            ("unknown", None),
        ] {
            assert!(
                matches!(reply(t), NetworkMessage::Block(_)),
                "{name} tip: expected full block, CanDirectFetch() is false"
            );
        }
    }

    /// EFFECTIVE assumevalid-disable test: a block far below the built-in
    /// mainnet assumevalid height (938343) is SKIPPED by the gate under default
    /// params, but `--assumevalid=0` forces the gate to `false` (full script
    /// verification). Asserts both the pre-override skip AND the post-override
    /// full-verify, so the assertion cannot pass by some other unmet condition.
    #[test]
    fn test_assumevalid_disable_forces_full_script_verification() {
        let mut params = ChainParams::mainnet();

        // A block well below the AV height (200_000 < 938_343).
        let block_height: u32 = 200_000;
        let block_hash = Hash256::from_hex(
            "00000000000000000000000000000000000000000000000000000000deadbeef",
        )
        .unwrap();
        let av_hash = params.assumed_valid_block.expect("mainnet has assumevalid");
        let av_height = params.assumed_valid_height.expect("mainnet has av height");

        // Canonical-chain oracle: correct hashes at both AV height and block height.
        let hash_at_height = |h: u32| -> Option<Hash256> {
            if h == av_height {
                Some(av_hash)
            } else if h == block_height {
                Some(block_hash)
            } else {
                None
            }
        };

        // Conditions 4 + 5: best-header work == minimum_chain_work (passes the
        // eclipse guard), block's own work 0 (huge equivalent-time gap → passes
        // the 2-week DoS guard). best_header_bits = genesis difficulty.
        let block_chain_work = [0u8; 32];
        let best_header_chain_work = params.minimum_chain_work;
        let best_header_bits: u32 = 0x1d00_ffff;

        // Pre-override: all 5 conditions hold → the gate SKIPS scripts.
        assert!(
            should_skip_scripts(
                &block_hash,
                block_height,
                &block_chain_work,
                &best_header_chain_work,
                best_header_bits,
                &hash_at_height,
                &params,
            ),
            "default mainnet params should skip scripts for a block below AV height"
        );

        // Disable via the CLI knob.
        apply_assumevalid_override(&mut params, "0").unwrap();
        assert!(params.assumed_valid_block.is_none());
        assert!(params.assumed_valid_height.is_none());

        // Post-override: identical conditions → the gate FULLY VERIFIES (false).
        assert!(
            !should_skip_scripts(
                &block_hash,
                block_height,
                &block_chain_work,
                &best_header_chain_work,
                best_header_bits,
                &hash_at_height,
                &params,
            ),
            "--assumevalid=0 must force full script verification (skip == false)"
        );
    }

    #[test]
    fn test_assumevalid_override_all_zero_hash_disables() {
        let mut params = ChainParams::mainnet();
        let zeros = "0".repeat(64);
        apply_assumevalid_override(&mut params, &zeros).unwrap();
        assert!(params.assumed_valid_block.is_none());
        assert!(params.assumed_valid_height.is_none());
    }

    #[test]
    fn test_assumevalid_override_invalid_errors() {
        let mut params = ChainParams::mainnet();
        assert!(apply_assumevalid_override(&mut params, "not-a-hash").is_err());
    }

    #[test]
    fn test_resolve_datadir_mainnet_no_subdirectory() {
        let params = ChainParams::mainnet();
        let path = resolve_datadir("/data/bitcoin", &params);
        assert_eq!(path, PathBuf::from("/data/bitcoin"));
    }

    #[test]
    fn test_resolve_datadir_testnet3_subdirectory() {
        let params = ChainParams::testnet3();
        let path = resolve_datadir("/data/bitcoin", &params);
        assert_eq!(path, PathBuf::from("/data/bitcoin/testnet3"));
    }

    #[test]
    fn test_resolve_datadir_testnet4_subdirectory() {
        let params = ChainParams::testnet4();
        let path = resolve_datadir("/data/bitcoin", &params);
        assert_eq!(path, PathBuf::from("/data/bitcoin/testnet4"));
    }

    #[test]
    fn test_resolve_datadir_signet_subdirectory() {
        let params = ChainParams::signet();
        let path = resolve_datadir("/data/bitcoin", &params);
        assert_eq!(path, PathBuf::from("/data/bitcoin/signet"));
    }

    #[test]
    fn test_resolve_datadir_regtest_subdirectory() {
        let params = ChainParams::regtest();
        let path = resolve_datadir("/data/bitcoin", &params);
        assert_eq!(path, PathBuf::from("/data/bitcoin/regtest"));
    }

    #[test]
    fn test_resolve_datadir_tilde_expansion() {
        // Set HOME for the test
        std::env::set_var("HOME", "/home/testuser");
        let params = ChainParams::mainnet();
        let path = resolve_datadir("~/.rustoshi", &params);
        assert_eq!(path, PathBuf::from("/home/testuser/.rustoshi"));
    }

    #[test]
    fn test_resolve_datadir_tilde_expansion_with_network() {
        std::env::set_var("HOME", "/home/testuser");
        let params = ChainParams::testnet4();
        let path = resolve_datadir("~/.rustoshi", &params);
        assert_eq!(path, PathBuf::from("/home/testuser/.rustoshi/testnet4"));
    }

    #[test]
    fn test_default_rpc_port_mainnet() {
        assert_eq!(default_rpc_port(NetworkId::Mainnet), 8332);
    }

    #[test]
    fn test_default_rpc_port_testnet3() {
        assert_eq!(default_rpc_port(NetworkId::Testnet3), 18332);
    }

    #[test]
    fn test_default_rpc_port_testnet4() {
        assert_eq!(default_rpc_port(NetworkId::Testnet4), 48332);
    }

    #[test]
    fn test_default_rpc_port_signet() {
        assert_eq!(default_rpc_port(NetworkId::Signet), 38332);
    }

    #[test]
    fn test_default_rpc_port_regtest() {
        assert_eq!(default_rpc_port(NetworkId::Regtest), 18443);
    }

    /// Core -externalip / -discover parsing: bare IP -> listen port (None),
    /// ip:port, [v6]:port, comma-separated + repeatable, and -discover soft
    /// default (off when -externalip is set, unless given explicitly).
    #[test]
    fn test_externalip_and_discover_flags() {
        use std::net::IpAddr;
        assert_eq!(
            parse_external_ip("1.2.3.4").unwrap(),
            ("1.2.3.4".parse::<IpAddr>().unwrap(), None)
        );
        assert_eq!(
            parse_external_ip("1.2.3.4:8334").unwrap(),
            ("1.2.3.4".parse::<IpAddr>().unwrap(), Some(8334))
        );
        assert_eq!(
            parse_external_ip("[2a01:4f8::1]:8334").unwrap(),
            ("2a01:4f8::1".parse::<IpAddr>().unwrap(), Some(8334))
        );
        assert_eq!(
            parse_external_ip("2a01:4f8::1").unwrap(),
            ("2a01:4f8::1".parse::<IpAddr>().unwrap(), None)
        );
        assert!(parse_external_ip("not-an-ip").is_err());
        assert!(parse_external_ip("1.2.3.4:0").is_err());

        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert!(cli.externalip.is_empty());
        assert_eq!(cli.discover.unwrap_or(cli.externalip.is_empty()), true);

        let cli = Cli::try_parse_from([
            "rustoshi",
            "--externalip=1.2.3.4,5.6.7.8:9",
            "--externalip",
            "9.9.9.9",
        ])
        .unwrap();
        assert_eq!(cli.externalip, vec!["1.2.3.4", "5.6.7.8:9", "9.9.9.9"]);
        assert_eq!(cli.discover.unwrap_or(cli.externalip.is_empty()), false);

        let cli =
            Cli::try_parse_from(["rustoshi", "--externalip=1.2.3.4", "--discover"]).unwrap();
        assert_eq!(cli.discover, Some(true));
        let cli = Cli::try_parse_from(["rustoshi", "--discover=false"]).unwrap();
        assert_eq!(cli.discover, Some(false));
    }

    #[test]
    fn test_cli_default_values() {
        // Parse with no arguments
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert_eq!(cli.network, "testnet4");
        assert_eq!(cli.datadir, "~/.rustoshi");
        assert_eq!(cli.rpcbind, "127.0.0.1:8332");
        assert!(cli.rpcuser.is_none());
        assert!(cli.rpcpassword.is_none());
        assert!(cli.listen);
        assert!(cli.port.is_none());
        // Core DEFAULT_MAX_PEER_CONNECTIONS (net.h:81).
        assert_eq!(cli.maxconnections, 125);
        assert!(cli.connect.is_empty());
        assert!(!cli.txindex);
        assert_eq!(cli.loglevel, "info");
        assert!(cli.prune.is_none());
        assert!(cli.command.is_none());
        // New ops-parity defaults
        assert!(!cli.daemon);
        assert!(cli.pidfile.is_none());
        assert!(cli.debug_categories.is_none());
        assert!(cli.conf.is_none());
        assert!(cli.printtoconsole);
        assert!(cli.debuglogfile.is_none());
        assert!(cli.ready_fd.is_none());
    }

    #[test]
    fn test_cli_override_network() {
        let cli = Cli::try_parse_from(["rustoshi", "--network", "mainnet"]).unwrap();
        assert_eq!(cli.network, "mainnet");
    }

    #[test]
    fn test_cli_override_datadir() {
        let cli = Cli::try_parse_from(["rustoshi", "--datadir", "/custom/path"]).unwrap();
        assert_eq!(cli.datadir, "/custom/path");
    }

    #[test]
    fn test_cli_override_rpcbind() {
        let cli = Cli::try_parse_from(["rustoshi", "--rpcbind", "0.0.0.0:9999"]).unwrap();
        assert_eq!(cli.rpcbind, "0.0.0.0:9999");
    }

    #[test]
    fn test_cli_rpc_auth() {
        let cli = Cli::try_parse_from([
            "rustoshi",
            "--rpcuser",
            "alice",
            "--rpcpassword",
            "secret123",
        ])
        .unwrap();
        assert_eq!(cli.rpcuser, Some("alice".to_string()));
        assert_eq!(cli.rpcpassword, Some("secret123".to_string()));
    }

    /// The default CLI must target Core's 8 full-relay outbound peers PLUS the
    /// 2 block-relay-only peers (net.h:1107-1108). Before this fix the default
    /// was `--maxconnections=8` read as "total outbound", giving 6 + 2: mainnet
    /// sampled 4-6 full-relay outbound and never 8.
    #[test]
    fn test_default_cli_targets_8_full_relay_plus_2_block_relay_outbound() {
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert_eq!(
            PeerManagerConfig::outbound_limits_for_max_connections(cli.maxconnections),
            (8, 2)
        );
    }

    /// `-maxconnections` below the outbound targets shrinks block-relay-only
    /// first and full-relay only below 8 (Core net.h:1107-1108); 0 is offline.
    #[test]
    fn test_outbound_limits_follow_core_for_small_maxconnections() {
        let f = PeerManagerConfig::outbound_limits_for_max_connections;
        assert_eq!(f(0), (0, 0));
        assert_eq!(f(1), (1, 0));
        assert_eq!(f(8), (8, 0));
        assert_eq!(f(9), (8, 1));
        assert_eq!(f(10), (8, 2));
        assert_eq!(f(16), (8, 2));
        assert_eq!(f(DEFAULT_MAX_PEER_CONNECTIONS), (8, 2));
    }

    /// The config `async_main` builds for `--maxconnections=<n>` must carry
    /// every cap Core's `CConnman::Init` derives from `n` (net.h:1106-1110,
    /// semaphore net.cpp:3510): (full-relay, block-relay, inbound, total,
    /// offline, automatic-outbound slots incl. the feeler). Before this the
    /// inbound cap stayed 114 and the total 125 for every `n`.
    #[test]
    fn test_connection_budget_config_matches_core_for_maxconnections() {
        let cases: [(usize, (usize, usize, usize, usize, bool, usize)); 8] = [
            (0, (0, 0, 0, 0, true, 0)),
            (1, (1, 0, 0, 1, false, 1)),
            (8, (8, 0, 0, 8, false, 8)),
            (10, (8, 2, 0, 10, false, 10)),
            (11, (8, 2, 0, 11, false, 11)),
            (12, (8, 2, 1, 12, false, 11)),
            (125, (8, 2, 114, 125, false, 11)),
            (200, (8, 2, 189, 200, false, 11)),
        ];
        for (n, want) in cases {
            let arg = format!("--maxconnections={n}");
            let cli = Cli::try_parse_from(["rustoshi", arg.as_str()]).unwrap();
            let c = connection_budget_config(&cli);
            assert_eq!(
                (
                    c.max_outbound_full_relay,
                    c.max_outbound_block_relay,
                    c.max_inbound,
                    c.max_total,
                    c.offline,
                    c.max_automatic_outbound(),
                ),
                want,
                "--maxconnections={n}"
            );
        }
        // No flag: Core's default budget, 8 + 2 outbound and 114 inbound.
        let c = connection_budget_config(&Cli::try_parse_from(["rustoshi"]).unwrap());
        assert_eq!((c.max_outbound(), c.max_inbound, c.max_total), (10, 114, 125));
    }

    #[test]
    fn test_cli_connection_options() {
        let cli = Cli::try_parse_from([
            "rustoshi",
            "--port",
            "12345",
            "--maxconnections",
            "16",
            "--connect",
            "192.168.1.100:8333",
        ])
        .unwrap();
        assert_eq!(cli.port, Some(12345));
        assert_eq!(cli.maxconnections, 16);
        assert_eq!(cli.connect, vec!["192.168.1.100:8333".to_string()]);
    }

    /// FIX-88 W121 G29: `--blockfilterindex` parses + defaults off.
    /// Mirrors Bitcoin Core `init.cpp` default `DEFAULT_BLOCKFILTERINDEX=false`.
    #[test]
    fn test_cli_blockfilterindex_flag_fix88() {
        // Default: off.
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert_eq!(cli.blockfilterindex, "false");
        // Explicit on (Core-style).
        let cli = Cli::try_parse_from(["rustoshi", "--blockfilterindex", "1"]).unwrap();
        assert_eq!(cli.blockfilterindex, "1");
        // Core also accepts `basic`.
        let cli = Cli::try_parse_from(["rustoshi", "--blockfilterindex", "basic"]).unwrap();
        assert_eq!(cli.blockfilterindex, "basic");
    }

    /// KB-135: `--fallbackfee` is Core's `-fallbackfee` in BTC/kvB. Unset is
    /// 0 (fallback disabled), a bad amount refuses to start with Core's text.
    #[test]
    fn test_cli_fallbackfee_kb135() {
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert_eq!(fallback_fee_sat_kvb(cli.fallbackfee.as_deref()).unwrap(), 0);
        let cli = Cli::try_parse_from(["rustoshi", "--fallbackfee=0.0002"]).unwrap();
        assert_eq!(
            fallback_fee_sat_kvb(cli.fallbackfee.as_deref()).unwrap(),
            20_000
        );
        assert_eq!(fallback_fee_sat_kvb(Some("0")).unwrap(), 0);
        let err = fallback_fee_sat_kvb(Some("abc")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid amount for -fallbackfee=<amount>: 'abc'"
        );
        assert!(fallback_fee_sat_kvb(Some("-0.0001")).is_err());
    }

    /// FIX-88 W121 G30: `--peerblockfilters` parses + defaults off.
    /// Mirrors Bitcoin Core `init.cpp:993 DEFAULT_PEERBLOCKFILTERS=false`.
    #[test]
    fn test_cli_peerblockfilters_flag_fix88() {
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert!(!cli.peerblockfilters);
        // Bare presence enables (matches `--peerbloomfilters` shape).
        let cli = Cli::try_parse_from(["rustoshi", "--peerblockfilters"]).unwrap();
        assert!(cli.peerblockfilters);
    }

    #[test]
    fn test_cli_txindex_flag() {
        let cli = Cli::try_parse_from(["rustoshi", "--txindex"]).unwrap();
        assert!(cli.txindex);
        // Core DEFAULT_TXINDEX{false}
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert!(!cli.txindex);
    }

    /// ARCH-2 R-1: the connect-path index writers (shared by blk import,
    /// framed import, foreground IBD and the P2P loop) write NOTHING with the
    /// flag off — counted rows, not absence of an error — and write rows +
    /// advance the built-through marker contiguously with the flag on.
    #[test]
    fn arch2_r1_connect_path_index_writers_respect_flags() {
        use rustoshi_storage::{IndexTip, OptionalIndex, CF_BLOCKFILTER, CF_BLOCKFILTER_HEADER, CF_TX_INDEX};
        let dir = tempfile::tempdir().unwrap();
        let db = ChainDb::open(dir.path()).unwrap();
        let store = BlockStore::new(&db);
        let params = ChainParams::regtest();
        let genesis = params.genesis_block.clone();
        let gh = genesis.block_hash();
        let undo = rustoshi_consensus::validation::UndoData { spent_coins: Vec::new() };
        let count = |cf: &str| db.iter_cf(cf).map(|it| it.count()).unwrap();
        let g = IndexTip::At { height: 0, hash: gh };
        store.set_index_tip(OptionalIndex::Tx, IndexTip::Empty).unwrap();
        store.set_index_tip(OptionalIndex::BlockFilter, IndexTip::Empty).unwrap();

        write_tx_index_entries(&store, false, &genesis, gh, 0);
        write_block_filter_index(&store, false, &genesis, 0, &undo);
        assert_eq!(count(CF_TX_INDEX), 0);
        assert_eq!(count(CF_BLOCKFILTER), 0);
        assert_eq!(count(CF_BLOCKFILTER_HEADER), 0);
        assert_eq!(store.get_index_tip(OptionalIndex::Tx).unwrap(), Some(IndexTip::Empty));
        assert_eq!(store.get_index_tip(OptionalIndex::BlockFilter).unwrap(), Some(IndexTip::Empty));

        write_tx_index_entries(&store, true, &genesis, gh, 0);
        write_block_filter_index(&store, true, &genesis, 0, &undo);
        assert_eq!(count(CF_TX_INDEX), genesis.transactions.len());
        assert_eq!(count(CF_BLOCKFILTER), 1);
        assert_eq!(count(CF_BLOCKFILTER_HEADER), 1);
        assert_eq!(store.get_index_tip(OptionalIndex::Tx).unwrap(), Some(g));
        assert_eq!(store.get_index_tip(OptionalIndex::BlockFilter).unwrap(), Some(g));
    }

    #[test]
    fn test_cli_prune_option() {
        let cli = Cli::try_parse_from(["rustoshi", "--prune", "550"]).unwrap();
        assert_eq!(cli.prune, Some(550));
    }

    #[test]
    fn test_cli_loglevel() {
        let cli = Cli::try_parse_from(["rustoshi", "--loglevel", "debug"]).unwrap();
        assert_eq!(cli.loglevel, "debug");
    }

    #[test]
    fn test_cli_subcommand_reindex() {
        let cli = Cli::try_parse_from(["rustoshi", "reindex"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Reindex)));
    }

    #[test]
    fn test_cli_subcommand_resync() {
        let cli = Cli::try_parse_from(["rustoshi", "resync"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Resync)));
    }

    // ----- New ops-parity flag tests -----

    #[test]
    fn test_cli_daemon_flag() {
        // Presence of `--daemon` enables daemon mode; default is false.
        let cli = Cli::try_parse_from(["rustoshi", "--daemon"]).unwrap();
        assert!(cli.daemon);
        // Absence keeps default false.
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert!(!cli.daemon);
    }

    #[test]
    fn test_cli_pidfile_flag() {
        let cli = Cli::try_parse_from(["rustoshi", "--pidfile", "/run/rustoshi.pid"]).unwrap();
        assert_eq!(cli.pidfile.as_deref(), Some("/run/rustoshi.pid"));
    }

    #[test]
    fn test_cli_debug_categories_flag() {
        let cli = Cli::try_parse_from(["rustoshi", "--debug", "net,mempool,rpc"]).unwrap();
        assert_eq!(cli.debug_categories.as_deref(), Some("net,mempool,rpc"));
    }

    #[test]
    fn test_cli_conf_flag() {
        let cli = Cli::try_parse_from(["rustoshi", "--conf", "/etc/rustoshi/rustoshi.conf"]).unwrap();
        assert_eq!(cli.conf.as_deref(), Some("/etc/rustoshi/rustoshi.conf"));
    }

    #[test]
    fn test_cli_no_historical_backfill_flag() {
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert!(!cli.no_historical_backfill);
        let cli = Cli::try_parse_from(["rustoshi", "--no-historical-backfill"]).unwrap();
        assert!(cli.no_historical_backfill);
        let cli = Cli::try_parse_from([
            "rustoshi",
            "--load-snapshot",
            "/tmp/snap",
            "--no-historical-backfill",
        ])
        .unwrap();
        assert!(cli.no_historical_backfill);
        assert_eq!(cli.load_snapshot.as_deref(), Some("/tmp/snap"));
    }

    #[test]
    fn test_apply_conf_no_historical_backfill() {
        let mut cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        let conf = ConfFile::parse("no-historical-backfill=1\n");
        let raw_argv: Vec<String> = vec!["rustoshi".to_string()];
        apply_conf_to_cli(&mut cli, &conf, &raw_argv);
        assert!(cli.no_historical_backfill);

        // CLI wins over conf.
        let mut cli = Cli::try_parse_from(["rustoshi", "--no-historical-backfill"]).unwrap();
        let conf = ConfFile::parse("no-historical-backfill=0\n");
        let raw_argv: Vec<String> = ["rustoshi", "--no-historical-backfill"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        apply_conf_to_cli(&mut cli, &conf, &raw_argv);
        assert!(cli.no_historical_backfill);
    }

    #[test]
    fn test_cli_par_flag() {
        // Core default: -par=0 (auto).
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert_eq!(cli.par, 0);
        let cli = Cli::try_parse_from(["rustoshi", "--par", "4"]).unwrap();
        assert_eq!(cli.par, 4);
        let cli = Cli::try_parse_from(["rustoshi", "--par=1"]).unwrap();
        assert_eq!(cli.par, 1);
        // Negative = leave N cores free; needs --par=-1 (hyphen value).
        let cli = Cli::try_parse_from(["rustoshi", "--par=-1"]).unwrap();
        assert_eq!(cli.par, -1);
        let cli = Cli::try_parse_from(["rustoshi", "--par", "16"]).unwrap();
        assert_eq!(cli.par, 16);
    }

    #[test]
    fn test_apply_conf_par() {
        let mut cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        let conf = ConfFile::parse("par=8\n");
        let raw_argv: Vec<String> = vec!["rustoshi".to_string()];
        apply_conf_to_cli(&mut cli, &conf, &raw_argv);
        assert_eq!(cli.par, 8);

        // CLI wins over conf.
        let mut cli = Cli::try_parse_from(["rustoshi", "--par", "1"]).unwrap();
        let conf = ConfFile::parse("par=8\n");
        let raw_argv: Vec<String> = ["rustoshi", "--par", "1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        apply_conf_to_cli(&mut cli, &conf, &raw_argv);
        assert_eq!(cli.par, 1);
    }

    #[test]
    fn test_cli_printtoconsole_flag() {
        // `--printtoconsole=false` explicitly disables (Core-compat syntax).
        let cli = Cli::try_parse_from(["rustoshi", "--printtoconsole=false"]).unwrap();
        assert!(!cli.printtoconsole);
        // Default is true.
        let cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        assert!(cli.printtoconsole);
        // Bare flag re-asserts true.
        let cli = Cli::try_parse_from(["rustoshi", "--printtoconsole"]).unwrap();
        assert!(cli.printtoconsole);
    }

    #[test]
    fn test_cli_debuglogfile_flag() {
        let cli = Cli::try_parse_from(["rustoshi", "--debuglogfile", "/var/log/rustoshi.log"]).unwrap();
        assert_eq!(cli.debuglogfile.as_deref(), Some("/var/log/rustoshi.log"));
    }

    #[test]
    fn test_cli_ready_fd_flag() {
        let cli = Cli::try_parse_from(["rustoshi", "--ready-fd", "3"]).unwrap();
        assert_eq!(cli.ready_fd, Some(3));
    }

    #[test]
    fn test_apply_conf_to_cli_respects_cli_precedence() {
        // CLI flag should win over conf file value.
        let mut cli = Cli::try_parse_from(["rustoshi", "--network", "regtest"]).unwrap();
        let conf = ConfFile::parse("network=mainnet\nlisten=false\n");
        let raw_argv: Vec<String> =
            ["rustoshi", "--network", "regtest"].iter().map(|s| s.to_string()).collect();
        apply_conf_to_cli(&mut cli, &conf, &raw_argv);
        // CLI wins for network
        assert_eq!(cli.network, "regtest");
        // listen wasn't on CLI, so conf wins
        assert!(!cli.listen);
    }

    #[test]
    fn test_apply_conf_to_cli_fills_unset_values() {
        let mut cli = Cli::try_parse_from(["rustoshi"]).unwrap();
        let conf = ConfFile::parse("rpcuser=carol\nrpcpassword=hunter2\n");
        let raw_argv: Vec<String> = vec!["rustoshi".to_string()];
        apply_conf_to_cli(&mut cli, &conf, &raw_argv);
        assert_eq!(cli.rpcuser.as_deref(), Some("carol"));
        assert_eq!(cli.rpcpassword.as_deref(), Some("hunter2"));
    }

    // =================================================================
    // Post-assumeUTXO-snapshot connect path: median-time-past (MTP)
    //
    // Regression coverage for the mainnet 2026-05-20 wedge: a freshly
    // loaded assumeUTXO snapshot at height 944,183 froze the chain at the
    // snapshot base because the first post-snapshot block (944,184) was
    // rejected `bad-txns-nonfinal`. Root cause: header sync starts *at*
    // the snapshot base, so neither the base block nor its 10 ancestors
    // have stored headers; `compute_mtp_via_store` returned `None`, the
    // connect loop's `.unwrap_or(0)` collapsed the `IsFinalTx`
    // `nLockTimeCutoff` to 0, and every time-locked tx in 944,184 looked
    // non-final. The fix: `mtp_for_connect` falls back to the trusted
    // `AssumeutxoData::base_mtp` chainparams constant.
    // =================================================================

    use rustoshi_primitives::{BlockHeader, Hash256};

    /// Build a temporary on-disk block store for MTP tests.
    fn mtp_test_store() -> (tempfile::TempDir, ChainDb) {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let db = ChainDb::open(dir.path()).expect("open db");
        (dir, db)
    }

    fn hdr(prev: Hash256, timestamp: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            prev_block_hash: prev,
            merkle_root: Hash256::ZERO,
            timestamp,
            bits: 0x1702_0684,
            nonce: 0,
        }
    }

    #[test]
    fn median_time_past_empty_is_none() {
        assert_eq!(median_time_past(&mut []), None);
    }

    #[test]
    fn median_time_past_single_element() {
        assert_eq!(median_time_past(&mut [1_775_650_208]), Some(1_775_650_208));
    }

    #[test]
    fn median_time_past_partial_window_unsorted() {
        // Core medians whatever it has; input order must not matter.
        let mut ts = [30u32, 10, 20];
        assert_eq!(median_time_past(&mut ts), Some(20));
    }

    #[test]
    fn median_time_past_full_window_matches_core_944183() {
        // The 11 block timestamps for heights 944,173..=944,183 (mainnet),
        // verified against Bitcoin Core `getblockheader`. The median (6th
        // when sorted) is the MTP of block 944,183 and must equal Core's
        // reported `mediantime`.
        let mut ts = [
            1_775_645_057, // 944173
            1_775_646_085, // 944174
            1_775_646_357, // 944175
            1_775_647_293, // 944176
            1_775_647_738, // 944177
            1_775_650_208, // 944178
            1_775_650_485, // 944179
            1_775_651_075, // 944180
            1_775_651_104, // 944181
            1_775_651_886, // 944182
            1_775_651_930, // 944183
        ];
        assert_eq!(median_time_past(&mut ts), Some(1_775_650_208));
    }

    #[test]
    fn compute_mtp_via_store_stops_at_missing_header() {
        // Two linked headers; the parent of the older one is absent. The
        // walk must NOT bail out to `None` — it medians the partial window
        // it could reach, mirroring Core stopping at a null `pprev`.
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);

        let base_hash = Hash256([7u8; 32]); // header deliberately NOT stored
        let h1 = hdr(base_hash, 1_775_651_930);
        let h1_hash = h1.block_hash();
        let h2 = hdr(h1_hash, 1_775_653_126);
        let h2_hash = h2.block_hash();
        store.put_header(&h1_hash, &h1).unwrap();
        store.put_header(&h2_hash, &h2).unwrap();

        // Walk from h2: reaches h2 + h1, then h1.prev (base) is missing.
        // Partial median of {1_775_651_930, 1_775_653_126}.
        assert_eq!(
            compute_mtp_via_store(&store, &h2_hash),
            Ok(Some(1_775_653_126))
        );
    }

    #[test]
    fn compute_mtp_via_store_zero_headers_is_none() {
        // The true assumeUTXO boundary: the parent hash has no stored
        // header at all. `compute_mtp_via_store` must return `None` so
        // `mtp_for_connect` can fall back to `base_mtp`.
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        assert_eq!(compute_mtp_via_store(&store, &Hash256([9u8; 32])), Ok(None));
    }

    // =================================================================
    // GATE 6 — a system fault is never a verdict and never a ban
    // (receipts/gate6-resource-limit-audit-2026-10-04.md, rustoshi F5,
    // B2 diffbits, F12 header closure, F9 via the P2P classifier)
    // =================================================================

    /// Two stored, linked headers (parent `p` -> tip `t`).
    fn gate6_two_headers(store: &BlockStore) -> (Hash256, Hash256) {
        let p = hdr(Hash256([3u8; 32]), 1_775_651_930);
        let p_hash = p.block_hash();
        let t = hdr(p_hash, 1_775_653_126);
        let t_hash = t.block_hash();
        store.put_header(&p_hash, &p).unwrap();
        store.put_header(&t_hash, &t).unwrap();
        (p_hash, t_hash)
    }

    /// F5: a header READ ERROR while computing the connect-time MTP / parent
    /// timestamp is a non-verdict error. Pre-fix it collapsed to MTP 0, which
    /// waived time-too-old and made every time-locked tx a nonfinal VERDICT.
    #[test]
    fn gate6_mtp_read_error_is_not_mtp_zero() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let (_p, t) = gate6_two_headers(&store);
        let params = ChainParams::regtest();
        db.inject_read_faults(Some(rustoshi_storage::columns::CF_HEADERS), 1000);
        let r = connect_time_inputs(&store, &t, &t, &params);
        db.inject_read_faults(None, 0);
        let e = r.expect_err("a failed header read must not yield an MTP");
        assert!(!e.is_invalid_block_verdict(), "{e:?}");
        assert!(misbehavior_for_block_error(&e).is_none(), "{e:?}");
        rustoshi_consensus::fatal::reset_for_tests();
    }

    /// Control: with no fault the same inputs are the real MTP and parent time.
    #[test]
    fn gate6_control_mtp_without_fault() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let (_p, t) = gate6_two_headers(&store);
        let params = ChainParams::regtest();
        let (mtp, ts) = connect_time_inputs(&store, &t, &t, &params).expect("no fault");
        assert_eq!(mtp, 1_775_653_126);
        assert_eq!(ts, 1_775_653_126);
    }

    /// B2: a block-index READ error in the connect-path diffbits backstop is
    /// not `BadDifficulty`. Pre-fix it was: persisted FAILED_VALIDITY + ban.
    #[test]
    fn gate6_diffbits_index_read_error_is_not_bad_difficulty() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let params = ChainParams::regtest();
        let child = hdr(params.genesis_hash, params.genesis_block.header.timestamp + 600);
        db.inject_read_faults(Some(rustoshi_storage::columns::CF_BLOCK_INDEX), 1000);
        let gate = check_connect_diffbits(&store, &child, &params);
        db.inject_read_faults(None, 0);
        let e = diffbits_gate_to_validation(gate, &child.block_hash(), 1)
            .expect_err("the gate could not run: the block must not connect");
        assert!(!e.is_invalid_block_verdict(), "{e:?}");
        assert!(misbehavior_for_block_error(&e).is_none(), "{e:?}");
        rustoshi_consensus::fatal::reset_for_tests();
    }

    /// Control: a genuinely wrong nBits is still `bad-diffbits` (a verdict).
    #[test]
    fn gate6_control_wrong_nbits_is_bad_difficulty() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let params = ChainParams::regtest();
        let g = &params.genesis_block.header;
        store.put_header(&params.genesis_hash, g).unwrap();
        let mut status = rustoshi_storage::block_store::BlockStatus::new();
        status.set(rustoshi_storage::block_store::BlockStatus::HAVE_DATA);
        store
            .put_block_index(
                &params.genesis_hash,
                &rustoshi_storage::block_store::BlockIndexEntry {
                    height: 0,
                    status,
                    n_tx: 1,
                    timestamp: g.timestamp,
                    bits: g.bits,
                    nonce: g.nonce,
                    version: g.version,
                    prev_hash: Hash256::ZERO,
                    chain_work: [0u8; 32],
                },
            )
            .unwrap();
        // regtest requires the parent's (pow-limit) bits; 0x1d00ffff is wrong.
        let mut child = hdr(params.genesis_hash, g.timestamp + 600);
        child.bits = 0x1d00_ffff;
        let e = diffbits_gate_to_validation(
            check_connect_diffbits(&store, &child, &params),
            &child.block_hash(),
            1,
        )
        .expect_err("wrong nBits");
        assert_eq!(e, ValidationError::BadDifficulty);
        assert!(e.is_invalid_block_verdict());
        assert!(misbehavior_for_block_error(&e).is_some());
    }

    /// F12: a header WRITE failure (disk full) is never classified as invalid
    /// header content. Pre-fix every header-sending peer was banned
    /// (`InvalidBlockHeader`) while the disk was full.
    #[test]
    fn gate6_header_write_failure_does_not_punish() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let header = hdr(Hash256([4u8; 32]), 1_775_653_126);
        db.inject_write_faults(1000);
        let r = store_validated_header(&store, &header, 10);
        db.inject_write_faults(0);
        let e = r.expect_err("the header write failed");
        assert_ne!(header_error_action(&e), HeaderErrorAction::Invalid, "{e}");
        rustoshi_consensus::fatal::reset_for_tests();
    }

    /// Control: invalid header content is still punished; unconnecting
    /// headers keep Core's tolerance path.
    #[test]
    fn gate6_control_invalid_header_still_punished() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        assert_eq!(header_error_action("high-hash"), HeaderErrorAction::Invalid);
        assert_eq!(
            header_error_action("time-too-old: header timestamp 1 <= MTP 2"),
            HeaderErrorAction::Invalid
        );
        assert_eq!(
            header_error_action("headers not connected to our chain"),
            HeaderErrorAction::Unconnecting
        );
    }

    /// F9 through the P2P classifier: a block whose coin read fails is neither
    /// marked nor punished. Pre-fix: MissingInput -> FAILED_VALIDITY + ban.
    #[test]
    fn gate6_coin_read_error_not_punished_control_missing_coin_is() {
        let _g = rustoshi_consensus::fatal::test_serial_guard();
        use rustoshi_consensus::validation::{connect_block_with_sequence_locks, CoinEntry, UtxoView};
        use rustoshi_primitives::{Block, OutPoint, Transaction, TxIn, TxOut};
        struct NoSeq;
        impl rustoshi_consensus::validation::SequenceLockContext for NoSeq {
            fn get_mtp_at_height(&self, _h: u32) -> u32 {
                0
            }
        }
        let params = ChainParams::regtest();
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let funded = OutPoint { txid: Hash256([0x31; 32]), vout: 0 };
        {
            let mut v = store.utxo_view();
            v.add_utxo(
                &funded,
                CoinEntry { height: 1, is_coinbase: false, value: 50_000, script_pubkey: vec![0x51] },
            );
            v.flush().unwrap();
        }
        let mk = |prev: OutPoint| Block {
            header: hdr(Hash256([0x32; 32]), 1_775_653_126),
            transactions: vec![
                Transaction {
                    version: 1,
                    inputs: vec![TxIn {
                        previous_output: OutPoint { txid: Hash256::ZERO, vout: 0xFFFF_FFFF },
                        script_sig: vec![0x02, 0xc8, 0x00],
                        sequence: 0xFFFF_FFFF,
                        witness: vec![],
                    }],
                    outputs: vec![TxOut { value: 1_000, script_pubkey: vec![0x51] }],
                    lock_time: 0,
                },
                Transaction {
                    version: 1,
                    inputs: vec![TxIn {
                        previous_output: prev,
                        script_sig: vec![],
                        sequence: 0xFFFF_FFFF,
                        witness: vec![],
                    }],
                    outputs: vec![TxOut { value: 40_000, script_pubkey: vec![0x51] }],
                    lock_time: 0,
                },
            ],
        };
        // Fault: the coin exists but cannot be read.
        let mut view = store.utxo_view();
        db.inject_read_faults(Some(rustoshi_storage::columns::CF_UTXO), 1000);
        let r = connect_block_with_sequence_locks(
            &mk(funded.clone()), 200, &mut view as &mut dyn UtxoView, &params, &NoSeq, 0, true, None,
        );
        db.inject_read_faults(None, 0);
        let e = r.expect_err("unreadable coin: must not connect");
        assert!(!e.is_invalid_block_verdict(), "{e:?}");
        assert!(misbehavior_for_block_error(&e).is_none(), "{e:?}");
        rustoshi_consensus::fatal::reset_for_tests();

        // Control: a coin that does not exist is a verdict and is punished.
        let mut view = store.utxo_view();
        let e = connect_block_with_sequence_locks(
            &mk(OutPoint { txid: Hash256([0x33; 32]), vout: 0 }),
            200, &mut view as &mut dyn UtxoView, &params, &NoSeq, 0, true, None,
        )
        .expect_err("missing coin");
        assert!(e.is_invalid_block_verdict(), "{e:?}");
        assert_eq!(misbehavior_for_block_error(&e), Some(MisbehaviorReason::InvalidBlock));
    }

    // =================================================================
    // UNIT B — reorg-retention prune FOOTPRINT BOUND (watermark sweep)
    // =================================================================

    /// Count how many active-chain blocks still have a body on disk in
    /// `[1, tip]` (genesis excluded, matching the pruner's invariant).
    fn on_disk_body_count(store: &BlockStore, tip: u32) -> u32 {
        let mut n = 0;
        for h in 1..=tip {
            if let Ok(Some(hash)) = store.get_hash_by_height(h) {
                if store.has_block(&hash).unwrap_or(false) {
                    n += 1;
                }
            }
        }
        n
    }

    /// A tiny distinct-hash block body keyed by height (nonce makes the hash
    /// unique). One coinbase-ish tx so `serialize`/`deserialize` round-trip.
    fn retention_block(height: u32) -> rustoshi_primitives::Block {
        use rustoshi_primitives::{BlockHeader, OutPoint, Transaction, TxIn, TxOut};
        rustoshi_primitives::Block {
            header: BlockHeader {
                version: 1,
                prev_block_hash: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                timestamp: 1_700_000_000 + height,
                bits: 0x1d00_ffff,
                nonce: height,
            },
            transactions: vec![Transaction {
                version: 1,
                inputs: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: vec![height as u8, (height >> 8) as u8, (height >> 16) as u8],
                    sequence: 0xFFFF_FFFF,
                    witness: vec![],
                }],
                outputs: vec![TxOut { value: 50_0000_0000, script_pubkey: vec![0x51] }],
                lock_time: 0,
            }],
        }
    }

    /// Connect the blocks ending at `new_tip` and run the retention-prune
    /// flush exactly like the connect loop.
    ///
    /// IMPORTANT ordering (mirrors production): the prune plan is computed
    /// AFTER the newly-connected block bodies are durable. In the live node
    /// the blocks below the retention floor were always persisted by an
    /// EARLIER flush — the floor (`tip - 288`) is far below the blocks being
    /// committed in the current flush. We reproduce that here by committing
    /// the new bodies first (empty prune), then computing the plan against
    /// the now-durable chain and committing the prune in a second flush. This
    /// keeps the test honest: it still exercises the REAL
    /// `reorg_retention_prune_targets` against a real on-disk chain, and the
    /// prune still lands in an atomic `flush_with_tip_and_blocks` batch with
    /// the watermark.
    fn retention_flush_to(
        store: &BlockStore,
        from_tip: u32,
        new_tip: u32,
    ) {
        use rustoshi_storage::block_store::UndoData;
        // 1. Persist height index + bodies/undo for the newly-connected
        //    blocks (no prune yet — they are above the floor).
        let mut pending: Vec<(Hash256, rustoshi_primitives::Block, UndoData)> = Vec::new();
        for h in (from_tip + 1)..=new_tip {
            let blk = retention_block(h);
            let hash = blk.block_hash();
            store.put_height_index(h, &hash).unwrap();
            pending.push((hash, blk, UndoData { spent_coins: vec![] }));
        }
        let tip_hash = pending.last().map(|(h, _, _)| *h).unwrap_or(Hash256::ZERO);
        {
            let mut view = store.utxo_view();
            view.flush_with_tip_and_blocks(&tip_hash, new_tip, &pending, &[], None)
                .expect("connect-path flush (bodies durable)");
        }

        // 2. Now compute the retention-prune plan against the durable chain
        //    and commit the prune + watermark atomically (no new bodies).
        let plan = reorg_retention_prune_targets(store, new_tip, REORG_RETENTION_BLOCKS);
        {
            let mut view = store.utxo_view();
            view.flush_with_tip_and_blocks(
                &tip_hash,
                new_tip,
                &[],
                &plan.targets,
                plan.new_watermark,
            )
            .expect("retention prune flush");
        }
    }

    /// THE Unit-B regression. The buggy pruner scanned only a fixed
    /// `UTXO_FLUSH_INTERVAL_BLOCKS` (2000) heights below the floor; at the
    /// production cadence (~2000 blocks/flush, fewer under cache pressure) a
    /// block can fall BELOW that scan window before a flush ever prunes it,
    /// so its body/undo leak forever and the on-disk footprint grows
    /// unbounded toward the ~500 GB archive.
    ///
    /// Here we drive flush cycles whose height jump is LARGER than the old
    /// scan window (5 000 > 2 000) — exactly the regime the old code
    /// leaked — across `> 2 * UTXO_FLUSH_INTERVAL_BLOCKS` total blocks, and
    /// assert the on-disk body/undo count stays bounded near
    /// `REORG_RETENTION_BLOCKS` and does NOT grow with chain height.
    #[test]
    fn reorg_retention_prune_keeps_footprint_bounded_across_flush_cycles() {
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);

        // Genesis at height 0 (never pruned). Give it a body + height index
        // so the prune correctly steps over it.
        let g = retention_block(0);
        let g_hash = g.block_hash();
        store.put_height_index(0, &g_hash).unwrap();
        store.put_block(&g_hash, &g).unwrap();

        // The migration case first: a fresh datadir has NO watermark key, so
        // the FIRST flush seeds the watermark at the floor and prunes nothing
        // older than it (no full-history re-walk). We start the chain at 0.
        assert_eq!(store.get_reorg_prune_height().unwrap(), None);

        // Drive flush cycles with a 5 000-block jump each (deliberately >
        // the old 2 000 scan window). 12 cycles => tip 60 000, well past
        // 2 * UTXO_FLUSH_INTERVAL_BLOCKS (4 000) of total connected blocks.
        const JUMP: u32 = 5_000;
        const CYCLES: u32 = 12;
        let mut tip = 0u32;
        let mut body_counts: Vec<(u32, u32)> = Vec::new(); // (tip, body_count)
        for _ in 0..CYCLES {
            let new_tip = tip + JUMP;
            retention_flush_to(&store, tip, new_tip);
            tip = new_tip;

            // Footprint after each flush: bodies on disk in [1, tip].
            let bodies = on_disk_body_count(&store, tip);
            body_counts.push((tip, bodies));

            // The watermark must track the floor (tip - retention) - 1.
            let expected_wm = tip - REORG_RETENTION_BLOCKS - 1;
            assert_eq!(
                store.get_reorg_prune_height().unwrap(),
                Some(expected_wm),
                "watermark must advance to floor-1 every flush"
            );
        }

        // ── THE BOUND THE BUGGY CODE VIOLATED ──
        // The chain is now 60 000 high, but the retained-body footprint must
        // NOT scale with chain height. Two independent assertions:
        //
        // (1) The footprint is BOUNDED — well under the chain height, on the
        //     order of one flush jump plus the retention window, NEVER the
        //     ~500 GB full archive (which here would be ~60 000 bodies).
        let (final_tip, final_bodies) = *body_counts.last().unwrap();
        assert!(
            final_bodies <= JUMP + REORG_RETENTION_BLOCKS,
            "retained bodies {} must stay bounded by one flush jump + the \
             retention window ({}+{}), not grow with chain height {}",
            final_bodies,
            JUMP,
            REORG_RETENTION_BLOCKS,
            final_tip,
        );
        assert!(
            final_bodies * 4 < final_tip,
            "retained bodies {} must be a small fraction of the {}-high chain \
             (the bug let it approach the full archive)",
            final_bodies,
            final_tip,
        );

        // (2) The footprint is CONSTANT once the watermark catches up: from
        //     cycle 2 onward every flush prunes exactly the band that fell
        //     below the new floor, so the retained-body count does not change
        //     as the tip climbs by 55 000 blocks. THIS is the cadence-
        //     independence property — the old fixed-window scan let the count
        //     grow by ~(JUMP - scan_back) every cycle (proven in the earlier
        //     failing run: 5000 → 9711 → 14422 → … unbounded).
        let steady = body_counts[1].1;
        for &(t, b) in &body_counts[1..] {
            assert_eq!(
                b, steady,
                "retained-body count must be constant across cycles \
                 (cadence-independent); at tip {} it was {} not {}",
                t, b, steady
            );
        }

        // The lowest retained body is exactly the floor; everything strictly
        // below it (within the swept range) was pruned — proves the
        // contiguous sweep left no leaked gap.
        let floor = tip - REORG_RETENTION_BLOCKS;
        let below_floor = retention_block(floor - 1).block_hash();
        assert!(
            !store.has_block(&below_floor).unwrap(),
            "block just below the floor must have been pruned"
        );
        let at_floor = store.get_hash_by_height(floor).unwrap().unwrap();
        assert!(
            store.has_block(&at_floor).unwrap(),
            "block at the floor must be retained (inside the reorg window)"
        );
    }

    /// Backward-compat / migration: a datadir that already has buried bodies
    /// but NO watermark key must NOT trigger a full-history re-walk on the
    /// first flush — it seeds the watermark at the current floor and only
    /// prunes forward from there. (Older pre-Unit-B bodies are left in place;
    /// an explicit BIP-159 prune can reclaim them.)
    #[test]
    fn reorg_retention_prune_migration_seeds_watermark_no_backfill() {
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);

        // Simulate a pre-Unit-B datadir: bodies present for a tall chain,
        // height index populated, but NO reorg-prune watermark.
        let tip = 10_000u32;
        for h in 0..=tip {
            let blk = retention_block(h);
            let hash = blk.block_hash();
            store.put_height_index(h, &hash).unwrap();
            store.put_block(&hash, &blk).unwrap();
        }
        assert_eq!(store.get_reorg_prune_height().unwrap(), None);

        // First flush after the upgrade (no new blocks; just a prune pass).
        let plan = reorg_retention_prune_targets(&store, tip, REORG_RETENTION_BLOCKS);
        // Migration: prune NOTHING this flush, seed the watermark at floor-1.
        assert!(
            plan.targets.is_empty(),
            "first flush on an un-watermarked datadir must not backfill-prune"
        );
        let floor_minus_1 = tip - REORG_RETENTION_BLOCKS - 1;
        assert_eq!(plan.new_watermark, Some(floor_minus_1));

        // Commit the seed watermark (no bodies dropped).
        {
            let mut view = store.utxo_view();
            let tip_hash = store.get_hash_by_height(tip).unwrap().unwrap();
            view.flush_with_tip_and_blocks(&tip_hash, tip, &[], &plan.targets, plan.new_watermark)
                .unwrap();
        }
        // All old bodies still present (no backfill); watermark seeded.
        assert_eq!(on_disk_body_count(&store, tip), tip); // heights 1..=tip
        assert_eq!(store.get_reorg_prune_height().unwrap(), Some(floor_minus_1));

        // The NEXT flush (advance the tip by one cycle) now prunes forward
        // contiguously from the seeded watermark, keeping the window bounded.
        let new_tip = tip + 5_000;
        retention_flush_to(&store, tip, new_tip);
        // Bodies below the (seeded) watermark+1 .. new floor were pruned;
        // pre-seed history below the original floor is intentionally retained.
        let new_floor = new_tip - REORG_RETENTION_BLOCKS;
        // The contiguous sweep covered (floor_minus_1, new_floor-1], so every
        // height in that band is gone.
        let mid = (floor_minus_1 + new_floor) / 2;
        let mid_hash = store.get_hash_by_height(mid).unwrap().unwrap();
        assert!(
            !store.has_block(&mid_hash).unwrap(),
            "height {} in the swept band must be pruned",
            mid
        );
        assert_eq!(
            store.get_reorg_prune_height().unwrap(),
            Some(new_tip - REORG_RETENTION_BLOCKS - 1)
        );
    }

    #[test]
    fn mtp_for_connect_uses_base_mtp_at_snapshot_boundary() {
        // THE regression test. Parent = the mainnet assumeUTXO snapshot
        // base (944,183) whose header was never downloaded. The store has
        // no ancestor headers, so `mtp_for_connect` MUST return the
        // trusted `base_mtp` chainparams constant instead of `None`.
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let params = ChainParams::mainnet();

        let snapshot_base = params
            .assumeutxo_for_height(944_183)
            .expect("mainnet has a 944183 assumeutxo entry");
        let base_hash = snapshot_base.blockhash;

        // Pre-fix behaviour: bare `compute_mtp_via_store` -> None -> 0.
        assert_eq!(compute_mtp_via_store(&store, &base_hash), Ok(None));

        // Post-fix behaviour: `mtp_for_connect` recovers the real MTP.
        let mtp = mtp_for_connect(&store, &base_hash, &params)
            .expect("no read error")
            .expect("snapshot-base MTP must resolve via base_mtp");
        assert_eq!(mtp, 1_775_650_208);
        assert_eq!(Some(mtp), snapshot_base.base_mtp);
    }

    #[test]
    fn mtp_for_connect_first_post_snapshot_block_is_final_tx() {
        // End-to-end of the fix: the cutoff that the connect loop hands to
        // `is_final_tx` for block 944,184. With the bug it was 0 and any
        // time-locked tx (lock_time >= LOCKTIME_THRESHOLD) was rejected
        // `bad-txns-nonfinal`; with the fix it is the real MTP and the
        // same tx is final.
        use rustoshi_consensus::validation::is_final_tx;
        use rustoshi_primitives::{OutPoint, Transaction, TxIn, TxOut};

        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let params = ChainParams::mainnet();
        let base_hash = params.assumeutxo_for_height(944_183).unwrap().blockhash;

        // A tx with a time-based nLockTime ~30 min before the base block
        // and a non-final input sequence (so finality hinges on locktime).
        let tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: Hash256::ZERO, vout: 0 },
                script_sig: vec![],
                sequence: 0xFFFF_FFFE, // not SEQUENCE_FINAL
                witness: vec![],
            }],
            outputs: vec![TxOut { value: 1, script_pubkey: vec![] }],
            lock_time: 1_775_650_000,
        };

        // Buggy cutoff (compute_mtp_via_store alone -> unwrap_or(0)).
        let buggy_cutoff = compute_mtp_via_store(&store, &base_hash).unwrap().unwrap_or(0);
        assert_eq!(buggy_cutoff, 0);
        assert!(
            !is_final_tx(&tx, 944_184, buggy_cutoff),
            "with the bug, the cutoff is 0 so a real time-locked tx is wrongly non-final"
        );

        // Fixed cutoff (mtp_for_connect -> base_mtp).
        let fixed_cutoff = mtp_for_connect(&store, &base_hash, &params).unwrap().unwrap_or(0);
        assert_eq!(fixed_cutoff, 1_775_650_208);
        assert!(
            is_final_tx(&tx, 944_184, fixed_cutoff),
            "with the fix, the cutoff is the real MTP so the tx is final \
             and block 944,184 can connect"
        );
    }

    #[test]
    fn mtp_for_connect_non_snapshot_parent_without_headers_is_none() {
        // A header-less parent that is NOT a snapshot base must still
        // yield `None` (no spurious base_mtp). Connect callers then
        // `.unwrap_or(0)`, which is correct genesis-adjacent behaviour.
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let params = ChainParams::mainnet();
        assert_eq!(
            mtp_for_connect(&store, &Hash256([0x5a; 32]), &params),
            Ok(None)
        );
    }

    #[test]
    fn mainnet_944183_assumeutxo_entry_has_base_mtp() {
        // Guards the chainparams constant the fix depends on.
        let params = ChainParams::mainnet();
        let d = params
            .assumeutxo_for_height(944_183)
            .expect("mainnet 944183 assumeutxo entry");
        assert_eq!(d.base_mtp, Some(1_775_650_208));
    }

    // ----------------------------------------------------------------
    // UNIT A (reorg cluster): a competing-branch / unknown-parent block
    // (`PrevBlockNotFound`) must NOT ban the serving peer, mirroring
    // Bitcoin Core MaybePunishNodeForBlock. Genuinely-invalid blocks
    // still incur the 100-pt instant ban.
    // ----------------------------------------------------------------

    #[test]
    fn prev_block_not_found_is_not_misbehavior() {
        // The defect this fix closes: `process_block` returns
        // `PrevBlockNotFound` for every honest competing-branch / fork
        // block (chain_state.rs:477-482). Before Unit A this fell into the
        // catch-all `_ => InvalidBlock` (100-pt instant ban), so a peer
        // serving us a fork we'd want to reorg onto was banned. Core never
        // bans for an unknown/competing parent, so this MUST be `None`.
        let e = ValidationError::PrevBlockNotFound(
            "00000000000000000000000000000000000000000000000000000000deadbeef"
                .to_string(),
        );
        assert_eq!(
            misbehavior_for_block_error(&e),
            None,
            "a competing-branch / unknown-parent block must NOT punish the peer"
        );
    }

    #[test]
    fn genuinely_invalid_block_still_incurs_100pt_ban() {
        // Regression guard: the carve-out for PrevBlockNotFound must not
        // weaken punishment for actually-invalid blocks. A generic
        // consensus failure (e.g. bad PoW, bad subsidy) still maps to the
        // 100-pt InvalidBlock ban.
        for e in [
            ValidationError::BadProofOfWork,
            ValidationError::BadDifficulty,
            ValidationError::BadSubsidy(1, 0),
            ValidationError::NoTransactions,
            ValidationError::SigopsLimitExceeded(99_999),
        ] {
            let reason = misbehavior_for_block_error(&e)
                .unwrap_or_else(|| panic!("{:?} must still be punished", e));
            assert_eq!(
                reason,
                MisbehaviorReason::InvalidBlock,
                "{:?} should map to a generic InvalidBlock ban",
                e
            );
            assert_eq!(
                reason.score(),
                100,
                "InvalidBlock is a 100-pt instant ban"
            );
        }
    }

    #[test]
    fn mutated_block_maps_to_mutated_reason_100pt() {
        // BLOCK_MUTATED parity: merkle / witness-commitment corruption maps
        // to the dedicated MutatedBlock reason (also a 100-pt ban), not the
        // generic InvalidBlock, and certainly not None.
        for e in [
            ValidationError::BadMerkleRoot,
            ValidationError::BadWitnessCommitment,
            ValidationError::BadWitnessNonceSize,
            ValidationError::UnexpectedWitness,
        ] {
            let reason = misbehavior_for_block_error(&e)
                .unwrap_or_else(|| panic!("{:?} must still be punished", e));
            assert_eq!(
                reason,
                MisbehaviorReason::MutatedBlock,
                "{:?} should map to MutatedBlock",
                e
            );
            assert_eq!(reason.score(), 100, "MutatedBlock is a 100-pt instant ban");
        }
    }

    // ---- invalid-block-over-P2P: header chain off a failed reorg branch ----

    fn rt_header(prev: Hash256, ts: u32) -> BlockHeader {
        let mut h = BlockHeader {
            version: 4,
            prev_block_hash: prev,
            merkle_root: Hash256::ZERO,
            timestamp: ts,
            bits: 0x207f_ffff,
            nonce: 0,
        };
        while !h.validate_pow_against_declared_target() {
            h.nonce += 1;
        }
        h
    }

    fn index_entry(store: &BlockStore, h: &BlockHeader, height: u32) {
        store.put_header(&h.block_hash(), h).unwrap();
        store
            .put_block_index(
                &h.block_hash(),
                &BlockIndexEntry {
                    height,
                    status: BlockStatus::new(),
                    n_tx: 1,
                    timestamp: h.timestamp,
                    bits: h.bits,
                    nonce: h.nonce,
                    version: h.version,
                    prev_hash: h.prev_block_hash,
                    chain_work: [0u8; 32],
                },
            )
            .unwrap();
    }

    /// Audit H3: a headers message's parent resolves through the block index
    /// plus one height-index read, not a walk from the tip to genesis. Covers
    /// on-chain, off-chain (a side-branch header), above-the-tip, unknown, and
    /// a stored header with no block-index entry (bounded fallback scan).
    #[test]
    fn sec_h3_header_chain_height_of_resolves_without_full_scan() {
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let g = rt_header(Hash256::ZERO, 1_700_000_000);
        let a1 = rt_header(g.block_hash(), 1_700_000_100);
        let a2 = rt_header(a1.block_hash(), 1_700_000_200);
        let b1 = rt_header(g.block_hash(), 1_700_000_300);
        for (h, ht) in [(&g, 0), (&a1, 1), (&a2, 2), (&b1, 1)] {
            index_entry(&store, h, ht);
        }
        for (h, ht) in [(&g, 0), (&a1, 1), (&a2, 2)] {
            store.put_height_index(ht, &h.block_hash()).unwrap();
        }
        assert_eq!(header_chain_height_of(&store, &a1.block_hash(), 2), Some(1));
        assert_eq!(header_chain_height_of(&store, &g.block_hash(), 2), Some(0));
        // Side branch: block-indexed at height 1, but the height index names
        // a1 there, so it is not on our header chain (no fallback scan).
        assert_eq!(header_chain_height_of(&store, &b1.block_hash(), 2), None);
        // Above the header tip we were given.
        assert_eq!(header_chain_height_of(&store, &a2.block_hash(), 1), None);
        assert_eq!(header_chain_height_of(&store, &Hash256([0x5a; 32]), 2), None);

        // A header stored on the height index but never block-indexed (written
        // before store_validated_header inserted entries) is still found near
        // the tip, and not past HEADER_CHAIN_FALLBACK_SCAN.
        let a3 = rt_header(a2.block_hash(), 1_700_000_400);
        store.put_header(&a3.block_hash(), &a3).unwrap();
        store.put_height_index(3, &a3.block_hash()).unwrap();
        assert_eq!(header_chain_height_of(&store, &a3.block_hash(), 3), Some(3));
        let far = 3 + HEADER_CHAIN_FALLBACK_SCAN + 1;
        assert_eq!(header_chain_height_of(&store, &a3.block_hash(), far), None);
    }

    /// Mainnet 2026-10-30: within 24h of the tip every block-serving peer gets
    /// an initial getheaders (Core SendMessages), so a block found while we
    /// were down is learned from any honest peer, not only the sync peer.
    #[test]
    fn follow_tip_initial_getheaders_to_every_block_serving_peer_near_tip() {
        use rustoshi_network::{NODE_NETWORK, NODE_NETWORK_LIMITED, NODE_WITNESS};
        let now = 1_761_840_000u64;
        let ask =
            |time: Option<u32>, services: u64| initial_getheaders_to_peer(time, now, services);
        let tip_time = Some((now - 600) as u32);
        assert!(ask(tip_time, NODE_NETWORK | NODE_WITNESS));
        assert!(ask(tip_time, NODE_NETWORK_LIMITED));
        // Exactly 24h old is no longer "> now - 24h".
        let day_old = (now - INITIAL_GETHEADERS_EVERY_PEER_WINDOW_SECS) as u32;
        assert!(!ask(Some(day_old), NODE_NETWORK));
        assert!(ask(Some(day_old + 1), NODE_NETWORK));
        // Far behind (IBD): one sync peer only, as before.
        assert!(!ask(Some(1_231_006_505), NODE_NETWORK));
        // A peer that cannot serve blocks (e.g. a crawler with no service
        // bits) is not asked; nor is anyone when our header is unreadable.
        assert!(!ask(tip_time, NODE_WITNESS));
        assert!(!ask(None, NODE_NETWORK));
    }

    /// The observed wedge (tools/p2p-invalid-block-feed.py `after`, live
    /// mainnet code b6827aba): active G -> A1; the heavier fork B1 -> B2 moved
    /// the header tip + height index onto B, then the reorg failed on B1. The
    /// header chain must come back to A1 so the honest A2 (equal work to B2)
    /// EXTENDS it instead of being ignored as a "lighter/equal fork".
    #[test]
    fn failed_reorg_branch_rewinds_header_chain_to_active_tip() {
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let g = rt_header(Hash256::ZERO, 1_700_000_000);
        let a1 = rt_header(g.block_hash(), 1_700_000_100);
        let b1 = rt_header(g.block_hash(), 1_700_000_200);
        let b2 = rt_header(b1.block_hash(), 1_700_000_300);
        for (h, ht) in [(&g, 0), (&a1, 1), (&b1, 1), (&b2, 2)] {
            index_entry(&store, h, ht);
        }
        // What header sync left behind after the heavier-fork rewind.
        store.put_height_index(0, &g.block_hash()).unwrap();
        store.put_height_index(1, &b1.block_hash()).unwrap();
        store.put_height_index(2, &b2.block_hash()).unwrap();
        let mut hs = HeaderSync::new(g.block_hash());
        hs.set_best_header(2, b2.block_hash());
        let mut dl = BlockDownloader::new(3, 2); // counter drifted past the tip
        dl.enqueue_blocks(vec![(b2.block_hash(), 2)]);

        let invalid: std::collections::HashSet<Hash256> =
            [b1.block_hash(), b2.block_hash()].into_iter().collect();
        let r = rewind_headers_off_invalid_branch(
            &store,
            &mut hs,
            &mut dl,
            &invalid,
            (a1.block_hash(), 1),
        );
        assert_eq!(r, Some(1));
        assert_eq!((hs.best_header_height(), hs.best_header_hash()), (1, a1.block_hash()));
        assert_eq!(store.get_hash_by_height(1).unwrap(), Some(a1.block_hash()));
        assert_eq!(store.get_hash_by_height(2).unwrap(), None);
        assert_eq!(dl.best_header_height(), 1);
        assert_eq!(dl.validated_tip_height(), 1);
        assert_eq!(dl.download_queue_len(), 0, "invalid block must not stay queued");
        assert_eq!(dl.pending_hashes_count(), 0);

        // The honest sibling now extends the header chain (a normal unsolicited
        // announcement), instead of being dropped as an equal-work fork.
        let a2 = rt_header(a1.block_hash(), 1_700_000_400);
        let res = hs.process_headers(
            rustoshi_network::PeerId(7),
            vec![a2.clone()],
            &mut |_, _| Ok(()),
            &|_| None,
            &|_| None,
        );
        assert!(res.is_ok());
        assert_eq!((hs.best_header_height(), hs.best_header_hash()), (2, a2.block_hash()));
    }

    /// A header tip that is NOT on the invalid branch is left alone.
    #[test]
    fn failed_reorg_branch_off_header_chain_is_a_noop() {
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let g = rt_header(Hash256::ZERO, 1_700_000_000);
        let a1 = rt_header(g.block_hash(), 1_700_000_100);
        let a2 = rt_header(a1.block_hash(), 1_700_000_150);
        let b1 = rt_header(g.block_hash(), 1_700_000_200);
        for (h, ht) in [(&g, 0), (&a1, 1), (&a2, 2), (&b1, 1)] {
            index_entry(&store, h, ht);
        }
        store.put_height_index(0, &g.block_hash()).unwrap();
        store.put_height_index(1, &a1.block_hash()).unwrap();
        store.put_height_index(2, &a2.block_hash()).unwrap();
        let mut hs = HeaderSync::new(g.block_hash());
        hs.set_best_header(2, a2.block_hash());
        let mut dl = BlockDownloader::new(1, 2);
        let invalid: std::collections::HashSet<Hash256> = [b1.block_hash()].into_iter().collect();
        let r = rewind_headers_off_invalid_branch(&store, &mut hs, &mut dl, &invalid, (a1.block_hash(), 1));
        assert_eq!(r, None);
        assert_eq!((hs.best_header_height(), hs.best_header_hash()), (2, a2.block_hash()));
        assert_eq!(store.get_hash_by_height(2).unwrap(), Some(a2.block_hash()));
    }

    /// MissingAncestorHeader stays a non-verdict; BLOCK_MUTATED results are
    /// not verdicts either (Core InvalidBlockFound's BLOCK_MUTATED guard);
    /// genuine consensus failures are.
    #[test]
    fn invalid_block_verdict_classification() {
        use rustoshi_consensus::validation::ValidationError as V;
        assert!(!V::MissingAncestorHeader(927_973).is_invalid_block_verdict());
        assert!(!V::PrevBlockNotFound("x".into()).is_invalid_block_verdict());
        assert!(!V::BadMerkleRoot.is_invalid_block_verdict());
        assert!(!V::BadTxnsDuplicate.is_invalid_block_verdict());
        assert!(!V::BadWitnessCommitment.is_invalid_block_verdict());
        assert!(V::BadSubsidy(1, 0).is_invalid_block_verdict());
        assert!(V::NonFinalTx.is_invalid_block_verdict());
        assert!(V::BadDifficulty.is_invalid_block_verdict());
    }

    /// Run `e` through the connect path's marking decision (the
    /// `connect_error_is_verdict` -> `mark_connect_failed_block_invalid` pair
    /// at both P2P connect sites) and report whether the block's index entry
    /// ended up FAILED_VALIDITY.
    fn connect_failure_marks_index(e: &ValidationError) -> bool {
        let (_dir, db) = mtp_test_store();
        let store = BlockStore::new(&db);
        let params = ChainParams::mainnet();
        let parent = hdr(params.genesis_hash, 1_775_651_930);
        let block = rustoshi_primitives::Block {
            header: hdr(parent.block_hash(), 1_775_653_126),
            transactions: params.genesis_block.transactions.clone(),
        };
        let hash = block.header.block_hash();
        index_entry(&store, &parent, 1);
        index_entry(&store, &block.header, 2);
        let mut hs = HeaderSync::new(params.genesis_hash);
        hs.set_best_header(2, hash);
        let mut dl = BlockDownloader::new(1, 2);
        if connect_error_is_verdict(e) {
            mark_connect_failed_block_invalid(&store, &mut hs, &mut dl, &block, hash, 2);
        }
        store
            .get_block_index(&hash)
            .unwrap()
            .expect("index entry")
            .status
            .has(BlockStatus::FAILED_VALIDITY)
    }

    /// A low-work block is refused (`too-little-chainwork`) but its index
    /// entry is NOT flagged failed. Core's AcceptBlockHeader returns
    /// BLOCK_HEADER_LOW_WORK before AddToBlockIndex, so InvalidBlockFound never
    /// runs: low work says the chain is not yet worth storing, not that the
    /// block is invalid. Marking it would make the same block, once its chain
    /// has the work, permanently rejected as cached-invalid.
    #[test]
    fn low_work_block_rejected_but_not_marked_failed() {
        use rustoshi_consensus::validation::accept_block_header_chain_work;
        let params = ChainParams::mainnet();
        let e = accept_block_header_chain_work(&[0u8; 32], false, &params)
            .expect_err("work below nMinimumChainWork must be refused");
        assert_eq!(e, ValidationError::TooLittleChainwork);
        assert!(!e.is_invalid_block_verdict(), "{e:?}");
        assert!(!connect_failure_marks_index(&e), "low-work block was flagged FAILED_VALIDITY");
        // Control: the harness does see a mark for a content verdict.
        assert!(connect_failure_marks_index(&ValidationError::BadProofOfWork));
        // Control: work at the minimum is accepted, so the gate is not
        // refusing everything.
        assert!(accept_block_header_chain_work(&params.minimum_chain_work, false, &params).is_ok());
    }

    /// R-b: a block parked on a missing pre-snapshot header stays parked
    /// until that header's whole MTP window is stored (a short window fails
    /// closed), and is released exactly then.
    #[test]
    fn ancestor_header_wait_parks_until_window_stored() {
        use rustoshi_primitives::{BlockHeader, Hash256};
        let dir = tempfile::tempdir().expect("tempdir");
        let db = std::sync::Arc::new(rustoshi_storage::ChainDb::open(dir.path()).expect("db"));
        let store = rustoshi_storage::BlockStore::new(&db);
        // Linked headers at heights 100..=119; the first has a non-zero
        // (unknown) parent so it is not mistaken for genesis.
        let mut prev = Hash256::from_bytes([9; 32]);
        let mut chain = Vec::new();
        for h in 100u32..=119 {
            let hdr = BlockHeader {
                version: 4,
                prev_block_hash: prev,
                merkle_root: Hash256::from_bytes([h as u8; 32]),
                timestamp: 1_600_000_000 + h * 600,
                bits: 0x1d00ffff,
                nonce: h,
            };
            prev = hdr.block_hash();
            chain.push((h, hdr));
        }
        let put = |lo: u32, hi: u32| {
            for (h, hdr) in &chain {
                if (lo..=hi).contains(h) {
                    store.put_header(&hdr.block_hash(), hdr).unwrap();
                    store.put_height_index(*h, &hdr.block_hash()).unwrap();
                }
            }
        };
        put(115, 119); // the "snapshot band"
        let blk = Hash256::from_bytes([7; 32]);
        let mut w = AncestorHeaderWait::default();
        assert!(w.ready(&store), "nothing parked: connects run");
        assert!(w.park(blk, 114), "first park is reported");
        assert!(!w.park(blk, 114), "re-park of the same block/height is not re-logged");
        assert_eq!(w.waiting_on(), Some(114));
        assert!(!w.ready(&store), "header 114 absent: stays parked");
        put(108, 114); // header present but its 11-header window is short
        assert!(!w.ready(&store), "short MTP window fails closed: stays parked");
        put(104, 107);
        assert!(w.ready(&store), "window 104..=114 stored: released");
        assert_eq!(w.waiting_on(), None);
    }

    /// R-b: while a forward block is parked on a missing ancestor header, the
    /// historical backfill may fetch headers (never bodies) even though the
    /// forward download is busy; otherwise it still yields.
    #[test]
    fn backfill_fetches_headers_for_a_parked_forward_block() {
        use rustoshi_primitives::Hash256;
        let g = Hash256::from_bytes([1; 32]);
        let hs = HeaderSync::new(g);
        let mut busy = BlockDownloader::new(0, 10);
        busy.enqueue_blocks(vec![(Hash256::from_bytes([2; 32]), 1)]);
        let idle = BlockDownloader::new(0, 0);
        let mut w = AncestorHeaderWait::default();
        assert_eq!(historical_backfill_drive_mode(&hs, &busy, 0, &w), None, "yields to forward");
        assert_eq!(historical_backfill_drive_mode(&hs, &idle, 0, &w), Some(false), "idle: full");
        w.park(Hash256::from_bytes([3; 32]), 935_419);
        assert_eq!(
            historical_backfill_drive_mode(&hs, &busy, 0, &w),
            Some(true),
            "forward waits on the backfill: headers only, never yield"
        );
        assert_eq!(historical_backfill_drive_mode(&hs, &idle, 0, &w), Some(false));
    }

    /// cfaudit 2026-11-09 (unrequested block buffer): an unrequested body
    /// passes Core's AcceptBlockHeader checks and its unrequested-block test
    /// before it may take a buffer slot.
    #[test]
    fn cffix_unsolicited_block_gate_matches_accept_block() {
        let params = ChainParams::regtest();
        let tip = Hash256([0x11; 32]);
        let side = Hash256([0x22; 32]); // a stored header that is not our tip
        const BITS: u32 = 0x207fffff;
        let mine = |prev: Hash256, want_pow: bool| {
            let mut h = rustoshi_primitives::BlockHeader {
                version: 4,
                prev_block_hash: prev,
                merkle_root: Hash256::ZERO,
                timestamp: 1_700_000_000,
                bits: BITS,
                nonce: 0,
            };
            while rustoshi_consensus::check_proof_of_work(
                h.block_hash().as_bytes(),
                h.bits,
                &params,
            ) != want_pow
            {
                h.nonce += 1;
            }
            h
        };
        let gate_bits = |hdr: &rustoshi_primitives::BlockHeader,
                         known: Vec<Hash256>,
                         have_body: bool,
                         known_invalid: bool,
                         required: Result<Option<u32>, String>| {
            let view = UnsolicitedBlockView {
                tip_hash: tip,
                have_header: move |h: &Hash256| known.contains(h),
                have_body,
                known_invalid,
                expected_bits: move || required.clone(),
            };
            unsolicited_block_gate(hdr, &params, &view)
        };
        let gate = |hdr: &rustoshi_primitives::BlockHeader,
                    known: Vec<Hash256>,
                    have_body: bool,
                    known_invalid: bool| {
            gate_bits(hdr, known, have_body, known_invalid, Ok(Some(BITS)))
        };

        // Extends our tip, header not yet seen, right nBits (audit RU-5, a
        // compact block announced before its header): admitted.
        let good = mine(tip, true);
        assert_eq!(gate(&good, vec![tip, side], false, false), Ok(()));
        // ...and with its header already on the tree: admitted.
        assert_eq!(gate(&good, vec![tip, good.block_hash()], false, false), Ok(()));
        // Snapshot-base carve-out (required bits unknown by design): admitted.
        assert_eq!(gate_bits(&good, vec![tip], false, false, Ok(None)), Ok(()));

        // Off the tree with nBits that is not the required value (a
        // difficulty-1 block on mainnet): dropped and punished, bad-diffbits.
        assert_eq!(
            gate_bits(&good, vec![tip], false, false, Ok(Some(0x1d00ffff))),
            Err(Some(MisbehaviorReason::InvalidBlockHeader))
        );
        // Required nBits cannot be computed: ignored, not buffered.
        assert_eq!(
            gate_bits(&good, vec![tip], false, false, Err("ancestor gap".into())),
            Err(None)
        );
        // On the tree it already passed bad-diffbits: not re-checked.
        assert_eq!(
            gate_bits(&good, vec![tip, good.block_hash()], false, false, Ok(Some(0x1d00ffff))),
            Ok(())
        );

        // Unknown parent: dropped and punished, prev-blk-not-found.
        let orphan = mine(Hash256([0x33; 32]), true);
        assert_eq!(
            gate(&orphan, vec![tip], false, false),
            Err(Some(MisbehaviorReason::ProtocolViolation("prev-blk-not-found".into())))
        );

        // Bad PoW: dropped and punished, before the parent lookup (Core runs
        // CheckBlockHeader before the prev lookup).
        let bad = mine(tip, false);
        assert_eq!(
            gate(&bad, vec![tip], false, false),
            Err(Some(MisbehaviorReason::InvalidBlockHeader))
        );
        assert_eq!(
            gate(&mine(Hash256([0x33; 32]), false), vec![], false, false),
            Err(Some(MisbehaviorReason::InvalidBlockHeader))
        );

        // Already have the body (fAlreadyHave): ignored, not punished. A
        // peer can no longer park already-connected blocks.
        assert_eq!(gate(&good, vec![tip, good.block_hash()], true, false), Err(None));
        // Known invalid: ignored.
        assert_eq!(gate(&good, vec![tip, good.block_hash()], false, true), Err(None));

        // Valid PoW on a known parent that is not our tip (a side branch,
        // or a block further up the header chain): ignored, not buffered --
        // Core processes an unrequested block only with more-or-same work
        // and not too far ahead.
        let off_tip = mine(side, true);
        assert_eq!(gate(&off_tip, vec![tip, side], false, false), Err(None));
        assert_eq!(
            gate(&off_tip, vec![tip, side, off_tip.block_hash()], false, false),
            Err(None)
        );
    }
}

#[cfg(test)]
mod perf_fix2_utxo_bloom_partition_main_tests {
    use super::split_dbcache;

    const MIB: usize = 1024 * 1024;

    #[test]
    fn split_dbcache_enforces_block_cache_floor_at_450_mib_and_preserves_default() {
        // Default 2560 MiB: byte-for-byte 512 MiB RocksDB block cache + 2048 MiB coins cache.
        assert_eq!(split_dbcache(2560), (512 * MIB, 2048 * MIB));

        // Large budgets (>= 1500 MiB): 20% block / 80% coins split preserved byte-for-byte.
        let total_8g = 8192 * MIB;
        assert_eq!(split_dbcache(8192), (total_8g / 5, total_8g - total_8g / 5));

        // Bitcoin Core's `-dbcache=450` default: 20% (90 MiB) thrashed ~280 MiB of
        // CF_UTXO metadata near tip; enforce a 300 MiB block_cache floor while keeping
        // `block + coins == 450 MiB` (150 MiB coins cache) so laptop anon stays bounded.
        assert_eq!(split_dbcache(450), (300 * MIB, 150 * MIB));

        // Intermediate lowered budgets (450..=1500 MiB) hold the 300 MiB block_cache floor
        // and join smoothly with the 20% line at 1500 MiB.
        assert_eq!(split_dbcache(600), (300 * MIB, 300 * MIB));
        assert_eq!(split_dbcache(1000), (300 * MIB, 700 * MIB));
        assert_eq!(split_dbcache(1500), (300 * MIB, 1200 * MIB));

        // Budgets below 450 MiB cap block_cache at 2/3 of clamped total so coins_cache
        // always keeps >= 1/3 of the budget and `block + coins == total` down to 4 MiB.
        assert_eq!(split_dbcache(0), split_dbcache(4));
        assert_eq!(split_dbcache(1), split_dbcache(4));
        let (b4, c4) = split_dbcache(4);
        assert_eq!(b4 + c4, 4 * MIB);
        assert!(b4 >= 2 * MIB && c4 >= MIB, "4 MiB split: block={b4}, coins={c4}");
        assert_eq!(split_dbcache(90), (60 * MIB, 30 * MIB));

        // Upper clamp and monotonicity across the entire domain.
        assert_eq!(split_dbcache(100_000), split_dbcache(65_536));
        let mut prev_block = 0usize;
        let mut prev_coins = 0usize;
        for mib in [4usize, 8, 16, 64, 90, 180, 300, 450, 600, 1000, 1500, 2048, 2560, 4096, 8192, 65_536] {
            let (block, coins) = split_dbcache(mib);
            assert_eq!(block + coins, mib * MIB, "sum invariant broken at {mib} MiB");
            assert!(block >= prev_block, "block_cache decreased at {mib} MiB: {block} < {prev_block}");
            assert!(coins >= prev_coins, "coins_cache decreased at {mib} MiB: {coins} < {prev_coins}");
            prev_block = block;
            prev_coins = coins;
        }
    }
}
