# Changelog

## [Unreleased]

### Consensus and script
- Evaluate the P2SH `redeemScript` before the witness branch; align `CHECKMULTISIG` empty-signature key checks, `NOP2`/`NOP3`, `LOW_S` overflow, and O(1) tapscript `IF`/`ELSE`/`ENDIF` condition-stack handling with Bitcoin Core.
- Check block weight after witness malleation, validate side-branch block bodies before storing them, and enforce BIP-94 timewarp and `GetNextWorkRequired` difficulty checks on both P2P and `--import-blocks` paths.
- Match Core's signet `powLimit`, testnet4 genesis block, and `SetCompact`/`GetCompact` arithmetic; precompute BIP-143/BIP-341 sighash digests once per transaction.
- Enforce time-based BIP-68 sequence locks using each coin's connecting-branch median time past on connect and reorg; refuse low-work blocks without marking them invalid; flag failed block descendants and disconnect before marking failed in `invalidateblock`.
- Add `swiftsync-pass` subcommand for offline range validation.

### Mempool and policy
- Classify bare P2PK as standard and unwrap P2SH `scriptSig` with `EvalScript`; stage RBF and TRUC evictions until all mempool checks pass; run TRUC sibling eviction through the RBF conflict set and support TRUC child replacement.
- Match Core's cluster linearization order (`getrawmempool`, `getblocktemplate`), sigop-adjusted vsize/weight in package RBF, feerate diagram checks, and bounded orphanage eviction FIFO.
- Re-add disconnected transactions per block on reorg/`invalidateblock` and evict mempool spenders of disconnected coinbases.

### Storage, pruning, and sync
- Store block bodies and undo records in append-only flat files (`blocks/blk*.dat`, `blocks/rev*.dat`) with dual-read fallback for legacy RocksDB datadirs, and byte-cap the block downloader.
- Partition `CF_UTXO` RocksDB bloom/index blocks and apply a 300 MiB RocksDB block-cache floor when `--dbcache` is lowered.
- Fix `--prune=1` manual-only mode so it never auto-prunes, and stop advertising `NODE_NETWORK` when pruned.
- Serialize chainstate writers under one chain lock, run `gettxoutsetinfo` and `size_on_disk` walks off the state lock, stream-discard oversized snapshot scripts, and stop height-index rewrites at the fork point on reorgs.

### P2P and networking
- Derive all connection caps from `--maxconnections` (default 125) like Core, select outbound peers from bucketed addrman, bound addrman flat stores, and relay only fresh received addresses.
- Harden BIP-152 compact blocks (serve within depth cap on validated fresh tips, bound decoding and state), bound unrequested block buffers and peer event lanes, validate header batches before advancing the header tip, and discourage misbehaving peers in memory instead of persisting 24-hour bans.
- Add `--externalip` and `--discover` for self-address advertisement, exempt manual and feeler peers from chain-sync eviction, and bind the Prometheus metrics endpoint to `127.0.0.1` by default with idle timeouts and connection limits.

### RPC and wallet
- Align error codes (`-3`, `-22`, and others) and strict raw-transaction decoding across `decoderawtransaction`, `sendrawtransaction`, and `testmempoolaccept`; support boolean verbosity and verbosity 3 (`vin[].prevout`) on `getblock`; align `stop`, `gettxoutsetinfo`, `scantxoutset`, `getpeerinfo`, `getblocktemplate`, and regtest `initialblockdownload` with Core.
- Harden wallet security: prevent locked wallets from deriving from a zero-seed placeholder, refuse `sethdseed` on locked encrypted wallets, cover archived seeds across `backupwallet`/`encryptwallet`/passphrase changes, keep imported secrets out of `wallet.sqlite`, and never delete an existing `backupwallet` destination.
- Align `getwalletinfo`, `listunspent` (skip immature coinbases), `sendtoaddress` (require a fee estimate or `--fallbackfee`), and `submitblock` wallet crediting with Core.

### Documentation and tests
- Rewrite `README.md` and add operator documentation (`docs/building.md`, `docs/running.md`, `docs/rpc.md`, `docs/status.md`, `docs/architecture.md`).
- Expand workspace unit and integration test coverage across consensus, mempool, storage, P2P, RPC, and wallet.

## v1.0.2 — 2026-09-12

Changes since `v1.0.1`:

- feat: `--no-historical-backfill` / `HASHHOG_DISABLE_HISTORICAL_BACKFILL=1` skip genesis→snapshot-base P2P backfill so `--load-snapshot` forward sync owns the peer
- fix(net): historical backfill after `--load-snapshot` yields to forward header-sync and block download (no more 0-getdata stall at the snapshot base)
- feat(consensus): `--par` sizes the script-check pool like Core (`-par=0` auto, `=1` serial, cap 15 extra workers); 128-item batches; 1-vs-N accept/reject identity
- fix(rpc): `pruneheight` is the lowest height with a local block body, not the height-index floor; rebuild height→hash from stored bodies; `getblockhash` names a missing index instead of claiming pruned data
- feat: background backfill of genesis→snapshot-base after `--load-snapshot` (headers+bodies into the height index; `getblockhash(1)` / `pruned:false` once the hole closes)
- feat(rpc): script-verification counter on getchainstates (`script_checks`)
- feat(net): single `--connect` peer defaults to 128 in-flight (was 16; `HASHHOG_BLOCKS_IN_FLIGHT_PER_PEER` still overrides) and refills on receipt
- 6b17c37f test: make every zmq pub/sub test deterministic
- c336b9eb chore: gitignore crates/rpc/banlist.json
- cae549a7 test: make zmq pub/sub rawtx deterministic
- 435ceefd test: close the 33 unit-test failures blocking v1.0.2
- 1624a17a fix: loadtxoutset activates the snapshot tip and persists it
- 319b8ffa docs: split the changelog — v1.0.1 shipped 2026-09-07, v1.0.2 is what is new since
- a74be105 feat(net): `HASHHOG_BLOCKS_IN_FLIGHT_PER_PEER` — raise the per-peer cap for a single replay feeder
- b6781578 fix(rpc): error/shape parity vs Core (`gettxoutsetinfo`, `addnode`, `clearbanned`, `getnettotals.uploadtarget`, `getnetworkhashps`, `getblocktemplate`)
- 7d4d7972 fix: an assumeutxo entry identical to a built-in anchor is a confirmation, not a collision

## v1.0.1 — 2026-09-07

Changes since `v1.0.0`:

- 5e1689a3 docs: say the cited paths are private before the claims that rest on them
- 1261e48b fix: SIGTERM was permanently lost while the node was syncing
- fd1197a7 fix: force-flush the chainstate before hashing the UTXO set
- edcf6016 fix: emit the assumevalid-disable banner where it can be seen
- 7f36021d feat: HASHHOG_UNSAFE_SNAPSHOT_HEIGHT — accept an un-anchored UTXO snapshot
