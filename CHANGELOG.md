# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). 

## [Unreleased]

### Changed
- `migrate_to_zewif` now exports each legacy Sapling spending key as its own
  account, keyed by the key's extended full viewing key, with provenance
  `zcashd_sapling_key` and (where the key's metadata records one) its seed
  derivation. The provenance `zcashd_legacy` still identifies only the
  synthesized legacy account. A key gets no account when another key already
  scans with its incoming viewing key: the Sapling receiver key and the
  internal (change) key of a stored UFVK, both of which zcashd also stores in
  the Sapling keystore, and the change key of another stored Sapling key.
  Previously legacy Sapling keys traveled only in the secret store, so a
  viewing-only importer had no account under which to represent them.
- `migrate_to_zewif` now exports a stored UFVK that has no `unifiedaccount`
  record as an account of its own, with provenance `zcashd_orphaned_ufvk` and no
  key source or purpose. zcashd writes the two records separately, so a
  wallet can hold such a UFVK. Previously it was exported under no account,
  and its unified addresses and Orchard notes were attached to the
  synthesized legacy account, which cannot view them. The wallet's
  `unifiedfvk` and `unifiedaccount` records are also read now when it has no
  `unifiedaddrmeta` record; previously they were skipped.
- `migrate_to_zewif` attaches each Sapling address and received note to the
  account whose Sapling viewing key views it: a legacy Sapling key's account,
  or the unified account whose Sapling receiver it is, with the matching key
  scope. Sapling addresses of view-only keys remain on the synthesized legacy
  account, now with scope `Foreign`. Previously all Sapling addresses and
  notes were attached to the synthesized legacy account.

## [0.1.0-rc.7] - 2026-12-11

### Changed
- Migrated to the librustzcash NU8 pre-releases: `zcash_address` 0.15.0-pre.1,
  `zcash_keys` 0.18.0-pre.1, `zcash_primitives` 0.32.0-pre.1, `zcash_protocol`
  0.12.0-pre.1 and `zcash_transparent` 0.13.0-pre.1, together with
  `zcash_encoding` 0.6.0-pre.0, `orchard` 0.17.0-pre.0 and `sapling-crypto`
  0.10.0-pre.0. These requirements are exact.
- MSRV is now 1.91.
- `RegtestActivations::Schedule` replaces `RegtestActivations::Local`. It takes
  the regtest activation schedule as a `zewif::RegtestParams`, a map from
  consensus branch ID to activation height, instead of a `zcash_protocol`
  `LocalNetwork`. A caller no longer needs the `zcash_protocol` version this
  crate is built on, and the schedule can carry an upgrade that version does
  not know. The exported document records the schedule as given.

## [0.1.0-rc.6] - 2026-10-30

### Fixed
- Watch-only P2PK entries (zcashd `importpubkey`) and transparent keypairs are
  now surfaced at the P2PKH address of the public key's serialization as
  stored, matching the key id zcashd computes for it. An uncompressed key was
  previously keyed under its compressed form's address — one the source wallet
  never watched — and a wallet holding both serializations of one key
  collapsed to a single entry, discarding the other.

### Added
- `KeyId::from_pubkey`, the key id of a public key's serialization as stored
  (RIPEMD-160 of SHA-256, zcashd's `CPubKey::GetID()`).
- `MigrateError::UfvkEncoding`, returned when a unified account's UFVK has no
  ZIP 316 encoding. `zcash_keys` 0.17 made UFVK encoding fallible.

### Changed
- Migrated to the librustzcash NU7 release cohort: `zcash_address` 0.14,
  `zcash_keys` 0.17, `zcash_primitives` 0.31, `zcash_protocol` 0.11 and
  `zcash_transparent` 0.11, together with `orchard` 0.16, `sapling-crypto` 0.9,
  `incrementalmerkletree` 0.9, `zcash_encoding` 0.5, `zip32` 0.3, `secp256k1`
  0.33 and `bridgetree` 0.8.
- MSRV is now 1.89.
- The regtest activation schedule exported for `RegtestActivations::Local`
  now includes the NU7 activation height without the
  `zcash_unstable = "nu7"` configuration flag.

## [0.1.0-rc.5] - 2026-08-17

### Fixed
- The regtest activation schedule exported for `RegtestActivations::Local`
  now includes NU6.3 (Ironwood). Previously the schedule stopped at NU6.2, so
  wallet import failed with "Consensus branch ID not known" for transactions
  mined under NU6.3.

## [0.1.0-rc.4] - 2026-08-13

### Added
- Support for parsing pre-Sapling (HD-seedless) wallets, e.g. those created by
  zcashd 1.x. Records that such wallets lack — the address book (`name` /
  `purpose`), keypool (`pool`), `witnesscachesize`, transparent key records
  (`key` / `keymeta`, for watch-only wallets), and the NU5-era
  `orchard_note_commitment_tree` — now parse as empty rather than failing.
  The leniency is bounded by the wallet's own `version` record: a wallet
  last written by zcashd 5.0.0 or later must carry `networkinfo`,
  `orchard_note_commitment_tree`, and transparent key records, and parsing
  fails with the new `Error::MissingExpectedRecords` when such a record set
  is absent, since that proves the file was stripped or corrupted. Below
  that version a dump cannot distinguish a record that never existed from
  one that was stripped, so callers expecting particular contents must
  verify them on the parsed wallet. See the
  `ZcashdParser::parse_dump_with_options` documentation.
- `ZcashdParser::parse_dump_with_options` and `ParseOptions`, whose
  `fallback_network` supplies the wallet's network when it predates the
  `networkinfo` record (zcashd < 5.0.0). Without a `networkinfo` record or a
  fallback network, parsing fails with the new `Error::MissingNetworkInfo`
  instead of guessing the chain; for a 5.0.0+ wallet the missing record is
  reported as `Error::MissingExpectedRecords` and the fallback is never
  substituted.
- `ZcashdDump::records_for_keyname_or_empty`, implementing the parser's
  missing-records policy at the record-lookup layer.

### Changed
- Bumped dependency stack to the `zcash_protocol 0.10` cohort:
  `zcash_protocol` 0.9 → 0.10, `zcash_address` 0.12 → 0.13,
  `zcash_keys` 0.14 → 0.16.1, `zcash_primitives` 0.28 → 0.30,
  `zcash_transparent` 0.8 → 0.10, `orchard` 0.14 → 0.15. The wallet.dat
  binary format is unaffected; these bumps align the crate with the current
  librustzcash release cohort and eliminate the need for downstream
  consumers to maintain a versioned `zcash_protocol` alias.
- `ZcashdWallet::witnesscachesize` now returns `Option<i64>`, as the record is
  absent from wallets never touched by a witness-caching zcashd version.
- A truncated `orchard_note_commitment_tree` record is now reported as a parse
  error instead of causing a panic.
- A key record set whose metadata record set is missing or of a different
  size — `key` without `keymeta` or vice versa, and likewise the Sapling and
  Sprout pairs — now fails with `Error::MismatchedKeyMetadata` instead of a
  generic "keyname not found" error, as the asymmetry is evidence of a
  stripped or hand-modified wallet.

### Fixed
- A regtest wallet's unified full viewing keys and unified addresses are now
  encoded with regtest HRPs (`uviewregtest…`, `uregtest…`) when the caller
  supplies `RegtestActivations` to `migrate_to_zewif`, instead of the testnet
  HRPs that importers decoding against regtest parameters reject. Without
  supplied activations they are still encoded as for the test network, matching
  the wallet's transparent addresses.

## [0.1.0-rc.3] - 2026-07-17

### Changed
- Updated to `zewif 1.0.0-rc.3` that removes the leading magic bytes in favor
  of self-describing CBOR, with an identifying tag registered via the RFC 8949
  §9.2 process.

## [0.1.0-rc.2] - 2026-07-11

### Added
- Support for decrypting the key material of passphrase-encrypted `zcashd`
  wallets on export. `ZcashdParser::parse_dump_with_policy` takes an
  `EncryptedKeyPolicy` to either decrypt the encrypted key records with a
  supplied passphrase, reject an encrypted wallet, or skip its encrypted
  records and migrate only the plaintext data.

### Changed
- Updated to `zewif 1.0.0-rc.2`, which flattens the tagged-union wire encoding
  to `[variant-id, body?]`. Exported documents use the revised encoding;
  documents produced against `zewif 1.0.0-rc.1` do not decode with this
  version.

## [0.1.0-rc.1] - 2026-07-11

Initial release candidate. This provides decoding from the historic zcashd
wallet.dat file format into the Zcash Wallet Interchange Format. The
serialization format used by this crate should not be considered stable until
the final zewif-1.0 release has been published.


