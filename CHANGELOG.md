# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). 

## [Unreleased]

### Changed
- `migrate_to_zewif` no longer exports an account for a Sapling spending key
  that is the internal (change) key of an exported view-only Sapling key. The
  view-only account already scans with that incoming viewing key, and an
  importer that records one owning account per note could attribute a payment
  to that address to either account. The spending key is still exported in
  the secret store. Previously both keys got an account.

## [0.1.0-rc.9] - 2026-12-16

### Added
- `ZcashdWallet::mnemonic_seed`, which returns the wallet's recorded mnemonic
  together with the seed and ZIP 32 seed fingerprint derived from its phrase,
  as a `zcashd_wallet::MnemonicSeed`. It returns
  `zcashd_wallet::MnemonicSeedError` when the wallet's mnemonic HD chain
  record stores a different fingerprint.
- `Error::InvalidMnemonic`, which parsing returns when a plaintext or
  decrypted mnemonic phrase is invalid in its recorded language.
- `Error::SaplingViewingKeyMismatch`, which parsing returns when the
  plaintext viewing key of a `csapzkey` record does not derive the incoming
  viewing key the record is stored under.
- `Error::MnemonicFingerprintMismatch`, which parsing returns when a
  `mnemonicphrase` or `cmnemonicphrase` record is not keyed by the
  fingerprint of the seed its phrase derives. zcashd rejects such a record
  as corrupt.
- `MigrateError::MnemonicSeed`, which `migrate_to_zewif` returns when
  `ZcashdWallet::mnemonic_seed` fails.
- `MigrateError` variants `LegacyAccountDerivation` and
  `LegacyAccountUfvkEncoding`.
- `Error::LegacySeedFingerprintMismatch`.
- `Error::UfvkFingerprintMismatch`, which parsing returns when a `unifiedfvk`
  record is not keyed by the zcashd fingerprint of the key's canonical
  encoding.
- `Error::UfvkNetworkMismatch`, which parsing returns when a `unifiedfvk`
  record's key is encoded for a different network than the wallet's.

### Changed
- `migrate_to_zewif` now exports each legacy Sapling spending key as its own
  account, keyed by the key's extended full viewing key, with provenance
  `zcashd_sapling_key` and, if an exported seed reproduces the extended full
  viewing key at the recorded path, its seed derivation. The provenance
  `zcashd_legacy` still identifies only the synthesized legacy account. A key
  gets no account when an exported UFVK or Sapling spending account already
  scans with its incoming viewing key. This covers the receiver and change
  keys of a stored UFVK, both of which zcashd stores in the Sapling keystore,
  and the change key of another exported Sapling spending account.
  Previously legacy Sapling keys traveled only in the secret store, so a
  viewing-only importer had no account under which to represent them.
- `migrate_to_zewif` now exports each standalone Sapling extended full viewing
  key as its own account, with provenance `zcashd_sapling_viewing_key`.
  This includes keys imported with `z_importviewingkey` and plaintext viewing
  keys from `csapzkey` records when the encrypted spending keys are skipped.
  A key from a `csapzkey` record carries its seed derivation and purpose
  `Spending` if an exported seed reproduces the extended full viewing key at
  the recorded path. Otherwise the account has key source `Imported` and
  purpose `ViewOnly`.
  A viewing key gets no account when an exported account already scans with
  its incoming viewing key (including the internal scope of another
  view-only account). Previously
  these keys had no account, and their addresses and notes were attached to
  the synthesized legacy account, which cannot view them.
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
  a view-only Sapling viewing key's account, or the unified account whose
  Sapling receiver it is, with the matching key scope. Previously all Sapling
  addresses and notes were attached to the synthesized legacy account.
- The synthesized legacy account now carries the unified full viewing key
  derived from the post-v4.7.0 mnemonic seed at ZIP 32 account `0x7FFFFFFF`
  (the identifier zcashd reserves for legacy transparent addresses derived
  from system randomness), where the mnemonic — or, for a pre-mnemonic
  wallet, the mnemonic zcashd's upgrade would derive from its legacy HD
  seed — is recoverable. The derived mnemonic must match the fingerprints in
  the wallet's `mnemonichdchain` record and in the record key of a skipped
  `cmnemonicphrase`, whenever those records are present. If the mnemonic
  cannot be recovered, the account is exported as a bare transparent address
  set, and any raw legacy seed is still exported.
- A regtest wallet's unified full viewing keys and unified addresses are now
  encoded with regtest HRPs whether or not the caller supplies
  `RegtestActivations`, because the exported document declares the regtest
  network. Previously they were encoded as for the test network when no
  activation schedule was supplied, and an importer decoding them with
  regtest parameters rejected them.
- A transparent address whose key zcashd derived from the mnemonic seed is
  now attached to the account that derives it: a unified account for the
  transparent receiver of one of its unified addresses, or the synthesized
  legacy account for a legacy address. The derivation recorded on the
  address is therefore relative to its account's viewing key, and it is
  recorded only when that viewing key derives the address's public key
  there. Any other key is attached to the legacy account as an imported
  key. Previously every transparent address was attached to the legacy
  account, including a unified account's receivers, whose recorded
  derivation the legacy account's viewing key does not reproduce.
- The exported mnemonic seed's fingerprint is now derived from the wallet's
  recorded mnemonic phrase, which is validated against the wordlist of its
  recorded language when the wallet is parsed. `migrate_to_zewif` fails when
  the wallet's mnemonic HD chain record stores a different fingerprint.
- Transparent addresses now carry their public keys whenever the wallet
  holds them, not only for watch-only imports. The public key is the
  transparent key's viewing half; a viewing-only import (which strips the
  secret store) needs it to register the address for watching.
- `ZcashdWallet::sapling_extended_full_viewing_keys` now includes the
  plaintext viewing key of each `csapzkey` record when the encrypted spending
  keys are skipped. Such a key that conflicts with a `sapextfvk` record under
  the same incoming viewing key is rejected with
  `Error::DuplicateSaplingExtFvk`.
- A wallet whose `mnemonicphrase` and `cmnemonicphrase` records are keyed by
  different fingerprints is rejected with `Error::InconsistentKeyEncryption`.
  zcashd keeps the plaintext record when it encrypts, so both are present in
  an encrypted wallet and name the same seed.

### Fixed
- With `EncryptedKeyPolicy::Reject` or `Decrypt`, an encrypted seed record
  without a master key returns `Error::EncryptedWalletRequiresPassphrase`
  even when a matching plaintext seed record is present. `Skip` still
  recovers the plaintext seed.
- `EncryptedKeyPolicy::Skip` requires the matching `sapzkeymeta` record for each
  `csapzkey`, just as decryption does. Unmatched metadata is reported as
  unparsed.
- A wallet that holds a legacy `wkey` record now parses. The record was read
  as a bare private key with a checksum, but zcashd stores a `CWalletKey`
  there: a version, the private key without a checksum, two timestamps and a
  comment. Parsing such a wallet failed. A `wkey` whose private key does not
  derive the public key it is stored under is rejected, as zcashd rejects it.
- `migrate_to_zewif` now attaches a transparent address for a spendable key
  that zcashd holds only in a legacy `wkey` record. Its private key was
  already exported in the secret store, but no account carried its address
  or public key.
- `migrate_to_zewif` recovers the missing default address of a Sapling
  spending key from legacy zcashd, even if another address for the same key
  is recorded. This also applies under `EncryptedKeyPolicy::Skip`, using
  the plaintext viewing key and metadata from the wallet.
- The legacy HD seed of an unencrypted wallet is now parsed. The `hdseed`
  record is keyed by the seed's fingerprint, but it was looked up as a
  keyname-only singleton, which never matches; every unencrypted wallet
  therefore reported its legacy HD seed as absent, and exports omitted the
  seed from the secret store. This includes a wallet that zcashd v4.6 or
  earlier encrypted, which keeps its `hdseed` record next to the `chdseed`
  one: under `EncryptedKeyPolicy::Skip` its legacy HD seed is now read
  without a passphrase, and under `Decrypt` the plaintext seed is used and
  the encrypted one is checked against the same fingerprint. A wallet whose
  two records are keyed by different fingerprints is rejected with
  `Error::InconsistentKeyEncryption`. A legacy HD seed record, plaintext or
  decrypted, that is not keyed by the fingerprint of its seed is rejected
  with `Error::LegacySeedFingerprintMismatch`, as zcashd rejects it.

## [0.1.0-rc.8] - 2026-12-14

### Changed
- Migrated to the final releases of the librustzcash NU8 crates:
  `zcash_address` 0.15, `zcash_keys` 0.18, `zcash_primitives` 0.32,
  `zcash_protocol` 0.12 and `zcash_transparent` 0.13, together with
  `zcash_encoding` 0.6, `orchard` 0.17 and `sapling-crypto` 0.10. These
  requirements are no longer exact, so a compatible patch release of any of
  them can be used without a new release of this crate.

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


