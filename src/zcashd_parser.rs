use ::sapling::zip32::ExtendedFullViewingKey;
use hex::ToHex as _;
use secrecy::SecretVec;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
};
use zcash_protocol::consensus::NetworkType;
use zeroize::Zeroizing;
use zewif::{
    Bip39Mnemonic, Data, LegacySeed, Network, SeedFingerprint, TxId,
    sapling::SaplingIncomingViewingKey,
};

use crate::{
    DBValue, Error, ZcashdDump, ZcashdWallet,
    migrate::primitives::address_network_from_zewif,
    parse,
    parser::prelude::*,
    zcashd_dump::DBKey,
    zcashd_wallet::{
        Address, BlockLocator, ClientVersion, DecodedUfvk, DecryptionError, KeyMetadata,
        MasterKeyParams, MnemonicHDChain, MnemonicSeed, NetworkInfo, RecipientAddress,
        RecipientMapping, UfvkFingerprint, UnifiedAccountMetadata, UnifiedAccounts,
        UnifiedAddressMetadata, WalletMnemonic, decrypt_master_key, decrypt_secret,
        orchard::OrchardNoteCommitmentTree,
        sapling::{SaplingKey, SaplingKeys, SaplingZPaymentAddress},
        sprout::{SproutKeys, SproutPaymentAddress, SproutSpendingKey},
        transparent::{
            KeyPair, KeyPoolEntry, Keys, PrivKey, PubKey, ScriptId, WalletKey, WalletKeys,
            WatchScript,
        },
        u252,
    },
};
use zewif::Script;

/// How to handle encrypted key material (`mkey`/`ckey`/`csapzkey`/`czkey`/
/// `cmnemonicphrase`/`chdseed`) when parsing a `zcashd` wallet.
///
/// The variants correspond to the three ways a caller can approach an
/// (encrypted or unencrypted) `wallet.dat`.
#[derive(Default)]
pub enum EncryptedKeyPolicy {
    /// Require the wallet to be unencrypted: fail with
    /// [`Error::EncryptedWalletRequiresPassphrase`] if any encrypted key
    /// material is present. This is the default ([`ZcashdParser::parse_dump`]).
    #[default]
    Reject,

    /// Decrypt encrypted key material with the given wallet passphrase, failing
    /// (with [`Error::WrongWalletPassphrase`] or a [`DecryptionError`]) if
    /// decryption does not succeed. A passphrase supplied for an unencrypted
    /// wallet is simply unused.
    Decrypt(SecretVec<u8>),

    /// Skip any encrypted key material, retaining the plaintext portions of
    /// the wallet.
    /// For a caller who has lost their passphrase but still wants to recover
    /// everything the wallet holds in the clear (viewing keys, addresses,
    /// transactions, and any plaintext seeds).
    Skip,
}

/// Options controlling how a wallet dump is parsed.
///
/// The default is non-strict parsing that requires an unencrypted wallet
/// ([`EncryptedKeyPolicy::Reject`]) and no fallback network.
///
/// Under every combination of options, record kinds absent from the dump
/// parse as empty rather than erroring; see
/// [`ZcashdParser::parse_dump_with_options`].
#[derive(Default)]
pub struct ParseOptions {
    strict: bool,
    policy: EncryptedKeyPolicy,
    fallback_network: Option<Network>,
}

impl ParseOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an unparseable transaction record fails the parse (`true`)
    /// or is reported and skipped (`false`, the default).
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// How to handle encrypted key material; see [`EncryptedKeyPolicy`].
    pub fn encrypted_key_policy(mut self, policy: EncryptedKeyPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The network to assume for a wallet that predates the `networkinfo`
    /// record (written since zcashd 5.0.0).
    ///
    /// A wallet's own `networkinfo` record is authoritative and this value is
    /// then ignored; without either, parsing fails with
    /// [`Error::MissingNetworkInfo`] rather than silently guessing the chain
    /// the wallet belongs to.
    pub fn fallback_network(mut self, network: Network) -> Self {
        self.fallback_network = Some(network);
        self
    }
}

/// The combined version integer of zcashd 5.0.0, the first release to write
/// `networkinfo` and `orchard_note_commitment_tree` records and whose
/// (mnemonic-HD) wallets always carry transparent key material. A wallet
/// whose own `version` record is at least this value must contain those
/// record kinds, so their absence is corruption rather than age.
const ZCASHD_5_0_0: u32 = 5_000_000;

pub struct ZcashdParser<'a> {
    pub dump: &'a ZcashdDump,
    pub unparsed_keys: RefCell<HashSet<DBKey>>,
    pub strict: bool,
    /// How to handle encrypted key material.
    policy: EncryptedKeyPolicy,
    /// The network to assume when the wallet has no `networkinfo` record.
    fallback_network: Option<Network>,
}

impl<'a> ZcashdParser<'a> {
    /// Parse a wallet dump, requiring it to be unencrypted
    /// ([`EncryptedKeyPolicy::Reject`]): an encrypted wallet fails with
    /// [`Error::EncryptedWalletRequiresPassphrase`]. Use
    /// [`Self::parse_dump_with_policy`] to decrypt or skip encrypted keys.
    pub fn parse_dump(dump: &ZcashdDump, strict: bool) -> Result<(ZcashdWallet, HashSet<DBKey>), Error> {
        Self::parse_dump_with_policy(dump, strict, EncryptedKeyPolicy::Reject)
    }

    /// Parse a wallet dump, handling encrypted key material according to
    /// `policy` (decrypt with a passphrase, reject, or skip).
    pub fn parse_dump_with_policy(
        dump: &ZcashdDump,
        strict: bool,
        policy: EncryptedKeyPolicy,
    ) -> Result<(ZcashdWallet, HashSet<DBKey>), Error> {
        Self::parse_dump_with_options(
            dump,
            ParseOptions::new().strict(strict).encrypted_key_policy(policy),
        )
    }

    /// Parse a wallet dump according to the given [`ParseOptions`].
    ///
    /// This is the fully general entry point; use it when parsing a wallet
    /// that predates the `networkinfo` record (zcashd 5.0.0), whose network
    /// must be supplied via [`ParseOptions::fallback_network`].
    ///
    /// # Missing records
    ///
    /// This is a recovery and interchange tool, so the parser (through any of
    /// its entry points) treats a record kind that is absent from the dump as
    /// empty (or `None`) rather than as an error. Absence is usually
    /// legitimate — a pre-Sapling wallet has no `orchard_note_commitment_tree`,
    /// an encrypted wallet holds `ckey` records in place of `key` — and a
    /// dump cannot distinguish a record that never existed from one that was
    /// stripped. Two cross-checks bound that leniency:
    ///
    /// - The wallet's own `version` record: record kinds that every wallet
    ///   written by zcashd 5.0.0 or later carries (`networkinfo`,
    ///   `orchard_note_commitment_tree`, and transparent key material) must
    ///   be present when the version implies them, else parsing fails with
    ///   [`Error::MissingExpectedRecords`].
    /// - Key/metadata symmetry: a key record set whose metadata record set
    ///   is missing or of a different size (e.g. `key` without `keymeta`)
    ///   fails with [`Error::MismatchedKeyMetadata`].
    ///
    /// Beyond that, a caller who expects particular contents must verify
    /// them on the parsed wallet; the parser only guarantees that the
    /// records that *are* present are consistent. The network is never
    /// guessed: see [`ParseOptions::fallback_network`].
    pub fn parse_dump_with_options(
        dump: &ZcashdDump,
        options: ParseOptions,
    ) -> Result<(ZcashdWallet, HashSet<DBKey>), Error> {
        let parser = ZcashdParser::new(dump, options);
        parser.parse()
    }

    fn new(dump: &'a ZcashdDump, options: ParseOptions) -> Self {
        let unparsed_keys = RefCell::new(dump.records().keys().cloned().collect());
        Self {
            dump,
            unparsed_keys,
            strict: options.strict,
            policy: options.policy,
            fallback_network: options.fallback_network,
        }
    }

    /// Whether the caller asked to skip (rather than decrypt or reject)
    /// encrypted key material.
    fn skip_encrypted(&self) -> bool {
        matches!(self.policy, EncryptedKeyPolicy::Skip)
    }

    /// Mark every record of the given key types as handled, so that skipped
    /// encrypted records are not reported as unparsed.
    fn mark_records_parsed(&self, keynames: &[&str]) -> Result<(), Error> {
        for keyname in keynames {
            for key in self.dump.records_for_keyname_or_empty(keyname)?.keys() {
                self.mark_key_parsed(key);
            }
        }
        Ok(())
    }

    /// Handle an encrypted record set that cannot be decrypted (no passphrase):
    /// in [`EncryptedKeyPolicy::Skip`] mode, mark the given record types handled
    /// and return `Ok`; otherwise fail. Only reached in `Skip` mode or for a
    /// malformed wallet, since `Reject` fails earlier and `Decrypt` supplies a
    /// key.
    fn skip_or_reject_encrypted(&self, keynames: &[&str]) -> Result<(), Error> {
        if !self.skip_encrypted() {
            return Err(Error::EncryptedWalletRequiresPassphrase);
        }
        self.mark_records_parsed(keynames)
    }

    // Keep track of which keys have been parsed
    fn mark_key_parsed(&self, key: &DBKey) {
        self.unparsed_keys.borrow_mut().remove(key);
    }

    fn value_for_keyname(&self, keyname: &str) -> Result<&DBValue, Error> {
        let key = self.dump.key_for_keyname(keyname);
        self.mark_key_parsed(&key);
        Ok(self.dump.value_for_keyname(keyname)?)
    }

    fn parse(&self) -> Result<(ZcashdWallet, HashSet<DBKey>), Error> {
        // When the wallet is encrypted, derive its master key from the
        // passphrase; the transparent, Sapling, mnemonic, and legacy-seed
        // parsers below use it to decrypt their `c`-prefixed record variants.
        let master_key = self.derive_master_key()?;
        let master_key = master_key.as_deref();

        //
        // Since version 3
        //

        // ~~acc~~: Removed in 4.5.0
        // ~~acentry~~: Removed in 4.5.0

        // **bestblock**: Empty in 6.0.0
        let bestblock = self.parse_block_locator("bestblock")?;

        // ~~**chdseed**~~: Removed in 5.0.0

        // ckey

        // csapzkey

        // cscript
        let cscripts = self.parse_cscripts()?;

        // czkey

        // **defaultkey**
        let default_key = self.parse_default_key()?;

        // destdata

        // **hdchain**

        // hdseed
        let legacy_hd_seed = self.parse_hdseed(master_key)?;

        // **version**: parsed out of alphabetical order because the writing
        // client's version determines which record kinds must exist (see
        // `parse_keys`, `parse_network_info`, and
        // `parse_orchard_note_commitment_tree`).
        let client_version = self.parse_client_version("version")?;

        // key
        // keymeta
        let keys = self.parse_keys(master_key, client_version)?;

        // **minversion**
        let min_version = self.parse_client_version("minversion")?;

        // **mkey**

        // name
        let address_names = self.parse_address_names()?;

        // **orderposnext**
        let orderposnext = self.parse_opt_i64("orderposnext")?;

        // pool
        let key_pool = self.parse_key_pool()?;

        // purpose
        let address_purposes = self.parse_address_purposes()?;

        // sapzaddr
        let sapling_z_addresses = self.parse_sapling_z_addresses()?;

        // sapzkey, csapzkey
        let sapling_keys = self.parse_sapling_keys(master_key)?;

        // sapextfvk and the plaintext viewing keys of skipped csapzkey records
        let sapling_extended_full_viewing_keys = self.parse_sapling_extended_full_viewing_keys()?;
        let skipped_sapling_key_metadata = self.parse_skipped_sapling_key_metadata()?;

        // tx
        let transactions = self.parse_transactions(self.strict)?;

        // vkey

        // watchs
        let watch_scripts = self.parse_watch_scripts()?;

        // **witnesscachesize**
        let witnesscachesize = self.parse_opt_i64("witnesscachesize")?;

        // wkey
        let wallet_keys = self.parse_wallet_keys()?;

        // zkey
        // zkeymeta
        let sprout_keys = self.parse_sprout_keys(master_key)?;

        //
        // Since version 5
        //

        // **networkinfo**
        let network_info = self.parse_network_info(client_version)?;

        // **orchard_note_commitment_tree**
        let orchard_note_commitment_tree =
            self.parse_orchard_note_commitment_tree(client_version)?;

        // unifiedaccount

        // unifiedfvk

        // unifiedaddrmeta
        let unified_accounts =
            self.parse_unified_accounts(address_network_from_zewif(network_info.network()))?;

        // **mnemonicphrase**
        let mnemonic_phrase = self.parse_mnemonic_phrase(master_key)?;

        // **cmnemonicphrase**

        // **mnemonichdchain**
        let mnemonic_hd_chain = self.parse_mnemonic_hd_chain()?;

        // recipientmapping
        let send_recipients = self.parse_send_recipients()?;

        //
        // Since version 6
        //

        // **bestblock_nomerkle**
        let bestblock_nomerkle = self.parse_opt_block_locator("bestblock_nomerkle")?;

        let wallet = ZcashdWallet::new(
            address_names,
            address_purposes,
            bestblock_nomerkle,
            bestblock,
            client_version,
            cscripts,
            default_key,
            key_pool,
            keys,
            min_version,
            legacy_hd_seed,
            mnemonic_hd_chain,
            None,
            network_info,
            orchard_note_commitment_tree,
            orderposnext,
            sapling_extended_full_viewing_keys,
            sapling_keys,
            sapling_z_addresses,
            send_recipients,
            sprout_keys,
            wallet_keys,
            transactions,
            unified_accounts,
            watch_scripts,
            witnesscachesize,
        )
        .with_parsed_mnemonic(mnemonic_phrase)
        .with_skipped_sapling_key_metadata(skipped_sapling_key_metadata);

        Ok((wallet, self.unparsed_keys.borrow().clone()))
    }

    fn parse_i64(&self, keyname: &str) -> Result<i64, Error> {
        let value = self.value_for_keyname(keyname)?;
        Ok(parse!(buf = value, i64, format!("i64 for keyname: {}", keyname))?)
    }

    fn parse_opt_i64(&self, keyname: &str) -> Result<Option<i64>, Error> {
        if self.dump.has_value_for_keyname(keyname) {
            self.parse_i64(keyname).map(Some)
        } else {
            Ok(None)
        }
    }

    fn parse_client_version(&self, keyname: &str) -> Result<ClientVersion, Error> {
        let value = self.value_for_keyname(keyname)?;
        Ok(parse!(
            buf = value,
            ClientVersion,
            format!("client version for keyname: {}", keyname)
        )?)
    }

    fn parse_block_locator(&self, keyname: &str) -> Result<BlockLocator, Error> {
        let value = self.value_for_keyname(keyname)?;
        Ok(parse!(
            buf = value,
            BlockLocator,
            format!("block locator for keyname: {}", keyname)
        )?)
    }

    fn parse_opt_block_locator(&self, keyname: &str) -> Result<Option<BlockLocator>, Error> {
        if self.dump.has_value_for_keyname(keyname) {
            self.parse_block_locator(keyname).map(Some)
        } else {
            Ok(None)
        }
    }

    fn parse_keys(
        &self,
        master_key: Option<&[u8; 32]>,
        client_version: ClientVersion,
    ) -> Result<Keys, Error> {
        // Plaintext `key` and encrypted `ckey` records are mutually exclusive:
        // zcashd erases the plaintext record when it writes the encrypted one
        // (`CWalletDB::WriteCryptedKey`). Refuse a wallet that somehow has both,
        // rather than silently parsing only the plaintext set.
        if self.dump.has_keys_for_keyname("key") && self.dump.has_keys_for_keyname("ckey") {
            return Err(Error::InconsistentKeyEncryption { keyname: "key" });
        }
        // An encrypted wallet stores its transparent keys as `ckey` records
        // (pubkey -> encrypted scalar) instead of plaintext `key` records; the
        // per-key `keymeta` is retained unencrypted in both cases.
        if !self.dump.has_keys_for_keyname("key") && self.dump.has_keys_for_keyname("ckey") {
            return match master_key {
                Some(master_key) => self.parse_encrypted_keys(master_key),
                None => {
                    self.skip_or_reject_encrypted(&["ckey", "keymeta"])?;
                    Ok(Keys::new(HashMap::new()))
                }
            };
        }

        let key_records = self.dump.records_for_keyname_or_empty("key")?;
        let keymeta_records = self.dump.records_for_keyname_or_empty("keymeta")?;
        // A key set of one size with a metadata set of another — including
        // either set being absent entirely — is evidence of a stripped or
        // hand-modified wallet; refuse rather than guess which set to trust.
        if key_records.len() != keymeta_records.len() {
            return Err(Error::MismatchedKeyMetadata {
                keyname: "key",
                metadata_keyname: "keymeta",
            });
        }
        if key_records.is_empty() {
            // Transparent key material can be legitimately absent only from a
            // pre-5.0.0 wallet (fresh or pure watch-only); a mnemonic-HD
            // (5.0.0+) wallet always carries it, so absence there means the
            // records were stripped or lost.
            if client_version.version() >= ZCASHD_5_0_0 {
                return Err(Error::MissingExpectedRecords {
                    keyname: "key",
                    version: client_version,
                });
            }
            return Ok(Keys::new(HashMap::new()));
        }
        let mut keys_map = HashMap::new();
        for (key, value) in key_records {
            let pubkey = parse!(buf = &key.data, PubKey, "pubkey")?;
            let privkey = parse!(buf = value.as_data(), PrivKey, "privkey")?;
            let metakey = DBKey::new("keymeta", &key.data);
            let metadata_binary = self
                .dump
                .value_for_key(&metakey)?;
            let metadata = parse!(buf = metadata_binary, KeyMetadata, "metadata")?;
            let keypair = KeyPair::new(pubkey.clone(), privkey.clone(), metadata)?;
            keys_map.insert(pubkey, keypair);

            self.mark_key_parsed(&key);
            self.mark_key_parsed(&metakey);
        }
        Ok(Keys::new(keys_map))
    }

    /// Decrypt the transparent `ckey` records of an encrypted wallet into the
    /// same `Keys` structure the plaintext `key` path produces. Each record's
    /// AES IV is the double-SHA-256 of the (unencrypted) public key stored in
    /// the record's BDB key.
    fn parse_encrypted_keys(&self, master_key: &[u8; 32]) -> Result<Keys, Error> {
        let mut keys_map = HashMap::new();
        for (key, value) in self.dump.records_for_keyname("ckey")? {
            let pubkey = parse!(buf = &key.data, PubKey, "pubkey")?;
            let ciphertext = parse!(buf = value.as_data(), Data, "ckey ciphertext")?;

            let metakey = DBKey::new("keymeta", &key.data);
            let metadata_binary = self.dump.value_for_key(&metakey)?;
            let metadata = parse!(buf = metadata_binary, KeyMetadata, "metadata")?;

            let iv = sha256d(pubkey.as_slice());
            let scalar = decrypt_secret(master_key, ciphertext.as_slice(), &iv)?;
            let scalar: [u8; 32] = scalar
                .as_slice()
                .try_into()
                .map_err(|_| Error::WrongWalletPassphrase)?;

            // Confirm the decrypted scalar actually derives the record's public
            // key, so a corrupt `ckey` record is rejected rather than silently
            // recovered as an incorrect key (mirrors zcashd's `DecryptKey` ->
            // `CKey::VerifyPubKey`). The passphrase itself was already confirmed
            // while deriving the master key.
            if !derived_pubkey_matches(&scalar, &pubkey) {
                return Err(Error::CorruptedEncryptedKey { keyname: "ckey" });
            }

            let keypair = KeyPair::from_decrypted_scalar(pubkey.clone(), &scalar, metadata);
            keys_map.insert(pubkey, keypair);

            self.mark_key_parsed(&key);
            self.mark_key_parsed(&metakey);
        }
        Ok(Keys::new(keys_map))
    }

    fn parse_wallet_keys(&self) -> Result<Option<WalletKeys>, Error> {
        let key_records = self.dump.records_for_keyname_or_empty("wkey")?;
        if key_records.is_empty() {
            return Ok(None);
        }
        let mut keys_map = HashMap::new();
        for (key, value) in key_records {
            let pubkey = parse!(buf = &key.data, PubKey, "pubkey")?;
            // A `CWalletKey`: the serialization version, then the private
            // key with no checksum after it.
            let mut parser = Parser::new(value.as_data());
            let _version = parse!(&mut parser, i32, "wkey version")?;
            let privkey = PrivKey::parse_unchecksummed(&mut parser, &pubkey)?;
            // zcashd loads the key with `CKey::Load`, which rejects a
            // private key that does not derive the record's public key.
            if !derived_pubkey_matches(&privkey.secp256k1_scalar()?, &pubkey) {
                return Err(ParseError::from(ParseErrorKind::KeyPairMismatch).into());
            }
            let time_created = parse!(&mut parser, SecondsSinceEpoch, "time_created")?;
            let time_expires = parse!(&mut parser, SecondsSinceEpoch, "time_expires")?;
            let comment = parse!(&mut parser, String, "comment")?;
            let wallet_key = WalletKey::new(
                pubkey.clone(),
                privkey.clone(),
                time_created,
                time_expires,
                comment,
            );
            keys_map.insert(pubkey, wallet_key);

            self.mark_key_parsed(&key);
        }
        Ok(Some(WalletKeys::new(keys_map)))
    }

    fn parse_sapling_keys(&self, master_key: Option<&[u8; 32]>) -> Result<SaplingKeys, Error> {
        // Plaintext and encrypted Sapling keys are mutually exclusive (see
        // `parse_keys`); refuse a wallet that has both.
        if self.dump.has_keys_for_keyname("sapzkey") && self.dump.has_keys_for_keyname("csapzkey") {
            return Err(Error::InconsistentKeyEncryption { keyname: "sapzkey" });
        }
        let mut keys_map = HashMap::new();
        if !self.dump.has_keys_for_keyname("sapzkey") {
            // An encrypted wallet stores its Sapling spending keys as
            // `csapzkey` records instead of plaintext `sapzkey` records.
            if self.dump.has_keys_for_keyname("csapzkey") {
                return match master_key {
                    Some(master_key) => self.parse_encrypted_sapling_keys(master_key),
                    None if self.skip_encrypted() => Ok(SaplingKeys::new(keys_map)),
                    None => Err(Error::EncryptedWalletRequiresPassphrase),
                };
            }
            return Ok(SaplingKeys::new(keys_map));
        }
        let key_records = self.dump.records_for_keyname("sapzkey")?;
        // Fetched leniently so wholly absent metadata is reported as the
        // mismatch it is, not as a missing keyname.
        let keymeta_records = self.dump.records_for_keyname_or_empty("sapzkeymeta")?;
        if key_records.len() != keymeta_records.len() {
            return Err(Error::MismatchedKeyMetadata {
                keyname: "sapzkey",
                metadata_keyname: "sapzkeymeta",
            });
        }
        for (key, value) in key_records {
            let ivk = parse!(buf = &key.data, SaplingIncomingViewingKey, "ivk")?;
            let spending_key = parse!(
                buf = value.as_data(),
                ::sapling::zip32::ExtendedSpendingKey,
                "spending_key"
            )?;
            let metakey = DBKey::new("sapzkeymeta", &key.data);
            let metadata_binary = self
                .dump
                .value_for_key(&metakey)?;
            let metadata = parse!(buf = metadata_binary, KeyMetadata, "sapzkeymeta metadata")?;
            let keypair =
                SaplingKey::new(ivk, spending_key.clone(), metadata)?;
            keys_map.insert(ivk, keypair);

            self.mark_key_parsed(&key);
            self.mark_key_parsed(&metakey);
        }
        Ok(SaplingKeys::new(keys_map))
    }

    fn parse_sapling_extended_full_viewing_keys(
        &self,
    ) -> Result<HashMap<SaplingIncomingViewingKey, ExtendedFullViewingKey>, Error> {
        let mut viewing_keys = HashMap::new();
        for (key, value) in self.dump.records_for_keyname_or_empty("sapextfvk")? {
            let extfvk = parse!(
                buf = &key.data,
                ExtendedFullViewingKey,
                "sapextfvk extended full viewing key"
            )?;
            // zcashd writes a single byte `'1'` (0x31) and treats any other
            // value as "do not load this key" (see zcashd
            // walletdb.cpp:486-499). Mirror that contract: anything else
            // means the record is not what it claims to be.
            let marker = parse!(buf = value.as_data(), u8, "sapextfvk marker byte")?;
            if marker != b'1' {
                return Err(Error::UnexpectedSapExtFvkMarker(marker));
            }
            let ivk = sapling_extfvk_ivk(&extfvk);
            if viewing_keys.insert(ivk, extfvk).is_some() {
                return Err(Error::DuplicateSaplingExtFvk { ivk });
            }

            self.mark_key_parsed(&key);
        }
        if self.skip_encrypted() {
            for (key, value) in self.dump.records_for_keyname_or_empty("csapzkey")? {
                let (ivk, extfvk) =
                    parse_csapzkey_viewing_key(&key, &mut Parser::new(value.as_data()))?;
                if viewing_keys.get(&ivk).is_some_and(|prior| prior != &extfvk) {
                    return Err(Error::DuplicateSaplingExtFvk { ivk });
                }
                viewing_keys.insert(ivk, extfvk);
                self.mark_key_parsed(&key);
            }
        }
        Ok(viewing_keys)
    }

    /// The `sapzkeymeta` record of each skipped `csapzkey` record, keyed by
    /// incoming viewing key. The metadata is not encrypted, and says where a
    /// key whose viewing key is retained is derived.
    fn parse_skipped_sapling_key_metadata(
        &self,
    ) -> Result<HashMap<SaplingIncomingViewingKey, KeyMetadata>, Error> {
        let mut metadata = HashMap::new();
        if !self.skip_encrypted() {
            return Ok(metadata);
        }
        for key in self.dump.records_for_keyname_or_empty("csapzkey")?.keys() {
            let ivk = parse!(buf = &key.data, SaplingIncomingViewingKey, "csapzkey ivk")?;
            let metakey = DBKey::new("sapzkeymeta", &key.data);
            let value = self.dump.value_for_key(&metakey)?;
            let key_metadata = parse!(buf = value, KeyMetadata, "sapzkeymeta metadata")?;
            metadata.insert(ivk, key_metadata);
            self.mark_key_parsed(&metakey);
        }
        Ok(metadata)
    }

    fn parse_sprout_keys(&self, _master_key: Option<&[u8; 32]>) -> Result<Option<SproutKeys>, Error> {
        // Plaintext and encrypted Sprout keys are mutually exclusive (see
        // `parse_keys`); refuse a wallet that has both.
        if self.dump.has_keys_for_keyname("zkey") && self.dump.has_keys_for_keyname("czkey") {
            return Err(Error::InconsistentKeyEncryption { keyname: "zkey" });
        }
        if !self.dump.has_keys_for_keyname("zkey") {
            // Encrypted Sprout spending keys (`czkey`) are not decrypted even
            // when a passphrase is supplied: Sprout has been deprecated since
            // 2018 and no ground truth is available to validate the decryption.
            // In `Skip` mode they are omitted; otherwise refuse rather than
            // silently drop spendable keys.
            if self.dump.has_keys_for_keyname("czkey") {
                if self.skip_encrypted() {
                    self.mark_records_parsed(&["czkey", "zkeymeta"])?;
                    return Ok(None);
                }
                return Err(Error::EncryptedSproutUnsupported);
            }
            return Ok(None);
        }
        let zkey_records = self.dump.records_for_keyname("zkey")?;
        // Fetched leniently so wholly absent metadata is reported as the
        // mismatch it is, not as a missing keyname.
        let zkeymeta_records = self.dump.records_for_keyname_or_empty("zkeymeta")?;
        if zkey_records.len() != zkeymeta_records.len() {
            return Err(Error::MismatchedKeyMetadata {
                keyname: "zkey",
                metadata_keyname: "zkeymeta",
            });
        }
        let mut zkeys_map = HashMap::new();
        for (key, value) in zkey_records {
            let payment_address = parse!(buf = &key.data, SproutPaymentAddress, "payment_address")?;
            let spending_key = parse!(buf = value.as_data(), u252, "spending_key")?;
            let metakey = DBKey::new("zkeymeta", &key.data);
            let metadata_binary = self
                .dump
                .value_for_key(&metakey)?;
            let metadata = parse!(buf = metadata_binary, KeyMetadata, "metadata")?;
            let keypair = SproutSpendingKey::new(spending_key, metadata);
            zkeys_map.insert(payment_address, keypair);

            self.mark_key_parsed(&key);
            self.mark_key_parsed(&metakey);
        }
        Ok(Some(SproutKeys::new(zkeys_map)))
    }

    fn parse_default_key(&self) -> Result<PubKey, Error> {
        let value = self.value_for_keyname("defaultkey")?;
        Ok(parse!(buf = value, PubKey, "defaultkey")?)
    }

    fn parse_mnemonic_hd_chain(&self) -> Result<Option<MnemonicHDChain>, Error> {
        // Absent in wallets predating zcashd's v4.7.0 mnemonic support.
        if !self.dump.has_value_for_keyname("mnemonichdchain") {
            return Ok(None);
        }
        let value = self.value_for_keyname("mnemonichdchain")?;
        Ok(Some(parse!(buf = value, MnemonicHDChain, "mnemonichdchain")?))
    }

    fn parse_send_recipients(&self) -> Result<HashMap<TxId, Vec<RecipientMapping>>, Error> {
        let mut send_recipients: HashMap<TxId, Vec<RecipientMapping>> = HashMap::new();
        for (key, value) in self.dump.records_for_keyname_or_empty("recipientmapping")? {
            let mut p = Parser::new(&key.data);
            let txid = parse!(&mut p, TxId, "txid")?;
            let recipient_address = parse!(&mut p, RecipientAddress, "recipient_address")?;
            p.check_finished()?;
            let unified_address = parse!(buf = &value, String, "unified_address")?;
            let recipient_mapping = RecipientMapping::new(recipient_address, unified_address);
            send_recipients
                .entry(txid)
                .or_default()
                .push(recipient_mapping);
            self.mark_key_parsed(&key);
        }

        Ok(send_recipients)
    }

    fn parse_unified_accounts(&self, wallet_network: NetworkType) -> Result<UnifiedAccounts, Error> {
        // zcashd writes the three record families separately, so each is
        // read whether or not the others are present.
        let address_metadata_records = self
            .dump
            .records_for_keyname_or_empty("unifiedaddrmeta")?;
        let mut address_metadata = vec![];
        for (key, value) in address_metadata_records {
            let metadata = parse!(
                buf = &key.data,
                UnifiedAddressMetadata,
                "UnifiedAddressMetadata key"
            )?;
            address_metadata.push(metadata);
            let v: u32 = parse!(buf = value.as_data(), u32, "UnifiedAddressMetadata value")?;
            if v != 0 {
                return Err(Error::UnexpectedUnifiedAddressMetadataValue(v));
            }
            self.mark_key_parsed(&key);
        }

        let account_metadata_records = self.dump.records_for_keyname_or_empty("unifiedaccount")?;
        let mut account_metadata = HashMap::new();
        for (key, value) in account_metadata_records {
            let metadata = parse!(
                buf = &key.data,
                UnifiedAccountMetadata,
                "UnifiedAccountMetadata key"
            )?;
            account_metadata.insert(*metadata.ufvk_fingerprint(), metadata);
            let v: u32 = parse!(buf = value.as_data(), u32, "UnifiedAccountMetadata value")?;
            if v != 0 {
                return Err(Error::UnexpectedUnifiedAccountMetadataValue(v));
            }
            self.mark_key_parsed(&key);
        }

        let full_viewing_keys_records = self.dump.records_for_keyname_or_empty("unifiedfvk")?;
        let mut full_viewing_keys = HashMap::new();
        for (key, value) in full_viewing_keys_records {
            let key_id = parse!(
                buf = &key.data,
                UfvkFingerprint,
                "UnifiedFullViewingKey key"
            )?;
            let fvk = parse!(
                buf = value.as_data(),
                DecodedUfvk,
                "UnifiedFullViewingKey value"
            )?;
            if fvk.network != wallet_network {
                return Err(Error::UfvkNetworkMismatch {
                    expected: wallet_network,
                    actual: fvk.network,
                });
            }
            if key_id != fvk.fingerprint() {
                return Err(Error::UfvkFingerprintMismatch);
            }
            full_viewing_keys.insert(key_id, fvk.key);
            self.mark_key_parsed(&key);
        }

        Ok(UnifiedAccounts::new(
            address_metadata,
            full_viewing_keys,
            account_metadata,
        ))
    }

    fn parse_hdseed(&self, master_key: Option<&[u8; 32]>) -> Result<Option<LegacySeed>, Error> {
        // The `hdseed` record is keyed by the seed's fingerprint, so it must
        // be discovered through the keyname index; a keyname-only value
        // lookup (`has_value_for_keyname`) never matches it.
        //
        // A wallet may hold both an `hdseed` and a `chdseed` record: zcashd
        // up to v4.6 wrote `chdseed` on encryption without erasing `hdseed`.
        // The plaintext record is used. The encrypted one must name the same
        // seed and is decrypted unless the caller chose Skip.
        if self.dump.has_keys_for_keyname("hdseed") {
            let (key, value) = self
                .dump
                .record_for_keyname("hdseed")?;
            // The `hdseed` record is keyed by the seed's ZIP 32 fingerprint;
            // it is recomputed from the seed bytes during migration, so the
            // key is not retained here.
            let _fingerprint = parse!(buf = &key.data, SeedFingerprint, "seed fingerprint")?;
            let seed_data = parse!(buf = &value, Data, "legacy seed data")?;
            self.mark_key_parsed(&key);
            let seed = checked_legacy_seed(seed_data.into(), key.data.as_slice(), "hdseed")?;
            if self.dump.has_keys_for_keyname("chdseed") {
                let (encrypted_key, encrypted_value) = self.dump.record_for_keyname("chdseed")?;
                // Both records are keyed by the fingerprint of their seed.
                if encrypted_key.data.as_slice() != key.data.as_slice() {
                    return Err(Error::InconsistentKeyEncryption { keyname: "hdseed" });
                }
                if let Some(master_key) = master_key {
                    let ciphertext = parse!(buf = &encrypted_value, Data, "chdseed ciphertext")?;
                    let seed_bytes = decrypt_secret(
                        master_key,
                        ciphertext.as_slice(),
                        encrypted_key.data.as_slice(),
                    )?;
                    checked_legacy_seed(
                        seed_bytes.to_vec(),
                        encrypted_key.data.as_slice(),
                        "chdseed",
                    )?;
                } else if !self.skip_encrypted() {
                    return Err(Error::EncryptedWalletRequiresPassphrase);
                }
                self.mark_key_parsed(&encrypted_key);
            }
            Ok(Some(seed))
        } else if self.dump.has_keys_for_keyname("chdseed") {
            // An encrypted wallet stores its legacy HD seed as a `chdseed`
            // record; the AES IV is the seed's ZIP-32 fingerprint (the record
            // key).
            let Some(master_key) = master_key else {
                self.skip_or_reject_encrypted(&["chdseed"])?;
                return Ok(None);
            };
            let (key, value) = self.dump.record_for_keyname("chdseed")?;
            // The record key is the 32-byte ZIP-32 seed fingerprint, used
            // directly as the AES IV source (its first 16 bytes).
            let _fingerprint = parse!(buf = &key.data, SeedFingerprint, "seed fingerprint")?;
            let ciphertext = parse!(buf = &value, Data, "chdseed ciphertext")?;
            let seed_bytes = decrypt_secret(master_key, ciphertext.as_slice(), key.data.as_slice())?;
            self.mark_key_parsed(&key);
            checked_legacy_seed(seed_bytes.to_vec(), key.data.as_slice(), "chdseed").map(Some)
        } else {
            Ok(None)
        }
    }

    fn parse_mnemonic_phrase(
        &self,
        master_key: Option<&[u8; 32]>,
    ) -> Result<Option<WalletMnemonic>, Error> {
        // Absent in wallets predating zcashd's v4.7.0 mnemonic support.
        let mut seed = None;
        if self.dump.has_keys_for_keyname("mnemonicphrase") {
            let (key, value) = self.dump.record_for_keyname("mnemonicphrase")?;
            let fingerprint = parse!(buf = &key.data, SeedFingerprint, "seed fingerprint")?;
            let mnemonic = parse!(buf = &value, Bip39Mnemonic, "mnemonic phrase")?;
            seed = Some(check_mnemonic_fingerprint(mnemonic, &fingerprint, "mnemonicphrase")?);
            self.mark_key_parsed(&key);
        }

        if !self.dump.has_keys_for_keyname("cmnemonicphrase") {
            return Ok(seed.map(WalletMnemonic::Seed));
        }
        let (key, value) = self.dump.record_for_keyname("cmnemonicphrase")?;
        // The record key is the seed's ZIP 32 fingerprint.
        let fingerprint = parse!(buf = &key.data, SeedFingerprint, "seed fingerprint")?;
        // zcashd leaves `mnemonicphrase` in place when it writes
        // `cmnemonicphrase`, so a wallet may hold both. They must name the
        // same seed, and then the plaintext one is used.
        if let Some(seed) = &seed
            && &fingerprint != seed.fingerprint()
        {
            return Err(Error::InconsistentKeyEncryption {
                keyname: "mnemonicphrase",
            });
        }
        let Some(master_key) = master_key else {
            if !self.skip_encrypted() {
                return Err(Error::EncryptedWalletRequiresPassphrase);
            }
            self.mark_key_parsed(&key);
            return Ok(Some(seed.map_or(
                WalletMnemonic::Skipped(fingerprint),
                WalletMnemonic::Seed,
            )));
        };

        // The first 16 bytes of the record key supply the AES IV. The
        // decrypted value has the same format as a plaintext
        // `mnemonicphrase` value.
        let ciphertext = parse!(buf = &value, Data, "cmnemonicphrase ciphertext")?;
        let plaintext = decrypt_secret(master_key, ciphertext.as_slice(), key.data.as_slice())?;
        let mnemonic = parse!(buf = &plaintext.as_slice(), Bip39Mnemonic, "mnemonic phrase")?;
        let decrypted = check_mnemonic_fingerprint(mnemonic, &fingerprint, "cmnemonicphrase")?;
        self.mark_key_parsed(&key);
        Ok(Some(WalletMnemonic::Seed(seed.unwrap_or(decrypted))))
    }

    fn parse_address_names(&self) -> Result<HashMap<Address, String>, Error> {
        let mut address_names = HashMap::new();
        // A wallet with no labelled addresses has no `name` records.
        for (key, value) in self.dump.records_for_keyname_or_empty("name")? {
            let address = parse!(buf = &key.data, Address, "address")?;
            let name = parse!(buf = value.as_data(), String, "name")?;
            if address_names.contains_key(&address) {
                return Err(Error::DuplicateAddressName {
                    address: address.to_string(),
                });
            }
            address_names.insert(address, name);

            self.mark_key_parsed(&key);
        }
        Ok(address_names)
    }

    fn parse_address_purposes(&self) -> Result<HashMap<Address, String>, Error> {
        let mut address_purposes = HashMap::new();
        // A wallet with no address book entries has no `purpose` records.
        for (key, value) in self.dump.records_for_keyname_or_empty("purpose")? {
            let address = parse!(buf = &key.data, Address, "address")?;
            let purpose = parse!(buf = value.as_data(), String, "purpose")?;
            if address_purposes.contains_key(&address) {
                return Err(Error::DuplicateAddressPurpose {
                    address: address.to_string(),
                });
            }
            address_purposes.insert(address, purpose);

            self.mark_key_parsed(&key);
        }
        Ok(address_purposes)
    }

    fn parse_sapling_z_addresses(
        &self,
    ) -> Result<HashMap<SaplingZPaymentAddress, SaplingIncomingViewingKey>, Error> {
        let mut sapling_z_addresses = HashMap::new();
        for (key, value) in self.dump.records_for_keyname_or_empty("sapzaddr")? {
            let payment_address =
                parse!(buf = &key.data, SaplingZPaymentAddress, "payment address")?;
            let viewing_key = parse!(
                buf = value.as_data(),
                SaplingIncomingViewingKey,
                "viewing key"
            )?;
            if sapling_z_addresses.contains_key(&payment_address) {
                return Err(Error::DuplicateSaplingAddress {
                    address: payment_address,
                });
            }
            sapling_z_addresses.insert(payment_address, viewing_key);

            self.mark_key_parsed(&key);
        }
        Ok(sapling_z_addresses)
    }

    fn parse_network_info(&self, client_version: ClientVersion) -> Result<NetworkInfo, Error> {
        if !self.dump.has_value_for_keyname("networkinfo") {
            // Every zcashd since 5.0.0 writes the record on wallet load, so
            // absence from a wallet last written by 5.0.0+ means the dump was
            // stripped or corrupted — never substitute the fallback network
            // for a record that must have existed.
            if client_version.version() >= ZCASHD_5_0_0 {
                return Err(Error::MissingExpectedRecords {
                    keyname: "networkinfo",
                    version: client_version,
                });
            }
            // The record was introduced in zcashd 5.0.0; for an older wallet
            // the caller must identify the network via
            // [`ParseOptions::fallback_network`].
            return self
                .fallback_network
                .clone()
                .map(NetworkInfo::for_network)
                .ok_or(Error::MissingNetworkInfo);
        }
        let value = self
            .value_for_keyname("networkinfo")?;
        let network_info = parse!(buf = value.as_data(), NetworkInfo, "network info")?;
        Ok(network_info)
    }

    fn parse_orchard_note_commitment_tree(
        &self,
        client_version: ClientVersion,
    ) -> Result<OrchardNoteCommitmentTree, Error> {
        if !self.dump.has_value_for_keyname("orchard_note_commitment_tree") {
            // Every zcashd since 5.0.0 (NU5 support) writes the record, so
            // absence from a wallet last written by 5.0.0+ means the dump was
            // stripped or corrupted; treating it as an empty tree would
            // silently drop the witness data needed to spend Orchard notes.
            if client_version.version() >= ZCASHD_5_0_0 {
                return Err(Error::MissingExpectedRecords {
                    keyname: "orchard_note_commitment_tree",
                    version: client_version,
                });
            }
            // An older wallet simply has no Orchard state.
            return Ok(OrchardNoteCommitmentTree::empty());
        }
        let value = self.value_for_keyname("orchard_note_commitment_tree")?;
        // The value is the writing node's client serialization version
        // (`OrchardWalletNoteCommitmentTreeWriter::Serialize`) followed by
        // the tree payload.
        let mut p = Parser::new(value.as_data());
        let _client_version = parse!(&mut p, i32, "orchard tree client version")?;
        let orchard_note_commitment_tree = parse!(
            &mut p,
            OrchardNoteCommitmentTree,
            "orchard note commitment tree"
        )?;
        p.check_finished()?;
        Ok(orchard_note_commitment_tree)
    }

    fn parse_key_pool(&self) -> Result<HashMap<i64, KeyPoolEntry>, Error> {
        let mut key_pool = HashMap::new();
        // A wallet whose keypool has been drained (or never filled) has no
        // `pool` records.
        for (key, value) in self.dump.records_for_keyname_or_empty("pool")? {
            let index = parse!(buf = &key.data, i64, "key pool index")?;
            let entry = parse!(buf = value.as_data(), KeyPoolEntry, "key pool entry")?;
            key_pool.insert(index, entry);

            self.mark_key_parsed(&key);
        }
        Ok(key_pool)
    }

    fn parse_cscripts(&self) -> Result<HashMap<ScriptId, Script>, Error> {
        let mut cscripts = HashMap::new();
        for (key, value) in self.dump.records_for_keyname_or_empty("cscript")? {
            let script_id = parse!(buf = &key.data, ScriptId, "cscript ScriptID")?;
            let script = parse!(buf = value.as_data(), Script, "cscript redeem script")?;
            if cscripts.contains_key(&script_id) {
                return Err(Error::DuplicateScriptId { script_id });
            }
            cscripts.insert(script_id, script);

            self.mark_key_parsed(&key);
        }
        Ok(cscripts)
    }

    fn parse_watch_scripts(&self) -> Result<Vec<WatchScript>, Error> {
        let records = self.dump.records_for_keyname_or_empty("watchs")?;
        // Sort by BDB key bytes so the resulting `Vec` is deterministic
        // across runs. BDB primary-key uniqueness already guarantees no
        // duplicates, so an explicit dedupe set is unnecessary.
        let mut sorted: Vec<_> = records.into_iter().collect();
        sorted.sort_by(|(a, _), (b, _)| a.data.cmp(&b.data));
        let mut watch_scripts = Vec::with_capacity(sorted.len());
        for (key, _value) in sorted {
            let watch_script = parse!(buf = &key.data, WatchScript, "watch-only script")?;
            watch_scripts.push(watch_script);
            self.mark_key_parsed(&key);
        }
        Ok(watch_scripts)
    }

    fn parse_transactions(&self, strict: bool) -> Result<HashMap<TxId, WalletTx>, Error> {
        let mut transactions = HashMap::new();
        // Some wallet files don't have any transactions
        let records = self.dump.records_for_keyname_or_empty("tx")?;
        let mut sorted_records: Vec<_> = records.into_iter().collect();
        sorted_records.sort_by(|(key1, _), (key2, _)| key1.data.cmp(&key2.data));
        for (key, value) in sorted_records {
            let txid = parse!(buf = &key.data, TxId, "transaction ID")?;
            let trace = false;
            match parse!(buf = value.as_data(), WalletTx, "transaction", trace) {
                Ok(transaction) => {
                    if transactions.contains_key(&txid) {
                        return Err(Error::DuplicateTransaction { txid });
                    }
                    transactions.insert(txid, transaction);
                }
                Err(e) if !strict => {
                    eprintln!(
                        "Unable to parse transaction data {}: {}",
                        value.as_data().encode_hex::<String>(),
                        e
                    );
                }
                err => {
                    err?;
                }
            }

            self.mark_key_parsed(&key);
        }
        Ok(transactions)
    }

    /// Derive the wallet master key for an encrypted wallet (a `mkey` record is
    /// present), according to the configured [`EncryptedKeyPolicy`]:
    ///
    /// - `Decrypt`: derive and verify the master key from the passphrase.
    /// - `Reject`: fail — the wallet is encrypted but decryption was not asked for.
    /// - `Skip`: return `None`; the encrypted records are skipped downstream.
    ///
    /// Returns `None` if there is no `mkey` record, regardless of policy.
    fn derive_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
        if !self.dump.has_keys_for_keyname("mkey") {
            return Ok(None);
        }

        let passphrase = match &self.policy {
            EncryptedKeyPolicy::Decrypt(passphrase) => passphrase,
            EncryptedKeyPolicy::Reject => {
                return Err(Error::EncryptedWalletRequiresPassphrase);
            }
            EncryptedKeyPolicy::Skip => {
                // Consume the `mkey` records so they are not reported as
                // unparsed; the individual encrypted records are skipped by
                // their respective parsers.
                for key in self.dump.records_for_keyname("mkey")?.keys() {
                    self.mark_key_parsed(key);
                }
                return Ok(None);
            }
        };

        // A wallet normally has exactly one `mkey`, but the format allows
        // several; try each, and accept the first whose derived master key
        // decrypts a known key correctly.
        let records = self.dump.records_for_keyname("mkey")?;
        for value in records.values() {
            let mut p = Parser::new(value.as_data());
            let encrypted_key = parse!(&mut p, Data, "mkey vchCryptedKey")?;
            let salt = parse!(&mut p, Data, "mkey vchSalt")?;
            let derivation_method = parse!(&mut p, u32, "mkey nDerivationMethod")?;
            let derive_iterations = parse!(&mut p, u32, "mkey nDeriveIterations")?;

            let params = MasterKeyParams {
                encrypted_key: encrypted_key.into(),
                salt: salt.into(),
                derivation_method,
                derive_iterations,
            };
            match decrypt_master_key(&params, passphrase) {
                Ok(master_key) => {
                    if self.master_key_verifies(&master_key)? {
                        for key in records.keys() {
                            self.mark_key_parsed(key);
                        }
                        return Ok(Some(master_key));
                    }
                }
                // A method we cannot process is a hard error, not a wrong
                // passphrase; report it rather than trying the next record.
                Err(e @ DecryptionError::UnsupportedDerivationMethod(_)) => {
                    return Err(Error::Decryption(e));
                }
                // Any other failure means this master key did not decrypt with
                // the supplied passphrase; try the next `mkey`.
                Err(_) => {}
            }
        }
        Err(Error::WrongWalletPassphrase)
    }

    /// Check that a candidate master key is correct by decrypting the first
    /// `ckey` record and confirming the recovered scalar derives the record's
    /// public key. Returns `true` when there is no `ckey` to check against
    /// (correctness is then established when the individual records decrypt).
    fn master_key_verifies(&self, master_key: &[u8; 32]) -> Result<bool, Error> {
        let Some((key, value)) = self
            .dump
            .records_for_keyname_or_empty("ckey")?
            .into_iter()
            .next()
        else {
            return Ok(true);
        };
        let pubkey = parse!(buf = &key.data, PubKey, "pubkey")?;
        let ciphertext = parse!(buf = value.as_data(), Data, "ckey ciphertext")?;
        let iv = sha256d(pubkey.as_slice());
        let scalar = match decrypt_secret(master_key, ciphertext.as_slice(), &iv) {
            Ok(scalar) => scalar,
            Err(_) => return Ok(false),
        };
        let Ok(scalar) = <[u8; 32]>::try_from(scalar.as_slice()) else {
            return Ok(false);
        };
        Ok(derived_pubkey_matches(&scalar, &pubkey))
    }

    /// Decrypt the Sapling `csapzkey` records of an encrypted wallet into the
    /// same `SaplingKeys` structure the plaintext `sapzkey` path produces. Each
    /// record's AES IV is the ZIP-32 fingerprint of the full viewing key stored
    /// alongside the ciphertext.
    fn parse_encrypted_sapling_keys(&self, master_key: &[u8; 32]) -> Result<SaplingKeys, Error> {
        let mut keys_map = HashMap::new();
        for (key, value) in self.dump.records_for_keyname("csapzkey")? {
            let mut p = Parser::new(value.as_data());
            let (ivk, extfvk) = parse_csapzkey_viewing_key(&key, &mut p)?;
            let ciphertext = parse!(&mut p, Data, "csapzkey ciphertext")?;

            let metakey = DBKey::new("sapzkeymeta", &key.data);
            let metadata_binary = self.dump.value_for_key(&metakey)?;
            let metadata = parse!(buf = metadata_binary, KeyMetadata, "sapzkeymeta metadata")?;

            let iv = sapling_fvk_fingerprint(&extfvk);
            let plaintext = decrypt_secret(master_key, ciphertext.as_slice(), &iv)?;
            let extsk = parse!(
                buf = &plaintext.as_slice(),
                ::sapling::zip32::ExtendedSpendingKey,
                "sapling extended spending key"
            )?;

            // Confirm the decrypted spending key derives the full viewing key
            // stored alongside it, so a corrupt `csapzkey` record is rejected
            // rather than silently recovered (mirrors zcashd's
            // `DecryptSaplingSpendingKey` check).
            #[allow(deprecated)]
            let derived_extfvk = extsk.to_extended_full_viewing_key();
            if derived_extfvk != extfvk {
                return Err(Error::CorruptedEncryptedKey {
                    keyname: "csapzkey",
                });
            }

            let keypair = SaplingKey::new(ivk, extsk, metadata)?;
            keys_map.insert(ivk, keypair);

            self.mark_key_parsed(&key);
            self.mark_key_parsed(&metakey);
        }
        Ok(SaplingKeys::new(keys_map))
    }
}

fn sapling_extfvk_ivk(extfvk: &ExtendedFullViewingKey) -> SaplingIncomingViewingKey {
    SaplingIncomingViewingKey::new(
        extfvk
            .to_diversifiable_full_viewing_key()
            .to_ivk(::zip32::Scope::External)
            .to_repr(),
    )
}

/// Read the plaintext prefix of a `csapzkey` value, leaving the parser
/// positioned at the encrypted extended spending key.
fn parse_csapzkey_viewing_key(
    key: &DBKey,
    value: &mut Parser<'_>,
) -> Result<(SaplingIncomingViewingKey, ExtendedFullViewingKey), Error> {
    let ivk = parse!(buf = &key.data, SaplingIncomingViewingKey, "csapzkey ivk")?;
    let extfvk = parse!(value, ExtendedFullViewingKey, "csapzkey extfvk")?;
    if sapling_extfvk_ivk(&extfvk) != ivk {
        return Err(Error::SaplingViewingKeyMismatch);
    }
    Ok((ivk, extfvk))
}

/// Double SHA-256, as used by `zcashd` to derive the AES IV for an encrypted
/// transparent key from its public key (`CPubKey::GetHash`).
fn sha256d(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(Sha256::digest(bytes)));
    out
}

/// The 169-byte ZIP-32 serialization of a Sapling extended full viewing key.
fn extfvk_bytes(extfvk: &ExtendedFullViewingKey) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(169);
    extfvk
        .write(&mut bytes)
        .expect("writing to a Vec is infallible");
    bytes
}

/// The ZIP-32 fingerprint of a Sapling extended full viewing key, used by
/// `zcashd` as the AES IV source for an encrypted Sapling spending key
/// (`SaplingFullViewingKey::GetFingerprint`). It is BLAKE2b-256 of the 96-byte
/// full viewing key (bytes `[41..137]` of the 169-byte extended FVK
/// serialization) personalized with `ZcashSaplingFVFP`.
fn sapling_fvk_fingerprint(extfvk: &ExtendedFullViewingKey) -> [u8; 32] {
    let fvk = &extfvk_bytes(extfvk)[41..137];
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ZcashSaplingFVFP")
        .hash(fvk);
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    out
}

/// Validates a mnemonic phrase and checks that its record is keyed by the ZIP 32
/// fingerprint of the seed it derives, as zcashd does when loading the record.
fn check_mnemonic_fingerprint(
    mnemonic: Bip39Mnemonic,
    fingerprint: &SeedFingerprint,
    keyname: &'static str,
) -> Result<MnemonicSeed, Error> {
    let seed = MnemonicSeed::from_mnemonic(mnemonic)
        .map_err(|source| Error::InvalidMnemonic { keyname, source })?;
    if fingerprint != seed.fingerprint() {
        return Err(Error::MnemonicFingerprintMismatch { keyname });
    }
    Ok(seed)
}

/// The legacy HD seed of a record keyed by `fingerprint`.
///
/// zcashd rejects a seed record whose key is not the ZIP 32 fingerprint of
/// its seed, and so does this function, with
/// [`Error::LegacySeedFingerprintMismatch`].
fn checked_legacy_seed(
    seed_bytes: Vec<u8>,
    fingerprint: &[u8],
    keyname: &'static str,
) -> Result<LegacySeed, Error> {
    let seed = LegacySeed::from_vec(seed_bytes).map_err(|_| Error::InvalidLegacySeedLength)?;
    let derived = ::zip32::fingerprint::SeedFingerprint::from_seed(seed.as_slice())
        .ok_or(Error::InvalidLegacySeedLength)?;
    if derived.to_bytes().as_slice() != fingerprint {
        return Err(Error::LegacySeedFingerprintMismatch { keyname });
    }
    Ok(seed)
}

/// Whether a 32-byte secp256k1 scalar derives the given public key, used to
/// confirm a decrypted transparent key (and thus the wallet passphrase).
fn derived_pubkey_matches(scalar: &[u8; 32], pubkey: &PubKey) -> bool {
    let Ok(secret_key) = secp256k1::SecretKey::from_secret_bytes(*scalar) else {
        return false;
    };
    let derived = secp256k1::PublicKey::from_secret_key(&secret_key);
    let derived_bytes = if pubkey.is_compressed() {
        derived.serialize().to_vec()
    } else {
        derived.serialize_uncompressed().to_vec()
    };
    derived_bytes == pubkey.as_slice()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ::sapling::zip32::ExtendedSpendingKey;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_protocol::consensus::TestNetwork;
    use zewif::{Data, Network, sapling::SaplingIncomingViewingKey};

    use super::*;
    use crate::{
        BDBDump, ZcashdDump, parse,
        zcashd_wallet::{transparent::WatchScriptKind, u160},
    };

    /// Round-trip a `sapextfvk` payload through the byte format that
    /// `parse_sapling_extended_full_viewing_keys` consumes, and confirm the
    /// IVK derived from the parsed EFVK matches the one computed directly
    /// from the originating spending key.
    #[test]
    fn extfvk_round_trip_yields_expected_ivk() {
        let xsk = ExtendedSpendingKey::master(b"sapextfvk-test-seed")
            .expect("the test seed derives a valid master key");
        #[allow(deprecated)]
        let original_efvk = xsk.to_extended_full_viewing_key();

        let mut bytes = Vec::new();
        original_efvk.write(&mut bytes).unwrap();

        let parsed_efvk = parse!(
            buf = &bytes,
            ::sapling::zip32::ExtendedFullViewingKey,
            "round-trip extfvk"
        )
        .unwrap();

        let parsed_ivk = SaplingIncomingViewingKey::new(
            parsed_efvk
                .to_diversifiable_full_viewing_key()
                .to_ivk(::zip32::Scope::External)
                .to_repr(),
        );
        let expected_ivk = SaplingIncomingViewingKey::new(
            xsk.to_diversifiable_full_viewing_key()
                .to_ivk(::zip32::Scope::External)
                .to_repr(),
        );

        assert_eq!(parsed_ivk, expected_ivk);
    }

    #[test]
    fn skipped_csapzkey_merges_with_its_sapextfvk() {
        let extsk = ExtendedSpendingKey::master(&[0xA5; 32]).unwrap();
        #[allow(deprecated)]
        let extfvk = extsk.to_extended_full_viewing_key();
        let bytes = extfvk_bytes(&extfvk);
        let ivk = sapling_extfvk_ivk(&extfvk);
        let dump = dump_with_records(vec![
            (make_bdb_key("sapextfvk", &bytes), Data::from_slice(b"1")),
            (make_bdb_key("csapzkey", ivk.as_bytes()), Data::from_slice(&bytes)),
        ]);
        let parser = ZcashdParser::new(
            &dump,
            ParseOptions::new().encrypted_key_policy(EncryptedKeyPolicy::Skip),
        );

        let keys = parser.parse_sapling_extended_full_viewing_keys().unwrap();
        assert_eq!(keys, HashMap::from([(ivk, extfvk)]));
        assert!(parser.unparsed_keys.borrow().is_empty());
    }

    #[test]
    fn skipped_csapzkey_rejects_a_mismatched_ivk() {
        let extsk = ExtendedSpendingKey::master(&[0xA5; 32]).unwrap();
        #[allow(deprecated)]
        let extfvk = extsk.to_extended_full_viewing_key();
        let dump = dump_with_records(vec![(
            make_bdb_key("csapzkey", &[0; 32]),
            Data::from_slice(&extfvk_bytes(&extfvk)),
        )]);
        let parser = ZcashdParser::new(
            &dump,
            ParseOptions::new().encrypted_key_policy(EncryptedKeyPolicy::Skip),
        );

        assert!(matches!(
            parser.parse_sapling_extended_full_viewing_keys(),
            Err(Error::SaplingViewingKeyMismatch)
        ));
    }

    #[test]
    fn skipped_csapzkey_requires_and_marks_only_matching_metadata() {
        let extsk = ExtendedSpendingKey::master(&[0xA5; 32]).unwrap();
        #[allow(deprecated)]
        let extfvk = extsk.to_extended_full_viewing_key();
        let ivk = sapling_extfvk_ivk(&extfvk);
        let mut value = extfvk_bytes(&extfvk);
        value.push(0); // Empty ciphertext; the missing metadata fails first.
        let records = vec![
            (
                make_bdb_key("csapzkey", ivk.as_bytes()),
                Data::from_slice(&value),
            ),
            (
                make_bdb_key("sapzkeymeta", &[0; 32]),
                Data::from_slice(&[0; 12]),
            ),
        ];
        let options = || ParseOptions::new().encrypted_key_policy(EncryptedKeyPolicy::Skip);
        let metakey = DBKey::new("sapzkeymeta", Data::from_slice(ivk.as_bytes()));
        let missing_metadata = crate::DumpError::RecordNotFound {
            key: metakey.to_string(),
        };
        let expect_missing_metadata = |error| match error {
            Error::Dump(error) => assert_eq!(error, missing_metadata),
            other => panic!("expected missing metadata, got {other:?}"),
        };

        let dump = dump_with_records(records.clone());
        let parser = ZcashdParser::new(&dump, options());
        expect_missing_metadata(parser.parse_skipped_sapling_key_metadata().unwrap_err());
        let parser = ZcashdParser::new(&dump, ParseOptions::new());
        expect_missing_metadata(parser.parse_encrypted_sapling_keys(&[0; 32]).unwrap_err());

        let mut records = records;
        records.push((
            make_bdb_key("sapzkeymeta", ivk.as_bytes()),
            Data::from_slice(&[0; 12]),
        ));
        let dump = dump_with_records(records);
        let parser = ZcashdParser::new(&dump, options());
        parser.parse_sapling_keys(None).unwrap();
        parser.parse_sapling_extended_full_viewing_keys().unwrap();
        let metadata = parser.parse_skipped_sapling_key_metadata().unwrap();
        assert_eq!(metadata.len(), 1);
        assert!(metadata.contains_key(&ivk));
        assert_eq!(
            *parser.unparsed_keys.borrow(),
            HashSet::from([DBKey::new("sapzkeymeta", Data::from_slice(&[0; 32]))])
        );
    }

    /// Serializes a BDB key as a length-prefixed keyname followed by raw key
    /// bytes — the exact wire format `ZcashdDump::from_bdb_dump` consumes.
    /// Only the keynames used by these tests are short enough that
    /// `CompactSize` reduces to a single byte.
    fn make_bdb_key(keyname: &str, key_data: &[u8]) -> Data {
        assert!(keyname.len() < 253, "test helper only supports short keynames");
        let mut bytes = Vec::with_capacity(1 + keyname.len() + key_data.len());
        bytes.push(keyname.len() as u8);
        bytes.extend_from_slice(keyname.as_bytes());
        bytes.extend_from_slice(key_data);
        Data::from_slice(&bytes)
    }

    /// Serializes a `Script` payload — CompactSize length followed by the
    /// script bytes — using the same restriction on short lengths.
    fn make_script_value(script: &[u8]) -> Data {
        assert!(script.len() < 253, "test helper only supports short scripts");
        let mut bytes = Vec::with_capacity(1 + script.len());
        bytes.push(script.len() as u8);
        bytes.extend_from_slice(script);
        Data::from_slice(&bytes)
    }

    fn dump_with_records(records: Vec<(Data, Data)>) -> ZcashdDump {
        let bdb = BDBDump {
            header_records: HashMap::new(),
            data_records: records.into_iter().collect(),
        };
        ZcashdDump::from_bdb_dump(&bdb, true).expect("from_bdb_dump")
    }

    fn minimal_pre_v5_wallet_records() -> Vec<(Data, Data)> {
        let version = pre_v5().version().to_le_bytes();
        let mut bestblock = version.to_vec();
        bestblock.push(0); // Empty block locator.
        let (pubkey, _) = wkey_record([0x07; 32], [0x07; 32]);
        vec![
            (make_bdb_key("version", &[]), Data::from_slice(&version)),
            (make_bdb_key("minversion", &[]), Data::from_slice(&version)),
            (make_bdb_key("bestblock", &[]), Data::from_slice(&bestblock)),
            (make_bdb_key("defaultkey", &[]), Data::from_slice(&pubkey)),
        ]
    }

    #[test]
    fn sapling_change_keys_get_coverage_from_retained_accounts() {
        use zcash_address::ToAddress;
        use zcash_keys::constants::testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY;
        use zewif::{AccountPurpose, AccountViewingKey, BlockHeight, KeyScope, ProtocolAddress};

        let usk = UnifiedSpendingKey::from_seed(&TestNetwork, &[0; 32], ::zip32::AccountId::ZERO)
            .unwrap();
        let parent = usk.sapling().unwrap();
        let change = parent.derive_internal().unwrap();
        let grandchild = change.derive_internal().unwrap();
        #[allow(deprecated)]
        let efvks =
            [parent, &change, &grandchild].map(ExtendedSpendingKey::to_extended_full_viewing_key);
        let encodings = efvks.each_ref().map(|efvk| {
            zcash_keys::encoding::encode_extended_full_viewing_key(
                HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
                efvk,
            )
        });
        let addresses = efvks.each_ref().map(|efvk| {
            efvk.to_diversifiable_full_viewing_key()
                .default_address()
                .1
                .to_bytes()
        });

        let wallet_records = minimal_pre_v5_wallet_records();
        let ufvk_encoding = usk
            .to_unified_full_viewing_key()
            .encode(&TestNetwork)
            .unwrap();
        let mut ufvk_value = Vec::new();
        zcash_encoding::Vector::write_bytes(&mut ufvk_value, ufvk_encoding.as_bytes()).unwrap();
        let ufvk_fingerprint = hex::decode(TESTNET_UFVK_FINGERPRINT_HEX).unwrap();

        for (spending, owners, orphaned_ufvk) in [
            ([true, true, true], [0, 0, 2], false),
            ([false, false, false], [0, 0, 2], false),
            ([true, true, false], [0, 0, 2], false),
            // A view-only parent cannot claim its spendable child.
            ([false, true, false], [0, 1, 1], false),
            // The orphaned UFVK owns its receiver and change keys.
            ([true, true, true], [0, 0, 2], true),
        ] {
            let mut records = wallet_records.clone();
            if orphaned_ufvk {
                records.push((
                    make_bdb_key("unifiedfvk", &ufvk_fingerprint),
                    Data::from_slice(&ufvk_value),
                ));
            }
            for (idx, extsk) in [parent, &change, &grandchild].into_iter().enumerate() {
                let efvk = &efvks[idx];
                let ivk = sapling_extfvk_ivk(efvk);
                if spending[idx] {
                    records.extend([
                        (
                            make_bdb_key("sapzkey", ivk.as_bytes()),
                            Data::from_slice(&extsk.to_bytes()),
                        ),
                        (
                            make_bdb_key("sapzkeymeta", ivk.as_bytes()),
                            Data::from_slice(&[0; 12]),
                        ),
                    ]);
                } else {
                    records.push((
                        make_bdb_key("sapextfvk", &extfvk_bytes(efvk)),
                        Data::from_slice(b"1"),
                    ));
                }
                records.push((
                    make_bdb_key("sapzaddr", &addresses[idx]),
                    Data::from_slice(ivk.as_bytes()),
                ));
            }
            let dump = dump_with_records(records);
            let (wallet, unparsed) = ZcashdParser::parse_dump_with_options(
                &dump,
                ParseOptions::new().fallback_network(Network::Testnet),
            )
            .expect("the wallet parses");
            assert!(unparsed.is_empty());

            let document =
                crate::migrate_to_zewif(&wallet, BlockHeight::from_u32(1), None).unwrap();
            let accounts = document.wallets()[0].accounts();
            assert_eq!(
                accounts.len(),
                3,
                "two Sapling accounts and the legacy account"
            );
            for (idx, owner) in owners.into_iter().enumerate() {
                let encoded_address = zcash_address::ZcashAddress::from_sapling(
                    zcash_protocol::consensus::NetworkType::Test,
                    addresses[idx],
                )
                .to_string();
                let (account, address) = accounts
                    .iter()
                    .flat_map(|account| {
                        account.addresses().iter().map(move |address| (account, address))
                    })
                    .find(|(_, address)| {
                        matches!(address.address(), ProtocolAddress::Sapling(s) if s.address() == encoded_address)
                    })
                    .expect("each Sapling address remains covered");
                if orphaned_ufvk && owner == 0 {
                    assert!(matches!(
                        account.viewing_key(),
                        AccountViewingKey::Ufvk(ufvk) if ufvk.encoding() == ufvk_encoding
                    ));
                    assert_eq!(account.purpose(), None);
                } else {
                    assert!(matches!(
                        account.viewing_key(),
                        AccountViewingKey::SaplingExtFvk(efvk) if efvk.encoding() == encodings[owner]
                    ));
                    assert_eq!(
                        account.purpose(),
                        Some(if spending[owner] {
                            AccountPurpose::Spending
                        } else {
                            AccountPurpose::ViewOnly
                        })
                    );
                }
                assert_eq!(
                    address.scope(),
                    Some(if owner == idx {
                        KeyScope::External
                    } else {
                        KeyScope::Internal
                    })
                );
            }
        }
    }

    /// The zcashd UFVK ID of testnet account zero from the all-zero 32-byte seed.
    const TESTNET_UFVK_FINGERPRINT_HEX: &str =
        "4731ce255fd2841fd9fed45720e2534333e1108935a280e907609a72998690e9";

    /// Regression: the `hdseed` record is keyed by the seed's fingerprint,
    /// not by the bare keyname. It was previously looked up as a
    /// keyname-only singleton, which never matches, silently dropping the
    /// legacy HD seed of every unencrypted pre-v4.7.0 wallet.
    #[test]
    fn fingerprint_keyed_hdseed_is_parsed() {
        let seed = [0xA5u8; 32];
        let fingerprint = ::zip32::fingerprint::SeedFingerprint::from_seed(&seed)
            .expect("a 32-byte seed has a fingerprint")
            .to_bytes();
        // The record value is the seed as a length-prefixed byte vector.
        let mut value = Vec::with_capacity(33);
        value.push(32);
        value.extend_from_slice(&seed);
        let dump = dump_with_records(vec![(
            make_bdb_key("hdseed", &fingerprint),
            Data::from_slice(&value),
        )]);

        let parser = ZcashdParser::new(&dump, ParseOptions::new());
        let parsed = parser
            .parse_hdseed(None)
            .expect("parses")
            .expect("the legacy HD seed is present");
        assert_eq!(parsed.as_slice(), &seed);
        assert!(
            parser.unparsed_keys.borrow().is_empty(),
            "the hdseed record is accounted as parsed"
        );
    }

    /// zcashd up to v4.6 leaves the `hdseed` record in place when it writes
    /// `chdseed`. Without a master key, only Skip can recover the plaintext
    /// seed from a matching pair.
    #[test]
    fn hdseed_alongside_chdseed_without_master_key_requires_skip() {
        let seed = [0xA5u8; 32];
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(&seed)
            .expect("a valid seed length")
            .to_bytes();
        let mut value = vec![32];
        value.extend_from_slice(&seed);
        let dump = dump_with_records(vec![
            (
                make_bdb_key("hdseed", &fingerprint),
                Data::from_slice(&value),
            ),
            (
                make_bdb_key("chdseed", &fingerprint),
                Data::from_slice(&value),
            ),
        ]);

        for policy in [
            EncryptedKeyPolicy::Reject,
            EncryptedKeyPolicy::Decrypt(SecretVec::new(b"passphrase".to_vec())),
        ] {
            let parser = ZcashdParser::new(&dump, ParseOptions::new().encrypted_key_policy(policy));
            let master_key = parser.derive_master_key().expect("no mkey record");
            assert!(matches!(
                parser.parse_hdseed(master_key.as_deref()),
                Err(Error::EncryptedWalletRequiresPassphrase)
            ));
        }

        let parser = ZcashdParser::new(
            &dump,
            ParseOptions::new().encrypted_key_policy(EncryptedKeyPolicy::Skip),
        );
        let parsed = parser.parse_hdseed(None).expect("parses");
        assert_eq!(parsed.map(|s| s.as_slice().to_vec()), Some(seed.to_vec()));
        assert!(
            parser.unparsed_keys.borrow().is_empty(),
            "both seed records are accounted for"
        );
    }

    /// An `hdseed` and a `chdseed` record keyed by different fingerprints
    /// hold different seeds, which zcashd never writes.
    #[test]
    fn hdseed_alongside_a_chdseed_for_another_seed_is_rejected() {
        let seed = [0xA5u8; 32];
        let fingerprint = zip32::fingerprint::SeedFingerprint::from_seed(&seed)
            .expect("a valid seed length")
            .to_bytes();
        let mut value = vec![32];
        value.extend_from_slice(&seed);
        let dump = dump_with_records(vec![
            (
                make_bdb_key("hdseed", &fingerprint),
                Data::from_slice(&value),
            ),
            (
                make_bdb_key("chdseed", &[0xBBu8; 32]),
                Data::from_slice(&value),
            ),
        ]);

        let parser = ZcashdParser::new(&dump, ParseOptions::new());
        assert!(matches!(
            parser.parse_hdseed(None),
            Err(Error::InconsistentKeyEncryption { keyname: "hdseed" })
        ));
    }

    /// zcashd rejects an `hdseed` record whose key is not the fingerprint of
    /// its seed, so the parser does too.
    #[test]
    fn hdseed_keyed_by_another_fingerprint_is_rejected() {
        let mut value = vec![32];
        value.extend_from_slice(&[0xA5u8; 32]);
        let dump = dump_with_records(vec![(
            make_bdb_key("hdseed", &[0xBBu8; 32]),
            Data::from_slice(&value),
        )]);

        let parser = ZcashdParser::new(&dump, ParseOptions::new());
        assert!(matches!(
            parser.parse_hdseed(None),
            Err(Error::LegacySeedFingerprintMismatch { keyname: "hdseed" })
        ));
    }

    /// A `wkey` record is a serialized `CWalletKey`: a version, the private
    /// key with no checksum, two timestamps and a comment.
    #[test]
    fn wkey_record_exports_both_address_and_spending_key() {
        use zewif::{BlockHeight, KeyScope, ProtocolAddress, Secrets};

        let scalar = [0x07; 32];
        let (pubkey, value) = wkey_record(scalar, scalar);
        let version = pre_v5().version().to_le_bytes();
        let mut bestblock = version.to_vec();
        bestblock.push(0); // Empty block locator.
        let dump = dump_with_records(vec![
            (make_bdb_key("version", &[]), Data::from_slice(&version)),
            (make_bdb_key("minversion", &[]), Data::from_slice(&version)),
            (make_bdb_key("bestblock", &[]), Data::from_slice(&bestblock)),
            (make_bdb_key("defaultkey", &[]), Data::from_slice(&pubkey)),
            (make_bdb_key("wkey", &pubkey), value),
        ]);

        let (wallet, unparsed) = ZcashdParser::parse_dump_with_options(
            &dump,
            ParseOptions::new().fallback_network(Network::Testnet),
        )
        .expect("the wallet with a wkey record parses");
        assert!(unparsed.is_empty());
        assert_eq!(wallet.keys().keypairs().count(), 0);

        let document = crate::migrate_to_zewif(&wallet, BlockHeight::from_u32(1), None)
            .expect("the wallet migrates");
        let [account] = document.wallets()[0].accounts().as_slice() else {
            panic!("expected only the legacy account");
        };
        let [address] = account.addresses() else {
            panic!("expected one address from the wkey record");
        };
        let ProtocolAddress::Transparent(transparent) = address.address() else {
            panic!("expected a transparent address");
        };
        assert_eq!(address.scope(), Some(KeyScope::Foreign));
        assert!(matches!(
            transparent.spend_authority(),
            Some(zewif::transparent::TransparentSpendAuthority::Imported)
        ));
        assert_eq!(transparent.pubkey().unwrap().as_slice(), &pubkey[1..]);

        let Some(Secrets::Plain(store)) = document.secrets() else {
            panic!("expected a secret store");
        };
        let [entry] = store.transparent_keys() else {
            panic!("expected one spending key from the wkey record");
        };
        assert_eq!(entry.pubkey().as_slice(), &pubkey[1..]);
        let wif = bs58::decode(entry.spending_key().encoding())
            .with_check(Some(0xEF))
            .into_vec()
            .expect("valid testnet WIF");
        assert_eq!(&wif[1..33], &scalar);
        assert_eq!(&wif[33..], &[0x01], "compressed WIF");
    }

    /// zcashd rejects a `wkey` whose private key does not derive the public
    /// key the record is stored under.
    #[test]
    fn wkey_record_for_another_public_key_is_rejected() {
        let (pubkey, value) = wkey_record([0x07u8; 32], [0x08u8; 32]);
        let dump = dump_with_records(vec![(make_bdb_key("wkey", &pubkey), value)]);

        let parser = ZcashdParser::new(&dump, ParseOptions::new());
        assert!(parser.parse_wallet_keys().is_err());
    }

    /// The key data and value of a `wkey` record that is stored under the
    /// public key of `pubkey_secret` and holds the private key `stored_secret`.
    fn wkey_record(pubkey_secret: [u8; 32], stored_secret: [u8; 32]) -> (Vec<u8>, Data) {
        let pubkey = secp256k1::PublicKey::from_secret_key(
            &secp256k1::SecretKey::from_secret_bytes(pubkey_secret).expect("a valid secret key"),
        )
        .serialize();
        let mut key_data = vec![PubKey::COMPRESSED_PUBLIC_KEY_SIZE as u8];
        key_data.extend_from_slice(&pubkey);

        // A 214-byte SEC1 `ECPrivateKey`, the size zcashd writes for a
        // compressed key: the header and scalar, then padding that stands in
        // for the curve parameters and public key.
        let mut der = vec![0x30, 0x81, 0xD3, 0x02, 0x01, 0x01, 0x04, 0x20];
        der.extend_from_slice(&stored_secret);
        der.resize(WKEY_TEST_DER_LEN, 0xAA);

        let mut value = WKEY_TEST_VERSION.to_le_bytes().to_vec();
        value.push(WKEY_TEST_DER_LEN as u8);
        value.extend_from_slice(&der);
        value.extend_from_slice(&0i64.to_le_bytes()); // nTimeCreated
        value.extend_from_slice(&0i64.to_le_bytes()); // nTimeExpires
        value.push(0); // an empty comment
        (key_data, Data::from_slice(&value))
    }

    /// The length of the DER private key zcashd stores for a compressed key.
    /// It is below 253, so its length prefix is one byte.
    const WKEY_TEST_DER_LEN: usize = 214;

    /// A zcashd client version, as the `nVersion` a `CWalletKey` records.
    const WKEY_TEST_VERSION: i32 = 5_000_050;

    /// A client version predating the zcashd 5.0.0 record requirements.
    fn pre_v5() -> ClientVersion {
        ClientVersion::from_integer(4_070_050)
    }

    /// A client version (5.0.0) whose wallets must carry `networkinfo`,
    /// `orchard_note_commitment_tree`, and transparent key records.
    fn v5() -> ClientVersion {
        ClientVersion::from_integer(5_000_050)
    }

    /// The language (0 for English) followed by a CompactSize-prefixed phrase.
    fn english_mnemonic_value(phrase: &str) -> Vec<u8> {
        assert!(phrase.len() < 253, "test helper only supports short phrases");
        let mut value = 0u32.to_le_bytes().to_vec();
        value.push(phrase.len() as u8);
        value.extend_from_slice(phrase.as_bytes());
        value
    }

    /// A `mnemonicphrase` record is accepted when it is keyed by the
    /// fingerprint of the seed its phrase derives, and rejected otherwise, as
    /// zcashd rejects it.
    #[test]
    fn mnemonicphrase_is_checked_against_its_record_fingerprint() {
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_entropy(vec![0u8; 32])
            .expect("32 bytes of entropy");
        let fingerprint = ::zip32::fingerprint::SeedFingerprint::from_seed(&mnemonic.to_seed(""))
            .expect("a BIP-39 seed has a fingerprint")
            .to_bytes();
        let phrase = mnemonic.phrase();
        let value = english_mnemonic_value(phrase);
        let parse_keyed_by = |key: &[u8; 32]| {
            let dump = dump_with_records(vec![(
                make_bdb_key("mnemonicphrase", key),
                Data::from_slice(&value),
            )]);
            ZcashdParser::new(&dump, ParseOptions::new())
                .parse_mnemonic_phrase(None)
        };

        assert!(matches!(
            parse_keyed_by(&fingerprint),
            Ok(Some(WalletMnemonic::Seed(seed))) if seed.mnemonic().mnemonic() == phrase
        ));
        assert!(matches!(
            parse_keyed_by(&[0xBBu8; 32]),
            Err(Error::MnemonicFingerprintMismatch {
                keyname: "mnemonicphrase"
            })
        ));
    }

    /// zcashd leaves the `mnemonicphrase` record in place when it writes
    /// `cmnemonicphrase`. Without a master key, only Skip can recover the
    /// plaintext phrase from a matching pair. Different fingerprints
    /// indicate inconsistent seeds.
    #[test]
    fn mnemonicphrase_alongside_cmnemonicphrase_must_name_the_same_seed() {
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_entropy(vec![0u8; 32])
            .expect("32 bytes of entropy");
        let fingerprint = ::zip32::fingerprint::SeedFingerprint::from_seed(&mnemonic.to_seed(""))
            .expect("a BIP-39 seed has a fingerprint")
            .to_bytes();
        let phrase = mnemonic.phrase();
        let value = english_mnemonic_value(phrase);
        let dump_with_encrypted_keyed_by = |key: &[u8; 32]| {
            dump_with_records(vec![
                (
                    make_bdb_key("mnemonicphrase", &fingerprint),
                    Data::from_slice(&value),
                ),
                // The encrypted value is unused without a master key.
                (
                    make_bdb_key("cmnemonicphrase", key),
                    Data::from_slice(&value),
                ),
            ])
        };
        let skip = || ParseOptions::new().encrypted_key_policy(EncryptedKeyPolicy::Skip);

        let dump = dump_with_encrypted_keyed_by(&fingerprint);
        for policy in [
            EncryptedKeyPolicy::Reject,
            EncryptedKeyPolicy::Decrypt(SecretVec::new(b"passphrase".to_vec())),
        ] {
            let parser = ZcashdParser::new(&dump, ParseOptions::new().encrypted_key_policy(policy));
            let master_key = parser.derive_master_key().expect("no mkey record");
            assert!(matches!(
                parser.parse_mnemonic_phrase(master_key.as_deref()),
                Err(Error::EncryptedWalletRequiresPassphrase)
            ));
        }

        let parser = ZcashdParser::new(&dump, skip());
        assert!(matches!(
            parser.parse_mnemonic_phrase(None),
            Ok(Some(WalletMnemonic::Seed(seed))) if seed.mnemonic().mnemonic() == phrase
        ));
        assert!(
            parser.unparsed_keys.borrow().is_empty(),
            "both mnemonic records are accounted for"
        );

        let dump = dump_with_encrypted_keyed_by(&[0xBBu8; 32]);
        assert!(matches!(
            ZcashdParser::new(&dump, skip()).parse_mnemonic_phrase(None),
            Err(Error::InconsistentKeyEncryption {
                keyname: "mnemonicphrase"
            })
        ));
    }

    #[test]
    fn invalid_mnemonic_records_are_rejected_with_or_without_encryption() {
        use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
        use crate::zcashd_wallet::MnemonicSeedError;

        let mut master_key = [0; 32];
        getrandom::fill(&mut master_key).expect("random test master key");
        for phrase in ["", "not a BIP-39 phrase"] {
            let mut fingerprint = [0; 32];
            getrandom::fill(&mut fingerprint).expect("random test record fingerprint");
            let iv: [u8; 16] = fingerprint[..16].try_into().unwrap();
            let value = english_mnemonic_value(phrase);
            let mut buffer = [0; 64];
            let ciphertext = cbc::Encryptor::<aes::Aes256>::new(&master_key.into(), &iv.into())
                .encrypt_padded_b2b::<Pkcs7>(&value, &mut buffer)
                .expect("the padded test phrase fits in the buffer");
            let mut encrypted_value = vec![ciphertext.len() as u8];
            encrypted_value.extend_from_slice(ciphertext);

            for (keyname, value, key) in [
                ("mnemonicphrase", value, None),
                ("cmnemonicphrase", encrypted_value, Some(&master_key)),
            ] {
                let dump = dump_with_records(vec![(
                    make_bdb_key(keyname, &fingerprint),
                    Data::from_slice(&value),
                )]);
                assert!(matches!(
                    ZcashdParser::new(&dump, ParseOptions::new()).parse_mnemonic_phrase(key),
                    Err(Error::InvalidMnemonic {
                        keyname: record,
                        source: MnemonicSeedError::InvalidPhrase,
                    }) if record == keyname
                ));
            }
        }
    }

    #[test]
    fn legacy_seed_fallback_checks_both_mnemonic_record_fingerprints() {
        use zewif::{AccountViewingKey, BlockHeight, ProtocolAddress, Secrets, SeedMaterial};

        let legacy_seed = [0xA5; 32];
        let fingerprint = |seed: &[u8]| {
            zip32::fingerprint::SeedFingerprint::from_seed(seed)
                .unwrap()
                .to_bytes()
        };
        let english = bip0039::Mnemonic::<bip0039::English>::from_entropy(legacy_seed).unwrap();
        let spanish = bip0039::Mnemonic::<bip0039::Spanish>::from_entropy(legacy_seed).unwrap();
        let matching = fingerprint(&english.to_seed(""));
        let other = fingerprint(&spanish.to_seed(""));

        let spending_key = UnifiedSpendingKey::from_seed(
            &TestNetwork,
            &english.to_seed(""),
            ::zip32::AccountId::ZERO,
        )
        .unwrap();
        let spending_key = spending_key.sapling().unwrap();
        let dfvk = spending_key.to_diversifiable_full_viewing_key();
        let ivk = dfvk.to_ivk(::zip32::Scope::External).to_repr();
        let mut sapling_metadata = 10i32.to_le_bytes().to_vec();
        sapling_metadata.extend_from_slice(&0i64.to_le_bytes());
        zcash_encoding::Vector::write_bytes(&mut sapling_metadata, b"m/32'/1'/0'").unwrap();
        sapling_metadata.extend_from_slice(&matching);

        let version = 4_070_050u32.to_le_bytes();
        let mut bestblock = version.to_vec();
        bestblock.push(0); // Empty block locator.
        let pubkey = secp256k1::PublicKey::from_secret_key(
            &secp256k1::SecretKey::from_secret_bytes([0x07; 32]).unwrap(),
        )
        .serialize();
        let mut defaultkey = vec![PubKey::COMPRESSED_PUBLIC_KEY_SIZE as u8];
        defaultkey.extend_from_slice(&pubkey);
        let mut hdseed = vec![32];
        hdseed.extend_from_slice(&legacy_seed);
        let wallet_records = vec![
            (make_bdb_key("version", &[]), Data::from_slice(&version)),
            (make_bdb_key("minversion", &[]), Data::from_slice(&version)),
            (make_bdb_key("bestblock", &[]), Data::from_slice(&bestblock)),
            (make_bdb_key("defaultkey", &[]), Data::from_slice(&defaultkey)),
            (
                make_bdb_key("hdseed", &fingerprint(&legacy_seed)),
                Data::from_slice(&hdseed),
            ),
            (
                make_bdb_key("sapzkey", &ivk),
                Data::from_slice(&spending_key.to_bytes()),
            ),
            (
                make_bdb_key("sapzkeymeta", &ivk),
                Data::from_slice(&sapling_metadata),
            ),
        ];

        for (encrypted, chain, expect_mnemonic, expect_default_address) in [
            // A synthesized mnemonic is not evidence of a recorded one.
            (None, None, true, true),
            (None, Some(matching), true, false),
            (Some(matching), None, true, false),
            (Some(other), None, false, true),
            (Some(other), Some(matching), false, false),
            (Some(matching), Some(other), false, true),
            (Some(matching), Some(matching), true, false),
        ] {
            let mut records = wallet_records.clone();
            if let Some(encrypted) = encrypted {
                records.push((
                    make_bdb_key("cmnemonicphrase", &encrypted),
                    Data::from_slice(&[0]), // Unused ciphertext.
                ));
            }
            if let Some(chain) = chain {
                let mut value = 1i32.to_le_bytes().to_vec();
                value.extend_from_slice(&chain);
                value.extend_from_slice(&[0; 25]); // Time, counters and backup flag.
                records.push((
                    make_bdb_key("mnemonichdchain", &[]),
                    Data::from_slice(&value),
                ));
            }
            let dump = dump_with_records(records);
            let (wallet, unparsed) = ZcashdParser::parse_dump_with_options(
                &dump,
                ParseOptions::new()
                    .fallback_network(Network::Testnet)
                    .encrypted_key_policy(EncryptedKeyPolicy::Skip),
            )
            .expect("the synthetic wallet parses without a passphrase");
            assert!(unparsed.is_empty());
            assert!(wallet.mnemonic_seed().unwrap().is_none());

            let document = crate::migrate_to_zewif(&wallet, BlockHeight::from_u32(1), None).unwrap();
            let accounts = document.wallets()[0].accounts();
            let legacy = accounts.last().unwrap();
            assert_eq!(
                matches!(legacy.viewing_key(), AccountViewingKey::Ufvk(_)),
                expect_mnemonic
            );
            let Some(Secrets::Plain(store)) = document.secrets() else {
                panic!("the raw legacy seed is exported");
            };
            assert!(store.seeds().iter().any(|entry| {
                matches!(entry.material(), SeedMaterial::LegacySeed(seed) if seed.as_slice() == legacy_seed)
            }));
            assert_eq!(
                store.seeds().iter().any(|entry| {
                    matches!(entry.material(), SeedMaterial::Bip39Mnemonic(_))
                }),
                expect_mnemonic
            );
            assert_eq!(
                accounts.iter().flat_map(|account| account.addresses()).any(
                    |address| matches!(address.address(), ProtocolAddress::Sapling(_))
                ),
                expect_default_address,
            );
        }
    }

    /// A `unifiedfvk` record is read when the wallet has neither a
    /// `unifiedaccount` nor a `unifiedaddrmeta` record, which is what zcashd
    /// leaves behind when it is interrupted while creating its first account.
    #[test]
    fn unifiedfvk_is_parsed_without_its_metadata_records() {
        use zcash_address::unified::{Encoding, Ufvk};

        let ufvk =
            UnifiedSpendingKey::from_seed(&TestNetwork, &[0u8; 32], ::zip32::AccountId::ZERO)
                .expect("the test seed derives a spending key")
                .to_unified_full_viewing_key();
        let testnet_encoding = ufvk.encode(&TestNetwork).expect("the UFVK encodes");
        let (_, _, container) = Ufvk::decode(&testnet_encoding).unwrap();

        // IDs in wallet.dat byte order, from hashing the CompactSize-prefixed
        // encodings with Python's hashlib.blake2b using zcashd's parameters.
        for (network, network_info, fingerprint, uppercase_hash) in [
            (
                NetworkType::Test,
                b"\x05Zcash\x04test".as_slice(),
                TESTNET_UFVK_FINGERPRINT_HEX,
                "906f5977b2624827796631800cfac7500fe23c3ec52e19431bf208c6b6bc7bd5",
            ),
            (
                NetworkType::Regtest,
                b"\x05Zcash\x07regtest".as_slice(),
                "ad26eaeccb36fb2211447ce7ed5f8ec5b9d1a3cb8180e902a32ad7e43382fcdf",
                "51aeb9c32a29290fe1947dc513e924803b7c92dc0ad3aca1a6b7a8e5bff6e1f4",
            ),
        ] {
            let encoding = container.encode(&network);
            let uppercase_encoding = encoding.to_ascii_uppercase();
            let fingerprint = hex::decode(fingerprint).unwrap();
            let uppercase_hash = hex::decode(uppercase_hash).unwrap();
            let dump_keyed_by = |stored_encoding: &str, id: &[u8]| {
                let mut value = Vec::new();
                zcash_encoding::Vector::write_bytes(&mut value, stored_encoding.as_bytes())
                    .unwrap();
                let mut records = minimal_pre_v5_wallet_records();
                records.extend([
                    (
                        make_bdb_key("networkinfo", &[]),
                        Data::from_slice(network_info),
                    ),
                    (make_bdb_key("unifiedfvk", id), Data::from_slice(&value)),
                ]);
                dump_with_records(records)
            };

            // Both spellings decode to the same key and have the same ID.
            for stored_encoding in [&encoding, &uppercase_encoding] {
                let dump = dump_keyed_by(stored_encoding, &fingerprint);
                let (wallet, unparsed) = ZcashdParser::parse_dump(&dump, true).expect("parses");
                let accounts = wallet.unified_accounts();
                assert_eq!(accounts.full_viewing_keys.len(), 1);
                let key_id = UfvkFingerprint::from_bytes(&fingerprint).unwrap();
                let key = &accounts.full_viewing_keys[&key_id];
                assert_eq!(key.encode(&TestNetwork).unwrap(), testnet_encoding);
                assert!(accounts.account_metadata.is_empty());
                assert!(accounts.address_metadata.is_empty());
                assert!(unparsed.is_empty());
            }

            let dump = dump_keyed_by(&uppercase_encoding, &uppercase_hash);
            let parser = ZcashdParser::new(&dump, ParseOptions::new());
            assert!(matches!(
                parser.parse(),
                Err(Error::UfvkFingerprintMismatch)
            ));
            assert_eq!(parser.unparsed_keys.borrow().len(), 1);
        }
    }

    #[test]
    fn unifiedfvk_with_valid_fingerprint_on_the_wrong_network_is_rejected() {
        let testnet_encoding =
            UnifiedSpendingKey::from_seed(&TestNetwork, &[0u8; 32], ::zip32::AccountId::ZERO)
                .expect("the test seed derives a spending key")
                .to_unified_full_viewing_key()
                .encode(&TestNetwork)
                .expect("the UFVK encodes");
        let mut ufvk_value = Vec::new();
        zcash_encoding::Vector::write_bytes(&mut ufvk_value, testnet_encoding.as_bytes()).unwrap();
        let fingerprint = hex::decode(TESTNET_UFVK_FINGERPRINT_HEX).unwrap();
        let mut records = minimal_pre_v5_wallet_records();
        records.extend([
            (
                make_bdb_key("networkinfo", &[]),
                Data::from_slice(b"\x05Zcash\x04main"),
            ),
            (
                make_bdb_key("unifiedfvk", &fingerprint),
                Data::from_slice(&ufvk_value),
            ),
        ]);

        let dump = dump_with_records(records);
        assert!(matches!(
            ZcashdParser::parse_dump_with_options(
                &dump,
                ParseOptions::new().fallback_network(Network::Testnet)
            ),
            Err(Error::UfvkNetworkMismatch {
                expected: NetworkType::Main,
                actual: NetworkType::Test,
            })
        ));
    }

    /// Verifies `parse_cscripts` plumbs BDB records all the way through to a
    /// `HashMap<ScriptId, Script>` keyed by the 20-byte script hash carried in
    /// the BDB key, with the value-side bytes preserved verbatim.
    #[test]
    fn parse_cscripts_returns_scriptid_to_script_map() {
        let script_id_bytes = [0x42u8; 20];
        let redeem_script = [0xa9, 0x14, 0xff, 0x11, 0x87];

        let bdb_key = make_bdb_key("cscript", &script_id_bytes);
        let bdb_value = make_script_value(&redeem_script);

        let dump = dump_with_records(vec![(bdb_key, bdb_value)]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        let cscripts = parser.parse_cscripts().expect("parse_cscripts");
        assert_eq!(cscripts.len(), 1);

        // Recover the ScriptId from the same bytes used in the BDB key and
        // look it up.
        let script_id = ScriptId::from(u160::from_slice(&script_id_bytes).unwrap());
        let script = cscripts.get(&script_id).expect("script for id");
        assert_eq!(script.as_ref(), &redeem_script[..]);
    }

    /// Multiple `cscript` records with distinct `ScriptId`s all appear in
    /// the resulting map, keyed correctly.
    #[test]
    fn parse_cscripts_collects_multiple_records() {
        let id_a = [0x11u8; 20];
        let id_b = [0x22u8; 20];
        let script_a = [0xa9, 0x14, 0x01, 0x87];
        let script_b = [0x76, 0xa9, 0x14, 0x02];

        let dump = dump_with_records(vec![
            (make_bdb_key("cscript", &id_a), make_script_value(&script_a)),
            (make_bdb_key("cscript", &id_b), make_script_value(&script_b)),
        ]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        let cscripts = parser.parse_cscripts().expect("parse_cscripts");
        assert_eq!(cscripts.len(), 2);

        let sid_a = ScriptId::from(u160::from_slice(&id_a).unwrap());
        let sid_b = ScriptId::from(u160::from_slice(&id_b).unwrap());
        assert_eq!(cscripts.get(&sid_a).unwrap().as_ref(), &script_a[..]);
        assert_eq!(cscripts.get(&sid_b).unwrap().as_ref(), &script_b[..]);
    }

    /// Verifies `parse_watch_scripts` plumbs BDB records through to
    /// `WatchScript`s whose classification matches the encoded address (here,
    /// a P2PKH script).
    #[test]
    fn parse_watch_scripts_classifies_p2pkh() {
        // OP_DUP OP_HASH160 <20> ... OP_EQUALVERIFY OP_CHECKSIG
        let mut script = vec![0x76u8, 0xa9, 0x14];
        script.extend_from_slice(&[0x77; 20]);
        script.extend_from_slice(&[0x88, 0xac]);

        // The `watchs` BDB key embeds the script as a length-prefixed
        // payload, mirroring the `Script::parse` contract.
        let mut key_data = Vec::with_capacity(1 + script.len());
        key_data.push(script.len() as u8);
        key_data.extend_from_slice(&script);

        let bdb_key = make_bdb_key("watchs", &key_data);
        let bdb_value = Data::from_slice(&[]);

        let dump = dump_with_records(vec![(bdb_key, bdb_value)]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        let watch_scripts = parser.parse_watch_scripts().expect("parse_watch_scripts");
        assert_eq!(watch_scripts.len(), 1);

        let entry = &watch_scripts[0];
        assert_eq!(entry.script().as_ref(), script.as_slice());
        assert!(matches!(entry.kind(), WatchScriptKind::P2PKH(_)));
        assert!(entry.to_address_string(&Network::Mainnet).is_some());
    }

    /// A `watchs` record whose payload is non-standard must round-trip
    /// verbatim into `WatchScriptKind::Other(...)`.
    #[test]
    fn parse_watch_scripts_preserves_other_bytes() {
        let script = [0xde, 0xad, 0xbe, 0xef];

        let mut key_data = Vec::with_capacity(1 + script.len());
        key_data.push(script.len() as u8);
        key_data.extend_from_slice(&script);

        let bdb_key = make_bdb_key("watchs", &key_data);
        let bdb_value = Data::from_slice(&[]);

        let dump = dump_with_records(vec![(bdb_key, bdb_value)]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        let watch_scripts = parser.parse_watch_scripts().expect("parse_watch_scripts");
        assert_eq!(watch_scripts.len(), 1);

        let entry = &watch_scripts[0];
        match entry.kind() {
            WatchScriptKind::Other(bytes) => {
                let raw: &[u8] = bytes.as_ref();
                assert_eq!(raw, &script[..]);
            }
            other => panic!("expected Other, got {:?}", other),
        }
        assert!(entry.to_address_string(&Network::Mainnet).is_none());
    }

    /// When neither key is present in the dump, both parsers must return
    /// empty collections rather than erroring.
    #[test]
    fn parsers_return_empty_when_keys_absent() {
        let dump = dump_with_records(vec![]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        assert!(parser.parse_cscripts().expect("parse_cscripts").is_empty());
        assert!(parser.parse_watch_scripts().expect("parse_watch_scripts").is_empty());
    }

    /// Records that pre-5.0.0 wallets may lack entirely parse as empty
    /// collections (or `None`) when absent.
    #[test]
    fn pre_v5_optional_records_default_when_absent() {
        let dump = dump_with_records(vec![]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        assert!(parser.parse_address_names().expect("names").is_empty());
        assert!(parser.parse_address_purposes().expect("purposes").is_empty());
        assert!(parser.parse_key_pool().expect("key pool").is_empty());
        assert!(
            parser
                .parse_keys(None, pre_v5())
                .expect("keys")
                .keypairs()
                .next()
                .is_none()
        );
        assert_eq!(parser.parse_opt_i64("witnesscachesize").expect("opt i64"), None);
    }

    /// A pre-5.0.0 wallet without an `orchard_note_commitment_tree` record
    /// has no Orchard state: the tree parses as empty.
    #[test]
    fn missing_orchard_tree_parses_as_empty() {
        let dump = dump_with_records(vec![]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        let tree = parser
            .parse_orchard_note_commitment_tree(pre_v5())
            .expect("empty tree");
        assert!(tree.last_checkpoint().is_none());
        assert!(tree.note_positions().is_empty());
    }

    /// An `orchard_note_commitment_tree` record shorter than its leading
    /// client-version prefix is a parse error, not a panic.
    #[test]
    fn truncated_orchard_tree_record_is_an_error() {
        let dump = dump_with_records(vec![(
            make_bdb_key("orchard_note_commitment_tree", &[]),
            Data::from_slice(&[0x01, 0x02]),
        )]);
        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));

        assert!(parser.parse_orchard_note_commitment_tree(v5()).is_err());
    }

    /// Without a `networkinfo` record, the caller-supplied fallback network
    /// identifies a pre-5.0.0 chain; without either, parsing fails
    /// explicitly.
    #[test]
    fn missing_networkinfo_uses_the_fallback_network() {
        let dump = dump_with_records(vec![]);

        let parser = ZcashdParser::new(
            &dump,
            ParseOptions::new()
                .strict(true)
                .fallback_network(Network::Testnet),
        );
        let info = parser.parse_network_info(pre_v5()).expect("fallback network");
        assert_eq!(info.network(), &Network::Testnet);

        let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));
        match parser.parse_network_info(pre_v5()) {
            Err(Error::MissingNetworkInfo) => {}
            other => panic!("expected MissingNetworkInfo, got {other:?}"),
        }
    }

    /// A wallet last written by zcashd 5.0.0+ always carries `networkinfo`,
    /// `orchard_note_commitment_tree`, and transparent key records, so their
    /// absence is stripping or corruption and fails loudly — in particular,
    /// the fallback network is never substituted for a `networkinfo` record
    /// that must have existed.
    #[test]
    fn v5_wallet_missing_expected_records_is_rejected() {
        let dump = dump_with_records(vec![]);
        let parser = ZcashdParser::new(
            &dump,
            ParseOptions::new()
                .strict(true)
                .fallback_network(Network::Testnet),
        );

        for result in [
            parser.parse_network_info(v5()).map(drop),
            parser.parse_orchard_note_commitment_tree(v5()).map(drop),
            parser.parse_keys(None, v5()).map(drop),
        ] {
            match result {
                Err(Error::MissingExpectedRecords { .. }) => {}
                other => panic!("expected MissingExpectedRecords, got {other:?}"),
            }
        }
    }

    /// `key` records without their `keymeta` counterparts — or vice versa —
    /// are evidence of a stripped wallet and fail with
    /// `MismatchedKeyMetadata`, not a raw keyname-not-found error or a
    /// silently empty key set.
    #[test]
    fn orphaned_key_or_keymeta_records_are_rejected() {
        // Garbage record contents are fine: the count check fires before any
        // record is parsed.
        for keyname in ["key", "keymeta"] {
            let dump = dump_with_records(vec![(
                make_bdb_key(keyname, &[0x02; 33]),
                Data::from_slice(&[0x01]),
            )]);
            let parser = ZcashdParser::new(&dump, ParseOptions::new().strict(true));
            match parser.parse_keys(None, pre_v5()) {
                Err(Error::MismatchedKeyMetadata { keyname: "key", .. }) => {}
                other => panic!("expected MismatchedKeyMetadata, got {other:?}"),
            }
        }
    }
}
