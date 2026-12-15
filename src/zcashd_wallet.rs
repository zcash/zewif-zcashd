use zewif::{LegacySeed, mod_use};

mod_use!(address);
mod_use!(block_locator);
mod_use!(client_version);
mod_use!(compact_size);
mod_use!(crypto);
mod_use!(key_metadata);
mod_use!(incremental_merkle_tree);
mod_use!(incremental_witness);
mod_use!(mnemonic_hd_chain);
mod_use!(mnemonic_seed);
mod_use!(network_info);
mod_use!(parseable_types);
mod_use!(receiver_type);
mod_use!(recipient_address);
mod_use!(recipient_mapping);
mod_use!(seconds_since_epoch);
mod_use!(unified_accounts);
mod_use!(unified_account_metadata);
mod_use!(unified_address_metadata);
mod_use!(u160_type);
mod_use!(u252_type);
mod_use!(u256_type);
mod_use!(wallet_tx);

/// Encodes raw ZIP 32 seed fingerprint bytes in their canonical string
/// form: Bech32m with the Human-Readable Part "zip32seedfp".
pub fn encode_seed_fingerprint(bytes: &[u8; 32]) -> zewif::SeedFingerprint {
    let hrp = bech32::Hrp::parse("zip32seedfp").expect("static HRP is valid");
    let encoded = bech32::encode::<bech32::Bech32m>(hrp, bytes)
        .expect("32-byte data is within Bech32m limits");
    zewif::SeedFingerprint::new(encoded)
}

pub mod orchard;
pub mod sapling;
pub mod sprout;
pub mod transparent;

use std::collections::HashMap;
use zewif::{
    Bip39Mnemonic, Network, Script, SeedFingerprint, TxId, sapling::SaplingIncomingViewingKey,
};

use orchard::OrchardNoteCommitmentTree;
use sapling::{SaplingKeys, SaplingZPaymentAddress};
use sprout::SproutKeys;
use transparent::{KeyPoolEntry, Keys, PubKey, ScriptId, WalletKeys, WatchScript};

#[derive(Debug)]
pub struct ZcashdWallet {
    address_names: HashMap<Address, String>,
    address_purposes: HashMap<Address, String>,
    bestblock_nomerkle: Option<BlockLocator>,
    bestblock: BlockLocator,
    client_version: ClientVersion,
    cscripts: HashMap<ScriptId, Script>,
    default_key: PubKey,
    key_pool: HashMap<i64, KeyPoolEntry>,
    keys: Keys,
    min_version: ClientVersion,
    legacy_hd_seed: Option<LegacySeed>,
    mnemonic_hd_chain: Option<MnemonicHDChain>,
    mnemonic: Option<WalletMnemonic>,
    network_info: NetworkInfo,
    orchard_note_commitment_tree: OrchardNoteCommitmentTree,
    orderposnext: Option<i64>,
    sapling_extended_full_viewing_keys:
        HashMap<SaplingIncomingViewingKey, ::sapling::zip32::ExtendedFullViewingKey>,
    sapling_keys: SaplingKeys,
    sapling_z_addresses: HashMap<SaplingZPaymentAddress, SaplingIncomingViewingKey>,
    send_recipients: HashMap<TxId, Vec<RecipientMapping>>,
    skipped_sapling_key_metadata: HashMap<SaplingIncomingViewingKey, KeyMetadata>,
    sprout_keys: Option<SproutKeys>,
    wallet_keys: Option<WalletKeys>,
    transactions: HashMap<TxId, WalletTx>,
    unified_accounts: UnifiedAccounts,
    watch_scripts: Vec<WatchScript>,
    witnesscachesize: Option<i64>,
}

impl ZcashdWallet {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        address_names: HashMap<Address, String>,
        address_purposes: HashMap<Address, String>,
        bestblock_nomerkle: Option<BlockLocator>,
        bestblock: BlockLocator,
        client_version: ClientVersion,
        cscripts: HashMap<ScriptId, Script>,
        default_key: PubKey,
        key_pool: HashMap<i64, KeyPoolEntry>,
        keys: Keys,
        min_version: ClientVersion,
        legacy_hd_seed: Option<LegacySeed>,
        mnemonic_hd_chain: Option<MnemonicHDChain>,
        bip39_mnemonic: Option<Bip39Mnemonic>,
        network_info: NetworkInfo,
        orchard_note_commitment_tree: OrchardNoteCommitmentTree,
        orderposnext: Option<i64>,
        sapling_extended_full_viewing_keys: HashMap<
            SaplingIncomingViewingKey,
            ::sapling::zip32::ExtendedFullViewingKey,
        >,
        sapling_keys: SaplingKeys,
        sapling_z_addresses: HashMap<SaplingZPaymentAddress, SaplingIncomingViewingKey>,
        send_recipients: HashMap<TxId, Vec<RecipientMapping>>,
        sprout_keys: Option<SproutKeys>,
        wallet_keys: Option<WalletKeys>,
        transactions: HashMap<TxId, WalletTx>,
        unified_accounts: UnifiedAccounts,
        watch_scripts: Vec<WatchScript>,
        witnesscachesize: Option<i64>,
    ) -> Self {
        ZcashdWallet {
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
            mnemonic: bip39_mnemonic.map(WalletMnemonic::Phrase),
            network_info,
            orchard_note_commitment_tree,
            orderposnext,
            sapling_extended_full_viewing_keys,
            sapling_keys,
            sapling_z_addresses,
            send_recipients,
            skipped_sapling_key_metadata: HashMap::new(),
            sprout_keys,
            wallet_keys,
            transactions,
            unified_accounts,
            watch_scripts,
            witnesscachesize,
        }
    }

    pub(crate) fn with_skipped_sapling_key_metadata(
        mut self,
        metadata: HashMap<SaplingIncomingViewingKey, KeyMetadata>,
    ) -> Self {
        self.skipped_sapling_key_metadata = metadata;
        self
    }

    /// The plaintext metadata of each Sapling key whose encrypted spending
    /// key was skipped, keyed by incoming viewing key.
    pub(crate) fn skipped_sapling_key_metadata(
        &self,
    ) -> &HashMap<SaplingIncomingViewingKey, KeyMetadata> {
        &self.skipped_sapling_key_metadata
    }

    pub(crate) fn with_parsed_mnemonic(mut self, mnemonic: Option<WalletMnemonic>) -> Self {
        self.mnemonic = mnemonic;
        self
    }

    pub fn address_names(&self) -> &HashMap<Address, String> {
        &self.address_names
    }

    pub fn address_purposes(&self) -> &HashMap<Address, String> {
        &self.address_purposes
    }

    pub fn bestblock_nomerkle(&self) -> Option<&BlockLocator> {
        self.bestblock_nomerkle.as_ref()
    }

    pub fn bestblock(&self) -> &BlockLocator {
        &self.bestblock
    }

    pub fn client_version(&self) -> &ClientVersion {
        &self.client_version
    }

    /// Redeem scripts imported via the `importaddress` RPC and stored under the
    /// `cscript` BDB key, keyed by their 20-byte `CScriptID` (RIPEMD-160 of
    /// SHA-256 of the script).
    pub fn cscripts(&self) -> &HashMap<ScriptId, Script> {
        &self.cscripts
    }

    pub fn default_key(&self) -> &PubKey {
        &self.default_key
    }

    pub fn key_pool(&self) -> &HashMap<i64, KeyPoolEntry> {
        &self.key_pool
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn min_version(&self) -> &ClientVersion {
        &self.min_version
    }

    pub fn legacy_hd_seed(&self) -> Option<&LegacySeed> {
        self.legacy_hd_seed.as_ref()
    }

    /// The mnemonic HD chain metadata, present only for wallets created or
    /// upgraded by zcashd v4.7.0 or later.
    pub fn mnemonic_hd_chain(&self) -> Option<&MnemonicHDChain> {
        self.mnemonic_hd_chain.as_ref()
    }

    /// The wallet's BIP-39 mnemonic, present only for wallets created or
    /// upgraded by zcashd v4.7.0 or later.
    pub fn bip39_mnemonic(&self) -> Option<&Bip39Mnemonic> {
        match self.mnemonic.as_ref()? {
            WalletMnemonic::Phrase(phrase) => Some(phrase),
            WalletMnemonic::Seed(seed) => Some(seed.mnemonic()),
            WalletMnemonic::Skipped(_) => None,
        }
    }

    /// The fingerprint in the record key of a skipped encrypted mnemonic.
    pub(crate) fn skipped_mnemonic_fingerprint(&self) -> Option<&SeedFingerprint> {
        match self.mnemonic.as_ref()? {
            WalletMnemonic::Skipped(fingerprint) => Some(fingerprint),
            _ => None,
        }
    }

    /// The wallet's BIP-39 mnemonic, together with the seed and seed
    /// fingerprint derived from its phrase.
    ///
    /// Returns `Ok(None)` when the wallet has no available mnemonic. zcashd records
    /// a mnemonic only in wallets that zcashd v4.7.0 or later created or
    /// upgraded. Returns an error when the phrase does not parse in its recorded
    /// language (see [`MnemonicSeed::from_mnemonic`]), or when the wallet's
    /// mnemonic HD chain record stores a seed fingerprint that differs from
    /// the derived one ([`MnemonicSeedError::FingerprintMismatch`]).
    pub fn mnemonic_seed(&self) -> Result<Option<MnemonicSeed>, MnemonicSeedError> {
        mnemonic_seed::recorded_mnemonic_seed(
            self.mnemonic.as_ref(),
            self.mnemonic_hd_chain().map(MnemonicHDChain::seed_fp),
        )
    }

    pub fn network_info(&self) -> &NetworkInfo {
        &self.network_info
    }

    pub fn orchard_note_commitment_tree(&self) -> &OrchardNoteCommitmentTree {
        &self.orchard_note_commitment_tree
    }

    pub fn orderposnext(&self) -> Option<i64> {
        self.orderposnext
    }

    /// Sapling extended full viewing keys from `sapextfvk` records and from
    /// the plaintext portion of skipped `csapzkey` records, keyed by their
    /// incoming viewing keys.
    pub fn sapling_extended_full_viewing_keys(
        &self,
    ) -> &HashMap<SaplingIncomingViewingKey, ::sapling::zip32::ExtendedFullViewingKey> {
        &self.sapling_extended_full_viewing_keys
    }

    pub fn sapling_keys(&self) -> &SaplingKeys {
        &self.sapling_keys
    }

    pub fn sapling_z_addresses(
        &self,
    ) -> &HashMap<SaplingZPaymentAddress, SaplingIncomingViewingKey> {
        &self.sapling_z_addresses
    }

    pub fn send_recipients(&self) -> &HashMap<TxId, Vec<RecipientMapping>> {
        &self.send_recipients
    }

    pub fn sprout_keys(&self) -> Option<&SproutKeys> {
        self.sprout_keys.as_ref()
    }

    pub fn transactions(&self) -> &HashMap<TxId, WalletTx> {
        &self.transactions
    }

    pub fn wallet_keys(&self) -> Option<&WalletKeys> {
        self.wallet_keys.as_ref()
    }

    pub fn unified_accounts(&self) -> &UnifiedAccounts {
        &self.unified_accounts
    }

    /// Watch-only output scripts imported via the `importaddress` or
    /// `importpubkey` RPCs and stored under the `watchs` BDB key. Each entry
    /// carries the raw script alongside a classification of the standard
    /// transparent patterns (P2PK / P2PKH / P2SH).
    pub fn watch_scripts(&self) -> &[WatchScript] {
        &self.watch_scripts
    }

    /// The Sprout/Sapling witness cache size, absent in wallets that were
    /// never touched by a zcashd version that records it.
    pub fn witnesscachesize(&self) -> Option<i64> {
        self.witnesscachesize
    }
}

impl ZcashdWallet {
    pub fn network(&self) -> &Network {
        self.network_info.network()
    }
}
