use zcash_protocol::consensus::NetworkType;
use zewif::{TxId, sapling::SaplingIncomingViewingKey};

use crate::{
    BdbDumpError, DumpError,
    migrate::MigrateError,
    parser::ParseError,
    zcashd_wallet::{
        ClientVersion, DecryptionError, MnemonicSeedError, sapling::SaplingZPaymentAddress,
        transparent::ScriptId,
    },
};

/// The errors that can arise while reading a zcashd `wallet.dat` and
/// migrating its contents to a ZeWIF document.
///
/// This is the error type returned by the crate's top-level entry points;
/// each variant either wraps a layer-specific error or describes a
/// wallet-level integrity violation detected while assembling the parsed
/// wallet.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A record's binary contents could not be parsed.
    #[error(transparent)]
    Parse(#[from] ParseError),

    /// The `wallet.dat` file could not be dumped to records.
    #[error(transparent)]
    BdbDump(#[from] BdbDumpError),

    /// A record expected to be present in the wallet database was missing
    /// or ambiguous.
    #[error(transparent)]
    Dump(#[from] DumpError),

    /// The parsed wallet could not be migrated to a ZeWIF document.
    #[error(transparent)]
    Migrate(#[from] MigrateError),

    /// A key record set and its metadata record set differ in size.
    #[error("mismatched {keyname:?} and {metadata_keyname:?} records")]
    MismatchedKeyMetadata {
        keyname: &'static str,
        metadata_keyname: &'static str,
    },

    /// A `sapextfvk` record's value byte was not the expected `'1'` marker.
    /// zcashd treats such records as "do not load this key", so their
    /// presence means the record is not what it claims to be.
    #[error("unexpected sapextfvk marker byte: {0:#04x} (expected 0x31)")]
    UnexpectedSapExtFvkMarker(u8),

    /// Two distinct Sapling extended full viewing keys have the same incoming viewing key.
    #[error("conflicting Sapling extended full viewing keys for IVK {ivk:?}")]
    DuplicateSaplingExtFvk { ivk: SaplingIncomingViewingKey },

    /// The plaintext viewing key in a `csapzkey` record does not derive the record's IVK.
    #[error("csapzkey record is corrupt: its full viewing key does not derive its stored IVK")]
    SaplingViewingKeyMismatch,

    /// A `unifiedaddrmeta` record's value was not the expected zero.
    #[error("unexpected value for UnifiedAddressMetadata: {0:#010x}")]
    UnexpectedUnifiedAddressMetadataValue(u32),

    /// A `unifiedaccount` record's value was not the expected zero.
    #[error("unexpected value for UnifiedAccountMetadata: {0:#010x}")]
    UnexpectedUnifiedAccountMetadataValue(u32),

    /// A `unifiedfvk` record is stored under a key that does not match its UFVK.
    #[error("unifiedfvk record is corrupt: its key does not match its UFVK fingerprint")]
    UfvkFingerprintMismatch,

    /// A `unifiedfvk` record encodes a key for a different network than the wallet's.
    #[error("unifiedfvk record encodes a key for {actual:?}, but the wallet is on {expected:?}")]
    UfvkNetworkMismatch {
        expected: NetworkType,
        actual: NetworkType,
    },

    /// The `hdseed` record's payload was not exactly 32 bytes.
    #[error("legacy HD seed must be exactly 32 bytes")]
    InvalidLegacySeedLength,

    /// A legacy HD seed record is stored under a key that is not the ZIP 32
    /// fingerprint of its seed. zcashd rejects such a record as corrupt.
    #[error("{keyname} record is corrupt: it is not keyed by its seed's fingerprint")]
    LegacySeedFingerprintMismatch { keyname: &'static str },

    /// A record kind that every wallet written by this client version carries
    /// is absent from the dump. The wallet's own `version` record proves the
    /// records existed, so their absence means the file was stripped or
    /// corrupted; fail loudly rather than migrate a wallet with silently
    /// missing data.
    #[error(
        "wallet was last written by zcashd {version}, which always writes {keyname:?} records, but the dump has none; the wallet file is likely stripped or corrupted"
    )]
    MissingExpectedRecords {
        keyname: &'static str,
        version: ClientVersion,
    },

    /// The wallet predates the `networkinfo` record (written since zcashd
    /// 5.0.0) and no fallback network was supplied, so the chain it belongs
    /// to cannot be determined.
    #[error(
        "wallet has no networkinfo record; supply the wallet's network to parse this pre-5.0.0 wallet"
    )]
    MissingNetworkInfo,

    /// The wallet is encrypted (a `mkey` record is present) but no passphrase
    /// was supplied to decrypt its keys.
    #[error("wallet is encrypted; a passphrase is required to recover its spending keys")]
    EncryptedWalletRequiresPassphrase,

    /// A passphrase was supplied but did not unlock the wallet: the recovered
    /// master key failed to decrypt a known key. Almost always a wrong
    /// passphrase.
    #[error("wallet passphrase is incorrect")]
    WrongWalletPassphrase,

    /// Decryption of an encrypted record failed.
    #[error(transparent)]
    Decryption(#[from] DecryptionError),

    /// A record decrypted successfully (the passphrase was confirmed against
    /// another key) but the recovered secret does not derive the key identifier
    /// its record is stored under, indicating a corrupt record.
    #[error("decrypted {keyname} record is corrupt: it does not derive its stored key")]
    CorruptedEncryptedKey { keyname: &'static str },

    /// A mnemonic phrase record does not contain a valid BIP-39 mnemonic.
    #[error("invalid {keyname} record: {source}")]
    InvalidMnemonic {
        keyname: &'static str,
        #[source]
        source: MnemonicSeedError,
    },

    /// A mnemonic phrase record is stored under a key that is not the ZIP 32
    /// fingerprint of the seed its phrase derives. zcashd rejects such a
    /// record as corrupt.
    #[error("{keyname} record is corrupt: it is not keyed by its seed's fingerprint")]
    MnemonicFingerprintMismatch { keyname: &'static str },

    /// A wallet contains both the plaintext and the encrypted variant of the
    /// same key type (e.g. both `key` and `ckey`). zcashd erases the plaintext
    /// records when encrypting, so their coexistence indicates a corrupt or
    /// hand-modified wallet; refuse rather than silently ignore one set.
    #[error("wallet contains both plaintext {keyname:?} and encrypted c{keyname} records")]
    InconsistentKeyEncryption { keyname: &'static str },

    /// The wallet contains encrypted Sprout spending keys (`czkey`), which this
    /// crate does not yet decrypt. Sprout has been deprecated since 2018 and is
    /// absent from essentially all live wallets.
    #[error("encrypted Sprout spending keys (czkey) are not yet supported")]
    EncryptedSproutUnsupported,

    /// Two `name` records exist for one address.
    #[error("duplicate address in name records: {address}")]
    DuplicateAddressName { address: String },

    /// Two `purpose` records exist for one address.
    #[error("duplicate address in purpose records: {address}")]
    DuplicateAddressPurpose { address: String },

    /// Two `sapzaddr` records exist for one Sapling payment address.
    #[error("duplicate Sapling payment address: {address:?}")]
    DuplicateSaplingAddress { address: SaplingZPaymentAddress },

    /// Two `cscript` records exist for one script ID.
    #[error("duplicate cscript ScriptID: {script_id:?}")]
    DuplicateScriptId { script_id: ScriptId },

    /// Two `tx` records exist for one transaction ID.
    #[error("duplicate transaction: {txid:?}")]
    DuplicateTransaction { txid: TxId },
}
