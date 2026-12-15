
use zewif::{
    Bip39Mnemonic, LegacySeed, MnemonicLanguage, SecretStore, SeedEntry, SeedFingerprint,
    SeedMaterial, SproutKeyEntry, TransparentKeyEntry, sapling::SaplingExtendedSpendingKey,
    sprout::SproutSpendingKey, transparent::TransparentSpendingKey,
};

use crate::migrate::MigrateError;
use crate::{
    ZcashdWallet, migrate::addresses::sprout_address_string, zcashd_wallet::MnemonicSeed,
};

/// The BIP-39 mnemonic and ZIP-32 seed fingerprint that zcashd derives from a
/// pre-mnemonic (pre-v4.7.0) legacy HD seed when upgrading a wallet to mnemonic
/// support.
///
/// zcashd re-expresses the 32-byte legacy seed as a BIP-39 mnemonic (see
/// [`zcash_keys::keys::zcashd::derive_mnemonic`]) and thereafter derives the
/// legacy account (index `0x7FFFFFFF`) from that mnemonic's 64-byte BIP-39
/// seed. Reproducing that mnemonic lets a pre-v4.7.0 wallet's legacy account be
/// imported as a seed-derived account rather than a bag of loose keys, so its
/// imported transparent addresses are retained. The fingerprint is computed
/// over the mnemonic's 64-byte seed, matching what the importer recomputes and
/// what zcashd would have recorded on upgrade.
pub(crate) fn derive_legacy_mnemonic_seed(seed: &LegacySeed) -> Result<MnemonicSeed, MigrateError> {
    let legacy_seed = secrecy::SecretVec::new(seed.as_slice().to_vec());
    let mnemonic = zcash_keys::keys::zcashd::derive_mnemonic(&legacy_seed)
        .ok_or(MigrateError::InvalidLegacySeedLength)?;
    Ok(MnemonicSeed::from_mnemonic(Bip39Mnemonic::new(
        mnemonic.phrase(),
        Some(MnemonicLanguage::English),
    ))?)
}

/// The mnemonic seed from which zcashd derives its post-v4.7.0 accounts,
/// where recoverable: the wallet's own recorded mnemonic, or — for a
/// pre-mnemonic wallet with a legacy HD seed — the mnemonic zcashd's own
/// upgrade would derive from that seed. `None` when the wallet carries no
/// seed material at all, or when its mnemonic is unreadable (an encrypted
/// record that was skipped) and is not the one derived from its legacy seed.
///
/// A migration calls this once and passes the result to both account and
/// secret-store construction, so the two agree and the BIP-39 seed is
/// derived once.
pub(crate) fn account_mnemonic_seed(
    wallet: &ZcashdWallet,
) -> Result<Option<MnemonicSeed>, MigrateError> {
    if let Some(recorded) = wallet.mnemonic_seed()? {
        return Ok(Some(recorded));
    }
    let Some(legacy_seed) = wallet.legacy_hd_seed() else {
        return Ok(None);
    };
    let derived = derive_legacy_mnemonic_seed(legacy_seed)?;
    let hd_chain_fingerprint = wallet.mnemonic_hd_chain().map(|chain| chain.seed_fp());
    Ok(names_the_wallet_seed(&derived, hd_chain_fingerprint).then_some(derived))
}

/// Whether `derived`, the mnemonic seed derived from a wallet's legacy HD
/// seed, is the seed its `mnemonichdchain` record names, if it has one.
///
/// zcashd's upgrade derives the mnemonic in the language it was configured
/// with, and [`derive_legacy_mnemonic_seed`] in English, so the two differ
/// for a wallet upgraded in another language.
fn names_the_wallet_seed(derived: &MnemonicSeed, hd_chain_fingerprint: Option<&[u8; 32]>) -> bool {
    hd_chain_fingerprint
        .is_none_or(|recorded| &crate::zcashd_wallet::encode_seed_fingerprint(recorded) == derived.fingerprint())
}

/// The ZIP-32 seed fingerprint of the wallet's pre-mnemonic legacy HD seed, if
/// present. Recomputed from the seed bytes per ZIP-32 (the seed types no longer
/// carry the fingerprint).
pub(crate) fn legacy_seed_fingerprint(wallet: &ZcashdWallet) -> Result<Option<SeedFingerprint>, MigrateError> {
    let Some(seed) = wallet.legacy_hd_seed() else {
        return Ok(None);
    };
    let fp = zip32::fingerprint::SeedFingerprint::from_seed(seed.as_slice())
        .ok_or(MigrateError::InvalidLegacySeedLength)?;
    Ok(Some(crate::zcashd_wallet::encode_seed_fingerprint(
        &fp.to_bytes(),
    )))
}

/// Build the document's secret store from all spending material the wallet
/// exposes: mnemonic and legacy seeds (keyed by ZIP-32 fingerprint),
/// standalone transparent private keys (keyed by public key), Sapling extended
/// spending keys (keyed by their extended full viewing key encoding), and
/// Sprout spending keys (keyed by address).
///
/// Returns `None` when no secret material is present (a viewing-only export).
///
/// `mnemonic_seed` is the result of [`account_mnemonic_seed`] for `wallet`.
pub(crate) fn build_secret_store(
    wallet: &ZcashdWallet,
    mnemonic_seed: Option<&MnemonicSeed>,
) -> Result<Option<SecretStore>, MigrateError> {
    let mut store = SecretStore::new();

    // Seeds. The mnemonic seed is recorded directly on v4.7.0+ wallets;
    // for a pre-mnemonic wallet with a legacy HD seed it is re-derived from
    // that seed exactly as zcashd's upgrade would, so the legacy account can
    // be imported as a seed-derived account.
    if let Some(seed) = mnemonic_seed {
        store.add_seed(SeedEntry::new(
            seed.fingerprint().clone(),
            SeedMaterial::Bip39Mnemonic(seed.mnemonic().clone()),
        ));
    }
    // The raw pre-mnemonic legacy seed is also retained, for recovery of
    // legacy Sapling keys derived under the pre-v4.7.0 scheme.
    if let (Some(fp), Some(seed)) = (legacy_seed_fingerprint(wallet)?, wallet.legacy_hd_seed()) {
        store.add_seed(SeedEntry::new(
            fp,
            SeedMaterial::LegacySeed(seed.clone()),
        ));
    }

    // Transparent private keys, keyed by public key. The legacy `key`/`keys`
    // records and the encrypted-comment `wkey` records both carry spendable
    // secp256k1 keys.
    let mut transparent_sources: Vec<(&[u8], &crate::zcashd_wallet::transparent::PrivKey)> = wallet
        .keys()
        .keypairs()
        .map(|keypair| (keypair.pubkey().as_slice(), keypair.privkey()))
        .collect();
    if let Some(wallet_keys) = wallet.wallet_keys() {
        transparent_sources.extend(
            wallet_keys
                .keypairs()
                .map(|wkey| (wkey.pubkey().as_slice(), wkey.privkey())),
        );
    }
    // Emit in a deterministic (pubkey-sorted) order.
    transparent_sources.sort_by_key(|(pubkey, _)| *pubkey);
    for (pubkey, privkey) in transparent_sources {
        match transparent_key_entry(pubkey, privkey, wallet.network()) {
            Ok(entry) => store.add_transparent_key(entry),
            Err(e) => eprintln!("warning: skipping transparent key: {e}"),
        }
    }

    // Sapling extended spending keys, keyed by their extended full viewing key
    // encoding (169 bytes, ZIP-32).
    let (extsk_hrp, extfvk_hrp) = sapling_hrps(wallet.network());
    let mut sapling_entries: Vec<(String, String)> = wallet
        .sapling_keys()
        .keypairs()
        .map(|sapling_key| {
            let extsk = sapling_key.extsk();
            #[allow(deprecated)]
            let efvk = extsk.to_extended_full_viewing_key();
            (
                zcash_keys::encoding::encode_extended_full_viewing_key(extfvk_hrp, &efvk),
                zcash_keys::encoding::encode_extended_spending_key(extsk_hrp, extsk),
            )
        })
        .collect();
    // Emit in a deterministic (viewing-key-sorted) order.
    sapling_entries.sort();
    for (efvk, extsk) in sapling_entries {
        store.add_sapling_key(zewif::SaplingKeyEntry::new(
            zewif::sapling::SaplingExtendedFullViewingKey::new(efvk),
            SaplingExtendedSpendingKey::new(extsk),
        ));
    }

    // Sprout spending keys, keyed by address.
    if let Some(sprout_keys) = wallet.sprout_keys() {
        // Emit in a deterministic (address-sorted) order.
        let mut sprout_entries: Vec<(String, _)> = sprout_keys
            .iter()
            .map(|(address, sk)| (sprout_address_string(address, wallet.network()), sk))
            .collect();
        sprout_entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        for (address_str, sk) in sprout_entries {
            let key_bytes: [u8; 32] = *AsRef::<[u8; 32]>::as_ref(&sk.key());
            // Canonical Base58Check encoding: the 2-byte network version
            // prefix (zcashd base58Prefixes[ZCSPENDING_KEY]) followed by
            // the padded a_sk, then check-encoded ("SK..." / "ST...").
            let prefix: [u8; 2] = match wallet.network() {
                zewif::Network::Mainnet => [0xAB, 0x36],
                _ => [0xAC, 0x08],
            };
            let mut payload = Vec::with_capacity(34);
            payload.extend_from_slice(&prefix);
            payload.extend_from_slice(&key_bytes);
            store.add_sprout_key(SproutKeyEntry::new(
                address_str,
                SproutSpendingKey::new(bs58::encode(payload).with_check().into_string()),
            ));
        }
    }

    let is_empty = store.seeds().is_empty()
        && store.transparent_keys().is_empty()
        && store.sapling_keys().is_empty()
        && store.sprout_keys().is_empty();

    Ok((!is_empty).then_some(store))
}

/// Serialize a Sapling extended spending key's corresponding extended full
/// viewing key into its canonical 169-byte ZIP-32 encoding.
/// The ZIP 32 Bech32 Human-Readable Parts for Sapling extended keys on the
/// given network: (extended spending key, extended full viewing key).
pub(crate) fn sapling_hrps(network: &zewif::Network) -> (&'static str, &'static str) {
    use zcash_keys::constants::{mainnet, regtest, testnet};
    match network {
        zewif::Network::Mainnet => (
            mainnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            mainnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
        ),
        zewif::Network::Testnet => (
            testnet::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            testnet::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
        ),
        _ => (
            regtest::HRP_SAPLING_EXTENDED_SPENDING_KEY,
            regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
        ),
    }
}

/// Builds a transparent secret-store entry from a serialized public key and
/// the corresponding private key record. The private key is emitted in its
/// canonical WIF Base58Check encoding; a compressed public key (33 bytes)
/// selects the compressed WIF form.
fn transparent_key_entry(
    pubkey: &[u8],
    privkey: &crate::zcashd_wallet::transparent::PrivKey,
    network: &zewif::Network,
) -> Result<TransparentKeyEntry, MigrateError> {
    let pubkey = zewif::transparent::TransparentPubKey::from_bytes(pubkey.to_vec())
        .map_err(MigrateError::InvalidTransparentPubKey)?;
    let scalar = privkey
        .secp256k1_scalar()
        .map_err(MigrateError::InvalidPrivateKey)?;
    let version: u8 = match network {
        zewif::Network::Mainnet => 0x80,
        _ => 0xEF,
    };
    let mut payload = Vec::with_capacity(34);
    payload.push(version);
    payload.extend_from_slice(&scalar);
    if pubkey.is_compressed() {
        payload.push(0x01);
    }
    let wif = bs58::encode(payload).with_check().into_string();
    Ok(TransparentKeyEntry::new(
        pubkey,
        TransparentSpendingKey::new(wif),
    ))
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn legacy_mnemonic_matches_zcashd_derivation() {
        // A 32-byte legacy seed is itself valid BIP-39 entropy (256 bits), so
        // zcashd's `derive_mnemonic` reduces to the BIP-39 encoding of the seed
        // bytes. All-zero entropy is the canonical BIP-39 test vector
        // (23 * "abandon" + "art").
        let seed = LegacySeed::from_vec(vec![0u8; 32]).expect("32 bytes");
        let derived = derive_legacy_mnemonic_seed(&seed).expect("valid seed");
        let (mnemonic, fp) = (derived.mnemonic(), derived.fingerprint());

        assert_eq!(
            mnemonic.mnemonic(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
        );
        assert!(mnemonic.language() == Some(&MnemonicLanguage::English));

        // The fingerprint is canonical (Bech32m over the ZIP-32 fingerprint of
        // the mnemonic's 64-byte BIP-39 seed) and deterministic.
        assert!(fp.encoding().starts_with("zip32seedfp1"));
        assert_eq!(
            fp,
            derive_legacy_mnemonic_seed(&seed).unwrap().fingerprint()
        );
    }

    /// The mnemonic derived from a legacy seed stands in for the wallet's
    /// own only when no `mnemonichdchain` record names another seed.
    #[test]
    fn derived_mnemonic_is_checked_against_the_hd_chain() {
        let seed = LegacySeed::from_vec(vec![0u8; 32]).expect("32 bytes");
        let derived = derive_legacy_mnemonic_seed(&seed).expect("valid seed");
        let matching = zip32::fingerprint::SeedFingerprint::from_seed(derived.seed().expose_secret())
            .expect("a 64-byte seed has a fingerprint")
            .to_bytes();
        let other = [0xEEu8; 32];

        assert_eq!(
            [
                names_the_wallet_seed(&derived, None),
                names_the_wallet_seed(&derived, Some(&matching)),
                names_the_wallet_seed(&derived, Some(&other)),
            ],
            [true, true, false]
        );
    }
}
