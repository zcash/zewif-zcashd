use std::collections::{HashMap, HashSet};

use sapling::zip32::DiversifiableFullViewingKey;
use zcash_keys::keys::{
    UnifiedFullViewingKey,
    transparent::{AccountPubKey, TransparentKeyScope},
    zcashd::ZcashdHdDerivation,
};
use zcash_protocol::consensus::{self, NetworkConstants};

use zewif::{
    Account, AccountPurpose, AccountViewingKey, DerivationInfo, DerivedKeySource, KeyScope,
    KeySource, NonHardenedChildIndex, SeedFingerprint, sapling::SaplingIncomingViewingKey,
};

use crate::migrate::MigrateError;
use crate::{
    ZcashdWallet,
    migrate::secrets::{legacy_seed_fingerprint, sapling_hrps},
    zcashd_wallet::{MnemonicSeed, UfvkFingerprint, encode_seed_fingerprint},
};

/// The ZIP-32 account index zcashd reserves for its legacy pool of
/// pre-mnemonic / imported keys (`m/32'/coin'/0x7FFFFFFF'`).
pub(crate) const ZCASHD_LEGACY_ACCOUNT: u32 = 0x7FFF_FFFF;

/// The provenance of an account built from a Sapling spending key that zcashd
/// held outside a unified account. It differs from the synthesized legacy
/// account's `zcashd_legacy`, which identifies that one account.
const ZCASHD_SAPLING_KEY_PROVENANCE: &str = "zcashd_sapling_key";

/// The provenance of an account built from a Sapling extended full viewing
/// key that zcashd held without its spending key.
const ZCASHD_SAPLING_VIEWING_KEY_PROVENANCE: &str = "zcashd_sapling_viewing_key";

/// The provenance of an account built from a stored UFVK that no
/// `unifiedaccount` record claims. Unlike a `zcashd_mnemonic` account, it
/// records no derivation.
const ZCASHD_ORPHANED_UFVK_PROVENANCE: &str = "zcashd_orphaned_ufvk";

/// The accounts synthesized from a zcashd wallet, together with the routing
/// metadata needed to attach addresses and received outputs to them.
pub(crate) struct WalletAccounts {
    /// The accounts, in stable order: one per unified account (ascending
    /// ZIP-32 account index), then one per stored UFVK that no unified
    /// account claims (ascending by UFVK fingerprint), then one per legacy
    /// Sapling spending key and one per view-only Sapling viewing key (each
    /// ascending by viewing-key encoding), followed by the synthesized legacy
    /// account.
    pub accounts: Vec<Account>,
    /// Maps the zcashd UFVK fingerprint of each unified account and of each
    /// orphaned-UFVK account to its index in [`Self::accounts`], used to
    /// route unified addresses.
    pub ufvk_index: HashMap<UfvkFingerprint, usize>,
    /// For each unified account and each orphaned-UFVK account, its index in
    /// [`Self::accounts`] paired with the parsed UFVK, used to route Orchard
    /// received outputs by matching incoming viewing keys.
    pub unified: Vec<(usize, UnifiedFullViewingKey)>,
    /// Maps each Sapling incoming viewing key that an account carries to
    /// that account's index in [`Self::accounts`] and the key's scope, used
    /// to route Sapling addresses and received notes. It covers the external
    /// and internal IVKs of each legacy Sapling and view-only account's key
    /// and of the Sapling component of each UFVK account, the legacy
    /// account's included. The IVK is the join
    /// key because zcashd indexes both record kinds by IVK (`sapzaddr`
    /// records and `SaplingNoteData`); it is migration-internal routing
    /// metadata only. The viewing capability each account exports is the
    /// full viewing key it carries.
    pub sapling_routes: HashMap<SaplingIncomingViewingKey, (usize, KeyScope)>,
    /// Maps a seed fingerprint and a BIP 44 account index to the index in
    /// [`Self::accounts`] of the account whose viewing key is derived there,
    /// with that viewing key's transparent component, used to route
    /// seed-derived transparent keys. It covers each unified account and,
    /// when it carries a UFVK, the legacy account.
    pub transparent_routes: HashMap<(SeedFingerprint, u32), (usize, AccountPubKey)>,
    /// Index of the synthesized legacy account (transparent and Sprout
    /// material, and any Sapling material not attributable to a spending
    /// key).
    pub legacy_index: usize,
}

/// Build the accounts for a zcashd wallet.
///
/// Each zcashd unified account, and each stored UFVK that no unified account
/// claims, becomes a [`AccountViewingKey::Ufvk`] account. Each legacy Sapling
/// spending key and each view-only Sapling viewing key that no other account
/// scans with becomes a [`AccountViewingKey::SaplingExtFvk`] account.
/// Everything else (legacy transparent keys and Sprout keys) is collected
/// into a single synthesized legacy account, mirroring zcashd's
/// account-0x7FFFFFFF pool: keyed by the UFVK derived there when
/// `mnemonic_seed` is given, and by
/// [`AccountViewingKey::TransparentAddressSet`] otherwise. All spending keys
/// live in the secret store.
pub(crate) fn build_accounts(
    wallet: &ZcashdWallet,
    params: &impl consensus::Parameters,
    mnemonic_seed: Option<&MnemonicSeed>,
) -> Result<WalletAccounts, MigrateError> {
    let mut accounts = Vec::new();
    let mut ufvk_index = HashMap::new();
    let mut unified = Vec::new();
    let mut sapling_routes = HashMap::new();
    let mut transparent_routes = HashMap::new();

    let unified_accounts = wallet.unified_accounts();

    // Deterministic order: ascending ZIP-32 account index.
    let mut metas: Vec<(&UfvkFingerprint, _)> = unified_accounts.account_metadata.iter().collect();
    metas.sort_by_key(|(_, m)| m.zip32_account_id());

    for (ufvk_fp, meta) in metas {
        let ufvk = unified_accounts
            .full_viewing_keys
            .get(ufvk_fp)
            .ok_or_else(|| MigrateError::MissingAccountUfvk {
                fingerprint: ufvk_fp.to_hex(),
            })?;

        let encoding = ufvk
            .encode(params)
            .map_err(|source| MigrateError::UfvkEncoding {
                fingerprint: ufvk_fp.to_hex(),
                source,
            })?;
        let mut account =
            Account::new(AccountViewingKey::Ufvk(zewif::UnifiedFullViewingKey::new(
                encoding,
            )));
        account.set_name(format!("Account #{}", meta.zip32_account_id()));
        account.set_key_source(KeySource::Derived(DerivedKeySource::new(
            meta.seed_fingerprint().clone(),
            meta.zip32_account_id(),
            None,
        )));
        account.set_provenance("zcashd_mnemonic");
        // zcashd holds spend authority for its mnemonic-derived accounts.
        account.set_purpose(AccountPurpose::Spending);

        let idx = accounts.len();
        if let Some(account_pubkey) = ufvk.p2pkh() {
            transparent_routes.insert(
                (meta.seed_fingerprint().clone(), meta.zip32_account_id()),
                (idx, account_pubkey.clone()),
            );
        }
        ufvk_index.insert(*ufvk_fp, idx);
        unified.push((idx, ufvk.clone()));
        if let Some(dfvk) = ufvk.sapling() {
            insert_sapling_routes(&mut sapling_routes, idx, dfvk);
        }
        accounts.push(account);
    }

    // A stored UFVK that no `unifiedaccount` record claims. zcashd writes the
    // two records separately, so a wallet can hold such an orphan. It is
    // exported as an account so that its viewing capability is not lost; its
    // derivation is what the missing record would have supplied, so it has
    // no key source, and its purpose is left for the importer to infer.
    for (ufvk_fp, ufvk) in orphaned(
        &unified_accounts.full_viewing_keys,
        &unified_accounts.account_metadata,
    ) {
        let encoding = ufvk
            .encode(params)
            .map_err(|source| MigrateError::UfvkEncoding {
                fingerprint: ufvk_fp.to_hex(),
                source,
            })?;
        let mut account =
            Account::new(AccountViewingKey::Ufvk(zewif::UnifiedFullViewingKey::new(
                encoding,
            )));
        account.set_name(format!("Unified key {}", ufvk_fp.to_hex()));
        account.set_provenance(ZCASHD_ORPHANED_UFVK_PROVENANCE);

        let idx = accounts.len();
        ufvk_index.insert(*ufvk_fp, idx);
        unified.push((idx, ufvk.clone()));
        if let Some(dfvk) = ufvk.sapling() {
            insert_sapling_routes(&mut sapling_routes, idx, dfvk);
        }
        accounts.push(account);
    }

    // The legacy account's viewing key. zcashd reserves ZIP 32 account
    // 0x7FFFFFFF, derived from the post-v4.7.0 mnemonic seed, as the pool for
    // its legacy material: pre-v4.7.0 transparent addresses derived from
    // system randomness, and post-v4.7.0 `getnewaddress` / `z_getnewaddress`
    // keys derived under that account. Where the mnemonic (or, for a
    // pre-mnemonic wallet, the mnemonic zcashd's upgrade would derive from
    // its legacy HD seed) is recoverable, the account's full viewing key is
    // derived from it here, so that the account imports from that location
    // like any other seed-derived account — including into viewing-only
    // wallets. A wallet with no seed material at all falls back to a bare
    // transparent address set.
    let legacy_account_key = match mnemonic_seed {
        Some(seed) => {
            use secrecy::ExposeSecret;
            let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
                params,
                seed.seed().expose_secret(),
                zip32::AccountId::try_from(ZCASHD_LEGACY_ACCOUNT)
                    .expect("0x7FFFFFFF is a valid ZIP 32 account identifier"),
            )
            .map_err(MigrateError::LegacyAccountDerivation)?;
            Some((usk.to_unified_full_viewing_key(), seed.fingerprint().clone()))
        }
        None => None,
    };

    // Legacy Sapling spending keys: one account per key, mirroring zcashd's
    // treatment of each `z_getnewaddress` key as a separate pool of funds.
    // Each account carries the key's extended full viewing key, so a
    // viewing-only import can represent it; the spending half lives in the
    // secret store.
    //
    // Keys under whose incoming viewing key an account already scans are
    // skipped: zcashd stores each unified account's Sapling receiver key and
    // that key's internal (change) key in the Sapling keystore alongside
    // standalone keys, and its metadata does not reliably record the
    // derivation, so such keys are identified by their material rather than
    // by metadata. An account for one would view funds that already belong to
    // the covering account. The comparison covers every stored UFVK, each of
    // which has an account above, and the legacy account's UFVK.
    let sapling_dfvks: Vec<DiversifiableFullViewingKey> = wallet
        .sapling_keys()
        .keypairs()
        .map(|key| key.extsk().to_diversifiable_full_viewing_key())
        .collect();
    let covered_ivks = covered_sapling_ivks(
        unified_accounts
            .full_viewing_keys
            .values()
            .chain(legacy_account_key.iter().map(|(ufvk, _)| ufvk))
            .filter_map(|ufvk| ufvk.sapling()),
        &sapling_dfvks,
    );
    let (_, extfvk_hrp) = sapling_hrps(wallet.network());
    let network_type = params.network_type();
    // The seeds the secret store exports (see `build_secret_store`).
    let exported_seeds: Vec<SeedFingerprint> = mnemonic_seed
        .map(|seed| seed.fingerprint().clone())
        .into_iter()
        .chain(legacy_seed_fingerprint(wallet)?)
        .collect();
    let mut legacy_sapling: Vec<(String, KeySource, DiversifiableFullViewingKey)> = wallet
        .sapling_keys()
        .keypairs()
        .filter_map(|key| {
            #[allow(deprecated)]
            let efvk = key.extsk().to_extended_full_viewing_key();
            let dfvk = efvk.to_diversifiable_full_viewing_key();
            if covered_ivks.contains(&sapling_ivk(&dfvk, zip32::Scope::External)) {
                return None;
            }
            let source = sapling_key_source(
                key.metadata().seed_fp(),
                key.metadata().hd_keypath().map(|s| s.as_str()),
                &network_type,
                &exported_seeds,
            );
            let encoding = zcash_keys::encoding::encode_extended_full_viewing_key(extfvk_hrp, &efvk);
            Some((encoding, source, dfvk))
        })
        .collect();
    // Deterministic order (the source key map has no stable iteration order),
    // matching the secret store's viewing-key-sorted Sapling entries.
    legacy_sapling.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
    for (i, (encoding, source, dfvk)) in legacy_sapling.into_iter().enumerate() {
        let mut account = Account::new(AccountViewingKey::SaplingExtFvk(
            zewif::sapling::SaplingExtendedFullViewingKey::new(encoding),
        ));
        account.set_name(format!("zcashd legacy sapling {i}"));
        account.set_key_source(source);
        account.set_provenance(ZCASHD_SAPLING_KEY_PROVENANCE);
        // zcashd holds the extended spending key for every `sapzkey` record.
        account.set_purpose(AccountPurpose::Spending);

        let idx = accounts.len();
        insert_sapling_routes(&mut sapling_routes, idx, &dfvk);
        accounts.push(account);
    }

    // View-only Sapling keys: one account per
    // extended full viewing key, so that an importer can represent the key.
    // A viewing key that a stored spending key, an account or another
    // viewing key already scans with gets none.
    let view_only_dfvks: Vec<DiversifiableFullViewingKey> = wallet
        .sapling_extended_full_viewing_keys()
        .values()
        .map(|efvk| efvk.to_diversifiable_full_viewing_key())
        .collect();
    let scanned_ivks = scanned_sapling_ivks(&covered_ivks, &sapling_dfvks, &view_only_dfvks);
    let mut view_only_sapling: Vec<(String, KeySource, DiversifiableFullViewingKey)> = wallet
        .sapling_extended_full_viewing_keys()
        .iter()
        .filter_map(|(ivk, efvk)| {
            let dfvk = efvk.to_diversifiable_full_viewing_key();
            if scanned_ivks.contains(&sapling_ivk(&dfvk, zip32::Scope::External)) {
                return None;
            }
            // A viewing key retained from a skipped encrypted spending key
            // still has that key's metadata, and the seed it names may be
            // exported.
            let source = wallet.skipped_sapling_key_metadata().get(ivk).map_or(
                KeySource::Imported,
                |metadata| {
                    sapling_key_source(
                        metadata.seed_fp(),
                        metadata.hd_keypath().map(|s| s.as_str()),
                        &network_type,
                        &exported_seeds,
                    )
                },
            );
            let encoding = zcash_keys::encoding::encode_extended_full_viewing_key(extfvk_hrp, efvk);
            Some((encoding, source, dfvk))
        })
        .collect();
    view_only_sapling.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
    for (i, (encoding, source, dfvk)) in view_only_sapling.into_iter().enumerate() {
        let mut account = Account::new(AccountViewingKey::SaplingExtFvk(
            zewif::sapling::SaplingExtendedFullViewingKey::new(encoding),
        ));
        account.set_name(format!("zcashd sapling viewing key {i}"));
        account.set_key_source(source);
        account.set_provenance(ZCASHD_SAPLING_VIEWING_KEY_PROVENANCE);
        account.set_purpose(AccountPurpose::ViewOnly);

        let idx = accounts.len();
        insert_sapling_routes(&mut sapling_routes, idx, &dfvk);
        accounts.push(account);
    }

    // The synthesized legacy account: a hybrid pool holding transparent,
    // legacy Sapling, and Sprout addresses (zcashd account 0x7FFFFFFF; see
    // `legacy_account_key` above for its derivation).
    let mut legacy = match &legacy_account_key {
        Some((ufvk, _)) => Account::new(AccountViewingKey::Ufvk(
            zewif::UnifiedFullViewingKey::new(
                ufvk.encode(params)
                    .map_err(MigrateError::LegacyAccountUfvkEncoding)?,
            ),
        )),
        None => Account::new(AccountViewingKey::TransparentAddressSet),
    };
    legacy.set_name("Legacy");
    match &legacy_account_key {
        Some((_, seed_fp)) => {
            legacy.set_key_source(KeySource::Derived(DerivedKeySource::new(
                seed_fp.clone(),
                ZCASHD_LEGACY_ACCOUNT,
                None,
            )));
        }
        None => legacy.set_key_source(KeySource::Imported),
    }
    legacy.set_provenance("zcashd_legacy");
    legacy.set_purpose(AccountPurpose::Spending);

    let legacy_index = accounts.len();
    if let Some((ufvk, seed_fp)) = &legacy_account_key
        && let Some(account_pubkey) = ufvk.p2pkh()
    {
        transparent_routes.insert(
            (seed_fp.clone(), ZCASHD_LEGACY_ACCOUNT),
            (legacy_index, account_pubkey.clone()),
        );
    }
    if let Some(dfvk) = legacy_account_key
        .as_ref()
        .and_then(|(ufvk, _)| ufvk.sapling())
    {
        insert_sapling_routes(&mut sapling_routes, legacy_index, dfvk);
    }
    accounts.push(legacy);

    Ok(WalletAccounts {
        accounts,
        ufvk_index,
        unified,
        sapling_routes,
        transparent_routes,
        legacy_index,
    })
}

/// Record the external and internal incoming viewing keys of a Sapling
/// viewing key as routes to the account at `account_index`. An existing
/// route for an IVK is kept, so the first account to claim a key owns it.
fn insert_sapling_routes(
    routes: &mut HashMap<SaplingIncomingViewingKey, (usize, KeyScope)>,
    account_index: usize,
    dfvk: &DiversifiableFullViewingKey,
) {
    for (scope, key_scope) in [
        (zip32::Scope::External, KeyScope::External),
        (zip32::Scope::Internal, KeyScope::Internal),
    ] {
        routes
            .entry(sapling_ivk(dfvk, scope))
            .or_insert((account_index, key_scope));
    }
}

/// The incoming viewing key of a Sapling viewing key at `scope`.
pub(crate) fn sapling_ivk(
    dfvk: &DiversifiableFullViewingKey,
    scope: zip32::Scope,
) -> SaplingIncomingViewingKey {
    SaplingIncomingViewingKey::new(dfvk.to_ivk(scope).to_repr())
}

/// The Sapling incoming viewing keys that some other key already scans with:
/// the external and internal IVKs of each account key, and the internal IVK
/// of each stored key.
///
/// A stored Sapling spending key whose external IVK is in this set gets no
/// account of its own. That covers a unified account's receiver key and its
/// change key, and the change key of another stored key, which
/// `z_exportwallet` writes next to its parent and `z_importwallet` stores as
/// a spending key in its own right.
///
/// A stored key's internal IVK is in the set whether or not that key gets an
/// account, so the change key of a change key would be skipped with no
/// account that views it. zcashd itself stores an internal key only for a
/// unified account's Sapling key, never for an internal key, so such a chain
/// arises only from keys imported by hand.
fn covered_sapling_ivks<'a>(
    account_keys: impl IntoIterator<Item = &'a DiversifiableFullViewingKey>,
    stored_keys: impl IntoIterator<Item = &'a DiversifiableFullViewingKey>,
) -> HashSet<SaplingIncomingViewingKey> {
    let account_ivks = account_keys.into_iter().flat_map(|dfvk| {
        [zip32::Scope::External, zip32::Scope::Internal].map(|scope| sapling_ivk(dfvk, scope))
    });
    let change_ivks = stored_keys
        .into_iter()
        .map(|dfvk| sapling_ivk(dfvk, zip32::Scope::Internal));
    account_ivks.chain(change_ivks).collect()
}

/// Every Sapling incoming viewing key that a stored spending key, an account
/// or another view-only key scans with: `covered`, the external IVK of each
/// stored key, and the internal IVK of each view-only key.
///
/// A view-only Sapling viewing key whose external IVK is in this set gets no
/// account of its own. That includes the change key of another view-only
/// key, which its parent's account already views.
fn scanned_sapling_ivks(
    covered: &HashSet<SaplingIncomingViewingKey>,
    stored_keys: &[DiversifiableFullViewingKey],
    view_only_keys: &[DiversifiableFullViewingKey],
) -> HashSet<SaplingIncomingViewingKey> {
    let stored_ivks = stored_keys
        .iter()
        .map(|dfvk| sapling_ivk(dfvk, zip32::Scope::External));
    let view_only_change_ivks = view_only_keys
        .iter()
        .map(|dfvk| sapling_ivk(dfvk, zip32::Scope::Internal));
    covered
        .iter()
        .copied()
        .chain(stored_ivks)
        .chain(view_only_change_ivks)
        .collect()
}

/// The entries of `keys` that have no entry in `claims`, in ascending
/// fingerprint order.
fn orphaned<'a, K, M>(
    keys: &'a HashMap<UfvkFingerprint, K>,
    claims: &HashMap<UfvkFingerprint, M>,
) -> Vec<(&'a UfvkFingerprint, &'a K)> {
    let mut orphans: Vec<_> = keys
        .iter()
        .filter(|(fingerprint, _)| !claims.contains_key(fingerprint))
        .collect();
    orphans.sort_by_key(|(fingerprint, _)| fingerprint.to_hex());
    orphans
}

/// The key source of a legacy Sapling spending key, from its zcashd key
/// metadata.
///
/// A key whose metadata records both the fingerprint of one of
/// `exported_seeds` and a parseable HD keypath is seed-derived: a standard
/// ZIP-32 path (`m/32'/coin'/account'`) yields that account index, and
/// zcashd's post-v4.7.0 legacy path (`m/32'/coin'/0x7FFFFFFF'/i'`) yields the
/// legacy account index with the path's address index. Anything else is
/// `Imported`: a key with no metadata, metadata this crate cannot interpret,
/// or a key that `z_importwallet` stored with the fingerprint of another
/// wallet's seed. The spending key itself travels in the secret store either
/// way.
fn sapling_key_source<C: NetworkConstants>(
    seed_fp: Option<&[u8; 32]>,
    hd_keypath: Option<&str>,
    network: &C,
    exported_seeds: &[SeedFingerprint],
) -> KeySource {
    let seed_fp = seed_fp.filter(|fp| exported_seeds.contains(&encode_seed_fingerprint(fp)));
    let derived = seed_fp.zip(hd_keypath).and_then(|(fp, path)| {
        match ZcashdHdDerivation::parse_hd_path(network, path) {
            Ok(ZcashdHdDerivation::Zip32 { account_id }) => Some(DerivedKeySource::new(
                encode_seed_fingerprint(fp),
                u32::from(account_id),
                None,
            )),
            Ok(ZcashdHdDerivation::Post470LegacySapling { address_index }) => {
                Some(DerivedKeySource::new(
                    encode_seed_fingerprint(fp),
                    ZCASHD_LEGACY_ACCOUNT,
                    Some(u32::from(address_index)),
                ))
            }
            Err(_) => None,
        }
    });
    match derived {
        Some(source) => KeySource::Derived(source),
        None => KeySource::Imported,
    }
}

/// The key scope implied by a BIP-44/ZIP-32 change component
/// (0 = external receiving, 1 = internal change, 2 = ephemeral).
pub(crate) fn scope_for_change(change: u32) -> KeyScope {
    match change {
        0 => KeyScope::External,
        1 => KeyScope::Internal,
        2 => KeyScope::Ephemeral,
        _ => KeyScope::External,
    }
}

/// The BIP 43 purpose of a BIP 44 path, as zcashd writes its hardened path
/// component.
const BIP44_PURPOSE_COMPONENT: &str = "44'";

/// The number of components in a BIP 44 path, counting the leading `m`.
const BIP44_PATH_COMPONENTS: usize = 6;

/// The account that derives the transparent key `pubkey`, and the key's
/// derivation under that account.
///
/// The key's metadata names a candidate: the account at the seed with
/// fingerprint `seed_fp` and at the account index of the BIP 44 path
/// `m/44'/<coin>'/<account>'/<change>/<address_index>`. The candidate is
/// returned only if its viewing key derives `pubkey`, in its compressed
/// serialization, at that change and address index, so a returned
/// derivation is one from which the account reproduces the key's address.
///
/// Returns `None` when the key records no seed or path, when the path is not
/// a BIP 44 path, when `routes` has no account at that location, or when
/// that account derives another key there.
pub(crate) fn transparent_key_route(
    pubkey: &[u8],
    seed_fp: Option<&[u8; 32]>,
    hd_keypath: Option<&str>,
    routes: &HashMap<(SeedFingerprint, u32), (usize, AccountPubKey)>,
) -> Option<(usize, DerivationInfo)> {
    let keypath = hd_keypath?;
    let components: Vec<&str> = keypath.split('/').collect();
    if components.len() != BIP44_PATH_COMPONENTS || components[1] != BIP44_PURPOSE_COMPONENT {
        return None;
    }
    let account = components[3].strip_suffix('\'')?.parse::<u32>().ok()?;
    let derivation = derivation_info_from_keypath(keypath)?;
    let (index, account_pubkey) = routes.get(&(encode_seed_fingerprint(seed_fp?), account))?;

    let derived = account_pubkey
        .derive_address_pubkey(
            TransparentKeyScope::custom(u32::from(derivation.change()))?,
            zcash_keys::keys::transparent::NonHardenedChildIndex::from_index(u32::from(
                derivation.address_index(),
            ))?,
        )
        .ok()?;
    // The address is the hash of the stored serialization, and an account
    // derives the address of the compressed one, so the bytes must match.
    (pubkey == derived.serialize()).then_some((*index, derivation))
}

/// Parse the trailing non-hardened `<change>/<address_index>` components of an
/// HD keypath into [`DerivationInfo`], returning `None` for any path whose
/// last two segments are not both non-hardened integers.
pub(crate) fn derivation_info_from_keypath(keypath: &str) -> Option<DerivationInfo> {
    let mut parts = keypath.rsplit('/');
    let address_index = parts.next()?.parse::<u32>().ok()?;
    let change = parts.next()?.parse::<u32>().ok()?;
    Some(DerivationInfo::new(
        NonHardenedChildIndex::from(change),
        NonHardenedChildIndex::from(address_index),
    ))
}

#[cfg(test)]
mod tests {
    use sapling::zip32::ExtendedSpendingKey;

    use super::*;

    /// A seed-derived transparent key routes to the account at its seed and
    /// BIP 44 account index, with its change and address index, when that
    /// account derives the key. A key at a location no account is derived
    /// from has no route, and neither has a key whose metadata names a
    /// location where the account derives another key.
    #[test]
    fn transparent_key_routes_to_the_account_that_derives_it() {
        let seed = [0x11u8; 32];
        let account_pubkey = |account: u32| {
            zcash_keys::keys::UnifiedSpendingKey::from_seed(
                &zcash_protocol::consensus::MAIN_NETWORK,
                &seed,
                zip32::AccountId::try_from(account).expect("a valid account id"),
            )
            .expect("derives")
            .to_unified_full_viewing_key()
            .p2pkh()
            .expect("the UFVK has a transparent component")
            .clone()
        };
        let key_at = |account: u32, change: u32, index: u32| {
            account_pubkey(account)
                .derive_address_pubkey(
                    TransparentKeyScope::custom(change).expect("a non-hardened change index"),
                    zcash_keys::keys::transparent::NonHardenedChildIndex::from_index(index)
                        .expect("a non-hardened address index"),
                )
                .expect("derives")
                .serialize()
        };
        let routes = HashMap::from([
            (
                (encode_seed_fingerprint(&seed), 0),
                (FIRST_ACCOUNT, account_pubkey(0)),
            ),
            (
                (encode_seed_fingerprint(&seed), ZCASHD_LEGACY_ACCOUNT),
                (SECOND_ACCOUNT, account_pubkey(ZCASHD_LEGACY_ACCOUNT)),
            ),
        ]);
        let route = |pubkey: &[u8], seed_fp: Option<&[u8; 32]>, path: Option<&str>| {
            transparent_key_route(pubkey, seed_fp, path, &routes).map(|(account, info)| {
                (
                    account,
                    u32::from(info.change()),
                    u32::from(info.address_index()),
                )
            })
        };
        let key = key_at(0, 0, 3);
        let legacy_key = key_at(ZCASHD_LEGACY_ACCOUNT, 1, 7);
        let uncompressed_key = secp256k1::PublicKey::from_slice(&key)
            .expect("a valid public key")
            .serialize_uncompressed();

        assert_eq!(
            [
                route(&key, Some(&seed), Some("m/44'/133'/0'/0/3")),
                route(
                    &legacy_key,
                    Some(&seed),
                    Some("m/44'/133'/2147483647'/1/7")
                ),
                // The account derives another key at this location.
                route(&key, Some(&seed), Some("m/44'/133'/0'/0/4")),
                route(&legacy_key, Some(&seed), Some("m/44'/133'/0'/1/7")),
                // The stored serialization has another address.
                route(&uncompressed_key, Some(&seed), Some("m/44'/133'/0'/0/3")),
                // No account is derived at this location.
                route(&key_at(4, 0, 3), Some(&seed), Some("m/44'/133'/4'/0/3")),
                route(&key, Some(&[0x22u8; 32]), Some("m/44'/133'/0'/0/3")),
                // The metadata does not name a location.
                route(&key, Some(&seed), Some("m/32'/133'/0'/0/3")),
                route(&key, Some(&seed), None),
                route(&key, None, Some("m/44'/133'/0'/0/3")),
            ],
            [
                Some((FIRST_ACCOUNT, 0, 3)),
                Some((SECOND_ACCOUNT, 1, 7)),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None
            ]
        );
    }

    /// Two distinct indices into the account list.
    const FIRST_ACCOUNT: usize = 1;
    const SECOND_ACCOUNT: usize = 5;

    #[test]
    fn keypath_parses_canonical_bip44_path() {
        let info = derivation_info_from_keypath("m/44'/133'/0'/0/5").unwrap();
        assert_eq!(u32::from(info.change()), 0);
        assert_eq!(u32::from(info.address_index()), 5);
    }

    #[test]
    fn keypath_parses_change_chain() {
        let info = derivation_info_from_keypath("m/44'/133'/0'/1/12").unwrap();
        assert_eq!(u32::from(info.change()), 1);
        assert_eq!(u32::from(info.address_index()), 12);
    }

    #[test]
    fn keypath_rejects_hardened_tail() {
        assert!(derivation_info_from_keypath("m/44'/133'/0'/0'/5'").is_none());
        assert!(derivation_info_from_keypath("m/44'/133'/0'/0/5'").is_none());
        assert!(derivation_info_from_keypath("m/44'/133'/0'/0'/5").is_none());
    }

    #[test]
    fn keypath_rejects_too_few_components() {
        assert!(derivation_info_from_keypath("").is_none());
        assert!(derivation_info_from_keypath("5").is_none());
    }

    #[test]
    fn scope_maps_change_component() {
        assert_eq!(scope_for_change(0), KeyScope::External);
        assert_eq!(scope_for_change(1), KeyScope::Internal);
        assert_eq!(scope_for_change(2), KeyScope::Ephemeral);
    }

    /// Testnet/regtest coin type is 1.
    const TEST_NET: consensus::NetworkType = consensus::NetworkType::Test;
    const FP: [u8; 32] = [0xAB; 32];

    /// The Sapling extended spending key of the unified spending key that
    /// `seed` derives at account 0.
    fn sapling_extsk(seed: [u8; 32]) -> ExtendedSpendingKey {
        zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &zcash_protocol::consensus::MAIN_NETWORK,
            &seed,
            zip32::AccountId::ZERO,
        )
        .expect("the seed derives a unified spending key")
        .sapling()
        .expect("a seed-derived unified spending key has a Sapling component")
        .clone()
    }

    /// Whether each of `stored` gets no account of its own.
    fn skipped(
        account_keys: &[DiversifiableFullViewingKey],
        stored: &[DiversifiableFullViewingKey],
    ) -> Vec<bool> {
        let covered = covered_sapling_ivks(account_keys, stored);
        stored
            .iter()
            .map(|dfvk| covered.contains(&sapling_ivk(dfvk, zip32::Scope::External)))
            .collect()
    }

    /// zcashd stores a unified account's Sapling receiver key and that key's
    /// change key as ordinary Sapling spending keys. Neither gets an account,
    /// nor does the change key of a standalone key; the standalone key does.
    #[test]
    fn keys_an_account_already_scans_with_are_covered() {
        let unified = sapling_extsk([0xCD; 32]);
        let unified_change = unified.derive_internal().expect("derives");
        let standalone = sapling_extsk([0xEF; 32]);
        let standalone_change = standalone.derive_internal().expect("derives");

        let account_keys = [unified.to_diversifiable_full_viewing_key()];
        let stored = [&unified, &unified_change, &standalone, &standalone_change]
            .map(ExtendedSpendingKey::to_diversifiable_full_viewing_key);

        assert_eq!(
            skipped(&account_keys, &stored),
            [true, true, false, true]
        );
    }

    /// A viewing key imported on its own gets an account. One whose spending
    /// key the wallet also holds does not, nor does the viewing key of a
    /// unified account's Sapling component, of a stored key's change key, or
    /// of another view-only key's change key.
    #[test]
    fn only_viewing_keys_nothing_else_scans_with_get_an_account() {
        let unified = sapling_extsk([0xCD; 32]);
        let standalone = sapling_extsk([0xEF; 32]);
        let standalone_change = standalone.derive_internal().expect("derives");
        let view_only = sapling_extsk([0xAB; 32]);
        let view_only_change = view_only.derive_internal().expect("derives");

        let stored = [standalone.to_diversifiable_full_viewing_key()];
        let scanned = scanned_sapling_ivks(
            &covered_sapling_ivks(&[unified.to_diversifiable_full_viewing_key()], &stored),
            &stored,
            &[&view_only, &view_only_change]
                .map(ExtendedSpendingKey::to_diversifiable_full_viewing_key),
        );

        assert_eq!(
            [
                &unified,
                &standalone,
                &standalone_change,
                &view_only,
                &view_only_change
            ]
            .map(|key| {
                scanned.contains(&sapling_ivk(
                    &key.to_diversifiable_full_viewing_key(),
                    zip32::Scope::External,
                ))
            }),
            [true, true, true, false, true]
        );
    }

    /// Only the UFVKs without a `unifiedaccount` record are orphans, and they
    /// come out in fingerprint order whatever the map's iteration order.
    #[test]
    fn orphaned_selects_unclaimed_keys_in_fingerprint_order() {
        let fp = |byte| UfvkFingerprint::new([byte; 32]);
        let keys = HashMap::from([(fp(3), "c"), (fp(1), "a"), (fp(2), "b")]);
        let claims = HashMap::from([(fp(2), ())]);

        assert_eq!(
            orphaned(&keys, &claims),
            [(&fp(1), &"a"), (&fp(3), &"c")]
        );
    }

    /// A key stored on its own is not covered by its own viewing key.
    #[test]
    fn a_lone_standalone_key_is_not_covered() {
        let stored = [sapling_extsk([0xEF; 32]).to_diversifiable_full_viewing_key()];
        assert_eq!(skipped(&[], &stored), [false]);
    }

    /// A unified account's Sapling notes and change addresses are found by
    /// both its external and internal IVKs; the first account to claim an
    /// IVK keeps it.
    #[test]
    fn sapling_routes_cover_both_scopes_and_keep_first_claim() {
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &zcash_protocol::consensus::MAIN_NETWORK,
            &[0xCD; 32],
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let ufvk = usk.to_unified_full_viewing_key();
        let dfvk = ufvk.sapling().expect("UA carries a Sapling component");
        let ivk = |scope| sapling_ivk(dfvk, scope);

        let mut routes = HashMap::new();
        insert_sapling_routes(&mut routes, 2, dfvk);
        insert_sapling_routes(&mut routes, 5, dfvk);

        assert_eq!(routes.len(), 2);
        assert_eq!(
            routes.get(&ivk(zip32::Scope::External)),
            Some(&(2, KeyScope::External))
        );
        assert_eq!(
            routes.get(&ivk(zip32::Scope::Internal)),
            Some(&(2, KeyScope::Internal))
        );
    }

    /// The exported seeds of a wallet whose seed has fingerprint [`FP`].
    fn exported() -> [SeedFingerprint; 1] {
        [encode_seed_fingerprint(&FP)]
    }

    #[test]
    fn sapling_key_source_maps_zip32_path() {
        let source = sapling_key_source(Some(&FP), Some("m/32'/1'/3'"), &TEST_NET, &exported());
        let KeySource::Derived(derived) = source else {
            panic!("expected a derived key source, got {source:?}");
        };
        assert_eq!(derived.seed_fingerprint(), &encode_seed_fingerprint(&FP));
        assert_eq!(derived.account_index(), 3);
        assert_eq!(derived.legacy_address_index(), None);
    }

    #[test]
    fn sapling_key_source_maps_post470_legacy_path() {
        let source = sapling_key_source(Some(&FP), Some("m/32'/1'/2147483647'/5'"), &TEST_NET, &exported());
        let KeySource::Derived(derived) = source else {
            panic!("expected a derived key source, got {source:?}");
        };
        assert_eq!(derived.account_index(), ZCASHD_LEGACY_ACCOUNT);
        assert_eq!(derived.legacy_address_index(), Some(5));
    }

    #[test]
    fn sapling_key_source_without_metadata_is_imported() {
        assert!(matches!(
            sapling_key_source(None, Some("m/32'/1'/3'"), &TEST_NET, &exported()),
            KeySource::Imported
        ));
        assert!(matches!(
            sapling_key_source(Some(&FP), None, &TEST_NET, &exported()),
            KeySource::Imported
        ));
    }

    /// `z_importwallet` stores the exporting wallet's seed fingerprint on a
    /// key; a document that does not export that seed cannot derive the key.
    #[test]
    fn sapling_key_source_under_a_seed_not_exported_is_imported() {
        assert!(matches!(
            sapling_key_source(Some(&FP), Some("m/32'/1'/3'"), &TEST_NET, &[]),
            KeySource::Imported
        ));
    }

    #[test]
    fn sapling_key_source_with_unparseable_path_is_imported() {
        // A BIP-44 transparent path is not a Sapling ZIP-32 path.
        assert!(matches!(
            sapling_key_source(Some(&FP), Some("m/44'/1'/0'/0/5"), &TEST_NET, &exported()),
            KeySource::Imported
        ));
        // A coin type for the wrong network is rejected by the parser.
        assert!(matches!(
            sapling_key_source(Some(&FP), Some("m/32'/133'/3'"), &TEST_NET, &exported()),
            KeySource::Imported
        ));
    }
}
