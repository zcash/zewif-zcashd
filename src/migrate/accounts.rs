use std::collections::{HashMap, HashSet};

use sapling::zip32::{DiversifiableFullViewingKey, ExtendedFullViewingKey};
use secrecy::ExposeSecret;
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
    zcashd_wallet::{KeyMetadata, MnemonicSeed, UfvkFingerprint, encode_seed_fingerprint},
};

/// The ZIP-32 account index zcashd reserves for its legacy pool of
/// pre-mnemonic / imported keys (`m/32'/coin'/0x7FFFFFFF'`).
pub(crate) const ZCASHD_LEGACY_ACCOUNT: u32 = 0x7FFF_FFFF;

const ZCASHD_LEGACY_ACCOUNT_ID: zip32::AccountId =
    zip32::AccountId::const_from_u32(ZCASHD_LEGACY_ACCOUNT);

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
    /// Sapling spending key and one per Sapling viewing key (each ascending
    /// by viewing-key encoding), followed by the synthesized legacy account.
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
/// spending key that no UFVK or other spending account scans with, and each
/// view-only Sapling key that no other account scans with, becomes a
/// [`AccountViewingKey::SaplingExtFvk`] account.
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
            let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
                params,
                seed.seed().expose_secret(),
                ZCASHD_LEGACY_ACCOUNT_ID,
            )
            .map_err(MigrateError::LegacyAccountDerivation)?;
            Some((
                usk.to_unified_full_viewing_key(),
                seed.fingerprint().clone(),
            ))
        }
        None => None,
    };
    let legacy_sapling_key = legacy_account_key
        .as_ref()
        .and_then(|(ufvk, _)| ufvk.sapling());
    let covered_ivks = |routes: &HashMap<_, _>| {
        routes
            .keys()
            .copied()
            .chain(legacy_sapling_key.into_iter().flat_map(|dfvk| {
                [zip32::Scope::External, zip32::Scope::Internal]
                    .map(|scope| sapling_ivk(dfvk, scope))
            }))
            .collect()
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
    // by metadata. Coverage comes from existing UFVK accounts, the
    // synthesized legacy account's UFVK, and the retained Sapling spending
    // and view-only accounts.
    let (_, extfvk_hrp) = sapling_hrps(wallet.network());
    let network_type = params.network_type();
    // Match the secret store: use the BIP-39 seed bytes for the mnemonic
    // fingerprint and the unchanged pre-v4.7.0 bytes for the legacy one.
    let exported_seeds: Vec<(SeedFingerprint, &[u8])> = mnemonic_seed
        .map(|seed| {
            (
                seed.fingerprint().clone(),
                seed.seed().expose_secret().as_slice(),
            )
        })
        .into_iter()
        .chain(
            legacy_seed_fingerprint(wallet)?
                .zip(wallet.legacy_hd_seed())
                .map(|(fp, seed)| (fp, seed.as_slice())),
        )
        .collect();
    let source_for = |efvk: &ExtendedFullViewingKey, metadata: &KeyMetadata| {
        sapling_key_source(
            efvk,
            metadata.seed_fp(),
            metadata.hd_keypath().map(String::as_str),
            &network_type,
            &exported_seeds,
        )
    };
    let stored_spending = wallet
        .sapling_keys()
        .keypairs()
        .map(|key| {
            #[allow(deprecated)]
            let efvk = key.extsk().to_extended_full_viewing_key();
            let dfvk = efvk.to_diversifiable_full_viewing_key();
            let encoding =
                zcash_keys::encoding::encode_extended_full_viewing_key(extfvk_hrp, &efvk);
            (encoding, (efvk, key.metadata()), dfvk)
        })
        .collect();
    let stored_viewing = wallet
        .sapling_extended_full_viewing_keys()
        .iter()
        .map(|(ivk, efvk)| {
            let dfvk = efvk.to_diversifiable_full_viewing_key();
            let encoding = zcash_keys::encoding::encode_extended_full_viewing_key(extfvk_hrp, efvk);
            (encoding, (ivk, efvk), dfvk)
        })
        .collect();
    let (spending, viewing) = uncovered_stored_sapling_keys(
        stored_spending,
        stored_viewing,
        covered_ivks(&sapling_routes),
    );

    for (i, (encoding, (efvk, metadata), dfvk)) in spending.into_iter().enumerate() {
        let mut account = Account::new(AccountViewingKey::SaplingExtFvk(
            zewif::sapling::SaplingExtendedFullViewingKey::new(encoding),
        ));
        account.set_name(format!("zcashd legacy sapling {i}"));
        account.set_key_source(source_for(&efvk, metadata));
        account.set_provenance(ZCASHD_SAPLING_KEY_PROVENANCE);
        // zcashd holds the extended spending key for every `sapzkey` record.
        account.set_purpose(AccountPurpose::Spending);

        let idx = accounts.len();
        insert_sapling_routes(&mut sapling_routes, idx, &dfvk);
        accounts.push(account);
    }

    // One account per Sapling extended full viewing key, unless another
    // exported key already scans with it. This includes the plaintext
    // viewing keys of skipped encrypted spending keys.
    for (i, (encoding, (ivk, efvk), dfvk)) in viewing.into_iter().enumerate() {
        let mut account = Account::new(AccountViewingKey::SaplingExtFvk(
            zewif::sapling::SaplingExtendedFullViewingKey::new(encoding),
        ));
        account.set_name(format!("zcashd sapling viewing key {i}"));
        let source = wallet
            .skipped_sapling_key_metadata()
            .get(ivk)
            .map_or(KeySource::Imported, |metadata| source_for(efvk, metadata));
        // A verified derivation lets the importer spend from the exported
        // seed even when the encrypted spending key itself was skipped.
        account.set_purpose(if matches!(&source, KeySource::Derived(_)) {
            AccountPurpose::Spending
        } else {
            AccountPurpose::ViewOnly
        });
        account.set_key_source(source);
        account.set_provenance(ZCASHD_SAPLING_VIEWING_KEY_PROVENANCE);

        let idx = accounts.len();
        insert_sapling_routes(&mut sapling_routes, idx, &dfvk);
        accounts.push(account);
    }

    // The synthesized legacy account: the pool holding transparent and
    // Sprout addresses (zcashd account 0x7FFFFFFF; see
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
    if let Some(dfvk) = legacy_sapling_key {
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

type SaplingAccountKey<T> = (String, T, DiversifiableFullViewingKey);

/// Select the Sapling keys that need accounts of their own. `z_exportwallet`
/// writes change keys alongside their parents, and `z_importwallet` stores
/// them as standalone keys. Visit each parent before its change key: only
/// a parent that gets an account can cover its change key.
fn uncovered_sapling_keys<T>(
    mut keys: Vec<SaplingAccountKey<T>>,
    mut covered: HashSet<SaplingIncomingViewingKey>,
) -> impl Iterator<Item = SaplingAccountKey<T>> {
    keys.retain(|(_, _, dfvk)| !covered.contains(&sapling_ivk(dfvk, zip32::Scope::External)));
    keys.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));

    let mut parent_counts = HashMap::new();
    let mut children = HashMap::<_, Vec<_>>::new();
    let ivks: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(idx, (_, _, dfvk))| {
            let external = sapling_ivk(dfvk, zip32::Scope::External);
            let internal = sapling_ivk(dfvk, zip32::Scope::Internal);
            children.entry(external).or_default().push(idx);
            *parent_counts.entry(internal).or_insert(0) += 1;
            (external, internal)
        })
        .collect();
    let mut ready: Vec<_> = ivks
        .iter()
        .enumerate()
        .filter_map(|(idx, (external, _))| (!parent_counts.contains_key(external)).then_some(idx))
        .collect();
    // Keep any keys with cyclic IVK dependencies so no coverage is lost.
    let mut keep = vec![true; ivks.len()];
    while let Some(idx) = ready.pop() {
        let (external, internal) = ivks[idx];
        keep[idx] = !covered.contains(&external);
        if keep[idx] {
            covered.insert(internal);
        }
        let remaining = parent_counts.get_mut(&internal).expect("counted above");
        *remaining -= 1;
        if *remaining == 0
            && let Some(children) = children.remove(&internal)
        {
            ready.extend(children);
        }
    }

    keys.into_iter()
        .zip(keep)
        .filter_map(|(key, keep)| keep.then_some(key))
}

/// A stored Sapling key, by whether the wallet holds its spending key.
enum StoredSaplingKey<S, V> {
    Spending(S),
    Viewing(V),
}

/// Select the stored Sapling spending and viewing keys that need accounts of
/// their own. They are selected together because a note has one owning
/// account: a spending key that is the change key of a view-only key must not
/// get an account that scans with the same incoming viewing key. A viewing
/// key whose spending key is also stored is the same key, and is dropped.
fn uncovered_stored_sapling_keys<S, V>(
    spending: Vec<SaplingAccountKey<S>>,
    viewing: Vec<SaplingAccountKey<V>>,
    covered: HashSet<SaplingIncomingViewingKey>,
) -> (Vec<SaplingAccountKey<S>>, Vec<SaplingAccountKey<V>>) {
    let spending_ivks: HashSet<_> = spending
        .iter()
        .map(|(_, _, dfvk)| sapling_ivk(dfvk, zip32::Scope::External))
        .collect();
    let keys = spending
        .into_iter()
        .map(|(encoding, key, dfvk)| (encoding, StoredSaplingKey::Spending(key), dfvk))
        .chain(
            viewing
                .into_iter()
                .filter(|(_, _, dfvk)| {
                    !spending_ivks.contains(&sapling_ivk(dfvk, zip32::Scope::External))
                })
                .map(|(encoding, key, dfvk)| (encoding, StoredSaplingKey::Viewing(key), dfvk)),
        )
        .collect();

    let mut spending = Vec::new();
    let mut viewing = Vec::new();
    for (encoding, key, dfvk) in uncovered_sapling_keys(keys, covered) {
        match key {
            StoredSaplingKey::Spending(key) => spending.push((encoding, key, dfvk)),
            StoredSaplingKey::Viewing(key) => viewing.push((encoding, key, dfvk)),
        }
    }
    (spending, viewing)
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

/// The source of a standalone Sapling key. A key is seed-derived only if
/// the exported seed reproduces the extended full viewing key at the
/// recorded path. zcashd can record the external ZIP-32 path on the change
/// key as well.
///
/// A standard ZIP-32 path (`m/32'/coin'/account'`) yields that account index.
/// The post-v4.7.0 legacy path (`m/32'/coin'/0x7FFFFFFF'/i'`) also yields the
/// path's address index. Other keys are `Imported`.
fn sapling_key_source<C: NetworkConstants>(
    efvk: &ExtendedFullViewingKey,
    seed_fp: Option<&[u8; 32]>,
    hd_keypath: Option<&str>,
    network: &C,
    exported_seeds: &[(SeedFingerprint, &[u8])],
) -> KeySource {
    let derived = || {
        let fingerprint = encode_seed_fingerprint(seed_fp?);
        let (_, seed) = exported_seeds.iter().find(|(fp, _)| fp == &fingerprint)?;
        let (account_id, legacy_address_index) =
            match ZcashdHdDerivation::parse_hd_path(network, hd_keypath?).ok()? {
                ZcashdHdDerivation::Zip32 { account_id } => (account_id, None),
                ZcashdHdDerivation::Post470LegacySapling { address_index } => {
                    (ZCASHD_LEGACY_ACCOUNT_ID, Some(address_index))
                }
            };

        let account_key =
            zcash_keys::keys::sapling::spending_key(seed, network.coin_type(), account_id)?;
        let key = match legacy_address_index {
            Some(index) => account_key.derive_child(index.into())?,
            None => account_key,
        };
        #[allow(deprecated)]
        let derived_efvk = key.to_extended_full_viewing_key();
        (derived_efvk == *efvk).then(|| {
            DerivedKeySource::new(
                fingerprint,
                u32::from(account_id),
                legacy_address_index.map(u32::from),
            )
        })
    };
    derived().map_or(KeySource::Imported, KeySource::Derived)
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
    const RAW_SEED: [u8; 32] = [0xAB; 32];
    const ZIP32_PATH: &str = "m/32'/1'/3'";
    const POST470_LEGACY_PATH: &str = "m/32'/1'/2147483647'/5'";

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
        let mut routes = HashMap::new();
        for (idx, dfvk) in account_keys.iter().enumerate() {
            insert_sapling_routes(&mut routes, idx, dfvk);
        }
        let candidates = stored
            .iter()
            .enumerate()
            .map(|(idx, dfvk)| (idx.to_string(), KeySource::Imported, dfvk.clone()))
            .collect();
        let mut skipped = vec![true; stored.len()];
        for (index, _, _) in uncovered_sapling_keys(candidates, routes.into_keys().collect()) {
            skipped[index.parse::<usize>().unwrap()] = false;
        }
        skipped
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

        assert_eq!(
            skipped(
                &[&unified, &standalone]
                    .map(ExtendedSpendingKey::to_diversifiable_full_viewing_key),
                &[
                    &unified,
                    &standalone,
                    &standalone_change,
                    &view_only,
                    &view_only_change,
                ]
                .map(ExtendedSpendingKey::to_diversifiable_full_viewing_key),
            ),
            [true, true, true, false, true]
        );
    }

    /// The encodings of the spending and viewing keys that get accounts when
    /// no account scans with any of them yet.
    fn stored_accounts(
        spending: &[(&str, &ExtendedSpendingKey)],
        viewing: &[(&str, &ExtendedSpendingKey)],
    ) -> (Vec<String>, Vec<String>) {
        let candidates = |keys: &[(&str, &ExtendedSpendingKey)]| {
            keys.iter()
                .map(|(name, key)| {
                    (
                        name.to_string(),
                        (),
                        key.to_diversifiable_full_viewing_key(),
                    )
                })
                .collect()
        };
        let names = |keys: Vec<SaplingAccountKey<()>>| {
            keys.into_iter().map(|(name, (), _)| name).collect()
        };
        let (spending, viewing) = uncovered_stored_sapling_keys(
            candidates(spending),
            candidates(viewing),
            HashSet::new(),
        );
        (names(spending), names(viewing))
    }

    /// A spending key that is the change key of a view-only key gets no
    /// account: the view-only account already scans with its incoming viewing
    /// key, and a note has one owning account.
    #[test]
    fn a_view_only_key_covers_its_stored_change_spending_key() {
        let parent = sapling_extsk([0xAB; 32]);
        let change = parent.derive_internal().expect("derives");
        let unrelated = sapling_extsk([0xEF; 32]);

        assert_eq!(
            stored_accounts(
                &[("change", &change), ("unrelated", &unrelated)],
                &[("parent", &parent)],
            ),
            (vec!["unrelated".to_string()], vec!["parent".to_string()])
        );
    }

    /// A viewing key whose spending key is also stored gets no account, and
    /// neither does the change key it would otherwise have covered.
    #[test]
    fn a_stored_spending_key_replaces_its_own_viewing_key() {
        let key = sapling_extsk([0xAB; 32]);
        let change = key.derive_internal().expect("derives");

        assert_eq!(
            stored_accounts(&[("key", &key), ("change", &change)], &[("key", &key)]),
            (vec!["key".to_string()], vec![])
        );
    }

    /// A view-only key that is the change key of a stored spending key gets
    /// no account.
    #[test]
    fn a_spending_key_covers_its_view_only_change_key() {
        let parent = sapling_extsk([0xAB; 32]);
        let change = parent.derive_internal().expect("derives");

        assert_eq!(
            stored_accounts(&[("parent", &parent)], &[("change", &change)]),
            (vec!["parent".to_string()], vec![])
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

    fn seed_fingerprint(seed: &[u8]) -> [u8; 32] {
        zip32::fingerprint::SeedFingerprint::from_seed(seed)
            .unwrap()
            .to_bytes()
    }

    fn test_zip32_key(seed: &[u8]) -> ExtendedSpendingKey {
        zcash_keys::keys::sapling::spending_key(seed, 1, zip32::AccountId::const_from_u32(3))
            .unwrap()
    }

    #[test]
    fn sapling_key_source_maps_raw_legacy_seed_zip32_path() {
        let fp = seed_fingerprint(&RAW_SEED);
        let encoded_fp = encode_seed_fingerprint(&fp);
        #[allow(deprecated)]
        let efvk = test_zip32_key(&RAW_SEED).to_extended_full_viewing_key();
        let source = sapling_key_source(
            &efvk,
            Some(&fp),
            Some(ZIP32_PATH),
            &TEST_NET,
            &[(encoded_fp.clone(), &RAW_SEED)],
        );
        let KeySource::Derived(derived) = source else {
            panic!("expected a derived key source, got {source:?}");
        };
        assert_eq!(derived.seed_fingerprint(), &encoded_fp);
        assert_eq!(derived.account_index(), 3);
        assert_eq!(derived.legacy_address_index(), None);
    }

    #[test]
    fn sapling_key_source_maps_post470_legacy_path_from_mnemonic() {
        let mnemonic = bip0039::Mnemonic::<bip0039::English>::from_entropy(RAW_SEED).unwrap();
        let seed = mnemonic.to_seed("");
        let fp = seed_fingerprint(&seed);
        let encoded_fp = encode_seed_fingerprint(&fp);
        #[allow(deprecated)]
        let efvk = ExtendedSpendingKey::from_path(
            &ExtendedSpendingKey::master(&seed).unwrap(),
            &[32, 1, ZCASHD_LEGACY_ACCOUNT, 5].map(zip32::ChildIndex::hardened),
        )
        .unwrap()
        .to_extended_full_viewing_key();
        let source = sapling_key_source(
            &efvk,
            Some(&fp),
            Some(POST470_LEGACY_PATH),
            &TEST_NET,
            &[
                (
                    encode_seed_fingerprint(&seed_fingerprint(&RAW_SEED)),
                    &RAW_SEED,
                ),
                (encoded_fp.clone(), &seed),
            ],
        );
        let KeySource::Derived(derived) = source else {
            panic!("expected a derived key source, got {source:?}");
        };
        assert_eq!(derived.seed_fingerprint(), &encoded_fp);
        assert_eq!(derived.account_index(), ZCASHD_LEGACY_ACCOUNT);
        assert_eq!(derived.legacy_address_index(), Some(5));
    }

    #[test]
    fn sapling_key_source_for_an_unrelated_or_change_key_is_imported() {
        let account_key = test_zip32_key(&RAW_SEED);
        let fp = seed_fingerprint(&RAW_SEED);
        let exported_seeds = [(encode_seed_fingerprint(&fp), RAW_SEED.as_slice())];

        for extsk in [
            test_zip32_key(&[0xCD; 32]),
            account_key.derive_internal().unwrap(),
        ] {
            #[allow(deprecated)]
            let efvk = extsk.to_extended_full_viewing_key();
            assert!(matches!(
                sapling_key_source(
                    &efvk,
                    Some(&fp),
                    Some(ZIP32_PATH),
                    &TEST_NET,
                    &exported_seeds,
                ),
                KeySource::Imported
            ));
        }
    }

    #[test]
    fn sapling_key_source_without_an_exported_seed_and_supported_path_is_imported() {
        let fp = seed_fingerprint(&RAW_SEED);
        let other_fp = seed_fingerprint(&[0xCD; 32]);
        let exported_seeds = [(encode_seed_fingerprint(&fp), RAW_SEED.as_slice())];
        #[allow(deprecated)]
        let efvk = test_zip32_key(&RAW_SEED).to_extended_full_viewing_key();

        for (fingerprint, path) in [
            (None, Some(ZIP32_PATH)),
            (Some(&fp), None),
            (Some(&other_fp), Some(ZIP32_PATH)),
            (Some(&fp), Some("m/44'/1'/0'/0/5")),
            (Some(&fp), Some("m/32'/133'/3'")),
        ] {
            assert!(matches!(
                sapling_key_source(&efvk, fingerprint, path, &TEST_NET, &exported_seeds),
                KeySource::Imported
            ));
        }
    }
}
