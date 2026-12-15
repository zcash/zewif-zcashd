use std::collections::{HashMap, HashSet};

use secp256k1::PublicKey;
use zcash_address::{ToAddress, ZcashAddress};
use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest};
use zcash_protocol::consensus;
use zip32::DiversifierIndex;

use zewif::{
    Address, KeyScope, Network, ProtocolAddress, Script, SeedFingerprint, UnifiedAddress,
    transparent::TransparentSpendAuthority,
};

use crate::migrate::MigrateError;
use crate::{
    ZcashdWallet,
    migrate::{
        WalletAccounts,
        accounts::{sapling_ivk, scope_for_change, transparent_key_route},
        primitives::address_network_from_zewif,
    },
    zcashd_wallet::{
        ReceiverType, encode_seed_fingerprint,
        sprout::SproutPaymentAddress,
        transparent::{KeyId, KeyPair, PubKey, WatchScriptKind},
    },
};

/// Attach every address recoverable from the wallet to the appropriate
/// account: unified addresses to their unified account, Sapling addresses to
/// the account whose Sapling viewing key views them (a legacy Sapling key's
/// account, a view-only Sapling viewing key's account, or the unified account
/// whose Sapling receiver they are), transparent addresses to the account
/// that derives their key or else to the synthesized legacy account, and
/// Sprout addresses to the synthesized legacy account.
pub(crate) fn attach_addresses(
    wallet: &ZcashdWallet,
    accounts: &mut WalletAccounts,
    params: &impl consensus::Parameters,
    mnemonic_fingerprint: Option<&SeedFingerprint>,
) -> Result<(), MigrateError> {
    attach_transparent_addresses(wallet, accounts)?;
    attach_sapling_addresses(wallet, accounts, mnemonic_fingerprint)?;
    attach_sprout_addresses(wallet, accounts);
    attach_unified_addresses(wallet, accounts, params)?;
    Ok(())
}

/// Accumulated per-address transparent metadata, merged across zcashd's
/// several transparent-key sources (the key database, watch-only scripts, and
/// redeem scripts). The first non-`None` contribution wins.
#[derive(Default)]
struct TransparentInfo {
    spend_authority: Option<TransparentSpendAuthority>,
    scope: Option<KeyScope>,
    redeem_script: Option<Script>,
    pubkey: Option<zewif::transparent::TransparentPubKey>,
    /// The account that derives the address's key, when one does.
    account: Option<usize>,
}

fn attach_transparent_addresses(
    wallet: &ZcashdWallet,
    accounts: &mut WalletAccounts,
) -> Result<(), MigrateError> {
    let network = wallet.network();
    let mut entries: HashMap<String, TransparentInfo> = HashMap::new();

    // The key database: every keypair (including reserved keypool keys, whose
    // public keys live here) yields a P2PKH address. A key that an account
    // derives is attached to that account with its derivation; any other
    // key is attached to the legacy account and marked `Imported`, with the
    // private key held in the secret store. The public
    // key is recorded alongside either way: it is the transparent key's
    // viewing half, and a viewing-only import (which strips the secret
    // store) needs it to register the address for watching.
    for keypair in wallet.keys().keypairs() {
        let (authority, scope, account) = transparent_spend_info(keypair, accounts);
        record_transparent_key(
            &mut entries,
            network,
            keypair.pubkey(),
            authority,
            scope,
            account,
        )?;
    }
    // Legacy `wkey` records hold spendable keypairs too. They carry no HD
    // metadata, so each is an imported key.
    for wallet_key in wallet.wallet_keys().into_iter().flat_map(|k| k.keypairs()) {
        record_transparent_key(
            &mut entries,
            network,
            wallet_key.pubkey(),
            TransparentSpendAuthority::Imported,
            KeyScope::Foreign,
            accounts.legacy_index,
        )?;
    }

    // Watch-only imports (`importaddress` / `importpubkey`). P2PK entries carry
    // the public key and are surfaced at their P2PKH address; P2PKH entries are
    // bare watched addresses; P2SH entries pair with a redeem script (below).
    for watch in wallet.watch_scripts() {
        match watch.kind() {
            WatchScriptKind::P2PK(pubkey) => match PublicKey::from_slice(pubkey.as_slice()) {
                Ok(_) => {
                    // The watched address is derived from the key's
                    // serialization as stored: zcashd keys its watch set by
                    // the Hash160 of the stored bytes, so deriving from the
                    // reparsed key would normalize an uncompressed key to its
                    // compressed form and name an address zcashd never
                    // watched. Hashing the stored form also lands this entry
                    // on the same address as the P2PKH watch script zcashd
                    // imports alongside it, so the two records merge instead
                    // of splitting across addresses.
                    let addr_str = KeyId::from_pubkey(pubkey).to_string(network);
                    let entry = entries.entry(addr_str).or_default();
                    match zewif::transparent::TransparentPubKey::from_bytes(
                        pubkey.as_slice().to_vec(),
                    ) {
                        Ok(pk) => {
                            entry.pubkey.get_or_insert(pk);
                        }
                        Err(e) => eprintln!(
                            "warning: watch-only P2PK public key dropped: {e}"
                        ),
                    }
                    entry.scope.get_or_insert(KeyScope::Foreign);
                }
                Err(_) => {
                    eprintln!("warning: watch-only P2PK script with unparsable public key dropped",)
                }
            },
            WatchScriptKind::P2PKH(_) | WatchScriptKind::P2SH(_) => {
                if let Some(addr_str) = watch.to_address_string(network) {
                    entries
                        .entry(addr_str)
                        .or_default()
                        .scope
                        .get_or_insert(KeyScope::Foreign);
                }
            }
            WatchScriptKind::Other(_) => eprintln!(
                "warning: watch-only script with no standard t-address encoding ({:?}) dropped",
                watch.kind(),
            ),
        }
    }

    // Redeem scripts (`cscript`) key by the P2SH address (the script hash is
    // both the CScriptID and the address's script hash).
    for (script_id, script) in wallet.cscripts() {
        let addr_str = script_id.to_string(network);
        let entry = entries.entry(addr_str).or_default();
        entry.redeem_script.get_or_insert(script.clone());
        entry.scope.get_or_insert(KeyScope::Foreign);
    }

    // Emit in a deterministic (address-sorted) order.
    let mut sorted: Vec<(String, TransparentInfo)> = entries.into_iter().collect();
    sorted.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (addr_str, info) in sorted {
        let mut t_addr = zewif::transparent::Address::new(addr_str);
        if let Some(authority) = info.spend_authority {
            t_addr.set_spend_authority(authority);
        }
        // The public key is carried whenever it is known — including for
        // spendable keys, whose private halves travel only in the secret
        // store and are absent from a viewing-only export.
        if let Some(pubkey) = info.pubkey {
            t_addr.set_pubkey(pubkey);
        }
        if let Some(redeem_script) = info.redeem_script {
            t_addr.set_redeem_script(redeem_script);
        }
        let mut address = Address::new(ProtocolAddress::Transparent(t_addr));
        address.set_scope(info.scope.unwrap_or(KeyScope::External));
        let account = info.account.unwrap_or(accounts.legacy_index);
        accounts.accounts[account].add_address(address);
    }

    Ok(())
}

/// Records a spendable transparent key under the P2PKH address of its public
/// key, with that public key, on the account at `account`. An earlier record
/// for the address keeps its spend authority, scope and account.
fn record_transparent_key(
    entries: &mut HashMap<String, TransparentInfo>,
    network: &Network,
    pubkey: &PubKey,
    authority: TransparentSpendAuthority,
    scope: KeyScope,
    account: usize,
) -> Result<(), MigrateError> {
    // Validate that the stored bytes are a well-formed secp256k1 point;
    // the address is derived from the serialization as stored, matching
    // the key id zcashd computes for it.
    PublicKey::from_slice(pubkey.as_slice()).map_err(MigrateError::InvalidPublicKey)?;
    let entry = entries
        .entry(KeyId::from_pubkey(pubkey).to_string(network))
        .or_default();
    entry.spend_authority.get_or_insert(authority);
    entry.scope.get_or_insert(scope);
    entry.account.get_or_insert(account);
    match zewif::transparent::TransparentPubKey::from_bytes(pubkey.as_slice().to_vec()) {
        Ok(pubkey) => {
            entry.pubkey.get_or_insert(pubkey);
        }
        Err(e) => eprintln!("warning: transparent public key dropped: {e}"),
    }
    Ok(())
}

/// The spend authority, key scope and account for a transparent keypair. A
/// key that an exported account derives carries its derivation under that
/// account (the change component determines the scope); the derivation is
/// checked against the account's viewing key. Any other key is `Imported`,
/// foreign, and held by the legacy account.
fn transparent_spend_info(
    keypair: &KeyPair,
    accounts: &WalletAccounts,
) -> (TransparentSpendAuthority, KeyScope, usize) {
    let metadata = keypair.metadata();
    match transparent_key_route(
        keypair.pubkey().as_slice(),
        metadata.seed_fp(),
        metadata.hd_keypath().map(|path| path.as_str()),
        &accounts.transparent_routes,
    ) {
        Some((account, info)) => (
            TransparentSpendAuthority::Derived(info),
            scope_for_change(u32::from(info.change())),
            account,
        ),
        None => (
            TransparentSpendAuthority::Imported,
            KeyScope::Foreign,
            accounts.legacy_index,
        ),
    }
}

/// Whether zcashd left the default address of a Sapling spending key out of
/// the wallet database when it created or imported the key.
///
/// This follows the load-time code in zcashd that writes the missing
/// records, which passes over a key whose metadata names the mnemonic seed.
/// `mnemonic_fingerprint` identifies the mnemonic seed recorded in the wallet.
fn default_address_was_unpersisted(
    key_seed_fingerprint: Option<&[u8; 32]>,
    mnemonic_fingerprint: Option<&SeedFingerprint>,
) -> bool {
    mnemonic_fingerprint.is_none_or(|fingerprint| {
        key_seed_fingerprint.map(encode_seed_fingerprint).as_ref() != Some(fingerprint)
    })
}

fn attach_sapling_addresses(
    wallet: &ZcashdWallet,
    accounts: &mut WalletAccounts,
    mnemonic_fingerprint: Option<&SeedFingerprint>,
) -> Result<(), MigrateError> {
    let network = wallet.network();
    // Route each address to the account whose Sapling viewing key views it,
    // with that key's scope. An address that no account views falls back to
    // the legacy account as foreign material.
    let route = |ivk: &zewif::sapling::SaplingIncomingViewingKey| -> (usize, KeyScope) {
        accounts
            .sapling_routes
            .get(ivk)
            .copied()
            .unwrap_or((accounts.legacy_index, KeyScope::Foreign))
    };
    let mut emitted: HashSet<zewif::sapling::SaplingIncomingViewingKey> = HashSet::new();

    // Collect (address string, protocol address, scope, account) and emit
    // sorted by address, so the migrated wallet is reproducible across runs
    // (the source maps have no stable iteration order).
    let mut collected: Vec<(String, zewif::sapling::Address, KeyScope, usize)> = Vec::new();

    // The addresses zcashd recorded, each in a `sapzaddr` record.
    let mut recorded: HashSet<String> = HashSet::new();
    for (sapling_address, ivk) in wallet.sapling_z_addresses() {
        let addr_str = sapling_address.to_string(network);
        recorded.insert(addr_str.clone());
        // Note: the parsed z-address exposes its raw diversifier, which is
        // part of the address encoding itself, not the ZIP 32 diversifier
        // index; legacy zcashd records no index, so none is set here.
        let sapling_addr = zewif::sapling::Address::new(addr_str.clone());
        let (target, scope) = route(ivk);
        collected.push((addr_str, sapling_addr, scope, target));
        emitted.insert(*ivk);
    }

    let spending_keys = wallet.sapling_keys().keypairs().map(|key| {
        let dfvk = key.extsk().to_diversifiable_full_viewing_key();
        (
            sapling_ivk(&dfvk, zip32::Scope::External),
            dfvk,
            Some(key.metadata()),
        )
    });
    let viewing_keys = wallet
        .sapling_extended_full_viewing_keys()
        .iter()
        .filter(|(ivk, _)| wallet.sapling_keys().get(ivk).is_none())
        .map(|(ivk, extfvk)| {
            (
                *ivk,
                extfvk.to_diversifiable_full_viewing_key(),
                wallet.skipped_sapling_key_metadata().get(ivk),
            )
        });

    // zcashd backfills missing default addresses for legacy spending keys.
    // A skipped csapzkey still has its viewing key and metadata, so apply the
    // same rule. For a standalone sapextfvk, recover the default only if no
    // recorded address uses its IVK.
    for (ivk, dfvk, metadata) in spending_keys.chain(viewing_keys) {
        let recover = match metadata {
            Some(metadata) => {
                default_address_was_unpersisted(metadata.seed_fp(), mnemonic_fingerprint)
            }
            None => !emitted.contains(&ivk),
        };
        if !recover {
            continue;
        }
        let (_, payment_address) = dfvk.default_address();
        let addr_str = ZcashAddress::from_sapling(
            address_network_from_zewif(network),
            payment_address.to_bytes(),
        )
        .to_string();
        if !recorded.insert(addr_str.clone()) {
            continue;
        }
        let (target, scope) = route(&ivk);
        collected.push((
            addr_str.clone(),
            zewif::sapling::Address::new(addr_str),
            scope,
            target,
        ));
        emitted.insert(ivk);
    }

    collected.sort_by(|(a, _, _, _), (b, _, _, _)| a.cmp(b));
    for (_, sapling_addr, scope, target) in collected {
        let mut address = Address::new(ProtocolAddress::Sapling(Box::new(sapling_addr)));
        address.set_scope(scope);
        accounts.accounts[target].add_address(address);
    }

    Ok(())
}

fn attach_sprout_addresses(wallet: &ZcashdWallet, accounts: &mut WalletAccounts) {
    let Some(sprout_keys) = wallet.sprout_keys() else {
        return;
    };
    let network = wallet.network();
    let legacy_index = accounts.legacy_index;

    let mut addrs: Vec<String> = sprout_keys
        .iter()
        .map(|(sprout_address, _sk)| sprout_address_string(sprout_address, network))
        .collect();
    addrs.sort();
    for addr_str in addrs {
        let mut address = Address::new(ProtocolAddress::Sprout(zewif::sprout::SproutAddress::new(
            addr_str,
        )));
        address.set_scope(KeyScope::External);
        accounts.accounts[legacy_index].add_address(address);
    }
}

fn attach_unified_addresses(
    wallet: &ZcashdWallet,
    accounts: &mut WalletAccounts,
    params: &impl consensus::Parameters,
) -> Result<(), MigrateError> {
    let unified_accounts = wallet.unified_accounts();

    for metadata in &unified_accounts.address_metadata {
        let ufvk = unified_accounts
            .full_viewing_keys
            .get(&metadata.key_id)
            .ok_or_else(|| MigrateError::MissingAddressUfvk {
                fingerprint: metadata.key_id.to_hex(),
            })?;

        let j = DiversifierIndex::from(metadata.diversifier_index);
        let require = |present: bool| {
            if present {
                ReceiverRequirement::Require
            } else {
                ReceiverRequirement::Omit
            }
        };
        let request = UnifiedAddressRequest::custom(
            require(metadata.receiver_types.contains(&ReceiverType::Orchard)),
            require(metadata.receiver_types.contains(&ReceiverType::Sapling)),
            require(metadata.receiver_types.contains(&ReceiverType::P2PKH)),
        )
        .map_err(MigrateError::InvalidReceiverTypes)?;

        let ua_str = ufvk.address(j, request)?.encode(params);

        let mut unified_address = UnifiedAddress::new(ua_str);
        unified_address
            .set_diversifier_index(zewif::DiversifierIndex::new(metadata.diversifier_index));

        let mut address = Address::new(ProtocolAddress::Unified(Box::new(unified_address)));
        address.set_scope(KeyScope::External);

        match accounts.ufvk_index.get(&metadata.key_id) {
            Some(&idx) => accounts.accounts[idx].add_address(address),
            None => accounts.accounts[accounts.legacy_index].add_address(address),
        }
    }

    Ok(())
}

/// Encode a Sprout payment address as its canonical `zc`-prefixed string.
pub(crate) fn sprout_address_string(addr: &SproutPaymentAddress, network: &Network) -> String {
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(AsRef::<[u8; 32]>::as_ref(&addr.a_pk()));
    bytes[32..].copy_from_slice(AsRef::<[u8; 32]>::as_ref(&addr.pk_enc()));
    ZcashAddress::from_sprout(address_network_from_zewif(network), bytes).to_string()
}

#[cfg(test)]
mod tests {
    use secp256k1::SecretKey;

    use super::*;
    use crate::parser::Parse;

    /// Two distinct account indices.
    const FIRST_ACCOUNT: usize = 1;
    const SECOND_ACCOUNT: usize = 2;

    /// zcashd persisted the default address only of a key derived from the
    /// mnemonic seed; one from the legacy seed, an imported one, and any key
    /// of a wallet with no mnemonic lack it.
    #[test]
    fn only_a_mnemonic_derived_key_has_its_default_address_persisted() {
        let mnemonic = [0x11u8; 32];
        let legacy = [0x22u8; 32];
        let fingerprint = encode_seed_fingerprint(&mnemonic);

        assert_eq!(
            [
                default_address_was_unpersisted(Some(&mnemonic), Some(&fingerprint)),
                default_address_was_unpersisted(Some(&legacy), Some(&fingerprint)),
                default_address_was_unpersisted(None, Some(&fingerprint)),
                default_address_was_unpersisted(Some(&legacy), None),
                default_address_was_unpersisted(None, None),
            ],
            [false, true, true, true, true]
        );
    }

    /// The compressed public key of `secret`, as zcashd serializes it.
    fn pubkey(secret: u8) -> PubKey {
        let key = PublicKey::from_secret_key(
            &SecretKey::from_secret_bytes([secret; 32]).expect("a valid secret key"),
        );
        let mut serialized = vec![PubKey::COMPRESSED_PUBLIC_KEY_SIZE as u8];
        serialized.extend_from_slice(&key.serialize());
        PubKey::parse_buf(&serialized, false).expect("a compact-size-prefixed public key")
    }

    /// A key is recorded under its P2PKH address with its public key and
    /// account, and a second record for the same address does not replace
    /// the first.
    #[test]
    fn a_transparent_key_is_recorded_once_with_its_pubkey() {
        let network = Network::Mainnet;
        let key = pubkey(1);
        let mut entries = HashMap::new();
        for (scope, account) in [
            (KeyScope::External, FIRST_ACCOUNT),
            (KeyScope::Foreign, SECOND_ACCOUNT),
        ] {
            record_transparent_key(
                &mut entries,
                &network,
                &key,
                TransparentSpendAuthority::Imported,
                scope,
                account,
            )
            .expect("a valid public key");
        }

        let recorded: Vec<_> = entries
            .iter()
            .map(|(address, info)| {
                (
                    address.clone(),
                    info.spend_authority.clone(),
                    info.scope,
                    info.pubkey.as_ref().map(|p| p.as_slice().to_vec()),
                    info.account,
                )
            })
            .collect();
        assert_eq!(
            recorded,
            [(
                KeyId::from_pubkey(&key).to_string(&network),
                Some(TransparentSpendAuthority::Imported),
                Some(KeyScope::External),
                Some(key.as_slice().to_vec()),
                Some(FIRST_ACCOUNT),
            )]
        );
    }
}
