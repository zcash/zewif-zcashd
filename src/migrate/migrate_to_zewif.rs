use zcash_protocol::consensus::{self, NetworkType, NetworkUpgrade, Parameters};
use zewif::{BlockHash, BlockHeight, Network, RegtestParams, Secrets, Zewif, ZewifWallet};

use crate::migrate::MigrateError;
use crate::{
    ZcashdWallet,
    zcashd_wallet::{NetworkInfo, encode_seed_fingerprint},
};

use super::{
    attach_received_outputs, attach_sent_outputs, build_accounts, build_address_book,
    build_secret_store, convert_transactions,
    accounts::WalletAccounts,
    addresses::attach_addresses,
    secrets::fallback_mnemonic_seed,
    transactions::collect_tx_heights,
};

/// How to determine a regtest network's network-upgrade activation schedule
/// when exporting a regtest wallet.
///
/// A zcashd `wallet.dat` does not record the regtest activation schedule (it
/// comes from node configuration, e.g. `-nuparams`), so the caller must supply
/// it for the exported document to describe the chain the wallet was recorded
/// against. This is ignored when exporting a mainnet or testnet wallet, whose
/// activation schedules are fixed by the protocol.
#[non_exhaustive]
pub enum RegtestActivations {
    /// The activation schedule the wallet was recorded against, supplied
    /// directly by the caller as a map from consensus branch ID to activation
    /// height. This is the mode for an offline export, with no running node to
    /// consult.
    ///
    /// The schedule is recorded in the exported document as given. An upgrade
    /// it leaves out never activates.
    Schedule(RegtestParams),
}

/// The consensus parameters used to encode HRP-bearing material — unified full
/// viewing keys and unified addresses — in the exported document.
///
/// Transparent address encodings are identical on the test and regtest
/// networks, but their bech32 HRPs differ: a regtest wallet's unified material
/// must carry regtest HRPs (`uviewregtest…`, `uregtest…`), or an importer
/// decoding it against regtest parameters will reject it.
#[derive(Clone, Debug)]
enum AddressEncodingParams {
    /// The global network parameters matching the wallet's network record.
    Global(consensus::Network),
    /// The activation schedule of a regtest wallet: the caller-supplied one,
    /// or an empty one when the caller supplied none.
    Regtest(RegtestParams),
}

impl Parameters for AddressEncodingParams {
    fn network_type(&self) -> NetworkType {
        match self {
            Self::Global(network) => network.network_type(),
            Self::Regtest(_) => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<consensus::BlockHeight> {
        match self {
            Self::Global(network) => network.activation_height(nu),
            Self::Regtest(schedule) => schedule
                .activations()
                .get(&u32::from(nu.branch_id()))
                .map(|height| consensus::BlockHeight::from_u32(*height)),
        }
    }
}

/// Selects the parameters for encoding the wallet's unified viewing keys and
/// addresses.
///
/// A regtest wallet is always encoded with regtest parameters, because the
/// exported document declares the regtest network. They follow the
/// caller-supplied activation schedule, or the wallet's own empty one when
/// the caller supplies none; the encodings do not depend on the schedule.
fn address_encoding_params(
    network_info: &NetworkInfo,
    regtest_activations: Option<&RegtestActivations>,
) -> AddressEncodingParams {
    match (network_info.network(), regtest_activations) {
        (Network::Regtest(_), Some(RegtestActivations::Schedule(schedule))) => {
            AddressEncodingParams::Regtest(schedule.clone())
        }
        (Network::Regtest(unscheduled), None) => AddressEncodingParams::Regtest(unscheduled.clone()),
        _ => AddressEncodingParams::Global(network_info.to_address_encoding_network()),
    }
}

/// The network to record in the exported document.
///
/// For a regtest wallet with a caller-supplied activation schedule, that
/// schedule replaces the empty default the parser produces; in every other case
/// (a regtest wallet with no supplied schedule, or a mainnet/testnet wallet) the
/// wallet's own network is used unchanged.
fn export_network(network: &Network, regtest_activations: Option<&RegtestActivations>) -> Network {
    match (network, regtest_activations) {
        (Network::Regtest(_), Some(RegtestActivations::Schedule(schedule))) => {
            Network::Regtest(schedule.clone())
        }
        _ => network.clone(),
    }
}

/// Migrate a parsed zcashd wallet into a ZeWIF document.
///
/// `export_height` is the chain tip height at export time, supplied by the
/// caller (zcashd's `wallet.dat` records only a block-hash locator, not a
/// numeric height). The export block hash is taken from that locator's tip.
///
/// `regtest_activations` supplies the network-upgrade activation schedule when
/// exporting a regtest wallet, which the `wallet.dat` does not record; see
/// [`RegtestActivations`]. The supplied parameters are also used to encode the
/// wallet's unified viewing keys and addresses. Pass `None` to export a
/// regtest wallet without a schedule (an importer then trusts its own regtest
/// parameters), or when exporting a mainnet or testnet wallet. A regtest
/// wallet's unified material has regtest HRPs in either case.
///
/// # Secrets
///
/// The returned document holds the wallet's seeds and spending keys as
/// [`Secrets::Plain`], so [`Zewif::to_bytes`] writes them unencrypted. To
/// protect them, encrypt the secret store with `SecretStore::encrypt`, which
/// the `encryption` feature of `zewif` provides, and pass the result to
/// [`Zewif::set_secrets`] as [`Secrets::Encrypted`] before serializing the
/// document. The rest of the document, including viewing keys, addresses and
/// transaction history, stays readable. A wallet without secret key material
/// produces a document without secrets.
pub fn migrate_to_zewif(
    wallet: &ZcashdWallet,
    export_height: BlockHeight,
    regtest_activations: Option<RegtestActivations>,
) -> Result<Zewif, MigrateError> {
    let params = address_encoding_params(wallet.network_info(), regtest_activations.as_ref());

    let mut zewif = Zewif::new(export_height, best_block_hash(wallet));

    // Global transaction table (raw bytes + metadata).
    let transactions = convert_transactions(wallet)?;

    // Accounts, addresses, received and sent outputs.
    let recorded_mnemonic = wallet.mnemonic_seed()?;
    // Address backfill mirrors zcashd's original mnemonic, if one is known.
    // A synthesized mnemonic alone does not show that a wallet had one.
    let mnemonic_fingerprint = recorded_mnemonic
        .as_ref()
        .map(|seed| seed.fingerprint().clone())
        .or_else(|| {
            wallet
                .mnemonic_hd_chain()
                .map(|chain| encode_seed_fingerprint(chain.seed_fp()))
        })
        .or_else(|| wallet.skipped_mnemonic_fingerprint().cloned());
    let mnemonic_seed = match recorded_mnemonic {
        Some(seed) => Some(seed),
        None => fallback_mnemonic_seed(wallet)?,
    };
    let mut accounts = build_accounts(wallet, &params, mnemonic_seed.as_ref())?;
    attach_addresses(wallet, &mut accounts, &params, mnemonic_fingerprint.as_ref())?;
    attach_received_outputs(wallet, &mut accounts)?;
    attach_sent_outputs(wallet, &mut accounts)?;
    set_account_birthdays(wallet, &mut accounts);

    // Assemble the wallet.
    let mut zewif_wallet = ZewifWallet::new(export_network(
        wallet.network(),
        regtest_activations.as_ref(),
    ));
    for account in accounts.accounts {
        zewif_wallet.add_account(account);
    }
    for entry in build_address_book(wallet) {
        zewif_wallet.add_address_book_entry(entry);
    }
    zewif.add_wallet(zewif_wallet);

    for (txid, tx) in transactions {
        zewif.add_transaction(txid, tx);
    }

    // Sensitive material (omitted entirely for a viewing-only wallet).
    if let Some(store) = build_secret_store(wallet, mnemonic_seed.as_ref())? {
        zewif.set_secrets(Secrets::Plain(store));
    }

    Ok(zewif)
}

/// The export block hash: the tip of zcashd's best-block locator, or the zero
/// hash when the locator is empty (a freshly initialized wallet).
fn best_block_hash(wallet: &ZcashdWallet) -> BlockHash {
    wallet
        .bestblock()
        .blocks()
        .first()
        .map(|h| BlockHash::from_bytes((*h).into_bytes()))
        .unwrap_or_else(|| BlockHash::from_bytes([0u8; 32]))
}

/// Estimate each account's birthday height as the earliest mined height among
/// its relevant transactions. Only transactions that touched the Orchard
/// commitment tree have a recoverable height, so accounts with no such
/// transactions are left without a birthday (the importer must rescan from an
/// earlier point).
fn set_account_birthdays(wallet: &ZcashdWallet, accounts: &mut WalletAccounts) {
    let tx_heights = collect_tx_heights(wallet);
    for account in &mut accounts.accounts {
        let birthday = account
            .relevant_transactions()
            .keys()
            .filter_map(|txid| tx_heights.get(txid.as_bytes()).copied())
            .min();
        if let Some(height) = birthday {
            account.set_birthday_height(BlockHeight::from_u32(height));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use zcash_address::unified::{self, Encoding, Ufvk};
    use zcash_keys::keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey};
    use zcash_protocol::{consensus::BranchId, zip315::Epoch};

    use super::*;

    /// The height at which the test schedule activates Sapling.
    const SAPLING_HEIGHT: u32 = 2;
    /// The height at which the test schedule activates NU5.
    const NU5_HEIGHT: u32 = 6;

    /// A regtest schedule that activates Sapling and NU5 at distinct heights
    /// and no other upgrade.
    fn test_schedule() -> RegtestParams {
        RegtestParams::new(BTreeMap::from([
            (u32::from(BranchId::Sapling), SAPLING_HEIGHT),
            (u32::from(BranchId::Nu5), NU5_HEIGHT),
        ]))
    }

    #[test]
    fn schedule_supplies_activation_heights() {
        let activations = RegtestActivations::Schedule(test_schedule());
        let params = address_encoding_params(&regtest_network_info(), Some(&activations));
        assert_eq!(
            params.activation_height(NetworkUpgrade::Sapling),
            Some(consensus::BlockHeight::from_u32(SAPLING_HEIGHT))
        );
        assert_eq!(
            params.activation_height(NetworkUpgrade::Nu5),
            Some(consensus::BlockHeight::from_u32(NU5_HEIGHT))
        );
    }

    #[test]
    fn upgrades_missing_from_the_schedule_never_activate() {
        let activations = RegtestActivations::Schedule(test_schedule());
        let params = address_encoding_params(&regtest_network_info(), Some(&activations));
        assert_eq!(params.activation_height(NetworkUpgrade::Nu6_2), None);
    }

    fn regtest_network_info() -> NetworkInfo {
        NetworkInfo::for_network(Network::Regtest(RegtestParams::default()))
    }

    /// A UFVK derived from a fixed seed, standing in for a wallet's unified
    /// account key.
    fn test_ufvk(params: &impl Parameters) -> UnifiedFullViewingKey {
        UnifiedSpendingKey::from_seed(params, &[0u8; 32], zip32::AccountId::ZERO)
            .expect("test seed derives a spending key")
            .to_unified_full_viewing_key()
    }

    #[test]
    fn regtest_wallet_with_activations_encodes_regtest_hrps() {
        let activations = RegtestActivations::Schedule(test_schedule());
        let params = address_encoding_params(&regtest_network_info(), Some(&activations));
        assert_eq!(params.network_type(), NetworkType::Regtest);

        // The same encodings `build_accounts` and `attach_addresses` emit must
        // carry regtest HRPs, or an importer decoding against regtest
        // parameters rejects them.
        let ufvk = test_ufvk(&params);
        let ufvk_str = ufvk
            .encode(&params)
            .expect("a test UFVK has shielded items, so it has an encoding");
        let (ufvk_network, _, _) = Ufvk::decode(&ufvk_str).expect("the UFVK encoding decodes");
        assert_eq!(
            ufvk_network,
            NetworkType::Regtest,
            "expected a regtest UFVK encoding, got {ufvk_str}"
        );
        let (ua, _) = ufvk
            .default_address(UnifiedAddressRequest::AllAvailableKeys(Epoch::Zip252))
            .expect("the UFVK has a default address");
        let ua_str = ua.encode(&params);
        let (ua_network, _, _) =
            unified::Address::decode(&ua_str).expect("the unified address encoding decodes");
        assert_eq!(
            ua_network,
            NetworkType::Regtest,
            "expected a regtest unified address encoding, got {ua_str}"
        );
    }

    #[test]
    fn regtest_wallet_without_activations_encodes_for_regtest() {
        let params = address_encoding_params(&regtest_network_info(), None);
        assert_eq!(params.network_type(), NetworkType::Regtest);
        assert_eq!(params.activation_height(NetworkUpgrade::Sapling), None);
    }

    #[test]
    fn mainnet_wallet_ignores_regtest_activations() {
        let activations = RegtestActivations::Schedule(test_schedule());
        let params = address_encoding_params(
            &NetworkInfo::for_network(Network::Mainnet),
            Some(&activations),
        );
        assert_eq!(params.network_type(), NetworkType::Main);
    }

    #[test]
    fn export_network_populates_regtest_schedule() {
        let activations = RegtestActivations::Schedule(test_schedule());
        let out = export_network(&Network::Regtest(RegtestParams::default()), Some(&activations));
        assert_eq!(out, Network::Regtest(test_schedule()));
    }

    #[test]
    fn export_network_regtest_without_activations_is_unchanged() {
        let network = Network::Regtest(RegtestParams::default());
        assert_eq!(export_network(&network, None), network);
    }

    #[test]
    fn export_network_ignores_activations_for_mainnet() {
        let activations = RegtestActivations::Schedule(test_schedule());
        assert_eq!(
            export_network(&Network::Mainnet, Some(&activations)),
            Network::Mainnet
        );
    }
}
