//! End-to-end decryption tests against a matched pair of real `zcashd` regtest
//! wallets.
//!
//! Both fixtures were produced from the *same* throwaway regtest wallet:
//! `plaintext-regtest-wallet.dat` is a copy taken just before running
//! `encryptwallet "test-passphrase-42"`, and `encrypted-regtest-wallet.dat` is
//! the result. `zcashd`'s `EncryptWallet` encrypts the existing keys in place
//! without regenerating them, so the two files hold identical key material —
//! which lets us assert that decrypting the encrypted wallet reproduces the
//! plaintext wallet's export exactly (`encrypted_export_matches_plaintext_export`).
//!
//! The ground-truth keys were also exported from the wallet (via `dumpprivkey`
//! / `z_exportkey`) before encryption, giving an independent (zcashd-side)
//! oracle for the two spending keys checked below.

mod common;

use common::require_fixture_dump;
use secrecy::ExposeSecret;
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zewif::{
    AccountPurpose, AccountViewingKey, BlockHeight, Data, KeyScope, KeySource, ProtocolAddress,
    Secrets, SeedMaterial,
};
use zewif_zcashd::{
    BDBDump, EncryptedKeyPolicy, Error, SecretVec, ZcashdDump, ZcashdParser, ZcashdWallet,
    migrate_to_zewif, zcashd_wallet::MnemonicSeed,
};

const ENCRYPTED_FIXTURE: &str = "encrypted-regtest-wallet.dat";
const PLAINTEXT_FIXTURE: &str = "plaintext-regtest-wallet.dat";

const PASSPHRASE: &str = "test-passphrase-42";

// Ground truth captured from zcashd before encryption:
const T_PUBKEY_HEX: &str = "03fbcb678f47782926e8a23e01e7aacd52ae10666c97d5df317274aeb4ae5373db";
// The secp256k1 scalar of WIF cPpVqgGvUHHGCPX8pDGoBTAtnrcU9QahtUitVmyphP2u1eDc3bjn.
const T_SCALAR_HEX: &str = "42c5ae019ceae4e57ae3013d1c72855af3ef950179178715537f0c37dc2b3c6f";
// The 169-byte serialization of the Sapling extended spending key for
// zregtestsapling1l5gx43wk23sg0da5u0xrzacaz0l67ppvhgt26sccnjtfvzev4dj0nyk8qspmrq0lpzn7y82t6ch.
const Z_EXTSK_HEX: &str = "0494d0622e0000008095ce657732206728f9e413c1c87770dd83f187043c418d4c9ccbb5be14bf65b986ee8f9ab4eb591c88e8e148eaad09aaabeccc4a8a2a89d231cb00fb7d80710bcb61db3e4c7e6f4938fd2c191394942ac183aff21d08e81bceba874c2ba2450b0035322cbe40c65341cca4e7149913895d73ddb7fa8b72a13dee1722cd27e0918621346cd256cebbd5ac01431ab45591da04bddbc9276cb867a9e9a96a83ecbc";
const Z_ADDR: &str =
    "zregtestsapling1l5gx43wk23sg0da5u0xrzacaz0l67ppvhgt26sccnjtfvzev4dj0nyk8qspmrq0lpzn7y82t6ch";

/// Parse the encrypted fixture's dump under the given policy.
fn parse_encrypted(dump: &ZcashdDump, policy: EncryptedKeyPolicy) -> Result<ZcashdWallet, Error> {
    ZcashdParser::parse_dump_with_policy(dump, false, policy).map(|(wallet, _)| wallet)
}

/// A `Decrypt` policy for the given passphrase.
fn decrypt_with(passphrase: &str) -> EncryptedKeyPolicy {
    EncryptedKeyPolicy::Decrypt(SecretVec::new(passphrase.as_bytes().to_vec()))
}

fn parse_plaintext(dump: &ZcashdDump) -> ZcashdWallet {
    ZcashdParser::parse_dump(dump, false)
        .expect("plaintext wallet parses")
        .0
}

#[test]
fn decrypts_transparent_key_to_ground_truth() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    let wallet =
        parse_encrypted(dump, decrypt_with(PASSPHRASE)).expect("decrypts with correct passphrase");

    let target = hex::decode(T_PUBKEY_HEX).unwrap();
    let keypair = wallet
        .keys()
        .keypairs()
        .find(|kp| kp.pubkey().as_slice() == target.as_slice())
        .expect("the known public key is present");

    let scalar = keypair.privkey().secp256k1_scalar().expect("scalar");
    assert_eq!(
        hex::encode(scalar),
        T_SCALAR_HEX,
        "decrypted transparent scalar must match the pre-encryption WIF"
    );
}

#[test]
fn decrypts_sapling_key_to_ground_truth() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    let wallet =
        parse_encrypted(dump, decrypt_with(PASSPHRASE)).expect("decrypts with correct passphrase");

    let sapling_keys: Vec<_> = wallet.sapling_keys().keypairs().collect();
    assert_eq!(sapling_keys.len(), 1, "one legacy Sapling key");

    let extsk_bytes = sapling_keys[0].extsk().to_bytes();
    assert_eq!(
        hex::encode(extsk_bytes),
        Z_EXTSK_HEX,
        "decrypted Sapling extended spending key must match the exported key"
    );
}

/// The strongest check: decrypting the encrypted wallet and migrating it must
/// produce a byte-for-byte identical ZeWIF document to migrating the plaintext
/// wallet it was encrypted from. This exercises every recovered key, seed,
/// address, and transaction at once, not just the two spot-checked above.
#[test]
fn encrypted_export_matches_plaintext_export() {
    let encrypted_dump = require_fixture_dump!(ENCRYPTED_FIXTURE);
    let plaintext_dump = require_fixture_dump!(PLAINTEXT_FIXTURE);

    let height = BlockHeight::from_u32(2_000_000);

    let plaintext = migrate_to_zewif(&parse_plaintext(plaintext_dump), height, None)
        .expect("migrate plaintext")
        .to_bytes()
        .expect("serialize plaintext export");
    let decrypted = migrate_to_zewif(
        &parse_encrypted(encrypted_dump, decrypt_with(PASSPHRASE)).expect("decrypts"),
        height,
        None,
    )
    .expect("migrate decrypted")
    .to_bytes()
    .expect("serialize decrypted export");

    assert_eq!(
        decrypted, plaintext,
        "the decrypted wallet's export must be identical to the plaintext wallet's export"
    );
}

#[test]
fn recovers_all_transparent_keys() {
    let encrypted_dump = require_fixture_dump!(ENCRYPTED_FIXTURE);
    let plaintext_dump = require_fixture_dump!(PLAINTEXT_FIXTURE);

    let wallet = parse_encrypted(encrypted_dump, decrypt_with(PASSPHRASE)).expect("decrypts");
    // The plaintext and encrypted wallets carry the same key set.
    assert_eq!(
        wallet.keys().keypairs().count(),
        parse_plaintext(plaintext_dump).keys().keypairs().count()
    );
}

#[test]
fn wrong_passphrase_is_rejected() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    match parse_encrypted(dump, decrypt_with("the wrong passphrase")) {
        Err(Error::WrongWalletPassphrase) => {}
        other => panic!("expected WrongWalletPassphrase, got {other:?}"),
    }
}

/// Reject mode (the default): an encrypted wallet is an error.
#[test]
fn reject_mode_reports_an_encrypted_wallet() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    match parse_encrypted(dump, EncryptedKeyPolicy::Reject) {
        Err(Error::EncryptedWalletRequiresPassphrase) => {}
        other => panic!("expected EncryptedWalletRequiresPassphrase, got {other:?}"),
    }
}

/// zcashd leaves the plaintext `mnemonicphrase` record in place on
/// encryption; skip mode reads it and accounts for the encrypted one too.
#[test]
fn skip_mode_leaves_no_record_unparsed() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    let (_, unparsed) = ZcashdParser::parse_dump_with_policy(dump, false, EncryptedKeyPolicy::Skip)
        .expect("skip mode succeeds without a passphrase");

    assert!(unparsed.is_empty(), "unparsed records: {unparsed:?}");
}

#[test]
fn skip_mode_preserves_sapling_spending_derivation() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    let wallet = parse_encrypted(dump, EncryptedKeyPolicy::Skip)
        .expect("skip mode succeeds without a passphrase");

    assert_eq!(
        wallet.keys().keypairs().count(),
        0,
        "encrypted transparent keys are skipped"
    );
    assert_eq!(
        wallet.sapling_keys().keypairs().count(),
        0,
        "the encrypted Sapling key is skipped"
    );

    let document = migrate_to_zewif(&wallet, BlockHeight::from_u32(1), None)
        .expect("migrates the plaintext remainder");
    let accounts = document.wallets()[0].accounts();
    let mut sapling_accounts = accounts.iter().filter_map(|account| {
        let AccountViewingKey::SaplingExtFvk(extfvk) = account.viewing_key() else {
            return None;
        };
        Some((account, extfvk))
    });
    let (account, extfvk) = sapling_accounts
        .next()
        .expect("the Sapling viewing account");
    assert!(sapling_accounts.next().is_none());
    assert_eq!(account.purpose(), Some(AccountPurpose::Spending));
    // The seed is exported without the passphrase, so the key keeps the
    // derivation that the decrypted wallet records for it.
    let decrypted_wallet =
        parse_encrypted(dump, decrypt_with(PASSPHRASE)).expect("decrypts with correct passphrase");
    let decrypted = migrate_to_zewif(&decrypted_wallet, BlockHeight::from_u32(1), None)
        .expect("migrates the decrypted wallet");
    let decrypted_source = decrypted.wallets()[0]
        .accounts()
        .iter()
        .find(|account| matches!(account.viewing_key(), AccountViewingKey::SaplingExtFvk(_)))
        .expect("the Sapling spending account")
        .key_source();
    assert_eq!(account.key_source(), decrypted_source);
    let Some(KeySource::Derived(source)) = account.key_source() else {
        panic!("the skipped key is seed-derived");
    };

    let expected =
        sapling::zip32::ExtendedSpendingKey::from_bytes(&hex::decode(Z_EXTSK_HEX).unwrap())
            .expect("the fixture spending key is valid");
    #[allow(deprecated)]
    let expected = expected.to_extended_full_viewing_key();
    assert_eq!(
        extfvk.encoding(),
        zcash_keys::encoding::encode_extended_full_viewing_key(
            zcash_keys::constants::regtest::HRP_SAPLING_EXTENDED_FULL_VIEWING_KEY,
            &expected,
        )
    );

    let mut sapling_addresses = accounts.iter().flat_map(|owner| {
        owner.addresses().iter().filter_map(move |address| {
            let ProtocolAddress::Sapling(sapling) = address.address() else {
                return None;
            };
            Some((owner, address, sapling))
        })
    });
    let (owner, address, sapling) = sapling_addresses.next().expect("the Sapling address");
    assert!(std::ptr::eq(owner, account));
    assert_eq!(address.scope(), Some(KeyScope::External));
    assert_eq!(sapling.address(), Z_ADDR);
    assert!(sapling_addresses.next().is_none());
    let Some(Secrets::Plain(store)) = document.secrets() else {
        panic!("migration exports a plaintext secret store");
    };
    assert!(store.sapling_keys().is_empty());
    assert!(store.transparent_keys().is_empty());

    let entry = store
        .seeds()
        .iter()
        .find(|entry| entry.fingerprint() == source.seed_fingerprint())
        .expect("the derivation points to an exported seed");
    let SeedMaterial::Bip39Mnemonic(phrase) = entry.material() else {
        panic!("the fixture key derives from the mnemonic");
    };
    let seed = MnemonicSeed::from_mnemonic(phrase.clone()).expect("a valid mnemonic");
    let spending_key = zcash_keys::keys::sapling::spending_key(
        seed.seed().expose_secret(),
        NetworkType::Regtest.coin_type(),
        source.account_index().try_into().unwrap(),
    )
    .unwrap()
    .derive_child(zip32::ChildIndex::hardened(
        source
            .legacy_address_index()
            .expect("a legacy Sapling path"),
    ))
    .unwrap();
    assert_eq!(hex::encode(spending_key.to_bytes()), Z_EXTSK_HEX);
}

#[test]
fn skip_and_decrypt_recover_the_same_sapling_addresses() {
    let fixture = require_fixture_dump!(ENCRYPTED_FIXTURE);
    let decrypted = parse_encrypted(fixture, decrypt_with(PASSPHRASE)).expect("decrypts");
    let key = decrypted.sapling_keys().keypairs().next().unwrap();
    let dfvk = key.extsk().to_diversifiable_full_viewing_key();
    let (mut index, default_address) = dfvk.default_address();
    index.increment().unwrap();
    let (_, other_address) = dfvk.find_address(index).unwrap();
    let encode = |address: sapling::PaymentAddress| {
        ZcashAddress::from_sapling(NetworkType::Regtest, address.to_bytes()).to_string()
    };

    assert_eq!(
        key.metadata().seed_fp(),
        Some(decrypted.mnemonic_hd_chain().unwrap().seed_fp()),
        "the fixture's key metadata names the mnemonic seed"
    );

    for (mnemonic_derived, recorded_address, has_hd_chain) in [
        (false, Some(other_address), true),
        (true, Some(other_address), true),
        (true, None, true),
        // The verified mnemonic supplies the fingerprint without the chain.
        (true, None, false),
    ] {
        // Remove the recorded default address, optionally keeping a different
        // address for the same key. Use metadata without a seed for the legacy case.
        let mut bdb = BDBDump {
            header_records: Default::default(),
            data_records: Default::default(),
        };
        for (key, value) in fixture.records() {
            if key.keyname == "sapzaddr" || (!has_hd_chain && key.keyname == "mnemonichdchain") {
                continue;
            }
            let mut raw_key = Vec::new();
            zcash_encoding::Vector::write_bytes(&mut raw_key, key.keyname.as_bytes()).unwrap();
            raw_key.extend_from_slice(key.data.as_slice());
            let value = if key.keyname == "sapzkeymeta" && !mnemonic_derived {
                Data::from_slice(&[0; 12]) // Version and creation time only.
            } else {
                value.as_data().clone()
            };
            bdb.data_records.insert(Data::from_slice(&raw_key), value);
        }
        if let Some(address) = recorded_address {
            let mut address_key = b"\x08sapzaddr".to_vec();
            address_key.extend_from_slice(&address.to_bytes());
            bdb.data_records.insert(
                Data::from_slice(&address_key),
                Data::from_slice(key.ivk().as_bytes()),
            );
        }
        let dump = ZcashdDump::from_bdb_dump(&bdb, true).expect("collects wallet records");

        let mut expected: Vec<_> = recorded_address.map(encode).into_iter().collect();
        if !mnemonic_derived {
            expected.push(encode(default_address));
            expected.sort();
        }
        for policy in [EncryptedKeyPolicy::Skip, decrypt_with(PASSPHRASE)] {
            let skip = matches!(&policy, EncryptedKeyPolicy::Skip);
            let wallet = parse_encrypted(&dump, policy).expect("parses");
            let document =
                migrate_to_zewif(&wallet, BlockHeight::from_u32(1), None).expect("migrates");
            if skip && !mnemonic_derived {
                let account = document.wallets()[0]
                    .accounts()
                    .iter()
                    .find(|account| {
                        matches!(account.viewing_key(), AccountViewingKey::SaplingExtFvk(_))
                    })
                    .expect("the skipped key still has a Sapling account");
                assert_eq!(account.purpose(), Some(AccountPurpose::ViewOnly));
                assert_eq!(account.key_source(), Some(&KeySource::Imported));
            }
            let mut addresses: Vec<_> = document.wallets()[0]
                .accounts()
                .iter()
                .flat_map(|account| account.addresses())
                .filter_map(|address| match address.address() {
                    ProtocolAddress::Sapling(sapling) => Some(sapling.address().to_string()),
                    _ => None,
                })
                .collect();
            addresses.sort();
            assert_eq!(
                addresses,
                expected,
                "mnemonic-derived key: {mnemonic_derived}, recorded address: {}, \
                 mnemonic HD chain: {has_hd_chain}",
                recorded_address.is_some()
            );
        }
    }
}

#[test]
fn migrates_with_a_populated_secret_store() {
    let dump = require_fixture_dump!(ENCRYPTED_FIXTURE);

    let wallet = parse_encrypted(dump, decrypt_with(PASSPHRASE)).expect("decrypts");
    let zewif = migrate_to_zewif(&wallet, BlockHeight::from_u32(1), None).expect("migrates");

    let secrets = zewif
        .secrets()
        .expect("an encrypted wallet exports its secrets");
    let zewif::Secrets::Plain(store) = secrets else {
        panic!("expected a plaintext secret store, got {secrets:?}");
    };
    assert!(
        !store.transparent_keys().is_empty(),
        "transparent spending keys are exported"
    );
    assert!(
        !store.sapling_keys().is_empty(),
        "the Sapling spending key is exported"
    );
}
