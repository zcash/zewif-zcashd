//! Read a `zcashd` `wallet.dat`, migrate it to ZeWIF, and write the document.
//!
//! Usage: cargo run --example read_wallet -- /path/to/wallet.dat [out.zewif]
//!
//! With no arguments, reads `$HOME/.zcash/wallet.dat` and writes `wallet.zewif`
//! in the current directory.
//!
//! The exported seeds and spending keys are encrypted with the passphrase in
//! the `ZEWIF_PASSPHRASE` environment variable. To write them unencrypted, set
//! `ZEWIF_PLAINTEXT_SECRETS` instead. The rest of the document, including
//! viewing keys, addresses and transaction history, is never encrypted.
//!
//! For an encrypted wallet, supply the passphrase in the
//! `ZCASHD_WALLET_PASSPHRASE` environment variable. To migrate only the
//! plaintext records of an encrypted wallet whose passphrase is lost, set
//! `ZCASHD_WALLET_SKIP_ENCRYPTED` instead.

use std::path::PathBuf;

use age::secrecy::SecretString;
use zewif::{BlockHeight, Secrets, Zewif};
use zewif_zcashd::{
    BDBDump, EncryptedKeyPolicy, SecretVec, ZcashdDump, ZcashdParser, migrate_to_zewif,
};

fn default_wallet_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".zcash").join("wallet.dat")
}

/// How to write the seeds and spending keys of an exported document.
enum SecretsOutput {
    /// Encrypt them with this passphrase.
    Encrypted(SecretString),
    /// Write them unencrypted.
    Plaintext,
}

/// Reads the choice of [`SecretsOutput`] from the environment.
///
/// Returns an error if the environment makes no choice, or if the passphrase
/// is empty or is not valid Unicode.
fn secrets_output_from_env() -> Result<SecretsOutput, Box<dyn std::error::Error>> {
    match std::env::var("ZEWIF_PASSPHRASE") {
        Ok(passphrase) if passphrase.is_empty() => Err("ZEWIF_PASSPHRASE is empty".into()),
        Ok(passphrase) => Ok(SecretsOutput::Encrypted(SecretString::from(passphrase))),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("ZEWIF_PASSPHRASE is not valid Unicode".into())
        }
        Err(std::env::VarError::NotPresent)
            if std::env::var_os("ZEWIF_PLAINTEXT_SECRETS").is_some() =>
        {
            Ok(SecretsOutput::Plaintext)
        }
        Err(std::env::VarError::NotPresent) => Err(
            "the wallet holds secret keys: set ZEWIF_PASSPHRASE to encrypt them, \
             or ZEWIF_PLAINTEXT_SECRETS to write them unencrypted"
                .into(),
        ),
    }
}

/// Encrypts the plaintext secrets of `document` with `passphrase`.
///
/// A document without plaintext secrets is left unchanged.
fn encrypt_secrets(document: &mut Zewif, passphrase: SecretString) -> Result<(), zewif::Error> {
    let encrypted = match document.secrets() {
        Some(Secrets::Plain(store)) => {
            let recipient = age::scrypt::Recipient::new(passphrase);
            Some(store.encrypt(std::iter::once(&recipient as &dyn age::Recipient))?)
        }
        _ => None,
    };
    if let Some(store) = encrypted {
        document.set_secrets(Secrets::Encrypted(store));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path: PathBuf = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(default_wallet_path);
    let out_path: PathBuf = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("wallet.zewif"));

    println!("Reading wallet: {}", path.display());

    // Choose how to handle encrypted key material. The passphrase is taken from
    // the environment, so it is not captured in shell history or the process
    // argument list.
    let policy = if let Some(pass) = std::env::var_os("ZCASHD_WALLET_PASSPHRASE") {
        EncryptedKeyPolicy::Decrypt(SecretVec::new(pass.into_encoded_bytes()))
    } else if std::env::var_os("ZCASHD_WALLET_SKIP_ENCRYPTED").is_some() {
        EncryptedKeyPolicy::Skip
    } else {
        EncryptedKeyPolicy::Reject
    };

    let bdb = BDBDump::from_file(&path)?;
    let dump = ZcashdDump::from_bdb_dump(&bdb, false)?;
    let (wallet, unparsed) = ZcashdParser::parse_dump_with_policy(&dump, false, policy)?;

    println!("\n=== Wallet summary ===");
    println!("network:            {:?}", wallet.network());
    println!("client version:     {}", wallet.client_version());
    println!("transactions:       {}", wallet.transactions().len());
    println!("transparent addrs:  {}", wallet.address_names().len());
    println!("sapling z-addrs:    {}", wallet.sapling_z_addresses().len());
    println!("key pool entries:   {}", wallet.key_pool().len());
    println!(
        "legacy HD seed:     {}",
        if wallet.legacy_hd_seed().is_some() {
            "present"
        } else {
            "absent"
        }
    );
    println!("unparsed records:   {}", unparsed.len());

    // The caller supplies the export (chain-tip) height; zcashd's wallet.dat
    // records only a block-hash locator, not a numeric height.
    let export_height = BlockHeight::from_u32(2_400_000);

    println!("\n=== ZeWIF migration ===");
    // A regtest wallet would pass `Some(RegtestActivations::Schedule(..))` here to
    // record its activation schedule; mainnet/testnet exports pass `None`.
    let mut zewif = migrate_to_zewif(&wallet, export_height, None)?;
    for w in zewif.wallets() {
        println!("accounts:      {}", w.accounts().len());
        println!("address book:  {}", w.address_book().len());
    }
    println!("transactions:  {}", zewif.transactions().len());
    if zewif.secrets().is_some() {
        match secrets_output_from_env()? {
            SecretsOutput::Encrypted(passphrase) => encrypt_secrets(&mut zewif, passphrase)?,
            SecretsOutput::Plaintext => {}
        }
    }
    println!(
        "secret store:  {}",
        match zewif.secrets() {
            Some(Secrets::Encrypted(_)) => "encrypted",
            Some(Secrets::Plain(_)) => "PLAINTEXT: anyone who can read the file can spend",
            None => "absent (viewing-only)",
        }
    );

    let bytes = zewif.to_bytes()?;
    std::fs::write(&out_path, &bytes)?;
    println!("\nWrote {} bytes to {}", bytes.len(), out_path.display());

    Ok(())
}
