use zewif::SeedFingerprint;

use crate::{parse, parser::prelude::*};

/// A zcashd-specific identifier for a unified full viewing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UfvkFingerprint([u8; 32]);

impl UfvkFingerprint {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_bytes(xs: &[u8]) -> Result<Self> {
        let id_bytes = <[u8; 32]>::try_from(xs).map_err(|_| ParseErrorKind::InvalidLength {
            expected: 32,
            actual: xs.len(),
        })?;
        Ok(Self(id_bytes))
    }

    /// zcashd's `UnifiedFullViewingKey::GetKeyID` hashes the CompactSize length
    /// followed by the canonical, network-specific UFVK encoding.
    pub(crate) fn from_encoding(encoding: &str) -> Self {
        let mut serialized = Vec::new();
        zcash_encoding::Vector::write_bytes(&mut serialized, encoding.as_bytes())
            .expect("a ZIP 316 encoding fits within the CompactSize limit");
        let hash = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"Zcash_UFVK_Id_FP")
            .hash(&serialized);
        let mut id = [0; 32];
        id.copy_from_slice(hash.as_bytes());
        Self(id)
    }

    /// Returns the fingerprint as hex in zcashd's display order (byte-reversed,
    /// matching `uint256::GetHex`), for cross-referencing against zcashd output.
    pub fn to_hex(&self) -> String {
        let mut bytes = self.0;
        bytes.reverse();
        hex::encode(bytes)
    }
}

impl Parse for UfvkFingerprint {
    fn parse(p: &mut Parser) -> Result<Self> {
        let bytes = parse!(p, "ufvk_fingerprint")?;
        Ok(Self(bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnifiedAccountMetadata {
    seed_fingerprint: SeedFingerprint,
    ufvk_fingerprint: UfvkFingerprint,
    bip_44_coin_type: u32,
    zip32_account_id: u32,
}

impl UnifiedAccountMetadata {
    pub fn seed_fingerprint(&self) -> &SeedFingerprint {
        &self.seed_fingerprint
    }

    pub fn ufvk_fingerprint(&self) -> &UfvkFingerprint {
        &self.ufvk_fingerprint
    }

    pub fn bip_44_coin_type(&self) -> u32 {
        self.bip_44_coin_type
    }

    pub fn zip32_account_id(&self) -> u32 {
        self.zip32_account_id
    }
}

impl Parse for UnifiedAccountMetadata {
    fn parse(p: &mut Parser) -> Result<Self> {
        let seed_fingerprint = parse!(p, "seed_fingerprint")?;
        let bip_44_coin_type = parse!(p, "bip_44_coin_type")?;
        let zip32_account_id = parse!(p, "account_id")?;
        let ufvk_fingerprint = parse!(p, "key_id")?;
        Ok(Self {
            seed_fingerprint,
            ufvk_fingerprint,
            bip_44_coin_type,
            zip32_account_id,
        })
    }
}
