//! EAX con nonce de longitud arbitraria, compuesto a partir de CMAC y CTR.
//!
//! El crate `eax` de RustCrypto fija el nonce a 16 bytes y v1 usa 64.

use aes::Aes256;
use aes_siv::{KeyInit as SivKeyInit, siv::Aes256Siv};
use cmac::{Cmac, KeyInit, Mac};
use ctr::cipher::KeyIvInit;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) type Ctr = ctr::Ctr128BE<Aes256>;
pub(crate) type Tag = [u8; 16];

pub(crate) const NONCE_LEN: usize = 64;

/// OMAC con *tweak*: `CMAC_K([t]_128 ‖ X)`.
#[derive(Clone)]
pub(crate) struct Omac(Cmac<Aes256>);

impl Omac {
    pub fn new(key: &[u8; 32], tweak: u8) -> Self {
        let mut mac = <Cmac<Aes256> as KeyInit>::new(key.into());
        let mut block = [0u8; 16];
        block[15] = tweak;
        mac.update(&block);
        Self(mac)
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Valor de OMAC sobre lo absorbido hasta ahora; se puede seguir absorbiendo después.
    pub fn current(&self) -> Tag {
        self.0.clone().finalize().into_bytes().into()
    }
}

fn omac(key: &[u8; 32], tweak: u8, data: &[u8]) -> Tag {
    let mut mac = Omac::new(key, tweak);
    mac.update(data);
    mac.current()
}

/// Estado EAX para un archivo: clave, nonce procesado, AAD procesado y tag esperado.
pub(crate) struct Eax {
    key: Zeroizing<[u8; 32]>,
    n: Tag,
    h: Tag,
    expected: Tag,
}

impl Eax {
    pub fn new(key: Zeroizing<[u8; 32]>, nonce: &[u8], aad: &[u8], expected: Tag) -> Self {
        let n = omac(&key, 0, nonce);
        let h = omac(&key, 1, aad);
        Self {
            key,
            n,
            h,
            expected,
        }
    }

    pub fn ciphertext_mac(&self) -> Omac {
        Omac::new(&self.key, 2)
    }

    pub fn tag_matches(&self, ciphertext_mac: &Omac) -> bool {
        let c = ciphertext_mac.current();
        let mut tag = [0u8; 16];
        for i in 0..16 {
            tag[i] = self.n[i] ^ self.h[i] ^ c[i];
        }
        tag.ct_eq(&self.expected).into()
    }

    pub fn ctr(&self) -> Ctr {
        Ctr::new((&*self.key).into(), (&self.n).into())
    }
}

/// Abre el paquete AES-256-SIV que envuelve `nonce ‖ tag`.
///
/// `packet` son los 96 bytes tal como los guarda v1: ciphertext y después el tag SIV.
pub(crate) fn unwrap_nonce_and_tag(
    key: &[u8; 64],
    context: &[u8],
    packet: &[u8; 96],
) -> Option<(Zeroizing<[u8; NONCE_LEN]>, Tag)> {
    // RFC 5297 ordena V ‖ C; v1 los guarda como C ‖ V.
    let mut input = [0u8; 96];
    input[..16].copy_from_slice(&packet[80..]);
    input[16..].copy_from_slice(&packet[..80]);
    let mut siv = <Aes256Siv as SivKeyInit>::new(key.into());
    let opened = Zeroizing::new(siv.decrypt([context], &input).ok()?);
    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    nonce.copy_from_slice(opened.get(..NONCE_LEN)?);
    let tag: Tag = opened.get(NONCE_LEN..)?.try_into().ok()?;
    Some((nonce, tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::tests::vector;
    use ctr::cipher::StreamCipher;

    fn eax() -> Eax {
        let key: [u8; 32] = vector("k2")[..32].try_into().unwrap();
        Eax::new(
            Zeroizing::new(key),
            &vector("nonce"),
            &vector("aad"),
            vector("eax_tag").try_into().unwrap(),
        )
    }

    #[test]
    fn tag_matches_original() {
        let eax = eax();
        let mut mac = eax.ciphertext_mac();
        mac.update(&vector("eax_ciphertext"));
        assert!(eax.tag_matches(&mac));
        mac.update(b"x");
        assert!(!eax.tag_matches(&mac));
    }

    #[test]
    fn ctr_matches_original() {
        let mut data = vector("eax_ciphertext");
        eax().ctr().apply_keystream(&mut data);
        assert_eq!(data, vector("eax_plaintext"));
    }

    #[test]
    fn incremental_mac_equals_one_shot() {
        let data = vector("eax_ciphertext");
        let mut mac = Omac::new(&[9; 32], 2);
        for piece in data.chunks(37) {
            mac.update(piece);
            let _ = mac.current();
        }
        assert_eq!(mac.current(), omac(&[9; 32], 2, &data));
    }

    #[test]
    fn siv_matches_original() {
        let mut packet = [0u8; 96];
        packet[..80].copy_from_slice(&vector("siv_ciphertext"));
        packet[80..].copy_from_slice(&vector("siv_tag"));
        let key: [u8; 64] = vector("k3").try_into().unwrap();
        let ctx = vector("context_digest");
        let (nonce, tag) = unwrap_nonce_and_tag(&key, &ctx, &packet).unwrap();
        assert_eq!(nonce.to_vec(), vector("nonce"));
        assert_eq!(tag.to_vec(), vector("eax_tag"));

        assert!(unwrap_nonce_and_tag(&key, b"otro contexto", &packet).is_none());
        packet[5] ^= 1;
        assert!(unwrap_nonce_and_tag(&key, &ctx, &packet).is_none());
    }
}
