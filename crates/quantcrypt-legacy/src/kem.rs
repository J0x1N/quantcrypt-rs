//! Desencapsulado ML-KEM con claves en el formato expandido que usaba PQClean.

use ml_kem::kem::Decapsulate;
use ml_kem::{DecapsulationKey, MlKem512, MlKem768, MlKem1024};
use zeroize::Zeroizing;

use crate::keys::Algorithm;

/// Abstracción propia sobre la implementación de ML-KEM.
pub(crate) trait Kem {
    fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<[u8; 32]>>;
}

macro_rules! implement {
    ($set:ty) => {
        impl Kem for DecapsulationKey<$set> {
            fn decapsulate(&self, ciphertext: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
                let shared = Zeroizing::new(self.decapsulate_slice(ciphertext).ok()?);
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(shared.as_slice());
                Some(out)
            }
        }
    };
}

implement!(MlKem512);
implement!(MlKem768);
implement!(MlKem1024);

/// Carga y valida una clave secreta expandida.
pub(crate) fn load(algorithm: Algorithm, expanded: &[u8]) -> Option<Box<dyn Kem + Send + Sync>> {
    // v1 solo guardaba la forma expandida; no hay semilla de la que partir.
    #[allow(deprecated)]
    match algorithm {
        Algorithm::MlKem512 => Some(Box::new(
            DecapsulationKey::<MlKem512>::from_expanded(expanded.try_into().ok()?).ok()?,
        )),
        Algorithm::MlKem768 => Some(Box::new(
            DecapsulationKey::<MlKem768>::from_expanded(expanded.try_into().ok()?).ok()?,
        )),
        Algorithm::MlKem1024 => Some(Box::new(
            DecapsulationKey::<MlKem1024>::from_expanded(expanded.try_into().ok()?).ok()?,
        )),
        _ => None,
    }
}
