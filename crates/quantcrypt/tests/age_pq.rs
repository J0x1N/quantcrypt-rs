//! Fase 0: comprueba que el crate elegido para el formato nuevo hace lo que el plan supone.
//! No es la implementación de la fase 2.

use std::io::{Read, Write};
use std::iter;

fn encrypt(recipient: &age::pq::Recipient, plaintext: &[u8]) -> Vec<u8> {
    let encryptor =
        age::Encryptor::with_recipients(iter::once(recipient as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).unwrap();
    writer.write_all(plaintext).unwrap();
    writer.finish().unwrap();
    out
}

fn decrypt(identity: &age::pq::Identity, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let decryptor = age::Decryptor::new(ciphertext).map_err(|e| e.to_string())?;
    let mut reader = decryptor
        .decrypt(iter::once(identity as &dyn age::Identity))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

#[test]
fn roundtrip_with_hybrid_post_quantum_recipient() {
    let identity = age::pq::Identity::generate();
    // Varios bloques STREAM de 64 KiB y uno parcial.
    let plaintext: Vec<u8> = (0..200_003u32).map(|i| (i % 251) as u8).collect();
    let ciphertext = encrypt(&identity.to_public(), &plaintext);
    let header = String::from_utf8_lossy(&ciphertext[..80]);
    assert!(header.contains("-> mlkem768x25519"), "cabecera: {header}");
    assert_eq!(decrypt(&identity, &ciphertext).unwrap(), plaintext);
}

#[test]
fn another_identity_cannot_decrypt() {
    let ciphertext = encrypt(&age::pq::Identity::generate().to_public(), b"secreto");
    assert!(decrypt(&age::pq::Identity::generate(), &ciphertext).is_err());
}

#[test]
fn modified_and_truncated_payloads_are_rejected() {
    let identity = age::pq::Identity::generate();
    let ciphertext = encrypt(&identity.to_public(), &[7u8; 150_000]);

    let mut modified = ciphertext.clone();
    *modified.last_mut().unwrap() ^= 1;
    assert!(decrypt(&identity, &modified).is_err());
    assert!(decrypt(&identity, &ciphertext[..ciphertext.len() - 1]).is_err());
}
