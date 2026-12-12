//! RSA as used by Passwork: OAEP with SHA-256 (MGF1-SHA-256), PKCS#1 v1.5 fallback on
//! decryption. Ciphertexts are standard Base64.
//!
//! Private-key operations run on `rsa` 0.10, which is constant-time (crypto-bigint,
//! blinding) and answers PKCS#1 v1.5 padding errors with implicit rejection: an invalid
//! ciphertext yields a deterministic pseudo-random plaintext instead of an error, so the
//! padding check is no oracle. The caller must therefore check what it decrypted;
//! [`PrivateKey::decrypt_key`] does that for Passwork keys.

use rsa::pkcs1::{DecodeRsaPrivateKey as _, DecodeRsaPublicKey as _};
use rsa::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result, SecretBytes, SecretString};

/// Shortest key string [`PrivateKey::decrypt_key`] accepts. Passwork keys are 100
/// characters; the floor only has to make a pseudo-random plaintext from implicit
/// rejection fail the check (each byte is printable ASCII with probability 94/256, so 16
/// of them pass with less than 1e-6).
const MIN_KEY_LEN: usize = 16;

/// A user's private key (PKCS#8 PEM).
pub struct PrivateKey {
    inner: rsa::PrivateKey,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

impl PrivateKey {
    /// Parses a PKCS#8 PEM (also accepts PKCS#1 `RSA PRIVATE KEY`).
    pub fn from_pem(pem: &str) -> Result<Self> {
        let pem = pem.trim();
        rsa::PrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| rsa::PrivateKey::from_pkcs1_pem(pem))
            .map(|inner| Self { inner })
            .map_err(|_| Error::InvalidKey("not an RSA private key PEM"))
    }

    /// Decrypts Base64 ciphertext: OAEP-SHA-256 first, then PKCS#1 v1.5.
    ///
    /// A ciphertext of the right length that is valid for neither padding does not fail:
    /// PKCS#1 v1.5 implicit rejection returns pseudo-random bytes (see the module docs).
    /// Use [`Self::decrypt_key`] for Passwork keys.
    pub fn decrypt(&self, ciphertext_b64: &str) -> Result<SecretBytes> {
        let ciphertext = crate::aes::b64_decode(ciphertext_b64)?;
        self.inner
            .oaep_decrypt::<Sha256>(&ciphertext)
            .or_else(|_| self.inner.pkcs1v15_decrypt(&ciphertext))
            .map(Zeroizing::new)
            .map_err(|_| Error::Decrypt)
    }

    /// Decrypts a Passwork key string (a vault password) like [`Self::decrypt`] and
    /// checks that the result is one: at least 16 printable ASCII characters without
    /// spaces. Anything else, including the pseudo-random output of PKCS#1 v1.5 implicit
    /// rejection, is [`Error::Decrypt`].
    pub fn decrypt_key(&self, ciphertext_b64: &str) -> Result<SecretString> {
        let bytes = self.decrypt(ciphertext_b64)?;
        if bytes.len() < MIN_KEY_LEN || !bytes.iter().all(u8::is_ascii_graphic) {
            return Err(Error::Decrypt);
        }
        let mut key = Zeroizing::new(String::with_capacity(bytes.len()));
        key.extend(bytes.iter().map(|&b| char::from(b)));
        Ok(key)
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            inner: self.inner.to_public_key(),
        }
    }
}

/// A public key (SPKI PEM, also accepts PKCS#1 `RSA PUBLIC KEY`).
#[derive(Debug, Clone)]
pub struct PublicKey {
    inner: rsa::PublicKey,
}

impl PublicKey {
    /// Parses a PEM public key.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let pem = pem.trim();
        rsa::PublicKey::from_public_key_pem(pem)
            .or_else(|_| rsa::PublicKey::from_pkcs1_pem(pem))
            .map(|inner| Self { inner })
            .map_err(|_| Error::InvalidKey("not an RSA public key PEM"))
    }

    /// Encrypts with OAEP-SHA-256, returns standard Base64.
    ///
    /// Falls back to PKCS#1 v1.5 when OAEP cannot carry the message, as the Python
    /// client does: OAEP-SHA-256 fits only 62 bytes into a 1024-bit key, and vault
    /// passwords are 100 characters.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String> {
        self.inner
            .oaep_encrypt::<Sha256>(plaintext)
            .or_else(|_| self.inner.pkcs1v15_encrypt(plaintext))
            .map(|c| crate::aes::b64_encode(&c))
            .map_err(|_| Error::Encrypt("RSA encryption failed (message too long)"))
    }
}
