//! Encryption of stored credentials with a key that never touches the store.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::io;

const PREFIX: &str = "enc:v1:";
const MIN_KEY: usize = 16;

#[derive(Clone, Default)]
pub struct Vault {
    cipher: Option<Aes256Gcm>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Vault {
    /// Without a master key, values are stored as they are.
    pub fn new(master_key: Option<&str>) -> io::Result<Vault> {
        let cipher = match master_key.filter(|k| !k.is_empty()) {
            Some(key) if key.len() < MIN_KEY => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ARGUS_MASTER_KEY 至少 16 个字符（建议 openssl rand -hex 32）",
                ));
            }
            Some(key) => Aes256Gcm::new_from_slice(&Sha256::digest(key)).ok(),
            None => None,
        };
        Ok(Vault { cipher })
    }

    pub fn enabled(&self) -> bool {
        self.cipher.is_some()
    }

    /// `context` names the record and field, so a value cannot be moved elsewhere.
    pub fn seal(&self, context: &str, plain: &str) -> io::Result<String> {
        let Some(cipher) = self.cipher.as_ref().filter(|_| !plain.is_empty()) else {
            return Ok(plain.to_string());
        };
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload = Payload {
            msg: plain.as_bytes(),
            aad: context.as_bytes(),
        };
        let sealed = cipher
            .encrypt(&nonce, payload)
            .map_err(|_| io::Error::other("加密失败"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend(sealed);
        Ok(format!("{PREFIX}{}", STANDARD.encode(bytes)))
    }

    /// Values written before a master key was configured are returned as they are.
    pub fn open(&self, context: &str, stored: &str) -> io::Result<String> {
        let Some(encoded) = stored.strip_prefix(PREFIX) else {
            return Ok(stored.to_string());
        };
        let cipher = self
            .cipher
            .as_ref()
            .ok_or_else(|| invalid("存储中有加密的密钥，请设置 ARGUS_MASTER_KEY"))?;
        let bytes = STANDARD
            .decode(encoded)
            .ok()
            .filter(|b| b.len() > 12)
            .ok_or_else(|| invalid("加密数据已损坏"))?;
        let payload = Payload {
            msg: &bytes[12..],
            aad: context.as_bytes(),
        };
        let plain = cipher
            .decrypt(Nonce::from_slice(&bytes[..12]), payload)
            .map_err(|_| invalid("无法解密：ARGUS_MASTER_KEY 不正确或数据被改动"))?;
        String::from_utf8(plain).map_err(|_| invalid("加密数据已损坏"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens_only_in_context() {
        let vault = Vault::new(Some("0123456789abcdef-master")).unwrap();
        let sealed = vault.seal("t/ai.api_key", "sk-secret").unwrap();
        assert!(sealed.starts_with(PREFIX) && !sealed.contains("sk-secret"));
        assert_ne!(sealed, vault.seal("t/ai.api_key", "sk-secret").unwrap());
        assert_eq!(vault.open("t/ai.api_key", &sealed).unwrap(), "sk-secret");
        assert_eq!(vault.open("x", "legacy").unwrap(), "legacy");
        assert!(vault.open("other/ai.api_key", &sealed).is_err());
        let wrong = Vault::new(Some("another-master-key-value")).unwrap();
        assert!(wrong.open("t/ai.api_key", &sealed).is_err());
        assert!(Vault::default().open("t/ai.api_key", &sealed).is_err());
        assert_eq!(Vault::default().seal("x", "plain").unwrap(), "plain");
        assert!(Vault::new(Some("short")).is_err());
    }
}
