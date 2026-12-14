use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::RngCore;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::AppError;

pub struct KeyManager {
    kid: String,
    encoding_key: EncodingKey,
    jwk: Jwk,
}

#[derive(Debug, Clone, Serialize)]
pub struct Jwk {
    pub kty: &'static str,
    #[serde(rename = "use")]
    pub use_: &'static str,
    pub alg: &'static str,
    pub kid: String,
    pub n: String,
    pub e: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Serialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

impl KeyManager {
    pub fn from_config(
        private_key_path: Option<&str>,
        key_id: Option<&str>,
    ) -> Result<Self, AppError> {
        let private_key = match private_key_path {
            Some(path) if !path.trim().is_empty() => {
                let pem = std::fs::read_to_string(Path::new(path)).map_err(|e| {
                    AppError::Config(format!("failed to read private key at {path}: {e}"))
                })?;
                RsaPrivateKey::from_pkcs8_pem(&pem).map_err(|e| {
                    AppError::Config(format!("invalid PKCS#8 RSA PEM private key at {path}: {e}"))
                })?
            }
            _ => {
                tracing::warn!(
                    "oidc.private_key_path is not set; generating ephemeral RSA-2048 keypair (tokens will invalidate on restart)"
                );
                let mut rng = rand::thread_rng();
                RsaPrivateKey::new(&mut rng, 2048)
                    .map_err(|e| AppError::Internal(format!("failed to generate RSA key: {e}")))?
            }
        };

        Self::from_private_key(private_key, key_id)
    }

    pub fn from_private_key(
        private_key: RsaPrivateKey,
        key_id: Option<&str>,
    ) -> Result<Self, AppError> {
        let public_key = RsaPublicKey::from(&private_key);
        let n_b64 = URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be());
        let e_b64 = URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be());

        let kid = match key_id {
            Some(id) if !id.trim().is_empty() => id.trim().to_string(),
            _ => {
                let mut hasher = Sha256::new();
                hasher.update(n_b64.as_bytes());
                hasher.update(b".");
                hasher.update(e_b64.as_bytes());
                let digest = hasher.finalize();
                URL_SAFE_NO_PAD.encode(&digest[..12])
            }
        };

        let pem = private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| AppError::Internal(format!("failed to encode RSA key to PEM: {e}")))?;
        let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes())
            .map_err(|e| AppError::Internal(format!("failed to build JWT encoding key: {e}")))?;

        let jwk = Jwk {
            kty: "RSA",
            use_: "sig",
            alg: "RS256",
            kid: kid.clone(),
            n: n_b64,
            e: e_b64,
        };

        Ok(Self {
            kid,
            encoding_key,
            jwk,
        })
    }

    pub fn jwks(&self) -> JwksDocument {
        JwksDocument {
            keys: vec![self.jwk.clone()],
        }
    }

    pub fn sign_id_token(&self, claims: &IdTokenClaims) -> Result<String, AppError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("failed to sign id_token: {e}")))
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn random_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify PKCE S256 challenge per RFC 7636 / RFC 9700 §4.8.2 (`plain` is rejected).
pub fn verify_pkce_s256(code_challenge: &str, code_verifier: &str) -> bool {
    if !(43..=128).contains(&code_verifier.len()) {
        return false;
    }
    if !code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(computed.as_bytes(), code_challenge.as_bytes())
}
