use std::fmt::{Debug, Formatter};

use serde::ser::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::algorithms::AlgorithmFamily;
use crate::crypto::CryptoProvider;
use crate::errors::{ErrorKind, Result, new_error};
use crate::header::Header;
use crate::parsing::asn1::{decode_pem, decode_pkcs8, pkcs1_to_pkcs8};
use crate::serialization::{b64_decode_ct, b64_decode_urlsafe_ct, b64_encode, b64_encode_part};

/// A key to encode a JWT with. Can be a secret, a PEM-encoded key or a DER-encoded key.
/// This key can be re-used so make sure you only initialize it once if you can for better performance.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncodingKey {
    #[zeroize(skip)]
    family: AlgorithmFamily,
    content: Vec<u8>,
}

impl EncodingKey {
    /// The algorithm family this key is for.
    pub fn family(&self) -> AlgorithmFamily {
        self.family
    }

    /// Load an HMAC secret.
    pub fn from_secret(secret: &[u8]) -> Result<Self> {
        if secret.is_empty() {
            return Err(new_error(ErrorKind::InvalidKeyFormat));
        }
        Ok(EncodingKey { family: AlgorithmFamily::Hmac, content: secret.to_vec() })
    }

    /// Load an HMAC secret encoded as base64.
    pub fn from_base64_secret(secret: &str) -> Result<Self> {
        let out = b64_decode_ct(secret)?;
        if out.is_empty() {
            return Err(new_error(ErrorKind::InvalidKeyFormat));
        }
        Ok(EncodingKey { family: AlgorithmFamily::Hmac, content: out })
    }

    /// Load an HMAC secret encoded as urlsafe unpadded base64.
    pub fn from_urlsafe_base64_secret(secret: &str) -> Result<Self> {
        let out = b64_decode_urlsafe_ct(secret)?;
        if out.is_empty() {
            return Err(new_error(ErrorKind::InvalidKeyFormat));
        }
        Ok(EncodingKey { family: AlgorithmFamily::Hmac, content: out })
    }

    /// Load a PKCS#1 encoded RSA private key. Prefer [`Self::from_pkcs8`].
    pub fn from_pkcs1(der: impl AsRef<[u8]>) -> Result<Self> {
        Ok(EncodingKey { family: AlgorithmFamily::Rsa, content: pkcs1_to_pkcs8(der.as_ref())? })
    }

    /// Load a PKCS#8 encoded private key.
    pub fn from_pkcs8(der: impl AsRef<[u8]>) -> Result<Self> {
        let family = decode_pkcs8(der.as_ref())?;
        Ok(EncodingKey { family, content: der.as_ref().to_vec() })
    }

    /// Load a PEM encoded private key.
    ///
    /// Supports `PRIVATE KEY` and `RSA PRIVATE KEY`.
    pub fn from_pem(pem: impl AsRef<[u8]>) -> Result<Self> {
        let (family, der) = decode_pem(pem.as_ref(), true)?;
        Ok(EncodingKey { family, content: der })
    }

    /// Get the value of the key.
    ///
    /// To be used for defining your own `CryptoProvider`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.content
    }
}

impl Debug for EncodingKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncodingKey")
            .field("family", &self.family)
            .field("content", &"[redacted]")
            .finish()
    }
}

/// Encode the header and claims given and sign the payload using the algorithm from the header and the key.
/// If the algorithm given is RSA or EC, the key needs to be in the PEM format.
///
/// ```rust
/// use serde::{Deserialize, Serialize};
/// use jsonwebtoken::{encode, Algorithm, Header, EncodingKey};
///
/// #[derive(Debug, Serialize, Deserialize)]
/// struct Claims {
///    sub: String,
///    company: String
/// }
///
/// let my_claims = Claims {
///     sub: "b@b.com".to_owned(),
///     company: "ACME".to_owned()
/// };
///
/// // my_claims is a struct that implements Serialize
/// // This will create a JWT using HS256 as algorithm
/// let token = encode(&Header::default(), &my_claims, &EncodingKey::from_secret("secret".as_ref()).unwrap()).unwrap();
/// ```
pub fn encode<T: Serialize>(header: &Header, claims: &T, key: &EncodingKey) -> Result<String> {
    if key.family != header.alg.family() {
        return Err(new_error(ErrorKind::InvalidAlgorithm));
    }

    let signing_provider = (CryptoProvider::get_default().signer_factory)(&header.alg, key)?;

    if signing_provider.algorithm() != header.alg {
        return Err(new_error(ErrorKind::InvalidAlgorithm));
    }

    let encoded_header = b64_encode_part(&header)?;
    let encoded_claims = b64_encode_part(claims)?;
    let message = [encoded_header, encoded_claims].join(".");

    let signature = b64_encode(signing_provider.try_sign(message.as_bytes())?);

    Ok([message, signature].join("."))
}
