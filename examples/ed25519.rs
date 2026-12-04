use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};

use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Validation, decode, encode, get_current_timestamp,
};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    sub: String,
    exp: u64,
}

fn main() {
    let signing_key = SigningKey::generate(&mut rand::rng());
    let pkcs8 = signing_key.to_pkcs8_der().unwrap();
    let encoding_key = EncodingKey::from_pkcs8(pkcs8.as_bytes()).unwrap();

    let public_key = signing_key.verifying_key().to_public_key_der().unwrap();
    let decoding_key = DecodingKey::from_spki(public_key.as_bytes()).unwrap();

    let claims = Claims { sub: "test".to_string(), exp: get_current_timestamp() };

    let token =
        encode(&jsonwebtoken::Header::new(Algorithm::EdDSA), &claims, &encoding_key).unwrap();

    let validation = Validation::new(Algorithm::EdDSA);
    let _token_data = decode::<Claims>(&token, &decoding_key, &validation).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Jot {
        encoding_key: EncodingKey,
        decoding_key: DecodingKey,
    }

    impl Jot {
        fn new() -> Jot {
            let signing_key = SigningKey::generate(&mut rand::rng());
            let pkcs8 = signing_key.to_pkcs8_der().unwrap();
            let encoding_key = EncodingKey::from_pkcs8(pkcs8.as_bytes()).unwrap();

            let public_key = signing_key.verifying_key().to_public_key_der().unwrap();
            let decoding_key = DecodingKey::from_spki(public_key.as_bytes()).unwrap();

            Jot { encoding_key, decoding_key }
        }
    }

    #[test]
    fn test() {
        let jot = Jot::new();
        let claims = Claims { sub: "test".to_string(), exp: get_current_timestamp() };

        let token =
            encode(&jsonwebtoken::Header::new(Algorithm::EdDSA), &claims, &jot.encoding_key)
                .unwrap();

        let validation = Validation::new(Algorithm::EdDSA);
        let token_data = decode::<Claims>(&token, &jot.decoding_key, &validation).unwrap();
        assert_eq!(token_data.claims.sub, "test");
    }
}
