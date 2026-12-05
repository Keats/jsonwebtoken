use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use wasm_bindgen_test::wasm_bindgen_test;

use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation,
    crypto::{sign, verify},
    decode, encode,
    errors::ErrorKind,
};

#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct Claims {
    sub: String,
    company: String,
    exp: i64,
}

#[test]
#[wasm_bindgen_test]
fn round_trip_sign_verification_der() {
    let privkey = include_bytes!("private_ed25519_key.der");
    let pubkey = include_bytes!("public_ed25519_key.der");

    let encrypted =
        sign(b"hello world", &EncodingKey::from_pkcs8(privkey).unwrap(), Algorithm::EdDSA).unwrap();
    let is_valid = verify(
        &encrypted,
        b"hello world",
        &DecodingKey::from_spki(pubkey).unwrap(),
        Algorithm::EdDSA,
    )
    .unwrap();
    assert!(is_valid);
}

#[test]
#[wasm_bindgen_test]
fn round_trip_sign_verification_pem() {
    let privkey_pem = include_bytes!("private_ed25519_key.pem");
    let pubkey_pem = include_bytes!("public_ed25519_key.pem");
    let encrypted =
        sign(b"hello world", &EncodingKey::from_pem(privkey_pem).unwrap(), Algorithm::EdDSA)
            .unwrap();
    let is_valid = verify(
        &encrypted,
        b"hello world",
        &DecodingKey::from_pem(pubkey_pem).unwrap(),
        Algorithm::EdDSA,
    )
    .unwrap();
    assert!(is_valid);
}

#[test]
#[wasm_bindgen_test]
fn round_trip_claim() {
    let privkey_pem = include_bytes!("private_ed25519_key.pem");
    let pubkey_pem = include_bytes!("public_ed25519_key.pem");
    let my_claims = Claims {
        sub: "b@b.com".to_string(),
        company: "ACME".to_string(),
        exp: OffsetDateTime::now_utc().unix_timestamp() + 10000,
    };
    let token = encode(
        &Header::new(Algorithm::EdDSA),
        &my_claims,
        &EncodingKey::from_pem(privkey_pem).unwrap(),
    )
    .unwrap();
    let token_data = decode::<Claims>(
        &token,
        &DecodingKey::from_pem(pubkey_pem).unwrap(),
        &Validation::new(Algorithm::EdDSA),
    )
    .unwrap();
    assert_eq!(my_claims, token_data.claims);
}

#[test]
#[wasm_bindgen_test]
fn ed_x() {
    let privkey = include_str!("private_ed25519_key.pem");
    let my_claims = Claims {
        sub: "b@b.com".to_string(),
        company: "ACME".to_string(),
        exp: OffsetDateTime::now_utc().unix_timestamp() + 10000,
    };
    let x = "2-Jj2UvNCvQiUPNYRgSi0cJSPiJI6Rs6D0UTeEpQVj8";

    let encrypted = encode(
        &Header::new(Algorithm::EdDSA),
        &my_claims,
        &EncodingKey::from_pem(privkey.as_ref()).unwrap(),
    )
    .unwrap();
    let res = decode::<Claims>(
        &encrypted,
        &DecodingKey::from_ed_components(x).unwrap(),
        &Validation::new(Algorithm::EdDSA),
    );
    assert!(res.is_ok());
}

#[test]
#[wasm_bindgen_test]
fn ed_jwk() {
    use jsonwebtoken::jwk::Jwk;
    use serde_json::json;

    let privkey = include_str!("private_ed25519_key.pem");
    let my_claims = Claims {
        sub: "b@b.com".to_string(),
        company: "ACME".to_string(),
        exp: OffsetDateTime::now_utc().unix_timestamp() + 10000,
    };
    let jwk: Jwk = serde_json::from_value(json!({
            "kty": "OKP",
            "use": "sig",
            "crv": "Ed25519",
            "x": "2-Jj2UvNCvQiUPNYRgSi0cJSPiJI6Rs6D0UTeEpQVj8",
            "kid": "ed01",
            "alg": "EdDSA"
    }))
    .unwrap();

    let encrypted = encode(
        &Header::new(Algorithm::EdDSA),
        &my_claims,
        &EncodingKey::from_pem(privkey.as_ref()).unwrap(),
    )
    .unwrap();
    let res = decode::<Claims>(
        &encrypted,
        &DecodingKey::from_jwk(&jwk).unwrap(),
        &Validation::new(Algorithm::EdDSA),
    );
    assert!(res.is_ok());
}

#[test]
#[wasm_bindgen_test]
fn ed_jwk_from_ed25519_key() {
    use jsonwebtoken::jwk::Jwk;
    use serde_json::json;

    let privkey_pem = include_bytes!("private_ed25519_key.pem");
    let encoding_key = EncodingKey::from_pem(privkey_pem).unwrap();

    let jwk = Jwk::from_encoding_key(&encoding_key, Algorithm::EdDSA).unwrap();

    assert_eq!(
        jwk,
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "2-Jj2UvNCvQiUPNYRgSi0cJSPiJI6Rs6D0UTeEpQVj8",
            "alg": "EdDSA",
        }))
        .unwrap()
    );
}

#[test]
#[wasm_bindgen_test]
fn ed_jwk_from_ed25519_der_key() {
    use jsonwebtoken::jwk::Jwk;
    use serde_json::json;

    let privkey_der = include_bytes!("private_ed25519_key.der");
    let encoding_key = EncodingKey::from_pkcs8(privkey_der).unwrap();

    let jwk = Jwk::from_encoding_key(&encoding_key, Algorithm::EdDSA).unwrap();

    assert_eq!(
        jwk,
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "2-Jj2UvNCvQiUPNYRgSi0cJSPiJI6Rs6D0UTeEpQVj8",
            "alg": "EdDSA",
        }))
        .unwrap()
    );
}

#[test]
#[wasm_bindgen_test]
fn ed_jwk_from_ed25519_pkcs8_v2_key() {
    use jsonwebtoken::jwk::Jwk;
    use serde_json::json;

    let privkey_der = include_bytes!("private_ed25519_key_pkcs8v2.pem");
    let encoding_key = EncodingKey::from_pem(privkey_der).unwrap();

    let jwk = Jwk::from_encoding_key(&encoding_key, Algorithm::EdDSA).unwrap();

    assert_eq!(
        jwk,
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "2-Jj2UvNCvQiUPNYRgSi0cJSPiJI6Rs6D0UTeEpQVj8",
            "alg": "EdDSA",
        }))
        .unwrap()
    );
}

#[test]
#[wasm_bindgen_test]
fn ed_jwk_from_ed448_key() {
    let privkey_pem = include_bytes!("private_ed448_key.pem");
    assert_eq!(
        EncodingKey::from_pem(privkey_pem).unwrap_err().into_kind(),
        ErrorKind::InvalidAlgorithm
    );
}
