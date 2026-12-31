use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use jsonwebtoken::{
    Algorithm, Header, TokenData, Validation,
    crypto::{JwtSigner, JwtVerifier},
    dangerous::{
        decode_with_verifier, encode_with_signer, insecure_decode, insecure_decode_claims,
    },
    errors::ErrorKind,
    signature::{Error, Signer, Verifier},
};
use wasm_bindgen_test::wasm_bindgen_test;

#[derive(Debug, PartialEq, Eq, Clone, serde::Serialize, serde::Deserialize)]
pub struct Claims {
    sub: String,
    aud: Vec<String>,
    iat: i64,
    exp: i64,
}

#[test]
#[wasm_bindgen_test]
fn dangerous_insecure_decode_valid_jwt() {
    let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6IkRReWk2eEFmVVRPWmhJV2R5VWtKZTBFMUJmM1VXV05QIiwidHlwIjoiSldUIn0.eyJhdWQiOlsianNvbndlYnRva2VudGVzdCJdLCJleHAiOjE3NTk4MjYyMTcsImlhdCI6MTc1OTgyNTkxNywic3ViIjoic3BpZmZlOi8vZXhhbXBsZS5vcmcvdGVzdHNlcnZpY2UifQ.1qr1zmMM1hmF-sDZupGc7sT2zGQxl1hFfaUKFWz3UGUeJfUweZfFymGR4jIOJb9ywXmfaafGQbNypaHILPWpeXT8RB7GZ7APu09ZPFvLiKBqagCVWgwhXc30giYPfTq5iNct1ejdYgB1wLxtnrsDRoD_k3EMkB58pDz4H5ZFXc_3xB9TLGw2UdaZ7AloV1yFV6OC5PdleSKchb9E_WaBlbZWLjQNSLhN-YhCRLJ4K59lmL_Z2rnR2812kan8xicyxJAzZ6k0y6K8tpKxUhT--THz2ikUk_olOwDIMfjYe9xmAk-PVvIGwHUVR6fMYv74vhdpwVJACkI2U7HVUhRFkg";

    let TokenData { header, claims } = insecure_decode::<Claims>(token).unwrap();

    assert_eq!(Algorithm::RS256, header.alg);
    assert_eq!("DQyi6xAfUTOZhIWdyUkJe0E1Bf3UWWNP".to_string(), header.kid.unwrap());
    assert_eq!(Some("JWT".to_string()), header.typ);

    assert_eq!(vec!["jsonwebtokentest"], claims.aud);
    assert_eq!("spiffe://example.org/testservice", claims.sub);
    assert_eq!(1759825917, claims.iat);
    assert_eq!(1759826217, claims.exp);
}

#[test]
#[wasm_bindgen_test]
fn dangerous_insecure_decode_invalid_sig() {
    let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6IkRReWk2eEFmVVRPWmhJV2R5VWtKZTBFMUJmM1VXV05QIiwidHlwIjoiSldUIn0.eyJhdWQiOlsianNvbndlYnRva2VudGVzdCJdLCJleHAiOjE3NTk4MjYyMTcsImlhdCI6MTc1OTgyNTkxNywic3ViIjoic3BpZmZlOi8vZXhhbXBsZS5vcmcvdGVzdHNlcnZpY2UifQ.sig";

    let TokenData { header, claims } = insecure_decode::<Claims>(token).unwrap();

    assert_eq!(Algorithm::RS256, header.alg);
    assert_eq!("DQyi6xAfUTOZhIWdyUkJe0E1Bf3UWWNP".to_string(), header.kid.unwrap());
    assert_eq!(Some("JWT".to_string()), header.typ);

    assert_eq!(vec!["jsonwebtokentest"], claims.aud);
    assert_eq!("spiffe://example.org/testservice", claims.sub);
    assert_eq!(1759825917, claims.iat);
    assert_eq!(1759826217, claims.exp);
}

#[test]
#[wasm_bindgen_test]
fn dangerous_insecure_decode_invalid_header() {
    let token = "badz.eyJhdWQiOlsianNvbndlYnRva2VudGVzdCJdLCJleHAiOjE3NTk4MjYyMTcsImlhdCI6MTc1OTgyNTkxNywic3ViIjoic3BpZmZlOi8vZXhhbXBsZS5vcmcvdGVzdHNlcnZpY2UifQ.sig";

    insecure_decode::<Claims>(token).unwrap_err();
}

#[test]
#[wasm_bindgen_test]
fn dangerous_insecure_decode_invalid_claims() {
    let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6IkRReWk2eEFmVVRPWmhJV2R5VWtKZTBFMUJmM1VXV05QIiwidHlwIjoiSldUIn0.badz.sig";

    insecure_decode::<Claims>(token).unwrap_err();
}

#[test]
#[wasm_bindgen_test]
fn dangerous_insecure_decode_claims() {
    let token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0IiwiYXVkIjpbXSwiZXhwIjoxMzAwODE5MzgwLCJpYXQiOjEzMDA4MTkzNzl9.";

    let claims = insecure_decode_claims::<Claims>(token).unwrap();
    assert_eq!(claims.sub, "test");
    assert!(claims.aud.is_empty());
    assert_eq!(claims.iat, 1300819379);
    assert_eq!(claims.exp, 1300819380);
}

struct CustomSigner(SigningKey, Algorithm);

impl Signer<Vec<u8>> for CustomSigner {
    fn try_sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(msg).to_bytes().to_vec())
    }
}

impl JwtSigner for CustomSigner {
    fn algorithm(&self) -> Algorithm {
        self.1
    }
}

struct CustomVerifier(VerifyingKey, Algorithm);

impl Verifier<Vec<u8>> for CustomVerifier {
    fn verify(&self, msg: &[u8], signature: &Vec<u8>) -> Result<(), Error> {
        self.0.verify(msg, &Signature::from_slice(signature)?)
    }
}

impl JwtVerifier for CustomVerifier {
    fn algorithm(&self) -> Algorithm {
        self.1
    }
}

fn custom_claims() -> Claims {
    Claims {
        sub: "test".to_string(),
        aud: vec!["jsonwebtokentest".to_string()],
        iat: 1300819379,
        exp: 32503680000,
    }
}

#[test]
#[wasm_bindgen_test]
fn dangerous_encode_with_signer_decode_with_verifier() {
    let signing_key = SigningKey::from_bytes(&[1; 32]);
    let signer = CustomSigner(signing_key.clone(), Algorithm::EdDSA);
    let verifier = CustomVerifier(signing_key.verifying_key(), Algorithm::EdDSA);
    let my_claims = custom_claims();
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_audience(&["jsonwebtokentest"]);

    let token = encode_with_signer(&Header::new(Algorithm::EdDSA), &my_claims, &signer).unwrap();
    let token_data = decode_with_verifier::<Claims>(&token, &verifier, &validation).unwrap();

    assert_eq!(my_claims, token_data.claims);
    assert_eq!(Algorithm::EdDSA, token_data.header.alg);
}

#[test]
#[wasm_bindgen_test]
fn dangerous_encode_with_signer_wrong_algorithm() {
    let signer = CustomSigner(SigningKey::from_bytes(&[1; 32]), Algorithm::EdDSA);

    let err =
        encode_with_signer(&Header::new(Algorithm::ES256), &custom_claims(), &signer).unwrap_err();

    assert_eq!(err.kind(), &ErrorKind::InvalidAlgorithm);
}

#[test]
#[wasm_bindgen_test]
fn dangerous_decode_with_verifier_wrong_algorithm() {
    let signing_key = SigningKey::from_bytes(&[1; 32]);
    let signer = CustomSigner(signing_key.clone(), Algorithm::ES256);
    let verifier = CustomVerifier(signing_key.verifying_key(), Algorithm::ES384);
    let mut validation = Validation::new(Algorithm::ES256);
    validation.algorithms.push(Algorithm::ES384);

    let token =
        encode_with_signer(&Header::new(Algorithm::ES256), &custom_claims(), &signer).unwrap();
    let err = decode_with_verifier::<Claims>(&token, &verifier, &validation).unwrap_err();

    assert_eq!(err.kind(), &ErrorKind::InvalidAlgorithm);
}

#[test]
#[wasm_bindgen_test]
fn dangerous_decode_with_verifier_algorithm_not_in_validation() {
    let signing_key = SigningKey::from_bytes(&[1; 32]);
    let signer = CustomSigner(signing_key.clone(), Algorithm::EdDSA);
    let verifier = CustomVerifier(signing_key.verifying_key(), Algorithm::EdDSA);

    let token =
        encode_with_signer(&Header::new(Algorithm::EdDSA), &custom_claims(), &signer).unwrap();
    let err = decode_with_verifier::<Claims>(&token, &verifier, &Validation::new(Algorithm::HS256))
        .unwrap_err();

    assert_eq!(err.kind(), &ErrorKind::InvalidAlgorithm);
}

#[test]
#[wasm_bindgen_test]
fn dangerous_decode_with_verifier_invalid_signature() {
    let signer = CustomSigner(SigningKey::from_bytes(&[1; 32]), Algorithm::EdDSA);
    let verifier =
        CustomVerifier(SigningKey::from_bytes(&[2; 32]).verifying_key(), Algorithm::EdDSA);

    let token =
        encode_with_signer(&Header::new(Algorithm::EdDSA), &custom_claims(), &signer).unwrap();
    let err = decode_with_verifier::<Claims>(&token, &verifier, &Validation::new(Algorithm::EdDSA))
        .unwrap_err();

    assert_eq!(err.kind(), &ErrorKind::InvalidSignature);
}
