use crate::{errors::Result, parsing::RSA_OID};
use der::{
    Decode, Encode, Length, Reader, SliceReader, SliceWriter, Tag, TagMode, TagNumber,
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, SequenceRef, UintRef},
};
use zeroize::Zeroizing;

use crate::{
    AlgorithmFamily,
    errors::{ErrorKind, new_error},
    serialization::b64_decode_ct,
};

enum PemType {
    Public(PublicType),
    Private(PrivateType),
}

enum PublicType {
    Pkcs1,
    Spki,
    Certificate,
}

enum PrivateType {
    Pkcs1,
    Pkcs8,
}

impl PemType {
    fn type_from_label(label: &[u8]) -> Result<Self> {
        match label {
            b"PRIVATE KEY" => Ok(PemType::Private(PrivateType::Pkcs8)),
            b"RSA PRIVATE KEY" => Ok(PemType::Private(PrivateType::Pkcs1)),
            b"PUBLIC KEY" => Ok(PemType::Public(PublicType::Spki)),
            b"RSA PUBLIC KEY" => Ok(PemType::Public(PublicType::Pkcs1)),
            b"CERTIFICATE" => Ok(PemType::Public(PublicType::Certificate)),
            _ => Err(ErrorKind::InvalidKeyFormat.into()),
        }
    }
}

/// decodes and validates a RSA PKCS#1 private key, wrapping it in a PKCS#8
/// structure for further use
pub fn pkcs1_to_pkcs8(der: &[u8]) -> Result<Vec<u8>> {
    // https://www.rfc-editor.org/info/rfc8017/#appendix-C

    let sequence = <&SequenceRef>::from_der(der)?;
    let mut reader = SliceReader::new(sequence.as_bytes())?;

    let version = reader.decode::<u8>()?;
    if version != 0 {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }

    // n
    let _ = reader.decode::<UintRef>()?;
    // e
    let _ = reader.decode::<UintRef>()?;
    // d
    let _ = reader.decode::<UintRef>()?;
    // p
    let _ = reader.decode::<UintRef>()?;
    // q
    let _ = reader.decode::<UintRef>()?;
    // d mod (p - 1)
    let _ = reader.decode::<UintRef>()?;
    // d mod (q - 1)
    let _ = reader.decode::<UintRef>()?;
    // (inverse of q) mod p
    let _ = reader.decode::<UintRef>()?;

    reader.finish()?;

    let version = 0u8;
    let algorithm_length = (RSA_OID.encoded_len().unwrap() + Length::new(2)).unwrap();
    let key = OctetStringRef::new(der)?;
    let length =
        (version.encoded_len()? + algorithm_length.for_tlv(Tag::Sequence)? + key.encoded_len()?)?;
    let mut buffer = Zeroizing::new(vec![0; u32::from(length.for_tlv(Tag::Sequence)?) as usize]);
    let mut writer = SliceWriter::new(&mut buffer);

    writer.sequence(length, |writer| {
        version.encode(writer)?;
        writer.sequence(algorithm_length, |writer| {
            RSA_OID.encode(writer)?;
            // NULL for parameters
            ().encode(writer)?;
            Ok(())
        })?;
        key.encode(writer)?;
        Ok(())
    })?;

    Ok(writer.finish()?.to_vec())
}

/// validates a PKCS#1 RSA public key
pub fn decode_pkcs1(der: &[u8]) -> Result<()> {
    // https://www.rfc-editor.org/info/rfc8017/#appendix-C

    let sequence = <&SequenceRef>::from_der(der)?;
    let mut reader = SliceReader::new(sequence.as_bytes())?;

    // n
    let _ = reader.decode::<UintRef>()?;
    // e
    let _ = reader.decode::<UintRef>()?;
    reader.finish()?;

    Ok(())
}

pub fn decode_algorithm_identifier<'a>(reader: &mut SliceReader<'a>) -> Result<ObjectIdentifier> {
    let sequence = reader.decode::<&SequenceRef>()?;
    let mut reader = SliceReader::new(sequence.as_bytes())?;
    let oid = reader.decode::<ObjectIdentifier>()?;
    // optional parameters
    if !reader.is_finished() {
        let _ = reader.decode::<AnyRef>()?;
    }
    reader.finish()?;

    Ok(oid)
}

/// validates a PKCS#8 key
pub fn decode_pkcs8(der: &[u8]) -> Result<AlgorithmFamily> {
    // https://www.rfc-editor.org/info/rfc5958/#section-2
    let sequence = <&SequenceRef>::from_der(der)?;
    let mut reader = SliceReader::new(sequence.as_bytes())?;

    let version = reader.decode::<u8>()?;
    if version > 1 {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }

    // privateKeyAlgorithm
    let oid = decode_algorithm_identifier(&mut reader)?;

    // privateKey
    let _ = reader.decode::<&OctetStringRef>()?;

    // attributes [0] optional
    if !reader.is_finished()
        && matches!(
            Tag::peek(&reader)?,
            Tag::ContextSpecific { constructed: true, number: TagNumber(0) }
        )
    {
        let _ = reader.tlv_bytes()?;
    }

    // publicKey [1] optional
    let public_key = reader.context_specific::<BitStringRef>(TagNumber(1), TagMode::Implicit)?;

    reader.finish()?;

    if (version == 1) != public_key.is_some() {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }

    AlgorithmFamily::from_oid(&oid).ok_or_else(|| new_error(ErrorKind::InvalidAlgorithm))
}

// decodes and validates DER encoded SubjectPublicKeyInfo
pub fn decode_spki(der: &[u8]) -> Result<(AlgorithmFamily, Vec<u8>)> {
    // https://www.rfc-editor.org/info/rfc5280/#section-4.1
    let sequence = <&SequenceRef>::from_der(der)?;
    let mut reader = SliceReader::new(sequence.as_bytes())?;

    // algorithm
    let oid = decode_algorithm_identifier(&mut reader)?;
    // subjectPublicKey
    let public_key = reader
        .decode::<BitStringRef>()?
        .as_bytes()
        .ok_or_else(|| new_error(ErrorKind::InvalidKeyFormat))?;

    reader.finish()?;

    let algorithm =
        AlgorithmFamily::from_oid(&oid).ok_or_else(|| new_error(ErrorKind::InvalidAlgorithm))?;

    let key_len = public_key.len();
    match algorithm {
        AlgorithmFamily::Hmac | AlgorithmFamily::Rsa => {}
        AlgorithmFamily::Ec => {
            if key_len != 65 && key_len != 97 {
                return Err(ErrorKind::InvalidKeyFormat.into());
            }
            // reject compressed representations
            if public_key[0] != 0x4 {
                return Err(ErrorKind::InvalidKeyFormat.into());
            }
        }
        AlgorithmFamily::Ed => {
            if key_len != 32 {
                return Err(ErrorKind::InvalidKeyFormat.into());
            }
        }
    }

    Ok((algorithm, public_key.to_vec()))
}

/// decodes and validates a CERTIFICATE, extracting and parsing the SubjectPublicKeyInfo within
pub fn decode_certificate(der: &[u8]) -> Result<(AlgorithmFamily, Vec<u8>)> {
    let certificate = <&SequenceRef>::from_der(der)?;
    let mut cert = SliceReader::new(certificate.as_bytes())?;

    // TBSCertificate
    let tbs = cert.decode::<&SequenceRef>()?;
    let mut tbs = SliceReader::new(tbs.as_bytes())?;

    let version = tbs.context_specific::<u8>(TagNumber(0), TagMode::Explicit)?.unwrap_or(0);
    if version > 2 {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }

    // serialNumber
    let _ = tbs.decode::<UintRef>()?;
    // signature
    let _ = decode_algorithm_identifier(&mut tbs)?;
    // issuer
    let _ = tbs.decode::<&SequenceRef>()?;
    // validity
    let _ = tbs.decode::<&SequenceRef>()?;

    // subject
    let _ = tbs.decode::<&SequenceRef>()?;

    // subjectPublicKeyInfo
    let spki = tbs.tlv_bytes()?;

    // Optional issuerUniqueID [1]
    // Optional subjectUniqueID [2]
    // Optional extensions [3]
    for i in 0..3 {
        while !tbs.is_finished() {
            if (i < 2 && version < 1) || (i == 2 && version != 2) {
                return Err(ErrorKind::InvalidKeyFormat.into());
            }

            let _ = tbs.decode::<AnyRef>()?;
        }
    }
    tbs.finish()?;

    // signatureAlgorithm
    let _ = decode_algorithm_identifier(&mut cert)?;

    // signatureValue
    let _ = cert.decode::<BitStringRef>()?;

    cert.finish()?;

    decode_spki(spki)
}

/// validates PEM and extracts DER bytes from it
fn pem_extract_der(pem: &[u8], expect_privkey: bool) -> Result<(PemType, Vec<u8>)> {
    // remove newlines
    let pem = Zeroizing::new(
        pem.iter()
            .copied()
            .filter(|&b| b != b'\r' && b != b'\n' && b != b'\t')
            .collect::<Vec<u8>>(),
    );

    const HEADER: &[u8] = b"-----BEGIN ";
    const TRAILER: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";

    let bytes = pem.strip_prefix(HEADER).ok_or(ErrorKind::InvalidKeyFormat)?;

    let label_len = bytes
        .iter()
        .position(|&b| b == b'-')
        .filter(|&len| (1..=16).contains(&len))
        .ok_or(ErrorKind::InvalidKeyFormat)?;

    let label = &pem[HEADER.len()..HEADER.len() + label_len];
    let bytes = bytes[label_len..]
        .strip_prefix(DASHES)
        .ok_or_else(|| new_error(ErrorKind::InvalidKeyFormat))?;

    let b64_len = bytes.iter().position(|&b| b == b'-').ok_or(ErrorKind::InvalidKeyFormat)?;

    let trailer = &bytes[b64_len..];

    trailer
        .strip_prefix(TRAILER)
        .and_then(|b| b.strip_prefix(label))
        .and_then(|b| b.strip_prefix(DASHES))
        .ok_or(ErrorKind::InvalidKeyFormat)?;

    let pem_type = PemType::type_from_label(label)?;
    if expect_privkey && !matches!(pem_type, PemType::Private(_)) {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }
    let b64 = &bytes[..b64_len];
    Ok((pem_type, b64_decode_ct(b64)?))
}

pub fn decode_pem(pem: &[u8], expect_privkey: bool) -> Result<(AlgorithmFamily, Vec<u8>)> {
    let (pem_type, der) = pem_extract_der(pem, expect_privkey)?;
    match pem_type {
        PemType::Public(public_type) => match public_type {
            PublicType::Pkcs1 => {
                decode_pkcs1(&der)?;
                Ok((AlgorithmFamily::Rsa, der))
            }
            PublicType::Spki => decode_spki(&der),
            PublicType::Certificate => decode_certificate(&der),
        },
        PemType::Private(private_type) => match private_type {
            PrivateType::Pkcs1 => Ok((AlgorithmFamily::Rsa, pkcs1_to_pkcs8(&der)?)),
            PrivateType::Pkcs8 => Ok((decode_pkcs8(&der)?, der)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::decode_pem;
    use crate::{AlgorithmFamily, errors::ErrorKind, parsing::asn1::decode_pkcs8};

    #[test]
    fn test_pkcs1_conversion() {
        let pkcs1 = include_bytes!("../../tests/rsa/private_rsa_key_pkcs1.pem");
        let pkcs8 = include_bytes!("../../tests/rsa/private_rsa_key_pkcs8.pem");
        assert_eq!(decode_pem(pkcs1, true).unwrap(), decode_pem(pkcs8, true).unwrap());
    }

    #[test]
    fn test_reject_invalid_encoding() {
        let pkcs8 = include_bytes!("../../tests/rsa/private_rsa_key_pkcs8.pem");
        for i in 0..(pkcs8.len() - 1) {
            assert!(
                decode_pem(&pkcs8[..i], true)
                    .is_err_and(|e| e.into_kind() == ErrorKind::InvalidKeyFormat)
            );
        }

        let pkcs8 = decode_pem(pkcs8, true).unwrap().1;
        for i in 0..(pkcs8.len() - 1) {
            assert!(
                decode_pkcs8(&pkcs8[..i])
                    .is_err_and(|e| e.into_kind() == ErrorKind::InvalidKeyFormat)
            );
        }
    }

    #[test]
    fn test_algorithm_deduction() {
        #[rustfmt::skip]
        let private_keys = [
            (AlgorithmFamily::Rsa, include_bytes!("../../tests/rsa/private_rsa_key_pkcs1.pem").to_vec()),
            (AlgorithmFamily::Rsa, include_bytes!("../../tests/rsa/private_rsa_key_pkcs8.pem").to_vec()),
            (AlgorithmFamily::Ec, include_bytes!("../../tests/ecdsa/private_ecdsa_key.pem").to_vec()),
            (AlgorithmFamily::Ec, include_bytes!("../../tests/ecdsa/private_jwtio_pkcs8.pem").to_vec()),
            (AlgorithmFamily::Ed, include_bytes!("../../tests/eddsa/private_ed25519_key_pkcs8v2.pem").to_vec()),
            (AlgorithmFamily::Ed, include_bytes!("../../tests/eddsa/private_ed25519_key.pem").to_vec()),
        ];

        #[rustfmt::skip]
        let public_keys = [
            (AlgorithmFamily::Rsa, include_bytes!("../../tests/rsa/public_rsa_key_pkcs1.pem").to_vec()),
            (AlgorithmFamily::Rsa, include_bytes!("../../tests/rsa/public_rsa_key_pkcs1.pem").to_vec()),
            (AlgorithmFamily::Ec, include_bytes!("../../tests/ecdsa/public_ecdsa_key.pem").to_vec()),
            (AlgorithmFamily::Ec, include_bytes!("../../tests/ecdsa/public_jwtio.pem").to_vec()),
            (AlgorithmFamily::Ed, include_bytes!("../../tests/eddsa/public_ed25519_key.pem").to_vec()),
        ];

        for (family, key, private) in private_keys
            .into_iter()
            .map(|(f, k)| (f, k, true))
            .chain(public_keys.into_iter().map(|(f, k)| (f, k, false)))
        {
            assert_eq!(family, decode_pem(&key, private).unwrap().0);
        }
    }
}
