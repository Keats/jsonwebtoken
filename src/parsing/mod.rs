use der::oid::ObjectIdentifier;

pub(crate) mod asn1;

pub(crate) const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(crate) const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub(crate) const ED_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
