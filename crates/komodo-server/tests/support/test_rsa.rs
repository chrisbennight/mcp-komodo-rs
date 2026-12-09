//! RSA signing for Authentik token tests. The key is generated once per test
//! process, so no private key material is committed to the repository.

use std::sync::OnceLock;

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

pub struct TestRsaKey {
    key: KeyPair,
    /// Base64url modulus for a JWKS entry.
    pub modulus: String,
    /// Base64url public exponent for a JWKS entry.
    pub exponent: String,
}

/// The process-wide test key.
pub fn test_rsa_key() -> &'static TestRsaKey {
    static KEY: OnceLock<TestRsaKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = KeyPair::generate(KeySize::Rsa2048).expect("RSA test key");
        let (modulus, exponent) = public_components(key.public_key().as_ref());
        TestRsaKey {
            key,
            modulus: URL_SAFE_NO_PAD.encode(modulus),
            exponent: URL_SAFE_NO_PAD.encode(exponent),
        }
    })
}

impl TestRsaKey {
    /// Sign `claims` as an RS256 JWT whose header names `key_id`, if any.
    pub fn sign(&self, claims: &serde_json::Value, key_id: Option<&str>) -> String {
        let mut header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
        if let Some(key_id) = key_id {
            header["kid"] = key_id.into();
        }
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header")),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims"))
        );
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut signature,
            )
            .expect("RS256 signature");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

/// Split a DER `RSAPublicKey` (RFC 8017) into its modulus and exponent.
fn public_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn element(input: &[u8], tag: u8) -> (&[u8], &[u8]) {
        assert_eq!(input[0], tag, "unexpected DER tag");
        let (length, start) = match input[1] {
            short if short < 0x80 => (usize::from(short), 2),
            long => {
                let count = usize::from(long & 0x7f);
                let length = input[2..2 + count]
                    .iter()
                    .fold(0, |total, byte| (total << 8) | usize::from(*byte));
                (length, 2 + count)
            }
        };
        (&input[start..start + length], &input[start + length..])
    }
    let (sequence, _) = element(der, 0x30);
    let (modulus, rest) = element(sequence, 0x02);
    let (exponent, _) = element(rest, 0x02);
    let strip = |value: &[u8]| {
        let first = value
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(value.len());
        value[first..].to_vec()
    };
    (strip(modulus), strip(exponent))
}
