use freja_domain::ProxyCredentialHash;
use sha2::{Digest, Sha256};

/// HTTP Basic and SOCKS5 both supply the exact username, colon and password
/// bytes. Clear the temporary plaintext before comparing the fixed-size hashes.
pub(crate) fn verify_credential(mut credential: Vec<u8>, expected: ProxyCredentialHash) -> bool {
    let candidate = ProxyCredentialHash::new(Sha256::digest(&credential).into());
    credential.fill(0);
    candidate
        .as_bytes()
        .iter()
        .zip(expected.as_bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}
