use hbb_common::{
    rand::{rngs::OsRng, RngCore},
    sha2::{Digest, Sha256},
    tokio, ResultType,
};

const BCRYPT_COST: u32 = 10;
pub(crate) const MIN_PASSWORD_LEN: usize = 8;
pub(crate) const MAX_PASSWORD_LEN: usize = 128;

pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// URL-safe random string carrying `n` bytes of entropy.
pub(crate) fn random_token(n: usize) -> String {
    base64::encode_config(random_bytes(n), base64::URL_SAFE_NO_PAD)
}

/// Readable random password for the bootstrap admin account.
pub(crate) fn random_password() -> String {
    const CHARS: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    random_bytes(16)
        .into_iter()
        .map(|b| CHARS[b as usize % CHARS.len()] as char)
        .collect()
}

/// Only the hash of an access token is stored, so a leaked database does not leak logins.
pub(crate) fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub(crate) fn sha256_b64url(input: &str) -> String {
    base64::encode_config(Sha256::digest(input.as_bytes()), base64::URL_SAFE_NO_PAD)
}

pub(crate) fn check_password_rules(password: &str) -> Result<(), &'static str> {
    let n = password.chars().count();
    if n < MIN_PASSWORD_LEN {
        return Err("Password must be at least 8 characters");
    }
    if n > MAX_PASSWORD_LEN {
        return Err("Password is too long");
    }
    Ok(())
}

pub(crate) fn hash_password_blocking(password: &str) -> ResultType<String> {
    Ok(bcrypt::hash(password, BCRYPT_COST)?)
}

pub(crate) async fn hash_password(password: &str) -> ResultType<String> {
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || hash_password_blocking(&password)).await?
}

/// Runs the hash even when the account has no password, so timing does not reveal which
/// user names exist.
pub(crate) async fn verify_password(password: &str, hash: &str) -> bool {
    // Hash of a random string nobody knows, in the same cost class as real hashes.
    static DUMMY: once_cell::sync::Lazy<String> = once_cell::sync::Lazy::new(|| {
        hash_password_blocking(&random_token(32)).unwrap_or_default()
    });
    let password = password.to_owned();
    let has_hash = !hash.is_empty();
    let hash = if has_hash { hash.to_owned() } else { DUMMY.clone() };
    let ok = tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
        .await
        .unwrap_or(false);
    ok && has_hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_url_safe() {
        let a = random_token(32);
        let b = random_token(32);
        assert_ne!(a, b);
        assert!(a.len() >= 43);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(token_hash(&a).len(), 32);
    }

    #[test]
    fn password_roundtrip() {
        let hash = hash_password_blocking("correct horse").unwrap();
        assert!(bcrypt::verify("correct horse", &hash).unwrap());
        assert!(!bcrypt::verify("wrong", &hash).unwrap());
        assert!(check_password_rules("short").is_err());
        assert!(check_password_rules("long enough").is_ok());
    }
}
