#![forbid(unsafe_code)]

use athena_legal::web_bot_auth::sign_rfc9421_web_bot_auth;
use ed25519_dalek::SigningKey;

#[test]
fn omega_legal_001_nonce_strips_quotes_semicolons_and_crlf() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let hdrs = sign_rfc9421_web_bot_auth(
        &key,
        "example.org",
        "https://example.org/page",
        "https://agent.example.org/.well-known/http-message-signatures-directory",
        1_700_000_000,
        300,
        "abc\";evil=1\r\nX-Injected: yes",
    );
    let sig_input = hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("signature-input"))
        .map(|(_, v)| v.as_str())
        .expect("signature-input header");
    assert!(
        !sig_input.contains(";evil=1"),
        "semicolon injected into signature-input: {sig_input}"
    );
    assert!(
        !sig_input.contains('\r') && !sig_input.contains('\n'),
        "CRLF injected: {sig_input}"
    );
    assert!(
        sig_input.contains("nonce=\"abcevil1X-Injected:yes\""),
        "unexpected sanitized nonce: {sig_input}"
    );
}
