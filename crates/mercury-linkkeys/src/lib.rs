//! LinkKeys login for Mercury, as a regular relying party.
//!
//! Mercury holds no RP keys. It calls the `Rp` service of a LinkKeys server
//! with the RP function (an in-cluster Service) over CSIL-RPC on TCP with
//! TLS. The TLS certificate carries no trust. The server signs the TLS
//! session with a domain key (`Handshake/bind`), and the fingerprint of that
//! key must be one of the configured fingerprints. The API key goes in the
//! envelope `auth` field, after that check. The key belongs to an *application account*
//! (`linkkeys user create mercury "Mercury" --application-id mercury`); the
//! RP takes the application from that account.
//!
//! Do not use `linkkeys_rpc_client::send_request`: it refuses private
//! addresses, and the RP server is usually in the cluster.
//!
//! All calls here block. From async code, call them in
//! `tokio::task::spawn_blocking`.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use liblinkkeys::generated::types as lk;
use liblinkkeys::generated::{
    decode_rp_decrypt_response, decode_rp_error, decode_rp_sign_response,
    decode_rp_verify_response, decode_user_info, encode_rp_decrypt_request, encode_rp_sign_request,
    encode_rp_user_info_request, encode_rp_verify_request,
};
use linkkeys_rpc_client::BoundConnection;

pub use liblinkkeys::identity_input::{parse_identity_input, IdentityInput};

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("LinkKeys login is not configured: {0}")]
    NotConfigured(&'static str),
    #[error("LinkKeys RP is not reachable: {0}")]
    Unavailable(String),
    #[error("LinkKeys RP refused the request: {0}")]
    Refused(String),
    #[error("the sign-in is not valid: {0}")]
    Invalid(&'static str),
    #[error("protocol: {0}")]
    Protocol(String),
}

/// Connection settings. All but the API key come from the settings table.
#[derive(Debug, Clone)]
pub struct RpConfig {
    /// `host:port` of the RP CSIL-RPC listener.
    pub address: String,
    /// SHA-256 fingerprints of the domain signing keys of the RP server: the
    /// `fp=` values of its `_linkkeys` DNS record.
    pub fingerprints: Vec<String>,
    /// The RP domain: the audience of each assertion.
    pub rp_domain: String,
    /// The application ID of the RP account. The verified assertion must
    /// name it.
    pub application_id: String,
    pub api_key: String,
}

/// The seam between the login flow and the network, so tests can fake
/// the RP.
pub trait RpCaller: Send + Sync {
    /// Call `Rp/<op>`. Returns the reply variant and payload.
    fn call(&self, op: &str, payload: Vec<u8>) -> Result<(Option<String>, Vec<u8>), LoginError>;
}

pub struct TcpRpCaller {
    address: String,
    api_key: String,
    fingerprints: Vec<String>,
}

impl TcpRpCaller {
    pub fn new(cfg: &RpConfig) -> Result<Self, LoginError> {
        if cfg.address.is_empty() {
            return Err(LoginError::NotConfigured("setting linkkeys.rp_address"));
        }
        if cfg.fingerprints.is_empty() {
            return Err(LoginError::NotConfigured(
                "setting linkkeys.rp_fingerprints",
            ));
        }
        if cfg.api_key.is_empty() {
            return Err(LoginError::NotConfigured(
                "SECRET_MERCURY__LINKKEYS_API_KEY",
            ));
        }
        Ok(Self {
            address: cfg.address.clone(),
            api_key: cfg.api_key.clone(),
            fingerprints: cfg.fingerprints.clone(),
        })
    }

    fn connect(&self) -> Result<TcpStream, LoginError> {
        let addr = self
            .address
            .to_socket_addrs()
            .map_err(|e| LoginError::Unavailable(format!("resolve {}: {e}", self.address)))?
            .next()
            .ok_or_else(|| LoginError::Unavailable("RP address resolves to nothing".into()))?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
            .map_err(|e| LoginError::Unavailable(format!("connect: {e}")))?;
        stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
        Ok(stream)
    }
}

impl RpCaller for TcpRpCaller {
    fn call(&self, op: &str, payload: Vec<u8>) -> Result<(Option<String>, Vec<u8>), LoginError> {
        // `open` fails before the API key goes out when the server does not
        // prove a pinned key.
        let mut conn = BoundConnection::open(
            self.connect()?,
            linkkeys_rpc_client::extract_hostname(&self.address),
            &self.fingerprints,
            None,
        )
        .map_err(|e| LoginError::Unavailable(format!("Rp/{op}: {e}")))?;
        let reply = conn
            .call("Rp", op, payload, Some(&self.api_key))
            .map_err(|e| LoginError::Unavailable(format!("Rp/{op}: {e}")))?;
        Ok((reply.variant, reply.payload))
    }
}

/// The RP operations that a login needs.
pub struct Rp<'a> {
    pub caller: &'a dyn RpCaller,
}

impl Rp<'_> {
    fn call(&self, op: &str, payload: Vec<u8>) -> Result<Vec<u8>, LoginError> {
        let (variant, bytes) = self.caller.call(op, payload)?;
        match variant.as_deref() {
            Some("RpError") => {
                let e = decode_rp_error(&bytes)
                    .map_err(|e| LoginError::Protocol(format!("RpError decode: {e:?}")))?;
                Err(LoginError::Refused(format!(
                    "{}: {}",
                    e.code.as_str(),
                    e.message
                )))
            }
            Some(v) if v.ends_with("Error") => Err(LoginError::Refused(v.to_string())),
            _ => Ok(bytes),
        }
    }

    pub fn sign_request(&self, callback_url: &str, nonce: &str) -> Result<String, LoginError> {
        // A sign-in needs each claim in REQUIRED_CLAIMS, verified by the
        // home domain. The RP refuses the login at userinfo-fetch when one
        // is not verified (`required_claim_unverified`).
        let req = lk::RpSignRequest {
            callback_url: callback_url.to_string(),
            nonce: nonce.to_string(),
            requested_claims: Some(claim_request()),
            authentication_requirements: None,
            flow_context: None,
        };
        let payload =
            encode_rp_sign_request(&req).map_err(|e| LoginError::Protocol(format!("{e:?}")))?;
        let bytes = self.call("sign-request", payload)?;
        Ok(decode_rp_sign_response(&bytes)
            .map_err(|e| LoginError::Protocol(format!("sign-request decode: {e:?}")))?
            .signed_request)
    }

    pub fn decrypt_token(&self, encrypted_token: &str) -> Result<String, LoginError> {
        let req = lk::RpDecryptRequest {
            encrypted_token: encrypted_token.to_string(),
        };
        let payload =
            encode_rp_decrypt_request(&req).map_err(|e| LoginError::Protocol(format!("{e:?}")))?;
        let bytes = self.call("decrypt-token", payload)?;
        Ok(decode_rp_decrypt_response(&bytes)
            .map_err(|e| LoginError::Protocol(format!("decrypt-token decode: {e:?}")))?
            .signed_assertion)
    }

    /// Fetch the claims of the user from their IDP. `token` is the signed
    /// assertion from `decrypt-token`; `api_base` is the https base of the
    /// user's IDP.
    pub fn userinfo(
        &self,
        token: &str,
        api_base: &str,
        domain: &str,
    ) -> Result<lk::UserInfo, LoginError> {
        let req = lk::RpUserInfoRequest {
            token: token.to_string(),
            api_base: api_base.to_string(),
            domain: domain.to_string(),
        };
        let payload = encode_rp_user_info_request(&req)
            .map_err(|e| LoginError::Protocol(format!("{e:?}")))?;
        let bytes = self.call("userinfo-fetch", payload)?;
        decode_user_info(&bytes)
            .map_err(|e| LoginError::Protocol(format!("userinfo-fetch decode: {e:?}")))
    }

    pub fn verify_assertion(
        &self,
        signed_assertion: &str,
        expected_domain: &str,
    ) -> Result<lk::RpVerifyResponse, LoginError> {
        let req = lk::RpVerifyRequest {
            signed_assertion: signed_assertion.to_string(),
            expected_domain: expected_domain.to_string(),
        };
        let payload =
            encode_rp_verify_request(&req).map_err(|e| LoginError::Protocol(format!("{e:?}")))?;
        let bytes = self.call("verify-assertion", payload)?;
        decode_rp_verify_response(&bytes)
            .map_err(|e| LoginError::Protocol(format!("verify-assertion decode: {e:?}")))
    }
}

/// The claims that each sign-in must carry, each verified by the home
/// domain of the person.
pub const REQUIRED_CLAIMS: [(&str, lk::ClaimValueType); 3] = [
    ("handle", lk::ClaimValueType::Text),
    ("display_name", lk::ClaimValueType::Text),
    ("email", lk::ClaimValueType::Email),
];

fn claim_request() -> lk::ClaimRequest {
    lk::ClaimRequest {
        required: REQUIRED_CLAIMS
            .iter()
            .map(|(t, d)| lk::RequestedClaim {
                claim_type: (*t).to_string(),
                datatype: *d,
                verified_by: Some(lk::VerifyingParty::HomeDomain),
            })
            .collect(),
        optional: vec![],
    }
}

/// A completed, verified login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLogin {
    pub domain: String,
    pub user_id: String,
    pub handle: String,
    pub display_name: String,
    pub email: String,
}

/// The current value of one claim type about `user_id`. The RP has already
/// removed claims that the home domain did not verify; this checks the
/// subject and the times again, and that the value is text.
fn claim_value(
    claims: &[lk::Claim],
    claim_type: &str,
    user_id: &str,
    now: time::OffsetDateTime,
) -> Option<String> {
    claims
        .iter()
        .filter(|c| c.claim_type == claim_type && c.user_id == user_id)
        .filter(|c| c.revoked_at.is_none() && c.expires_at.is_none_or(|e| e > now))
        .filter_map(|c| String::from_utf8(c.claim_value.clone()).ok())
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

/// Check the userinfo reply against the verified assertion and take the
/// required claims from it.
pub fn login_from_userinfo(
    info: &lk::UserInfo,
    domain: &str,
    user_id: &str,
    now: time::OffsetDateTime,
) -> Result<VerifiedLogin, LoginError> {
    if info.user_id != user_id || !info.domain.eq_ignore_ascii_case(domain) {
        return Err(LoginError::Invalid(
            "userinfo is not about the signed-in user",
        ));
    }
    let get = |t: &str| claim_value(&info.claims, t, user_id, now);
    let handle = get("handle").ok_or(LoginError::Invalid("no verified handle claim"))?;
    let display_name =
        get("display_name").ok_or(LoginError::Invalid("no verified display_name claim"))?;
    let email = get("email").ok_or(LoginError::Invalid("no verified email claim"))?;
    Ok(VerifiedLogin {
        domain: domain.to_ascii_lowercase(),
        user_id: user_id.to_string(),
        handle,
        display_name,
        email,
    })
}

/// Finish a login: decrypt the token, have the RP verify the assertion
/// against the keys of `expected_domain`, check the fields that the RP does
/// not check, then fetch the required claims from the IDP at `api_base`.
pub fn complete_login(
    rp: &Rp<'_>,
    cfg: &RpConfig,
    encrypted_token: &str,
    expected_domain: &str,
    nonce: &str,
    api_base: &str,
) -> Result<VerifiedLogin, LoginError> {
    let signed = rp.decrypt_token(encrypted_token)?;
    let verified = rp.verify_assertion(&signed, expected_domain)?;
    if !verified.verified {
        return Err(LoginError::Invalid("the RP did not verify the assertion"));
    }
    let now = time::OffsetDateTime::now_utc();
    check_assertion(&verified.assertion, expected_domain, cfg, nonce, now)?;
    let a = &verified.assertion;
    let info = rp.userinfo(&signed, api_base, &a.domain)?;
    login_from_userinfo(&info, &a.domain, &a.user_id, now)
}

/// Checks that Mercury makes itself: `verify_assertion` checks only the
/// signature, the key validity, and the expiry.
pub fn check_assertion(
    a: &lk::IdentityAssertion,
    expected_domain: &str,
    cfg: &RpConfig,
    nonce: &str,
    now: time::OffsetDateTime,
) -> Result<(), LoginError> {
    if !a.domain.eq_ignore_ascii_case(expected_domain) {
        return Err(LoginError::Invalid(
            "assertion domain does not match the login request",
        ));
    }
    if !a.audience.eq_ignore_ascii_case(cfg.rp_domain.trim()) {
        return Err(LoginError::Invalid("assertion audience is not this RP"));
    }
    if a.application.application_id != cfg.application_id {
        return Err(LoginError::Invalid("assertion application is not Mercury"));
    }
    if a.nonce != nonce {
        return Err(LoginError::Invalid("assertion nonce does not match"));
    }
    if a.issued_at > now + time::Duration::minutes(5) {
        return Err(LoginError::Invalid("assertion is issued in the future"));
    }
    if a.expires_at < now || a.expires_at < a.issued_at {
        return Err(LoginError::Invalid("assertion has expired"));
    }
    if a.user_id.is_empty() {
        return Err(LoginError::Invalid("assertion has no user ID"));
    }
    Ok(())
}

/// The browser base of a LinkKeys domain, from `_linkkeys_apis.<domain>`
/// (`https=` has no scheme and can carry a path). Falls back to
/// `https://<domain>`. Blocks for up to 5 s.
pub fn browser_base(domain: &str) -> String {
    match resolve_apis_https(domain) {
        Some(base) => {
            let base = base.trim_end_matches('/');
            if base.starts_with("https://") {
                base.to_string()
            } else {
                format!("https://{base}")
            }
        }
        None => format!("https://{domain}"),
    }
}

/// The async resolver runs on its own thread with a private runtime, so
/// this is safe from inside a tokio runtime (a nested `block_on` on a
/// worker thread panics).
fn resolve_apis_https(domain: &str) -> Option<String> {
    let name = format!("{}.", liblinkkeys::dns::linkkeys_apis_dns_name(domain));
    std::thread::Builder::new()
        .name("dns-txt".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(async move {
                let resolver = hickory_resolver::TokioResolver::builder_tokio()
                    .ok()?
                    .build()
                    .ok()?;
                let lookup = tokio::time::timeout(
                    Duration::from_secs(5),
                    resolver.lookup(name, hickory_resolver::proto::rr::RecordType::TXT),
                )
                .await
                .ok()?
                .ok()?;
                for record in lookup.answers() {
                    if let hickory_resolver::proto::rr::RData::TXT(txt) = &record.data {
                        let joined: String = txt
                            .txt_data
                            .iter()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                            .collect();
                        if let Ok(rec) = liblinkkeys::dns::parse_linkkeys_apis_txt(&joined) {
                            if let Some(https) = rec.https_base {
                                return Some(https);
                            }
                        }
                    }
                }
                None
            })
        })
        .ok()?
        .join()
        .ok()
        .flatten()
}

/// The page that sends the browser to the IDP: a form that posts itself. A
/// signed request with post-quantum signatures is too large for a URL. The
/// inline script needs a Content-Security-Policy with `script_nonce`.
/// Without JavaScript, the person selects "Continue".
pub fn authorize_page(
    base: &str,
    signed_request: &str,
    username: Option<&str>,
    script_nonce: &str,
) -> String {
    let field = |name: &str, value: &str| {
        format!(
            "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
            html_escape(value)
        )
    };
    let mut fields = field("signed_request", signed_request);
    if let Some(u) = username {
        fields.push_str(&field("username", u));
    }
    format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Sign in with LinkKeys</title></head><body>\
         <form id=\"authorize\" method=\"post\" action=\"{}/auth/authorize\">{fields}\
         <p>Mercury sends you to your LinkKeys domain to sign in.</p>\
         <button type=\"submit\">Continue</button></form>\
         <script nonce=\"{}\">document.getElementById(\"authorize\").submit();</script>\
         </body></html>\n",
        html_escape(base.trim_end_matches('/')),
        html_escape(script_nonce),
    )
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use liblinkkeys::generated::{
        encode_rp_decrypt_response, encode_rp_error, encode_rp_verify_response, encode_user_info,
    };
    use std::sync::Mutex;

    fn cfg() -> RpConfig {
        RpConfig {
            address: "rp:4987".into(),
            fingerprints: vec!["x".into()],
            rp_domain: "rp.example".into(),
            application_id: "mercury".into(),
            api_key: "k".into(),
        }
    }

    fn assertion(nonce: &str) -> lk::IdentityAssertion {
        let now = time::OffsetDateTime::now_utc();
        lk::IdentityAssertion {
            user_id: "u-1".into(),
            domain: "Example.com".into(),
            audience: "rp.example".into(),
            application: lk::ApplicationRef {
                subject_user_id: "acct".into(),
                subject_domain: "rp.example".into(),
                application_id: "mercury".into(),
            },
            nonce: nonce.into(),
            issued_at: now,
            expires_at: now + time::Duration::minutes(4),
            authorized_claims: vec![],
            display_name: Some("Alice".into()),
        }
    }

    #[test]
    fn assertion_checks() {
        let now = time::OffsetDateTime::now_utc();
        let c = cfg();
        assert!(check_assertion(&assertion("n"), "example.com", &c, "n", now).is_ok());
        assert!(check_assertion(&assertion("n"), "other.com", &c, "n", now).is_err());
        assert!(check_assertion(&assertion("n"), "example.com", &c, "m", now).is_err());
        let mut a = assertion("n");
        a.application.application_id = "other".into();
        assert!(check_assertion(&a, "example.com", &c, "n", now).is_err());
        let mut a = assertion("n");
        a.audience = "evil.example".into();
        assert!(check_assertion(&a, "example.com", &c, "n", now).is_err());
        let mut a = assertion("n");
        a.expires_at = now - time::Duration::minutes(1);
        assert!(check_assertion(&a, "example.com", &c, "n", now).is_err());
    }

    fn claim(t: &str, v: &str, user: &str) -> lk::Claim {
        let now = time::OffsetDateTime::now_utc();
        lk::Claim {
            claim_id: format!("c-{t}"),
            user_id: user.into(),
            claim_type: t.into(),
            claim_value: v.as_bytes().to_vec(),
            signatures: vec![],
            attested_at: now,
            created_at: now,
            expires_at: None,
            revoked_at: None,
        }
    }

    fn userinfo(claims: Vec<lk::Claim>) -> lk::UserInfo {
        lk::UserInfo {
            user_id: "u-1".into(),
            domain: "example.com".into(),
            display_name: "Alice".into(),
            claims,
        }
    }

    fn all_claims() -> Vec<lk::Claim> {
        vec![
            claim("handle", "Alice", "u-1"),
            claim("display_name", "Alice A.", "u-1"),
            claim("email", "alice@example.com", "u-1"),
        ]
    }

    #[test]
    fn sign_request_requires_verified_claims() {
        let r = claim_request();
        let types: Vec<_> = r.required.iter().map(|c| c.claim_type.as_str()).collect();
        assert_eq!(types, ["handle", "display_name", "email"]);
        assert!(r
            .required
            .iter()
            .all(|c| c.verified_by == Some(lk::VerifyingParty::HomeDomain)));
    }

    #[test]
    fn userinfo_claim_checks() {
        let now = time::OffsetDateTime::now_utc();
        let v = login_from_userinfo(&userinfo(all_claims()), "example.com", "u-1", now).unwrap();
        assert_eq!(v.handle, "Alice");
        assert_eq!(v.display_name, "Alice A.");
        assert_eq!(v.email, "alice@example.com");

        // Each claim is required.
        for missing in ["handle", "display_name", "email"] {
            let c = all_claims()
                .into_iter()
                .filter(|c| c.claim_type != missing)
                .collect();
            assert!(login_from_userinfo(&userinfo(c), "example.com", "u-1", now).is_err());
        }
        // A claim about another user, a revoked claim, an expired claim.
        let mut c = all_claims();
        c[2] = claim("email", "x@example.com", "u-2");
        assert!(login_from_userinfo(&userinfo(c), "example.com", "u-1", now).is_err());
        let mut c = all_claims();
        c[0].revoked_at = Some(now);
        assert!(login_from_userinfo(&userinfo(c), "example.com", "u-1", now).is_err());
        let mut c = all_claims();
        c[1].expires_at = Some(now - time::Duration::minutes(1));
        assert!(login_from_userinfo(&userinfo(c), "example.com", "u-1", now).is_err());
        // Userinfo about another user or domain.
        assert!(login_from_userinfo(&userinfo(all_claims()), "example.com", "u-9", now).is_err());
        assert!(login_from_userinfo(&userinfo(all_claims()), "other.com", "u-1", now).is_err());
    }

    /// A fake RP that answers decrypt, verify, and userinfo, and records
    /// the ops.
    struct Fake {
        verified: bool,
        error: bool,
        ops: Mutex<Vec<String>>,
    }

    impl RpCaller for Fake {
        fn call(
            &self,
            op: &str,
            _payload: Vec<u8>,
        ) -> Result<(Option<String>, Vec<u8>), LoginError> {
            self.ops.lock().unwrap().push(op.to_string());
            if self.error {
                let e = lk::RpError {
                    code: lk::RpErrorCode::ApplicationMismatch,
                    message: "nope".into(),
                };
                return Ok((Some("RpError".into()), encode_rp_error(&e).unwrap()));
            }
            match op {
                "decrypt-token" => Ok((
                    Some("RpDecryptResponse".into()),
                    encode_rp_decrypt_response(&lk::RpDecryptResponse {
                        signed_assertion: "sa".into(),
                    })
                    .unwrap(),
                )),
                "verify-assertion" => Ok((
                    Some("RpVerifyResponse".into()),
                    encode_rp_verify_response(&lk::RpVerifyResponse {
                        assertion: assertion("n"),
                        verified: self.verified,
                    })
                    .unwrap(),
                )),
                "userinfo-fetch" => Ok((
                    Some("UserInfo".into()),
                    encode_user_info(&userinfo(all_claims())).unwrap(),
                )),
                other => panic!("unexpected op {other}"),
            }
        }
    }

    #[test]
    fn complete_login_through_fake_rp() {
        let fake = Fake {
            verified: true,
            error: false,
            ops: Mutex::new(vec![]),
        };
        let rp = Rp { caller: &fake };
        let v = complete_login(&rp, &cfg(), "tok", "example.com", "n", "https://idp").unwrap();
        assert_eq!(v.domain, "example.com");
        assert_eq!(v.user_id, "u-1");
        assert_eq!(
            *fake.ops.lock().unwrap(),
            vec!["decrypt-token", "verify-assertion", "userinfo-fetch"]
        );

        let unverified = Fake {
            verified: false,
            error: false,
            ops: Mutex::new(vec![]),
        };
        assert!(complete_login(
            &Rp {
                caller: &unverified
            },
            &cfg(),
            "tok",
            "example.com",
            "n",
            "https://idp"
        )
        .is_err());

        let refused = Fake {
            verified: true,
            error: true,
            ops: Mutex::new(vec![]),
        };
        let err = complete_login(
            &Rp { caller: &refused },
            &cfg(),
            "tok",
            "example.com",
            "n",
            "https://idp",
        )
        .unwrap_err();
        assert!(matches!(err, LoginError::Refused(_)), "{err}");
    }

    #[test]
    fn authorize_page_posts_escaped_fields() {
        let page = authorize_page("https://idp.example/x/", "sr\"<", Some("al&ice"), "n0");
        assert!(page.contains("method=\"post\" action=\"https://idp.example/x/auth/authorize\""));
        assert!(page.contains("name=\"signed_request\" value=\"sr&quot;&lt;\""));
        assert!(page.contains("name=\"username\" value=\"al&amp;ice\""));
        assert!(page.contains("<script nonce=\"n0\">"));
        assert!(!authorize_page("https://idp.example", "s", None, "n").contains("username"));
    }

    /// An RP server on localhost that proves a new ML-DSA-65 key. It answers
    /// one `decrypt-token` call. Returns its address, the fingerprint of its
    /// key, and the API key that it got (`None`: no request came).
    fn bound_rp() -> (
        String,
        String,
        std::thread::JoinHandle<Option<Option<String>>>,
    ) {
        use csilgen_transport::rpc::{RpcRequest, RpcResponse};
        use std::io::{Read, Write};

        let (public_key, private_key) = liblinkkeys::crypto::generate_signing_keypair();
        let fingerprint = liblinkkeys::crypto::fingerprint(&public_key);
        let identity = linkkeys_rpc_client::DomainIdentity {
            domain: "rp.example".into(),
            algorithm: liblinkkeys::crypto::SigningAlgorithm::MlDsa65,
            public_key,
            private_key: private_key.into(),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let tls = linkkeys_rpc_client::tls::throwaway_server_config("rp.example").unwrap();
            let conn = rustls::ServerConnection::new(tls).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, sock);
            linkkeys_rpc_client::answer_bind(&mut stream, &identity).unwrap();
            let mut len = [0u8; 4];
            stream.read_exact(&mut len).ok()?;
            let mut frame = vec![0u8; u32::from_be_bytes(len) as usize];
            stream.read_exact(&mut frame).unwrap();
            let request = RpcRequest::decode(&frame).unwrap();
            assert_eq!(
                (request.service.as_str(), request.op.as_str()),
                ("Rp", "decrypt-token")
            );
            let reply = RpcResponse {
                id: None,
                status: csilgen_transport::Status::Ok,
                variant: Some("RpDecryptResponse".into()),
                error: None,
                payload: encode_rp_decrypt_response(&lk::RpDecryptResponse {
                    signed_assertion: "sa".into(),
                })
                .unwrap(),
            }
            .encode()
            .unwrap();
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
            stream.flush().unwrap();
            Some(request.auth)
        });
        (address, fingerprint, server)
    }

    #[test]
    fn rp_call_over_a_bound_connection() {
        let (address, fingerprint, server) = bound_rp();
        let caller = TcpRpCaller::new(&RpConfig {
            address,
            fingerprints: vec!["00".repeat(32), fingerprint],
            ..cfg()
        })
        .unwrap();
        assert_eq!(Rp { caller: &caller }.decrypt_token("tok").unwrap(), "sa");
        assert_eq!(server.join().unwrap(), Some(Some("k".into())));
    }

    #[test]
    fn a_server_with_another_key_never_gets_the_api_key() {
        let (address, _, server) = bound_rp();
        let caller = TcpRpCaller::new(&RpConfig {
            address,
            fingerprints: vec!["00".repeat(32)],
            ..cfg()
        })
        .unwrap();
        let err = Rp { caller: &caller }.decrypt_token("tok").unwrap_err();
        assert!(matches!(err, LoginError::Unavailable(_)), "{err}");
        assert_eq!(server.join().unwrap(), None);
    }
}
