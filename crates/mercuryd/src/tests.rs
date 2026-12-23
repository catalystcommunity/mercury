//! Tests through the HTTP router, with a fake connector and a fake OAuth
//! provider. No network leaves the host.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use hmac::{Hmac, Mac};
use mercury_core::{
    Address, Connector, ConnectorError, ExternalAccount, LinkKeysIdentity, Message, Target,
};
use mercury_store::audit::AuditLog;
use mercury_store::{NewRule, Store};
use serde_json::{json, Value};
use sha2::Sha256;
use tower::ServiceExt;

use crate::config::Secrets;
use crate::state::AppRef;

#[derive(Default)]
struct FakeConnector {
    sent: Mutex<Vec<(Address, Message)>>,
}

#[async_trait::async_trait]
impl Connector for FakeConnector {
    fn key(&self) -> &str {
        "discord"
    }
    fn supports_dm(&self) -> bool {
        true
    }
    async fn send(&self, address: &Address, message: &Message) -> Result<(), ConnectorError> {
        self.sent
            .lock()
            .unwrap()
            .push((address.clone(), message.clone()));
        Ok(())
    }
}

struct Harness {
    app: AppRef,
    router: Router,
    rx: tokio::sync::mpsc::Receiver<mercury_core::Event>,
    fake: Arc<FakeConnector>,
    _dir: tempfile::TempDir,
}

const WEBHOOK_SECRET: &str = "webhook-secret";

fn harness(endpoints: crate::oauth::Endpoints) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("m.db")).unwrap();
    store
        .set_setting("public_url", "http://mercury.test")
        .unwrap();
    let audit = AuditLog::open(&dir.path().join("audit")).unwrap();
    let fake = Arc::new(FakeConnector::default());
    let secrets = Secrets {
        github_webhook_secret: Some(WEBHOOK_SECRET.into()),
        vcsstar_webhook_secret: Some(WEBHOOK_SECRET.into()),
        github_client_secret: Some("gh-client-secret".into()),
        discord_client_secret: Some("dc-client-secret".into()),
        token_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
        ..Default::default()
    };
    let (app, rx) = crate::build_app(
        store,
        audit,
        secrets,
        vec![fake.clone() as Arc<dyn Connector>],
        reqwest::Client::new(),
        endpoints,
    )
    .unwrap();
    let router = crate::web::router(app.clone(), None);
    Harness {
        app,
        router,
        rx,
        fake,
        _dir: dir,
    }
}

fn sign(body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(WEBHOOK_SECRET.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn call(router: &Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Value) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, v)
}

fn hook(body: &str, sig: Option<String>, delivery: &str) -> Request<Body> {
    let mut b = Request::post("/hooks/github")
        .header("x-github-event", "pull_request")
        .header("x-github-delivery", delivery)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(s) = sig {
        b = b.header("x-hub-signature-256", s);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

fn login(app: &AppRef, user: &str, admin: bool) -> (String, String) {
    let p = app
        .store
        .upsert_principal(
            &LinkKeysIdentity {
                domain: "example.org".into(),
                user_id: user.into(),
            },
            &mercury_store::Profile {
                display_name: Some(user),
                handle: Some(user),
                email: None,
            },
        )
        .unwrap();
    if admin {
        app.store.set_admin(&p.id, true).unwrap();
    }
    let tok = app
        .store
        .create_session(&p.id, time::Duration::hours(1))
        .unwrap();
    (p.id, format!("{}={tok}", crate::web::SESSION_COOKIE))
}

const PR_BODY: &str = r#"{
  "action": "review_requested",
  "pull_request": {"number": 3, "title": "Router", "html_url": "https://github.com/catalystcommunity/mercury/pull/3",
    "user": {"id": 1, "login": "alice"}, "requested_reviewers": [{"id": 2, "login": "bob"}], "assignees": []},
  "requested_reviewer": {"id": 2, "login": "bob"},
  "repository": {"full_name": "catalystcommunity/mercury"},
  "sender": {"id": 1, "login": "alice"}
}"#;

fn vcsstar_hook(body: &str, sig: Option<String>, delivery: &str) -> Request<Body> {
    let mut b = Request::post("/hooks/vcsstar")
        .header("x-vcsstar-event", "pr_comment")
        .header("x-vcsstar-delivery", delivery)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(s) = sig {
        b = b.header("x-vcsstar-signature-256", s);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn vcsstar_comment_to_channel() {
    let mut h = harness(Default::default());
    h.app
        .store
        .set_setting("vcsstar.web_url", "https://vcs.test")
        .unwrap();
    h.app
        .store
        .add_rule(&NewRule {
            name: "vcsstar comments".into(),
            enabled: true,
            source: "vcsstar".into(),
            event_pattern: "pull_request_comment.created".into(),
            scope_pattern: "acme/*".into(),
            target: Target::Channel {
                connector: "discord".into(),
                channel_id: "chan-v".into(),
            },
        })
        .unwrap();
    let body = r#"{"lane":"repo:acme/widgets","seq":9,"kind":"pr_comment",
        "actor":{"user_id":"u-1","domain":"example.org","handle":"alice","display_name":"Alice"},
        "repo":{"org":"acme","name":"widgets","instance":null},"org":"acme","subject":"5",
        "payload":{"type":"pull_request","number":5,"comment_id":"c-1"}}"#;

    let (s, _, _) = call(&h.router, vcsstar_hook(body, None, "v0")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, v) = call(
        &h.router,
        vcsstar_hook(body, Some(sign(body.as_bytes())), "v1"),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    // A second endpoint (another delivery ID) for the same lane and seq.
    let (s, _, v) = call(
        &h.router,
        vcsstar_hook(body, Some(sign(body.as_bytes())), "v2"),
    )
    .await;
    assert_eq!(
        (s, v["status"].as_str()),
        (StatusCode::OK, Some("duplicate"))
    );

    // With vcsstar.skip_mirrored, an import by a GitHub shadow identity
    // and a GitHub delivery about a VCSStar mirror are both ignored.
    h.app
        .store
        .set_setting("vcsstar.skip_mirrored", "true")
        .unwrap();
    let shadow = body
        .replace("example.org", "github.com")
        .replace("\"seq\":9", "\"seq\":10");
    let (s, _, v) = call(
        &h.router,
        vcsstar_hook(&shadow, Some(sign(shadow.as_bytes())), "v3"),
    )
    .await;
    assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("ignored")));
    let mirror = PR_BODY.replace(
        "\"title\": \"Router\",",
        "\"title\": \"Router\", \"body\": \"x <!-- vcsstar:pr:1 -->\",",
    );
    assert_ne!(mirror, PR_BODY);
    let (s, _, v) = call(
        &h.router,
        hook(&mirror, Some(sign(mirror.as_bytes())), "g1"),
    )
    .await;
    assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("ignored")));

    let event = h.rx.try_recv().expect("one event queued");
    assert!(h.rx.try_recv().is_err());
    crate::dispatch::process(&h.app, &event).await;
    let sent = h.fake.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        sent[0].0,
        Address::Channel {
            channel_id: "chan-v".into()
        }
    );
    assert_eq!(sent[0].1.title, "acme/widgets#5");
    assert_eq!(
        sent[0].1.url.as_deref(),
        Some("https://vcs.test/acme/widgets/pulls/5")
    );
}

#[tokio::test]
async fn webhook_to_channel_and_dm() {
    let mut h = harness(Default::default());
    // bob: GitHub 2 and Discord 222, both linked to one principal.
    let (bob, _) = login(&h.app, "bob", false);
    for (provider, id) in [("github", "2"), ("discord", "222")] {
        h.app
            .store
            .link_account(
                &bob,
                &ExternalAccount {
                    provider: provider.into(),
                    external_id: id.into(),
                },
                Some("bob"),
                None,
                None,
            )
            .unwrap();
    }
    h.app
        .store
        .add_rule(&NewRule {
            name: "prs".into(),
            enabled: true,
            source: "github".into(),
            event_pattern: "pull_request.*".into(),
            scope_pattern: "catalystcommunity/*".into(),
            target: Target::Channel {
                connector: "discord".into(),
                channel_id: "chan-1".into(),
            },
        })
        .unwrap();
    h.app
        .store
        .add_rule(&NewRule {
            name: "review dms".into(),
            enabled: true,
            source: "github".into(),
            event_pattern: "pull_request.review_requested".into(),
            scope_pattern: "*".into(),
            target: Target::Participants {
                roles: vec!["requested_reviewer".into()],
            },
        })
        .unwrap();

    // Unsigned and wrongly signed deliveries are refused and audited.
    let (s, _, _) = call(&h.router, hook(PR_BODY, None, "d0")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(&h.router, hook(PR_BODY, Some(sign(b"other")), "d0")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, _, v) = call(
        &h.router,
        hook(PR_BODY, Some(sign(PR_BODY.as_bytes())), "d1"),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let (s, _, v) = call(
        &h.router,
        hook(PR_BODY, Some(sign(PR_BODY.as_bytes())), "d1"),
    )
    .await;
    assert_eq!(
        (s, v["status"].as_str()),
        (StatusCode::OK, Some("duplicate"))
    );

    let event = h.rx.try_recv().expect("one event queued");
    assert!(h.rx.try_recv().is_err(), "duplicate was not queued");
    crate::dispatch::process(&h.app, &event).await;

    let sent = h.fake.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(
        sent[0].0,
        Address::Channel {
            channel_id: "chan-1".into()
        }
    );
    assert_eq!(
        sent[1].0,
        Address::User {
            user_id: "222".into(),
            principal_id: bob.clone()
        }
    );
    assert!(sent[0].1.title.contains("#3"));

    let stages: Vec<String> = h
        .app
        .audit
        .read_day(mercury_store::now().date(), |_| true, 100)
        .unwrap()
        .into_iter()
        .rev()
        .map(|r| r.stage)
        .collect();
    assert_eq!(
        stages,
        vec![
            "rejected",
            "rejected",
            "received",
            "duplicate",
            "routed",
            "delivered",
            "delivered"
        ]
    );
}

#[tokio::test]
async fn api_auth_admin_and_csrf() {
    let h = harness(Default::default());
    let (_, user) = login(&h.app, "u", false);
    let (_, admin) = login(&h.app, "a", true);

    let get = |path: &str, cookie: Option<&str>| {
        let mut b = Request::get(path);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(
        call(&h.router, get("/api/me", None)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, _, me) = call(&h.router, get("/api/me", Some(&user))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["principal"]["identity"]["domain"], "example.org");
    assert_eq!(
        call(&h.router, get("/api/admin/audit", Some(&user)))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&h.router, get("/api/admin/audit", Some(&admin)))
            .await
            .0,
        StatusCode::OK
    );

    let rule = json!({"name": "all", "target": {"type": "channel", "connector": "discord", "channel_id": "1"}});
    let post = |csrf: bool| {
        let mut b = Request::post("/api/admin/rules")
            .header(header::COOKIE, &admin)
            .header(header::CONTENT_TYPE, "application/json");
        if csrf {
            b = b.header(crate::web::CSRF_HEADER, "1");
        }
        b.body(Body::from(rule.to_string())).unwrap()
    };
    assert_eq!(call(&h.router, post(false)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&h.router, post(true)).await.0, StatusCode::CREATED);

    let bad = Request::put("/api/admin/settings")
        .header(header::COOKIE, &admin)
        .header(crate::web::CSRF_HEADER, "1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"key": "discord.bot_token", "value": "x"}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        call(&h.router, bad).await.0,
        StatusCode::BAD_REQUEST,
        "secrets are not settings"
    );
}

/// A fake GitHub OAuth provider on a loopback port.
async fn fake_github() -> String {
    use axum::routing::{get, post};
    let r = Router::new()
        .route(
            "/token",
            post(|body: String| async move {
                assert!(body.contains("code=good-code"), "{body}");
                assert!(body.contains("client_secret=gh-client-secret"), "{body}");
                axum::Json(
                    json!({"access_token": "gho_x", "scope": "read:user", "token_type": "bearer"}),
                )
            }),
        )
        .route(
            "/user",
            get(|h: axum::http::HeaderMap| async move {
                assert_eq!(h.get("authorization").unwrap(), "Bearer gho_x");
                axum::Json(json!({"id": 4242, "login": "octo"}))
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn oauth_link_flow() {
    let base = fake_github().await;
    let endpoints = crate::oauth::Endpoints {
        github_authorize: format!("{base}/authorize"),
        github_token: format!("{base}/token"),
        github_user: format!("{base}/user"),
        ..Default::default()
    };
    let h = harness(endpoints);
    h.app
        .store
        .set_setting("github.client_id", "gh-client")
        .unwrap();
    let (pid, session) = login(&h.app, "u", false);

    // Not signed in: no link.
    let (s, hd, _) = call(
        &h.router,
        Request::get("/auth/link/github/start")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(hd[header::LOCATION]
        .to_str()
        .unwrap()
        .starts_with("/?error="));

    let (s, hd, _) = call(
        &h.router,
        Request::get("/auth/link/github/start")
            .header(header::COOKIE, &session)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = hd[header::LOCATION].to_str().unwrap().to_string();
    assert!(loc.starts_with(&format!("{base}/authorize?")), "{loc}");
    assert!(loc.contains("client_id=gh-client"));
    let state = loc
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let flow_cookie = hd[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // A callback from another browser (no flow cookie) fails, and burns
    // the state.
    let (_, hd, _) = call(
        &h.router,
        Request::get(format!(
            "/auth/link/github/callback?state={state}&code=good-code"
        ))
        .header(header::COOKIE, &session)
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert!(hd[header::LOCATION].to_str().unwrap().contains("error="));

    // Start again and finish in the same browser.
    let (_, hd, _) = call(
        &h.router,
        Request::get("/auth/link/github/start")
            .header(header::COOKIE, &session)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let loc = hd[header::LOCATION].to_str().unwrap().to_string();
    let state = loc
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let flow_cookie2 = hd[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert_ne!(flow_cookie, flow_cookie2);
    let (_, hd, _) = call(
        &h.router,
        Request::get(format!(
            "/auth/link/github/callback?state={state}&code=good-code"
        ))
        .header(header::COOKIE, format!("{session}; {flow_cookie2}"))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    let loc = hd[header::LOCATION].to_str().unwrap();
    assert!(loc.starts_with("/?notice="), "{loc}");

    let accounts = h.app.store.linked_accounts(&pid).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].external_id, "4242");
    assert_eq!(accounts[0].username.as_deref(), Some("octo"));
    let sealed = accounts[0].sealed_tokens.as_ref().expect("token sealed");
    let plain = h
        .app
        .sealer
        .as_ref()
        .unwrap()
        .open(sealed, &format!("github:{pid}"))
        .unwrap();
    assert!(String::from_utf8(plain).unwrap().contains("gho_x"));
}

fn discord_req(key: &ed25519_dalek::SigningKey, body: &str, ts: i64, path: &str) -> Request<Body> {
    use ed25519_dalek::Signer;
    let ts = ts.to_string();
    let mut m = ts.as_bytes().to_vec();
    m.extend_from_slice(body.as_bytes());
    Request::post(path)
        .header("x-signature-ed25519", hex::encode(key.sign(&m).to_bytes()))
        .header("x-signature-timestamp", ts)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn discord_interactions_ping_signature_and_channels() {
    let h = harness(crate::oauth::Endpoints::default());
    let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let now = mercury_store::now().unix_timestamp();
    let ping = r#"{"type":1}"#;

    // No public key yet: refused, not accepted.
    let (s, _, _) = call(
        &h.router,
        discord_req(&key, ping, now, "/discord/interactions"),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    h.app
        .store
        .set_setting(
            "discord.public_key",
            &hex::encode(key.verifying_key().to_bytes()),
        )
        .unwrap();
    // Signed PING, with and without the trailing slash.
    for path in ["/discord/interactions", "/discord/interactions/"] {
        let (s, _, v) = call(&h.router, discord_req(&key, ping, now, path)).await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert_eq!(v, json!({"type": 1}));
    }
    // Another key, and an old timestamp.
    let other = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
    let (s, _, _) = call(
        &h.router,
        discord_req(&other, ping, now, "/discord/interactions"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(
        &h.router,
        discord_req(&key, ping, now - 3600, "/discord/interactions"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    h.app
        .store
        .add_rule(&NewRule {
            name: "prs".into(),
            enabled: true,
            source: "github".into(),
            event_pattern: "pull_request.*".into(),
            scope_pattern: "catalystcommunity/*".into(),
            target: Target::Channel {
                connector: "discord".into(),
                channel_id: "123".into(),
            },
        })
        .unwrap();
    let cmd = r#"{"type":2,"id":"i1","guild_id":"g1","channel_id":"c1","member":{"user":{"id":"u1"}},
        "data":{"name":"catalyst","options":[{"type":1,"name":"channels"}]}}"#;
    let (s, _, v) = call(
        &h.router,
        discord_req(&key, cmd, now, "/discord/interactions/"),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["type"], 4);
    assert_eq!(v["data"]["flags"], 64);
    assert_eq!(v["data"]["allowed_mentions"], json!({"parse": []}));
    let text = v["data"]["content"].as_str().unwrap();
    assert!(text.contains("<#123>"), "{text}");
    assert!(
        text.contains("prs (`pull_request.*` from `catalystcommunity/*`)"),
        "{text}"
    );
    assert!(text.contains("http://mercury.test/privacy.html"), "{text}");
    assert!(!text.contains("direct messages"), "{text}");

    // Limited to one server and one channel.
    h.app.store.set_setting("discord.guild_id", "g1").unwrap();
    h.app
        .store
        .set_setting("discord.command_channels", "c9")
        .unwrap();
    let (_, _, v) = call(
        &h.router,
        discord_req(&key, cmd, now, "/discord/interactions"),
    )
    .await;
    let text = v["data"]["content"].as_str().unwrap();
    assert_eq!(text, "Use Mercury commands in <#c9>.");
    let elsewhere = cmd
        .replace(r#""guild_id":"g1""#, r#""guild_id":"g2""#)
        .replace("c1", "c9");
    let (_, _, v) = call(
        &h.router,
        discord_req(&key, &elsewhere, now, "/discord/interactions"),
    )
    .await;
    assert!(v["data"]["content"]
        .as_str()
        .unwrap()
        .contains("only in the Catalyst Community server"));
    let here = cmd.replace("c1", "c9");
    let (_, _, v) = call(
        &h.router,
        discord_req(&key, &here, now, "/discord/interactions"),
    )
    .await;
    assert!(v["data"]["content"].as_str().unwrap().contains("<#123>"));
}

/// A fake Discord: OAuth token, user, and the role connection, which it
/// records.
async fn fake_discord(seen: Arc<Mutex<Vec<Value>>>) -> String {
    use axum::routing::{get, post, put};
    let r = Router::new()
        .route(
            "/token",
            post(|body: String| async move {
                assert!(body.contains("code=dc-code"), "{body}");
                assert!(body.contains("client_secret=dc-client-secret"), "{body}");
                axum::Json(json!({"access_token": "dc_x", "scope": "identify role_connections.write", "expires_in": 604800}))
            }),
        )
        .route(
            "/users/@me",
            get(|h: axum::http::HeaderMap| async move {
                assert_eq!(h.get("authorization").unwrap(), "Bearer dc_x");
                axum::Json(json!({"id": "777", "username": "alicesmith"}))
            }),
        )
        .route(
            "/users/@me/applications/{app}/role-connection",
            put(
                move |axum::extract::Path(app): axum::extract::Path<String>,
                      h: axum::http::HeaderMap,
                      axum::Json(v): axum::Json<Value>| {
                    let seen = seen.clone();
                    async move {
                        assert_eq!(app, "dc-app");
                        assert_eq!(h.get("authorization").unwrap(), "Bearer dc_x");
                        seen.lock().unwrap().push(v.clone());
                        axum::Json(v)
                    }
                },
            ),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn discord_linked_roles_flow() {
    let seen = Arc::new(Mutex::new(vec![]));
    let base = fake_discord(seen.clone()).await;
    let endpoints = crate::oauth::Endpoints {
        discord_authorize: format!("{base}/authorize"),
        discord_token: format!("{base}/token"),
        discord_user: format!("{base}/users/@me"),
        discord_api: base.clone(),
        ..Default::default()
    };
    let h = harness(endpoints);
    h.app
        .store
        .set_setting("discord.client_id", "dc-app")
        .unwrap();

    // No session: go to the sign-in page, which comes back here.
    let (s, hd, _) = call(
        &h.router,
        Request::get("/discord/linked-roles/")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(
        hd[header::LOCATION],
        "/?return_to=%2Fdiscord%2Flinked-roles%2F"
    );

    let (_, session) = login(&h.app, "AliceSmith", false);
    let (s, hd, _) = call(
        &h.router,
        Request::get("/discord/linked-roles/")
            .header(header::COOKIE, &session)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = hd[header::LOCATION].to_str().unwrap().to_string();
    assert!(loc.starts_with(&format!("{base}/authorize?")), "{loc}");
    assert!(
        loc.contains("scope=identify%20role_connections.write"),
        "{loc}"
    );
    let state = loc
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let flow_cookie = hd[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let (s, hd, _) = call(
        &h.router,
        Request::get(format!(
            "/auth/link/discord/callback?state={state}&code=dc-code"
        ))
        .header(header::COOKIE, format!("{session}; {flow_cookie}"))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = hd[header::LOCATION].to_str().unwrap();
    assert!(loc.contains("notice="), "{loc}");
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["platform_name"], "LinkKeys");
    assert_eq!(sent[0]["platform_username"], "AliceSmith@example.org");
    assert_eq!(sent[0]["metadata"]["linkkeys_verified"], "1");
    let me = h
        .app
        .store
        .principal_by_identity("example.org", "AliceSmith")
        .unwrap()
        .unwrap();
    let links = h.app.store.linked_accounts(&me.id).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].external_id, "777");

    // A plain link (not from Linked Roles) does not touch the role
    // connection.
    let (_, hd, _) = call(
        &h.router,
        Request::get("/auth/link/discord/start")
            .header(header::COOKIE, &session)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let loc = hd[header::LOCATION].to_str().unwrap().to_string();
    assert!(!loc.contains("role_connections"), "{loc}");
}

#[test]
fn sign_in_return_path_is_local_only() {
    use crate::auth::local_path;
    assert_eq!(
        local_path(Some("/discord/linked-roles/")).as_deref(),
        Some("/discord/linked-roles/")
    );
    for bad in [
        "https://evil.example/",
        "//evil.example/",
        "/\\evil.example",
        "evil",
        "",
    ] {
        assert_eq!(local_path(Some(bad)), None, "{bad}");
    }
    assert_eq!(local_path(None), None);
}

#[tokio::test]
async fn linkkeys_authorize_page_keeps_its_csp() {
    use axum::response::IntoResponse;
    let resp = crate::auth::authorize_response("https://idp.example", "sr", Some("alice"));
    let csp = resp.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_string();
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .and_then(|s| s.split('\'').next())
        .unwrap()
        .to_string();
    let body = axum::body::to_bytes(resp.into_response().into_body(), 1 << 20)
        .await
        .unwrap();
    let page = String::from_utf8(body.to_vec()).unwrap();
    assert!(page.contains(&format!("<script nonce=\"{nonce}\">")));

    // Other pages get the default policy.
    let h = harness(Default::default());
    let (_, hd, _) = call(
        &h.router,
        Request::get("/healthz").body(Body::empty()).unwrap(),
    )
    .await;
    assert!(hd[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .starts_with("default-src 'self'"));
}

#[tokio::test]
async fn linkkeys_callback_is_a_bound_form_post() {
    let h = harness(Default::default());
    let start = |state: &str| {
        h.app
            .store
            .put_pending(
                state,
                &mercury_store::PendingFlow {
                    kind: "linkkeys".into(),
                    binding_hash: mercury_store::token_hash("bind"),
                    nonce: Some("n".into()),
                    domain: Some("example.org".into()),
                    principal_id: None,
                    return_to: None,
                    expires_at: mercury_store::now() + time::Duration::minutes(5),
                },
            )
            .unwrap();
    };
    let post = |state: &str, cookie: Option<&str>, body: &str| {
        let mut b = Request::post(format!("/auth/linkkeys/callback?state={state}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ORIGIN, "https://idp.example");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("{}={c}", crate::web::FLOW_COOKIE));
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let error = |hd: &axum::http::HeaderMap| hd[header::LOCATION].to_str().unwrap().to_string();

    // Another browser: refused, and the state is used up.
    start("s1");
    let (s, hd, _) = call(&h.router, post("s1", None, "encrypted_token=t")).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(error(&hd).contains("another%20browser"), "{}", error(&hd));
    let (_, hd, _) = call(&h.router, post("s1", Some("bind"), "encrypted_token=t")).await;
    assert!(error(&hd).contains("already%20used"), "{}", error(&hd));

    // The token comes from the form, not from the query.
    start("s2");
    let (_, hd, _) = call(
        &h.router,
        post("s2&encrypted_token=t", Some("bind"), "other=1"),
    )
    .await;
    assert!(error(&hd).contains("no%20token"), "{}", error(&hd));

    // With the token, the flow goes on to the RP (not configured here).
    start("s3");
    let (_, hd, _) = call(&h.router, post("s3", Some("bind"), "encrypted_token=t")).await;
    assert!(error(&hd).contains("did%20not%20verify"), "{}", error(&hd));

    let cookie = crate::web::cross_site_cookie("c", "v", 60);
    let cookie = cookie.to_str().unwrap();
    assert!(cookie.contains("SameSite=None; Secure"), "{cookie}");
}
