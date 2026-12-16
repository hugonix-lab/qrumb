use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use qrumb::{App, Config, auth, db::Db};
use std::{net::SocketAddr, path::Path};
use tower::ServiceExt;

const ORIGIN: &str = "https://qr.example.com";
const PASSWORD: &str = "correct horse battery";

fn app_with(secret: Option<&[u8]>, proxy: Option<&str>) -> Router {
    let db = Db::open(Path::new(":memory:")).unwrap();
    db.set_admin("admin", &auth::hash_password(PASSWORD).unwrap())
        .unwrap();
    if secret.is_some() {
        db.set_totp(secret, 0).unwrap();
    }
    let config = Config::new(ORIGIN, proxy, false).unwrap();
    let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    qrumb::router(App::new(config, db)).layer(Extension(peer))
}

fn app() -> Router {
    app_with(None, None)
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn get(app: &Router, path: &str, cookie: &str) -> Response {
    let request = Request::get(path).header(header::COOKIE, cookie);
    send(app, request.body(Body::empty()).unwrap()).await
}

fn form(path: &str, cookie: &str, fields: &[(&str, &str)]) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.into())
        .unwrap()
}

async fn text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn try_login(app: &Router, password: &str, code: &str) -> Response {
    let fields = [
        ("username", "admin"),
        ("password", password),
        ("code", code),
    ];
    send(app, form("/login", "", &fields)).await
}

/// Cookie and CSRF token of a fresh session.
async fn login(app: &Router) -> (String, String) {
    let response = try_login(app, PASSWORD, "").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let set = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    for flag in [
        "__Host-session=",
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
    ] {
        assert!(set.contains(flag), "{flag} missing");
    }
    let cookie = set.split(';').next().unwrap().to_owned();
    let csrf = auth::csrf_token(cookie.split_once('=').unwrap().1);
    (cookie, csrf)
}

/// Creates a link and returns its public path.
async fn create(app: &Router, cookie: &str, csrf: &str, url: &str) -> String {
    let fields = [("csrf", csrf), ("name", "Menu"), ("url", url)];
    let response = send(app, form("/new/url", cookie, &fields)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "{url}");
    let html = text(get(app, "/", cookie).await).await;
    let start = html.find("/r/").unwrap();
    html[start..start + 11].to_owned()
}

#[tokio::test]
async fn pages_need_a_session() {
    let app = app();
    for path in ["/", "/links/1", "/links/1/qr.svg"] {
        for cookie in ["", "__Host-session=forged"] {
            let response = get(&app, path, cookie).await;
            assert_eq!(response.headers()[header::LOCATION], "/login", "{path}");
        }
    }
}

#[tokio::test]
async fn login_logout() {
    let app = app();
    let wrong = try_login(&app, "wrong password!", "").await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let (cookie, csrf) = login(&app).await;
    assert_eq!(get(&app, "/", &cookie).await.status(), StatusCode::OK);
    send(&app, form("/logout", &cookie, &[("csrf", &csrf)])).await;
    assert_eq!(
        get(&app, "/", &cookie).await.status(),
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn attempts_are_limited() {
    let app = app();
    for _ in 0..5 {
        let response = try_login(&app, "wrong password!", "").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let response = try_login(&app, PASSWORD, "").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn forwarded_for_only_from_the_proxy() {
    // Peer is 10.0.0.1: trusted in the first app, not in the second.
    for (proxy, expected) in [
        (Some("10.0.0.0/8"), StatusCode::UNAUTHORIZED),
        (Some("192.168.0.1"), StatusCode::TOO_MANY_REQUESTS),
    ] {
        let app = app_with(None, proxy);
        let mut last = StatusCode::OK;
        for i in 0..6 {
            let fields = [("username", "admin"), ("password", "wrong password!")];
            let mut request = form("/login", "", &fields);
            let value = format!("203.0.113.{i}").parse().unwrap();
            request.headers_mut().insert("x-forwarded-for", value);
            last = send(&app, request).await.status();
        }
        assert_eq!(last, expected);
    }
}

#[tokio::test]
async fn mfa_code_is_required_and_single_use() {
    let secret = b"12345678901234567890";
    let app = app_with(Some(secret), None);
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let code = auth::totp(secret, now / 30).unwrap();
    for bad in ["", "abcdef"] {
        let response = try_login(&app, PASSWORD, bad).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        try_login(&app, PASSWORD, &code).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        try_login(&app, PASSWORD, &code).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn csrf_and_origin() {
    let app = app();
    let (cookie, csrf) = login(&app).await;
    let link = [("name", "x"), ("url", "https://example.org")];

    let without = send(
        &app,
        form("/new/url", &cookie, &[("csrf", "bad"), link[0], link[1]]),
    )
    .await;
    assert_eq!(without.status(), StatusCode::FORBIDDEN);

    for origin in [Some("https://evil.example"), Some("null"), None] {
        let mut request = form("/new/url", &cookie, &[("csrf", &csrf), link[0], link[1]]);
        request.headers_mut().remove(header::ORIGIN);
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        }
        assert_eq!(send(&app, request).await.status(), StatusCode::FORBIDDEN);
    }
    for path in ["/links/1", "/links/1/delete", "/logout"] {
        let fields = [("csrf", "bad"), link[0], link[1]];
        let response = send(&app, form(path, &cookie, &fields)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(!text(get(&app, "/", &cookie).await).await.contains("/r/"));
}

#[tokio::test]
async fn target_validation() {
    let app = app();
    let (cookie, csrf) = login(&app).await;
    let long = format!("https://example.org/{}", "a".repeat(2048));
    for url in [
        "javascript:alert(1)",
        "data:text/html,x",
        "ftp://example.org",
        "//example.org",
        "not a url",
        "https://user:pw@example.org",
        "https://example.org/\r\nX-Injected: 1",
        "https://qr.example.com/r/abc",
        "http://QR.example.com./anything",
        "https://qr.example.com:443/x/../r/abc",
        long.as_str(),
    ] {
        let fields = [("csrf", csrf.as_str()), ("name", "x"), ("url", url)];
        let response = send(&app, form("/new/url", &cookie, &fields)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{url:?}");
    }
    // Another port on the same machine is a different service.
    create(&app, &cookie, &csrf, "https://qr.example.com:8443/app").await;
}

#[tokio::test]
async fn redirect_count_disable_delete() {
    let app = app();
    let (cookie, csrf) = login(&app).await;
    let path = create(&app, &cookie, &csrf, "https://bücher.example/été?q=1").await;

    let response = get(&app, &path, "").await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers()[header::LOCATION],
        "https://xn--bcher-kva.example/%C3%A9t%C3%A9?q=1"
    );
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    assert!(
        text(get(&app, "/links/1", &cookie).await)
            .await
            .contains("(1 scans)")
    );

    let svg = get(&app, "/links/1/qr.svg", &cookie).await;
    assert_eq!(svg.headers()[header::CONTENT_TYPE], "image/svg+xml");

    // No "enabled" field: the link is switched off.
    let fields = [
        ("csrf", csrf.as_str()),
        ("name", "x"),
        ("url", "https://example.org"),
    ];
    send(&app, form("/links/1", &cookie, &fields)).await;
    assert_eq!(get(&app, &path, "").await.status(), StatusCode::NOT_FOUND);

    send(&app, form("/links/1/delete", &cookie, &[("csrf", &csrf)])).await;
    assert_eq!(
        get(&app, "/links/1", &cookie).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&app, "/r/unknown0", "").await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn headers_escaping_and_size_limit() {
    let app = app();
    let (cookie, csrf) = login(&app).await;
    let fields = [
        ("csrf", csrf.as_str()),
        ("name", "<script>x</script>"),
        ("url", "https://example.org"),
    ];
    send(&app, form("/new/url", &cookie, &fields)).await;
    let response = get(&app, "/", &cookie).await;
    let csp = response.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert!(response.headers().contains_key("strict-transport-security"));
    assert!(!text(response).await.contains("<script>"));

    let big = "a".repeat(32 * 1024);
    let response = send(
        &app,
        form("/login", "", &[("username", &big), ("password", "x")]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn errors_reveal_nothing() {
    let app = app();
    let response = send(&app, form("/login", "", &[("username", "admin")])).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(text(response).await, "Unprocessable Entity");
    assert_eq!(text(get(&app, "/links/abc", "").await).await, "Bad Request");
}

fn empty_app() -> Router {
    let db = Db::open(Path::new(":memory:")).unwrap();
    let config = Config::new(ORIGIN, None, false).unwrap();
    let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    qrumb::router(App::new(config, db)).layer(Extension(peer))
}

#[tokio::test]
async fn first_visit_creates_the_only_admin() {
    let app = empty_app();
    let login_page = get(&app, "/login", "").await;
    assert_eq!(login_page.headers()[header::LOCATION], "/setup");

    let account = |password, repeat| {
        let fields = [
            ("username", "admin"),
            ("password", password),
            ("repeat", repeat),
        ];
        form("/setup", "", &fields)
    };
    for (password, repeat) in [("short", "short"), (PASSWORD, "something else!")] {
        let response = send(&app, account(password, repeat)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let mut foreign = account(PASSWORD, PASSWORD);
    foreign
        .headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    assert_eq!(send(&app, foreign).await.status(), StatusCode::FORBIDDEN);

    let response = send(&app, account(PASSWORD, PASSWORD)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers().contains_key(header::SET_COOKIE));

    // Once the admin exists the page is closed for good.
    let again = send(&app, account("another password!", "another password!")).await;
    assert_eq!(again.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        get(&app, "/setup", "").await.headers()[header::LOCATION],
        "/login"
    );
    login(&app).await;
}

#[tokio::test]
async fn mfa_from_the_settings_page() {
    let app = app();
    assert_eq!(
        get(&app, "/settings", "").await.headers()[header::LOCATION],
        "/login"
    );
    let (cookie, csrf) = login(&app).await;

    let start = |password| {
        let fields = [("csrf", csrf.as_str()), ("password", password)];
        form("/settings/mfa/start", &cookie, &fields)
    };
    let wrong = send(&app, start("wrong password!")).await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let page = text(send(&app, start(PASSWORD)).await).await;
    assert!(page.contains("<svg"));
    let key = page
        .split("<code>")
        .nth(1)
        .unwrap()
        .split("</code>")
        .next()
        .unwrap();
    let secret = from_base32(key);
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let code = auth::totp(&secret, now / 30).unwrap();

    let fields = [("csrf", csrf.as_str()), ("code", code.as_str())];
    let enabled = send(&app, form("/settings/mfa/enable", &cookie, &fields)).await;
    assert_eq!(enabled.status(), StatusCode::SEE_OTHER);
    let fresh = enabled.headers()[header::SET_COOKIE].to_str().unwrap();
    let fresh = fresh.split(';').next().unwrap().to_owned();
    // The old session is closed, the new one works.
    assert_eq!(
        get(&app, "/", &cookie).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(get(&app, "/", &fresh).await.status(), StatusCode::OK);
    let without_code = try_login(&app, PASSWORD, "").await;
    assert_eq!(without_code.status(), StatusCode::UNAUTHORIZED);

    let csrf = auth::csrf_token(fresh.split_once('=').unwrap().1);
    let next = auth::totp(&secret, now / 30 + 1).unwrap();
    let fields = [
        ("csrf", csrf.as_str()),
        ("password", PASSWORD),
        ("code", next.as_str()),
    ];
    let disabled = send(&app, form("/settings/mfa/disable", &fresh, &fields)).await;
    assert_eq!(disabled.status(), StatusCode::SEE_OTHER);
    login(&app).await;
}

fn from_base32(key: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in key.bytes() {
        let value = if c >= b'A' { c - b'A' } else { c - b'2' + 26 };
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

async fn add(app: &Router, cookie: &str, kind: &str, fields: &[(&str, &str)]) -> StatusCode {
    let csrf = auth::csrf_token(cookie.split_once('=').unwrap().1);
    let mut all = vec![("csrf", csrf.as_str()), ("name", "x")];
    all.extend_from_slice(fields);
    send(app, form(&format!("/new/{kind}"), cookie, &all))
        .await
        .status()
}

async fn last_public_path(app: &Router, cookie: &str) -> String {
    let html = text(get(app, "/", cookie).await).await;
    let start = html.find("/r/").unwrap();
    html[start..start + 11].to_owned()
}

#[tokio::test]
async fn text_and_contact_are_dynamic_and_escaped() {
    let app = app();
    let (cookie, _) = login(&app).await;

    let status = add(&app, &cookie, "text", &[("text", "<b>hi</b>\r\nbye")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let path = last_public_path(&app, &cookie).await;
    let response = get(&app, &path, "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    let page = text(response).await;
    assert!(!page.contains("<b>") && page.contains("bye"));

    let status = add(
        &app,
        &cookie,
        "contact",
        &[("full_name", "Ada"), ("phone", "+33 1")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let path = last_public_path(&app, &cookie).await;
    let response = get(&app, &path, "").await;
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/vcard; charset=utf-8"
    );
    assert!(text(response).await.contains("TEL:+33 1\r\n"));

    let injected = [("full_name", "Ada\r\nURL:https://evil.example")];
    assert_eq!(
        add(&app, &cookie, "contact", &injected).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(add(&app, &cookie, "nope", &[]).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wifi_is_static_and_never_public() {
    let app = app();
    let (cookie, _) = login(&app).await;
    let short = [("ssid", "home"), ("security", "WPA"), ("password", "short")];
    assert_eq!(
        add(&app, &cookie, "wifi", &short).await,
        StatusCode::BAD_REQUEST
    );

    let good = [
        ("ssid", "home"),
        ("security", "WPA"),
        ("password", "s3cret-pass"),
        ("ecc", "H"),
    ];
    assert_eq!(
        add(&app, &cookie, "wifi", &good).await,
        StatusCode::SEE_OTHER
    );
    let list = text(get(&app, "/", &cookie).await).await;
    assert!(!list.contains("s3cret-pass") && !list.contains("/r/"));
    let edit = text(get(&app, "/links/1", &cookie).await).await;
    assert!(edit.contains("s3cret-pass"));
    let code = edit
        .split("qrumb-")
        .nth(1)
        .unwrap()
        .split(".svg")
        .next()
        .unwrap();
    assert_eq!(
        get(&app, &format!("/r/{code}"), "").await.status(),
        StatusCode::NOT_FOUND
    );
    let qr = get(&app, "/links/1/qr.svg", &cookie).await;
    assert_eq!(qr.status(), StatusCode::OK);
}

#[tokio::test]
async fn expiry_date_and_error_correction() {
    let app = app();
    let (cookie, _) = login(&app).await;
    let link = |date, ecc| {
        [
            ("url", "https://example.org"),
            ("expires", date),
            ("ecc", ecc),
        ]
    };
    for (date, ecc) in [("tomorrow", "M"), ("2030-02-30", "M"), ("2030-01-01", "Z")] {
        let status = add(&app, &cookie, "url", &link(date, ecc)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{date} {ecc}");
    }

    add(&app, &cookie, "url", &link("2000-01-01", "M")).await;
    let past = last_public_path(&app, &cookie).await;
    assert_eq!(get(&app, &past, "").await.status(), StatusCode::NOT_FOUND);
    assert!(
        text(get(&app, "/", &cookie).await)
            .await
            .contains(">expired<")
    );

    add(&app, &cookie, "url", &link("2999-12-31", "L")).await;
    let future = last_public_path(&app, &cookie).await;
    assert_eq!(get(&app, &future, "").await.status(), StatusCode::FOUND);

    let low = text(get(&app, "/links/2/qr.svg", &cookie).await).await;
    add(&app, &cookie, "url", &link("", "H")).await;
    let high = text(get(&app, "/links/3/qr.svg", &cookie).await).await;
    assert!(high.len() > low.len());
}

/// A database made by the first release gains the new columns.
#[tokio::test]
async fn old_database_is_upgraded() {
    let path = std::env::temp_dir().join(format!("qrumb-old-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch(
        "CREATE TABLE links (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE,
           name TEXT NOT NULL, url TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
           scans INTEGER NOT NULL DEFAULT 0);
         INSERT INTO links (code, name, url) VALUES ('abcdefgh', 'Old', 'https://example.org/');",
    )
    .unwrap();
    drop(old);
    for _ in 0..2 {
        let db = Db::open(&path).unwrap();
        let found = db.resolve("abcdefgh", false).unwrap().unwrap();
        assert_eq!(found, ("url".to_owned(), "https://example.org/".to_owned()));
    }
    std::fs::remove_file(&path).unwrap();
}
