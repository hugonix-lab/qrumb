//! qrumb: self-hosted dynamic QR codes.
#![forbid(unsafe_code)]

pub mod auth;
pub mod content;
pub mod db;
pub mod target;

use askama::Template;
use auth::{Limiter, Net};
use axum::{
    Extension, Form, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use content::{Fields, KINDS};
use db::{Db, Entry, Link};
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use url::Url;

const SESSION_SECONDS: i64 = 12 * 60 * 60;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 32 * 1024;
const MAX_NAME: usize = 100;

pub struct Config {
    pub base: Url,
    pub trusted_proxy: Option<Net>,
    pub insecure_http: bool,
}

impl Config {
    pub fn new(
        base_url: &str,
        trusted_proxy: Option<&str>,
        insecure_http: bool,
    ) -> Result<Self, String> {
        let base = Url::parse(base_url).map_err(|e| format!("BASE_URL: {e}"))?;
        match base.scheme() {
            "https" => {}
            "http" if insecure_http => {}
            "http" => {
                return Err(
                    "BASE_URL is http://: use https, or set ALLOW_INSECURE_HTTP=true".into(),
                );
            }
            _ => return Err("BASE_URL must start with https://".into()),
        }
        if base.host_str().is_none() || base.path() != "/" || base.query().is_some() {
            return Err("BASE_URL must be a scheme, host and optional port only".into());
        }
        let trusted_proxy = trusted_proxy
            .map(|p| p.parse().map_err(|e| format!("TRUSTED_PROXY: {e}")))
            .transpose()?;
        Ok(Self {
            base,
            trusted_proxy,
            insecure_http,
        })
    }

    fn cookie_name(&self) -> &'static str {
        if self.insecure_http {
            "session"
        } else {
            "__Host-session"
        }
    }

    fn cookie(&self, value: &str, max_age: i64) -> String {
        let secure = if self.insecure_http { "" } else { "; Secure" };
        format!(
            "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}",
            self.cookie_name()
        )
    }
}

pub struct App {
    config: Config,
    db: Mutex<Db>,
    limiter: Mutex<Limiter>,
    /// TOTP secret being set up: (session token hash, secret).
    pending_mfa: Mutex<Option<([u8; 32], [u8; 20])>>,
    // Argon2 uses 19 MiB: one hash at a time.
    hashing: Arc<Semaphore>,
}

impl App {
    pub fn new(config: Config, db: Db) -> Arc<Self> {
        Arc::new(Self {
            config,
            db: Mutex::new(db),
            limiter: Mutex::default(),
            pending_mfa: Mutex::default(),
            hashing: Arc::new(Semaphore::new(1)),
        })
    }

    fn db(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending_mfa(&self) -> MutexGuard<'_, Option<([u8; 32], [u8; 20])>> {
        self.pending_mfa.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn limiter(&self) -> MutexGuard<'_, Limiter> {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type Shared = State<Arc<App>>;

/// An error page that reveals nothing internal.
pub struct Error(StatusCode);

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, self.0.canonical_reason().unwrap_or("Error")).into_response()
    }
}

fn internal(e: impl std::fmt::Display) -> Error {
    // Messages from our libraries only: never request data or secrets.
    eprintln!("error: {e}");
    Error(StatusCode::INTERNAL_SERVER_ERROR)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    mfa: bool,
    error: &'static str,
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage {
    error: &'static str,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    csrf: String,
    mfa: bool,
    /// QR code (SVG) and key, while MFA is being set up.
    enrolment: Option<(String, String)>,
    error: &'static str,
}

#[derive(Template)]
#[template(path = "links.html")]
struct LinksPage {
    links: Vec<Link>,
    base: String,
    csrf: String,
}

#[derive(Template)]
#[template(path = "new.html")]
struct NewPage {
    kind: &'static str,
    name: String,
    f: Fields,
    ecc: String,
    expires: String,
    csrf: String,
    error: &'static str,
}

#[derive(Template)]
#[template(path = "edit.html")]
struct EditPage {
    link: Link,
    kind: String,
    name: String,
    f: Fields,
    ecc: String,
    expires: String,
    public: String,
    csrf: String,
    error: &'static str,
}

/// What a scan of a text code shows.
#[derive(Template)]
#[template(path = "text.html")]
struct TextPage {
    text: String,
}

fn page(status: StatusCode, template: impl Template) -> Result<Response, Error> {
    Ok((status, Html(template.render().map_err(internal)?)).into_response())
}

fn redirect(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, to.to_owned())]).into_response()
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// The session token of a signed-in admin, or a redirect to the login page.
fn session(app: &App, headers: &HeaderMap) -> Result<String, Response> {
    let token = cookie(headers, app.config.cookie_name()).ok_or_else(|| redirect("/login"))?;
    let hash = auth::digest(&[token.as_bytes()]);
    match app.db().session_valid(&hash, now()) {
        Ok(true) => Ok(token.to_owned()),
        Ok(false) => Err(redirect("/login")),
        Err(e) => Err(internal(e).into_response()),
    }
}

/// Signed in, and the form carries the token of that session.
fn session_csrf(app: &App, headers: &HeaderMap, csrf: &str) -> Result<String, Response> {
    let token = session(app, headers)?;
    if !auth::same(&auth::csrf_token(&token), csrf) {
        return Err(Error(StatusCode::FORBIDDEN).into_response());
    }
    Ok(token)
}

macro_rules! require {
    ($check:expr) => {
        match $check {
            Ok(token) => token,
            Err(response) => return Ok(response),
        }
    };
}

/// X-Forwarded-For is only read when the peer is the trusted proxy; its last
/// entry is the one that proxy added.
fn client_ip(config: &Config, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    if !config.trusted_proxy.is_some_and(|net| net.contains(peer)) {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(peer)
}

fn login_page(app: &App, status: StatusCode, error: &'static str) -> Result<Response, Error> {
    let admin = app.db().admin().map_err(internal)?;
    let mfa = admin.is_some_and(|a| a.totp_secret.is_some());
    page(status, LoginPage { mfa, error })
}

async fn login_form(State(app): Shared) -> Result<Response, Error> {
    if app.db().admin().map_err(internal)?.is_none() {
        return Ok(redirect("/setup"));
    }
    login_page(&app, StatusCode::OK, "")
}

/// Runs Argon2 off the async thread, one at a time.
async fn argon2<T: Send + 'static>(
    app: &App,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Error> {
    let permit = app
        .hashing
        .clone()
        .acquire_owned()
        .await
        .map_err(internal)?;
    // The permit moves with the work, so a timeout cannot release it early.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(internal)
}

/// Opens a session and redirects to `to`.
fn sign_in(app: &App, to: &str) -> Result<Response, Error> {
    let token = auth::hex(&auth::random::<32>().map_err(internal)?);
    let hash = auth::digest(&[token.as_bytes()]);
    app.db()
        .add_session(&hash, now(), now() + SESSION_SECONDS)
        .map_err(internal)?;
    let cookie = app.config.cookie(&token, SESSION_SECONDS);
    Ok(([(header::SET_COOKIE, cookie)], redirect(to)).into_response())
}

async fn setup_form(State(app): Shared) -> Result<Response, Error> {
    if app.db().admin().map_err(internal)?.is_some() {
        return Ok(redirect("/login"));
    }
    page(StatusCode::OK, SetupPage { error: "" })
}

#[derive(Deserialize)]
struct NewAccount {
    username: String,
    password: String,
    repeat: String,
}

/// Open only until the admin exists: the first visitor becomes the admin.
async fn setup(State(app): Shared, Form(form): Form<NewAccount>) -> Result<Response, Error> {
    if app.db().admin().map_err(internal)?.is_some() {
        return Err(Error(StatusCode::FORBIDDEN));
    }
    let username = form.username.trim().to_owned();
    let mut error = auth::check_new_account(&username, &form.password).err();
    if error.is_none() && form.password != form.repeat {
        error = Some("Passwords do not match");
    }
    if let Some(error) = error {
        return page(StatusCode::BAD_REQUEST, SetupPage { error });
    }
    let password = form.password;
    let hash = argon2(&app, move || auth::hash_password(&password))
        .await?
        .map_err(internal)?;
    if !app.db().create_admin(&username, &hash).map_err(internal)? {
        return Err(Error(StatusCode::FORBIDDEN));
    }
    sign_in(&app, "/")
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
    #[serde(default)]
    code: String,
}

async fn login(
    State(app): Shared,
    Extension(peer): Extension<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Credentials>,
) -> Result<Response, Error> {
    let ip = client_ip(&app.config, peer.ip(), &headers);
    if !app.limiter().attempt(ip, Instant::now()) {
        return login_page(
            &app,
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts, try again later",
        );
    }
    let Some(admin) = app.db().admin().map_err(internal)? else {
        return Ok(redirect("/setup"));
    };
    let (password, hash) = (form.password, admin.password_hash);
    let password_ok = argon2(&app, move || auth::verify_password(&password, &hash)).await?;

    let mut ok = password_ok && form.username == admin.username;
    if let (true, Some(secret)) = (ok, &admin.totp_secret) {
        ok = match auth::totp_match(secret, form.code.trim(), now() as u64) {
            Some(step) => app.db().use_totp_step(step).map_err(internal)?,
            None => false,
        };
    }
    if !ok {
        return login_page(&app, StatusCode::UNAUTHORIZED, "Wrong credentials");
    }

    app.limiter().reset(ip);
    sign_in(&app, "/")
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn logout(
    State(app): Shared,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Result<Response, Error> {
    let token = require!(session_csrf(&app, &headers, &form.csrf));
    app.db()
        .delete_session(&auth::digest(&[token.as_bytes()]))
        .map_err(internal)?;
    let cookie = app.config.cookie("", 0);
    Ok(([(header::SET_COOKIE, cookie)], redirect("/login")).into_response())
}

#[derive(Deserialize)]
struct LinkForm {
    csrf: String,
    name: String,
    #[serde(default)]
    enabled: String,
    #[serde(default)]
    ecc: String,
    #[serde(default)]
    expires: String,
}

/// The common fields and those of the kind.
type Submitted = (LinkForm, Fields);

/// Checks a submitted link and returns the content and expiry to store.
fn check(app: &App, kind: &str, form: &Submitted) -> Result<(String, Option<String>), Failure> {
    let (common, fields) = form;
    let name = common.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME {
        return Err(Failure::Invalid("Name must be 1 to 100 characters"));
    }
    if !["", "L", "M", "Q", "H"].contains(&common.ecc.as_str()) {
        return Err(Failure::Invalid("Unknown error correction level"));
    }
    let content = fields
        .encode(kind, &app.config.base)
        .map_err(Failure::Invalid)?;
    // A printed Wi-Fi code cannot expire.
    let expires = Some(common.expires.trim()).filter(|e| !e.is_empty() && kind != "wifi");
    if let Some(date) = expires {
        let valid = date.len() == 10 && app.db().valid_date(date).map_err(Failure::internal)?;
        if !valid {
            return Err(Failure::Invalid("Invalid expiry date"));
        }
    }
    Ok((content, expires.map(str::to_owned)))
}

enum Failure {
    Invalid(&'static str),
    Internal(Error),
}

impl Failure {
    fn internal(e: impl std::fmt::Display) -> Self {
        Self::Internal(internal(e))
    }
}

fn kind_of(name: &str) -> Result<&'static str, Error> {
    KINDS
        .into_iter()
        .find(|k| *k == name)
        .ok_or(Error(StatusCode::NOT_FOUND))
}

fn new_page(
    token: &str,
    status: StatusCode,
    kind: &'static str,
    form: Submitted,
    error: &'static str,
) -> Result<Response, Error> {
    let (common, f) = form;
    let csrf = auth::csrf_token(token);
    let page_data = NewPage {
        kind,
        name: common.name,
        f,
        ecc: common.ecc,
        expires: common.expires,
        csrf,
        error,
    };
    page(status, page_data)
}

fn edit_page(
    app: &App,
    token: &str,
    id: i64,
    status: StatusCode,
    error: &'static str,
) -> Result<Response, Error> {
    let link = app.db().link(id).map_err(internal)?;
    let link = link.ok_or(Error(StatusCode::NOT_FOUND))?;
    let page_data = EditPage {
        kind: link.kind.clone(),
        name: link.name.clone(),
        f: Fields::decode(&link.kind, &link.url),
        ecc: link.ecc.clone(),
        expires: link.expires.clone().unwrap_or_default(),
        public: format!("{}r/{}", app.config.base, link.code),
        csrf: auth::csrf_token(token),
        link,
        error,
    };
    page(status, page_data)
}

async fn list(State(app): Shared, headers: HeaderMap) -> Result<Response, Error> {
    let token = require!(session(&app, &headers));
    let page_data = LinksPage {
        links: app.db().links().map_err(internal)?,
        base: app.config.base.as_str().to_owned(),
        csrf: auth::csrf_token(&token),
    };
    page(StatusCode::OK, page_data)
}

async fn new_form(
    State(app): Shared,
    Path(kind): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let token = require!(session(&app, &headers));
    let empty = LinkForm {
        csrf: String::new(),
        name: String::new(),
        enabled: String::new(),
        ecc: "M".to_owned(),
        expires: String::new(),
    };
    let form = (empty, Fields::default());
    new_page(&token, StatusCode::OK, kind_of(&kind)?, form, "")
}

/// Reads the common fields and the kind's own from the same body.
fn parse(body: &[u8]) -> Result<Submitted, Error> {
    let read = |e| {
        let _: serde::de::value::Error = e;
        Error(StatusCode::UNPROCESSABLE_ENTITY)
    };
    let pairs = || url::form_urlencoded::parse(body);
    let common =
        LinkForm::deserialize(serde::de::value::MapDeserializer::new(pairs())).map_err(read)?;
    let fields =
        Fields::deserialize(serde::de::value::MapDeserializer::new(pairs())).map_err(read)?;
    Ok((common, fields))
}

async fn create(
    State(app): Shared,
    Path(kind): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let form = parse(&body)?;
    let token = require!(session_csrf(&app, &headers, &form.0.csrf));
    let kind = kind_of(&kind)?;
    let (content, expires) = match check(&app, kind, &form) {
        Ok(checked) => checked,
        Err(Failure::Invalid(message)) => {
            return new_page(&token, StatusCode::BAD_REQUEST, kind, form, message);
        }
        Err(Failure::Internal(error)) => return Err(error),
    };
    let code = auth::short_code().map_err(internal)?;
    let entry = Entry {
        name: form.0.name.trim(),
        content: &content,
        ecc: if form.0.ecc.is_empty() {
            "M"
        } else {
            &form.0.ecc
        },
        expires: expires.as_deref(),
    };
    app.db().add_link(&code, kind, &entry).map_err(internal)?;
    Ok(redirect("/"))
}

async fn edit(
    State(app): Shared,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let token = require!(session(&app, &headers));
    edit_page(&app, &token, id, StatusCode::OK, "")
}

async fn update(
    State(app): Shared,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let form = parse(&body)?;
    let token = require!(session_csrf(&app, &headers, &form.0.csrf));
    let link = app.db().link(id).map_err(internal)?;
    let link = link.ok_or(Error(StatusCode::NOT_FOUND))?;
    // The kind is fixed: a printed code cannot change its nature.
    let (content, expires) = match check(&app, &link.kind, &form) {
        Ok(checked) => checked,
        Err(Failure::Invalid(message)) => {
            return edit_page(&app, &token, id, StatusCode::BAD_REQUEST, message);
        }
        Err(Failure::Internal(error)) => return Err(error),
    };
    let entry = Entry {
        name: form.0.name.trim(),
        content: &content,
        ecc: if form.0.ecc.is_empty() {
            &link.ecc
        } else {
            &form.0.ecc
        },
        expires: expires.as_deref(),
    };
    let enabled = !form.0.enabled.is_empty();
    if !app
        .db()
        .update_link(id, &entry, enabled)
        .map_err(internal)?
    {
        return Err(Error(StatusCode::NOT_FOUND));
    }
    Ok(redirect("/"))
}

async fn delete(
    State(app): Shared,
    Path(id): Path<i64>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Result<Response, Error> {
    require!(session_csrf(&app, &headers, &form.csrf));
    if !app.db().delete_link(id).map_err(internal)? {
        return Err(Error(StatusCode::NOT_FOUND));
    }
    Ok(redirect("/"))
}

async fn qr(
    State(app): Shared,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    require!(session(&app, &headers));
    let link = app.db().link(id).map_err(internal)?;
    let link = link.ok_or(Error(StatusCode::NOT_FOUND))?;
    let payload = if link.kind == "wifi" {
        Fields::decode(&link.kind, &link.url).wifi_payload()
    } else {
        format!("{}r/{}", app.config.base, link.code)
    };
    let svg = content::qr_code(&payload, &link.ecc)
        .map_err(internal)?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(256, 256)
        .build();
    Ok(([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response())
}

async fn scan(
    State(app): Shared,
    Path(code): Path<String>,
    method: Method,
) -> Result<Response, Error> {
    let found = app
        .db()
        .resolve(&code, method == Method::GET)
        .map_err(internal)?;
    let (kind, stored) = found.ok_or(Error(StatusCode::NOT_FOUND))?;
    let mut response = match kind.as_str() {
        "text" => page(StatusCode::OK, TextPage { text: stored })?,
        "contact" => (
            [
                (header::CONTENT_TYPE, "text/vcard; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"contact.vcf\"",
                ),
            ],
            Fields::decode(&kind, &stored).vcard(),
        )
            .into_response(),
        _ => {
            // Validated again: BASE_URL may have changed since it was saved.
            let location = target::validate(&stored, &app.config.base)
                .map_err(|_| Error(StatusCode::NOT_FOUND))?;
            (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
        }
    };
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

fn settings_page(
    app: &App,
    token: &str,
    status: StatusCode,
    enrolment: Option<(String, String)>,
    error: &'static str,
) -> Result<Response, Error> {
    let admin = app.db().admin().map_err(internal)?;
    let mfa = admin.is_some_and(|a| a.totp_secret.is_some());
    let csrf = auth::csrf_token(token);
    page(
        status,
        SettingsPage {
            csrf,
            mfa,
            enrolment,
            error,
        },
    )
}

async fn settings(State(app): Shared, headers: HeaderMap) -> Result<Response, Error> {
    let token = require!(session(&app, &headers));
    settings_page(&app, &token, StatusCode::OK, None, "")
}

#[derive(Deserialize)]
struct MfaForm {
    csrf: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

/// Asks for the password again, so that a stolen session cannot change MFA.
async fn confirm_password(app: &App, ip: IpAddr, password: String) -> Result<bool, Error> {
    if !app.limiter().attempt(ip, Instant::now()) {
        return Ok(false);
    }
    let Some(admin) = app.db().admin().map_err(internal)? else {
        return Ok(false);
    };
    let hash = admin.password_hash;
    let ok = argon2(app, move || auth::verify_password(&password, &hash)).await?;
    if ok {
        app.limiter().reset(ip);
    }
    Ok(ok)
}

async fn mfa_start(
    State(app): Shared,
    Extension(peer): Extension<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<MfaForm>,
) -> Result<Response, Error> {
    let token = require!(session_csrf(&app, &headers, &form.csrf));
    let ip = client_ip(&app.config, peer.ip(), &headers);
    if !confirm_password(&app, ip, form.password).await? {
        let error = "Wrong password, or too many attempts";
        return settings_page(&app, &token, StatusCode::UNAUTHORIZED, None, error);
    }
    let secret = auth::random::<20>().map_err(internal)?;
    *app.pending_mfa() = Some((auth::digest(&[token.as_bytes()]), secret));
    settings_page(&app, &token, StatusCode::OK, Some(enrolment(&secret)?), "")
}

fn enrolment(secret: &[u8]) -> Result<(String, String), Error> {
    let key = auth::base32(secret);
    let uri = format!("otpauth://totp/qrumb?secret={key}&issuer=qrumb");
    let svg = qrcode::QrCode::new(uri)
        .map_err(internal)?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(220, 220)
        .build();
    // Drop the XML declaration: the image is inlined in the page.
    let start = svg.find("<svg").unwrap_or(0);
    Ok((svg[start..].to_owned(), key))
}

async fn mfa_enable(
    State(app): Shared,
    headers: HeaderMap,
    Form(form): Form<MfaForm>,
) -> Result<Response, Error> {
    let token = require!(session_csrf(&app, &headers, &form.csrf));
    let owner = auth::digest(&[token.as_bytes()]);
    let pending = *app.pending_mfa();
    let Some((_, secret)) = pending.filter(|(session, _)| *session == owner) else {
        return Ok(redirect("/settings"));
    };
    let Some(step) = auth::totp_match(&secret, form.code.trim(), now() as u64) else {
        let error = "Wrong code, try the next one";
        let shown = Some(enrolment(&secret)?);
        return settings_page(&app, &token, StatusCode::BAD_REQUEST, shown, error);
    };
    // Closes every session, then this browser gets a new one.
    app.db().set_totp(Some(&secret), step).map_err(internal)?;
    *app.pending_mfa() = None;
    sign_in(&app, "/settings")
}

async fn mfa_disable(
    State(app): Shared,
    Extension(peer): Extension<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<MfaForm>,
) -> Result<Response, Error> {
    let token = require!(session_csrf(&app, &headers, &form.csrf));
    let ip = client_ip(&app.config, peer.ip(), &headers);
    let mut ok = confirm_password(&app, ip, form.password).await?;
    if ok {
        let admin = app.db().admin().map_err(internal)?;
        ok = match admin.and_then(|a| a.totp_secret) {
            Some(secret) => match auth::totp_match(&secret, form.code.trim(), now() as u64) {
                Some(step) => app.db().use_totp_step(step).map_err(internal)?,
                None => false,
            },
            None => false,
        };
    }
    if !ok {
        let error = "Wrong password or code (each code works only once)";
        return settings_page(&app, &token, StatusCode::UNAUTHORIZED, None, error);
    }
    app.db().set_totp(None, 0).map_err(internal)?;
    sign_in(&app, "/settings")
}

/// Browsers send Origin on every POST: refuse other sites, login included.
async fn same_origin(State(app): Shared, request: Request, next: Next) -> Response {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let origin = app.config.base.origin().ascii_serialization();
        let sent = request.headers().get(header::ORIGIN);
        if sent.is_none_or(|o| o.as_bytes() != origin.as_bytes()) {
            return Error(StatusCode::FORBIDDEN).into_response();
        }
    }
    next.run(request).await
}

async fn harden(request: Request, next: Next) -> Response {
    let mut response = match tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await {
        Ok(response) => response,
        Err(_) => Error(StatusCode::REQUEST_TIMEOUT).into_response(),
    };
    // axum's plain-text rejections describe the expected input: replace them.
    let status = response.status();
    let plain = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes().starts_with(b"text/plain"));
    if plain && status.is_client_error() {
        response = Error(status).into_response();
    }
    const HEADERS: [(&str, &str); 5] = [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; \
             frame-ancestors 'none'; base-uri 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        // Not no-referrer: that would make browsers send `Origin: null`.
        ("referrer-policy", "same-origin"),
        ("strict-transport-security", "max-age=31536000"),
        ("cache-control", "no-store"),
    ];
    for (name, value) in HEADERS {
        response
            .headers_mut()
            .entry(HeaderName::from_static(name))
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

/// The caller must add the peer address as an `Extension<SocketAddr>`.
pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(list))
        .route("/login", get(login_form).post(login))
        .route("/logout", post(logout))
        .route("/setup", get(setup_form).post(setup))
        .route("/settings", get(settings))
        .route("/settings/mfa/start", post(mfa_start))
        .route("/settings/mfa/enable", post(mfa_enable))
        .route("/settings/mfa/disable", post(mfa_disable))
        .route("/new/{kind}", get(new_form).post(create))
        .route("/links/{id}", get(edit).post(update))
        .route("/links/{id}/delete", post(delete))
        .route("/links/{id}/qr.svg", get(qr))
        .route("/r/{code}", get(scan))
        .route("/health", get(|| async { "ok" }))
        .route(
            "/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("../templates/style.css"),
                )
            }),
        )
        .layer(middleware::from_fn_with_state(app.clone(), same_origin))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(harden))
        .with_state(app)
}
