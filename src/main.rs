#![forbid(unsafe_code)]

use axum::Extension;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use qrumb::{App, Config, auth, db::Db};
use std::{
    env,
    error::Error,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
};

const PORT: u16 = 8080;
const MAX_CONNECTIONS: usize = 128;
const MIN_PASSWORD: usize = 12;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] | ["serve"] => serve(),
        ["admin", "create"] => create_admin(),
        ["admin", "mfa"] => enable_mfa(),
        ["admin", "mfa", "--disable"] => disable_mfa(),
        ["healthcheck"] => healthcheck(),
        _ => {
            Err("usage: qrumb [serve | admin create | admin mfa [--disable] | healthcheck]".into())
        }
    };
    if let Err(e) = result {
        eprintln!("qrumb: {e}");
        std::process::exit(1);
    }
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn open_db() -> Result<Db> {
    let path = PathBuf::from(var("DATABASE_PATH").unwrap_or_else(|| "/data/qrumb.db".into()));
    Ok(Db::open(&path)?)
}

fn serve() -> Result {
    let base = var("BASE_URL").ok_or("BASE_URL is required")?;
    let insecure = match var("ALLOW_INSECURE_HTTP").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err("ALLOW_INSECURE_HTTP must be true or false".into()),
    };
    let config = Config::new(&base, var("TRUSTED_PROXY").as_deref(), insecure)?;
    if insecure {
        eprintln!("WARNING: ALLOW_INSECURE_HTTP is on, passwords and cookies travel unencrypted");
    }
    let app = App::new(config, open_db()?);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()?
        .block_on(listen(app))
}

// Not `axum::serve`: it sets no timeout on reading request headers.
async fn listen(app: Arc<App>) -> Result {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)).await?;
    let router = qrumb::router(app);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // PID 1 ignores signals without a handler.
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    eprintln!("qrumb listening on port {PORT}");
    let accept = async {
        loop {
            let slot = slots.clone().acquire_owned().await?;
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    eprintln!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let service = TowerToHyperService::new(router.clone().layer(Extension(peer)));
            tokio::spawn(async move {
                let _slot = slot;
                // Errors here are clients going away or timing out.
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .max_buf_size(16 * 1024)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), tokio::sync::AcquireError>(())
    };
    tokio::select! {
        r = accept => r?,
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    Ok(())
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn create_admin() -> Result {
    let db = open_db()?;
    if db.admin()?.is_some() {
        println!("An admin exists: its credentials will be replaced and sessions closed.");
    }
    let username = prompt("Username")?;
    if username.is_empty() || username.chars().count() > 64 {
        return Err("username must be 1 to 64 characters".into());
    }
    let password = rpassword::prompt_password("Password: ")?;
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("password must be at least {MIN_PASSWORD} characters").into());
    }
    if rpassword::prompt_password("Repeat password: ")? != password {
        return Err("passwords do not match".into());
    }
    let hash = auth::hash_password(&password).map_err(|e| e.to_string())?;
    db.set_admin(&username, &hash)?;
    println!("Admin saved.");
    Ok(())
}

fn enable_mfa() -> Result {
    let db = open_db()?;
    let admin = db.admin()?.ok_or("create the admin first")?;
    let secret = auth::random::<20>()?;
    let encoded = auth::base32(&secret);
    let uri = format!("otpauth://totp/qrumb?secret={encoded}&issuer=qrumb");
    let code = qrcode::QrCode::new(&uri).map_err(|e| e.to_string())?;
    // Colours swapped so that the code reads correctly on a dark terminal.
    use qrcode::render::unicode::Dense1x2;
    let image = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build();
    println!(
        "Scan with your authenticator app ({}):\n{image}",
        admin.username
    );
    println!("Or type this key: {encoded}");
    let typed = prompt("6-digit code")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let step = auth::totp_match(&secret, &typed, now).ok_or("wrong code, MFA not changed")?;
    db.set_totp(Some(&secret), step)?;
    println!("MFA enabled.");
    Ok(())
}

fn disable_mfa() -> Result {
    open_db()?.set_totp(None, 0)?;
    println!("MFA disabled.");
    Ok(())
}

fn healthcheck() -> Result {
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, PORT).into(), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut status = [0; 12];
    stream.read_exact(&mut status)?;
    if &status != b"HTTP/1.1 200" {
        return Err("unhealthy".into());
    }
    Ok(())
}
