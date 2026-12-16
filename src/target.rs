//! Validation of redirect targets.

use url::Url;

pub const MAX_LEN: usize = 2048;

/// Returns the ASCII form of `raw`, safe to put in a `Location` header.
pub fn validate(raw: &str, base: &Url) -> Result<String, &'static str> {
    if raw.len() > MAX_LEN {
        return Err("URL too long");
    }
    // The parser silently drops tabs and newlines: refuse them instead.
    if raw.chars().any(char::is_control) {
        return Err("URL contains control characters");
    }
    let url = Url::parse(raw).map_err(|_| "Invalid URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Only http and https URLs are allowed");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL must not contain credentials");
    }
    let host = url.host_str().ok_or("URL has no host")?;
    let base_host = base.host_str().unwrap_or_default();
    let same_host = host.trim_end_matches('.') == base_host.trim_end_matches('.');
    let (port, base_port) = (url.port_or_known_default(), base.port_or_known_default());
    let web = |p: Option<u16>| matches!(p, Some(80 | 443));
    if same_host && (port == base_port || web(port) && web(base_port)) {
        return Err("URL must not point back to qrumb");
    }
    if url.as_str().len() > MAX_LEN {
        return Err("URL too long");
    }
    Ok(url.into())
}
