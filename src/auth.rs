//! Passwords, tokens, TOTP and login rate limiting.

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use blake2::{Blake2b, Digest, digest::consts::U32};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::{
    collections::HashMap,
    fmt::Write,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, Instant},
};

const CODE_ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const CODE_LEN: usize = 8;

const MAX_ATTEMPTS: u32 = 5;
const WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_TRACKED: usize = 1024;

pub const MIN_PASSWORD: usize = 12;

/// Rules for a new admin account.
pub fn check_new_account(username: &str, password: &str) -> Result<(), &'static str> {
    if username.is_empty() || username.chars().count() > 64 {
        return Err("Username must be 1 to 64 characters");
    }
    if password.chars().count() < MIN_PASSWORD {
        return Err("Password must be at least 12 characters");
    }
    Ok(())
}

/// Argon2id with the crate defaults (m=19 MiB, t=2, p=1), the OWASP minimum.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string())
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

pub fn random<const N: usize>() -> Result<[u8; N], getrandom::Error> {
    let mut buf = [0; N];
    getrandom::fill(&mut buf)?;
    Ok(buf)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Unbiased random short code.
pub fn short_code() -> Result<String, getrandom::Error> {
    let mut code = String::with_capacity(CODE_LEN);
    while code.len() < CODE_LEN {
        let [b] = random::<1>()?;
        // 248 = 4 * 62: larger values would favour the first letters.
        if b < 248 {
            code.push(char::from(CODE_ALPHABET[usize::from(b % 62)]));
        }
    }
    Ok(code)
}

pub fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// CSRF token bound to the session token; nothing extra to store.
pub fn csrf_token(session: &str) -> String {
    hex(&digest(&[b"csrf", session.as_bytes()]))
}

/// Constant-time comparison.
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// RFC 6238 code (HMAC-SHA1, 30 s steps, 6 digits).
pub fn totp(secret: &[u8], step: u64) -> Option<String> {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let offset = usize::from(out[19] & 0x0f);
    let word = u32::from_be_bytes(out[offset..offset + 4].try_into().ok()?);
    Some(format!("{:06}", (word & 0x7fff_ffff) % 1_000_000))
}

/// Time step matching `code`, allowing one step of clock drift.
pub fn totp_match(secret: &[u8], code: &str, now: u64) -> Option<u64> {
    let step = now / 30;
    (step.saturating_sub(1)..=step + 1).find(|&s| totp(secret, s).is_some_and(|c| same(&c, code)))
}

pub fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(acc >> bits) as usize & 31]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(acc << (5 - bits)) as usize & 31]));
    }
    out
}

/// An address or a subnet, such as `172.18.0.0/16`.
#[derive(Clone, Copy)]
pub struct Net {
    addr: IpAddr,
    prefix: u32,
}

impl std::str::FromStr for Net {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| "invalid address")?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.parse().map_err(|_| "invalid prefix")?,
            None => max,
        };
        // A /0 would trust X-Forwarded-For from anyone.
        if prefix == 0 || prefix > max {
            return Err("invalid prefix");
        }
        Ok(Self { addr, prefix })
    }
}

impl Net {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (a.to_bits() ^ b.to_bits()) >> (32 - self.prefix) == 0
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (a.to_bits() ^ b.to_bits()) >> (128 - self.prefix) == 0
            }
            _ => false,
        }
    }
}

/// Login attempts per client, kept in memory only.
#[derive(Default)]
pub struct Limiter(HashMap<IpAddr, (u32, Instant)>);

impl Limiter {
    // One IPv6 user usually controls a whole /64.
    fn key(ip: IpAddr) -> IpAddr {
        match ip.to_canonical() {
            IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0 << 64)).into(),
            v4 => v4,
        }
    }

    /// Counts an attempt. False once the client has used them all.
    pub fn attempt(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.0
            .retain(|_, (_, start)| now.duration_since(*start) < WINDOW);
        let key = Self::key(ip);
        if self.0.len() >= MAX_TRACKED && !self.0.contains_key(&key) {
            let oldest = self.0.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.0.remove(&oldest);
            }
        }
        let entry = self.0.entry(key).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.0 <= MAX_ATTEMPTS
    }

    pub fn reset(&mut self, ip: IpAddr) {
        self.0.remove(&Self::key(ip));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(totp(secret, 59 / 30).as_deref(), Some("287082"));
        assert_eq!(totp(secret, 1_111_111_109 / 30).as_deref(), Some("081804"));
        assert_eq!(base32(secret), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn subnets() {
        let net: Net = "172.18.0.0/16".parse().unwrap();
        assert!(net.contains("172.18.9.9".parse().unwrap()));
        assert!(!net.contains("172.19.0.1".parse().unwrap()));
        assert!("10.0.0.1/0".parse::<Net>().is_err());
    }
}
