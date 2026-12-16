//! What a QR code holds: a link, Wi-Fi access, a contact or a text.
//!
//! Wi-Fi is static: the phone reads it from the image itself. The other kinds
//! are dynamic: the image holds a qrumb address.

use crate::target;
use qrcode::{EcLevel, QrCode, types::QrError};
use serde::Deserialize;
use url::{Url, form_urlencoded};

pub const KINDS: [&str; 4] = ["url", "wifi", "contact", "text"];
const MAX_TEXT: usize = 2000;
const MAX_FIELD: usize = 200;

/// Form fields of every kind; each kind uses its own.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Fields {
    pub url: String,
    pub text: String,
    pub ssid: String,
    pub password: String,
    pub security: String,
    pub hidden: String,
    pub full_name: String,
    pub phone: String,
    pub email: String,
    pub organisation: String,
    pub website: String,
}

impl Fields {
    /// Rebuilds the fields from what `encode` stored.
    pub fn decode(kind: &str, stored: &str) -> Self {
        let mut f = Self::default();
        match kind {
            "url" => f.url = stored.to_owned(),
            "text" => f.text = stored.to_owned(),
            _ => {
                for (key, value) in form_urlencoded::parse(stored.as_bytes()) {
                    let value = value.into_owned();
                    match key.as_ref() {
                        "ssid" => f.ssid = value,
                        "password" => f.password = value,
                        "security" => f.security = value,
                        "hidden" => f.hidden = value,
                        "full_name" => f.full_name = value,
                        "phone" => f.phone = value,
                        "email" => f.email = value,
                        "organisation" => f.organisation = value,
                        "website" => f.website = value,
                        _ => {}
                    }
                }
            }
        }
        f
    }

    /// Checks the fields of `kind` and returns the string to store.
    pub fn encode(&self, kind: &str, base: &Url) -> Result<String, &'static str> {
        let mut pairs = form_urlencoded::Serializer::new(String::new());
        match kind {
            "url" => {
                let url = self.url.trim();
                target::validate(url, base)?;
                return Ok(url.to_owned());
            }
            "text" => {
                let text = self.text.trim().replace("\r\n", "\n");
                if text.is_empty() || text.chars().count() > MAX_TEXT {
                    return Err("Text must be 1 to 2000 characters");
                }
                if text
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
                {
                    return Err("Text contains control characters");
                }
                return Ok(text);
            }
            "wifi" => {
                if self.ssid.is_empty() || self.ssid.len() > 32 {
                    return Err("Network name must be 1 to 32 bytes");
                }
                match self.security.as_str() {
                    "nopass" => {}
                    "WPA" if (8..=63).contains(&self.password.len()) => {}
                    "WPA" => return Err("A WPA password has 8 to 63 characters"),
                    _ => return Err("Unknown security type"),
                }
                clean(&[&self.ssid, &self.password])?;
                pairs.append_pair("ssid", &self.ssid);
                pairs.append_pair("security", &self.security);
                if self.security != "nopass" {
                    pairs.append_pair("password", &self.password);
                }
                if !self.hidden.is_empty() {
                    pairs.append_pair("hidden", "on");
                }
            }
            "contact" => {
                let fields = [
                    ("full_name", self.full_name.trim()),
                    ("phone", self.phone.trim()),
                    ("email", self.email.trim()),
                    ("organisation", self.organisation.trim()),
                    ("website", self.website.trim()),
                ];
                if fields[0].1.is_empty() {
                    return Err("A contact needs a name");
                }
                clean(&fields.map(|(_, v)| v))?;
                pairs.extend_pairs(fields.iter().filter(|(_, v)| !v.is_empty()));
            }
            _ => return Err("Unknown type"),
        }
        Ok(pairs.finish())
    }

    /// The string a phone reads to join the network.
    pub fn wifi_payload(&self) -> String {
        let escape = |s: &str| {
            s.chars().fold(String::new(), |mut out, c| {
                if matches!(c, '\\' | ';' | ',' | ':' | '"') {
                    out.push('\\');
                }
                out.push(c);
                out
            })
        };
        let mut out = format!("WIFI:T:{};S:{};", self.security, escape(&self.ssid));
        if self.security != "nopass" {
            out += &format!("P:{};", escape(&self.password));
        }
        if !self.hidden.is_empty() {
            out += "H:true;";
        }
        out + ";"
    }

    /// vCard 3.0 file for a contact.
    pub fn vcard(&self) -> String {
        let escape = |s: &str| {
            s.replace('\\', "\\\\")
                .replace(';', "\\;")
                .replace(',', "\\,")
        };
        let name = escape(&self.full_name);
        let mut out = format!("BEGIN:VCARD\r\nVERSION:3.0\r\nN:{name};;;;\r\nFN:{name}\r\n");
        for (key, value) in [
            ("TEL", &self.phone),
            ("EMAIL", &self.email),
            ("ORG", &self.organisation),
            ("URL", &self.website),
        ] {
            if !value.is_empty() {
                out += &format!("{key}:{}\r\n", escape(value));
            }
        }
        out + "END:VCARD\r\n"
    }
}

/// Short single-line values only.
fn clean(values: &[&str]) -> Result<(), &'static str> {
    if values.iter().any(|v| v.chars().count() > MAX_FIELD) {
        return Err("A field is too long");
    }
    if values.iter().any(|v| v.chars().any(char::is_control)) {
        return Err("A field contains control characters");
    }
    Ok(())
}

/// Builds the QR code at the chosen error correction level.
pub fn qr_code(payload: &str, ecc: &str) -> Result<QrCode, QrError> {
    let level = match ecc {
        "L" => EcLevel::L,
        "Q" => EcLevel::Q,
        "H" => EcLevel::H,
        _ => EcLevel::M,
    };
    QrCode::with_error_correction_level(payload, level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_and_vcard_escaping() {
        let f = Fields {
            ssid: "my;net".into(),
            password: r#"a:b,c\d"e"#.into(),
            security: "WPA".into(),
            ..Fields::default()
        };
        assert_eq!(
            f.wifi_payload(),
            r#"WIFI:T:WPA;S:my\;net;P:a\:b\,c\\d\"e;;"#
        );
        let f = Fields {
            full_name: "Ada; Lovelace".into(),
            ..Fields::default()
        };
        assert!(f.vcard().contains("FN:Ada\\; Lovelace\r\n"));
    }
}
