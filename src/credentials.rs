use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use url::{Host, Url};

use crate::error::FetchError;

pub const REDACTED: &str = "[REDACTED]";

/// Headers that surfshield adds itself to requests for matching hosts.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// Same syntax as `denied_domains`; `*.example.com` covers example.com too.
    pub domains: Vec<String>,
    /// Values may reference environment variables as `${NAME}`.
    pub headers: BTreeMap<String, String>,
    /// Also inject over plain http. Off by default.
    #[serde(default)]
    pub allow_http: bool,
}

impl std::fmt::Debug for CredentialConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialConfig")
            .field("domains", &self.domains)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("allow_http", &self.allow_http)
            .finish()
    }
}

type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Clone)]
pub struct Credentials {
    rules: Vec<Rule>,
    env: EnvLookup,
}

#[derive(Clone)]
struct Rule {
    domains: Vec<Pattern>,
    allow_http: bool,
    headers: Vec<(HeaderName, Vec<Part>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Ip(IpAddr),
    Domain(String),
    /// The domain itself and all of its subdomains.
    Subdomains(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Env(String),
}

/// Secret strings to keep out of the output, in every form they are matched in.
#[derive(Clone, Default)]
pub struct Secrets {
    /// Longest first, so a full header value is not left half redacted by one of its parts.
    forms: Vec<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secrets({} forms)", self.forms.len())
    }
}

impl Secrets {
    pub fn new(secrets: impl IntoIterator<Item = String>) -> Self {
        let mut result = Self::default();
        for secret in secrets {
            result.push(secret);
        }
        result
    }

    pub fn is_empty(&self) -> bool {
        self.forms.is_empty()
    }

    pub fn push(&mut self, secret: String) {
        if secret.is_empty() {
            return;
        }
        let forms = [
            percent_encode(&secret, false),
            percent_encode(&secret, true),
            url::form_urlencoded::byte_serialize(secret.as_bytes()).collect(),
            secret,
        ];
        for form in forms {
            if !self.forms.contains(&form) {
                self.forms.push(form);
            }
        }
        self.forms.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    pub fn extend(&mut self, other: Secrets) {
        for form in other.forms {
            if !self.forms.contains(&form) {
                self.forms.push(form);
            }
        }
        self.forms.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    /// Replaces every occurrence of a secret, raw or percent-encoded.
    pub fn redact(&self, text: &str) -> String {
        let mut text = text.to_string();
        for form in &self.forms {
            if text.contains(form.as_str()) {
                text = text.replace(form.as_str(), REDACTED);
            }
        }
        text
    }

    /// For text that was cut off: also redacts a tail of at least four characters that
    /// is the start of a secret.
    pub fn redact_cut(&self, text: &str) -> String {
        let mut text = self.redact(text);
        let cut = self
            .forms
            .iter()
            .flat_map(|form| form.char_indices().skip(4).map(move |(i, _)| &form[..i]))
            .filter(|prefix| text.ends_with(*prefix))
            .map(str::len)
            .max();
        if let Some(len) = cut {
            text.truncate(text.len() - len);
            text.push_str(REDACTED);
        }
        text
    }

    pub fn redact_headers(&self, headers: &mut HeaderMap) {
        if self.is_empty() {
            return;
        }
        for value in headers.values_mut() {
            let original = String::from_utf8_lossy(value.as_bytes()).into_owned();
            let redacted = self.redact(&original);
            if redacted != original {
                *value = HeaderValue::from_str(&redacted)
                    .unwrap_or_else(|_| HeaderValue::from_static(REDACTED));
            }
        }
    }
}

fn percent_encode(text: &str, lowercase: bool) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else if lowercase {
            encoded.push_str(&format!("%{byte:02x}"));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Headers to add to one request, and the secret strings to keep out of the output.
#[derive(Debug, Default)]
pub struct Injection {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub secrets: Secrets,
}

impl Injection {
    /// Injected headers replace caller-supplied headers of the same name.
    pub fn apply(&self, headers: &mut HeaderMap) {
        for (name, _) in &self.headers {
            headers.remove(name);
        }
        for (name, value) in &self.headers {
            headers.append(name.clone(), value.clone());
        }
    }
}

impl Credentials {
    pub fn new(configs: &[CredentialConfig]) -> anyhow::Result<Self> {
        Self::with_env(configs, |name| std::env::var(name).ok())
    }

    pub fn with_env(
        configs: &[CredentialConfig],
        env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let rules = configs
            .iter()
            .map(Rule::parse)
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            rules,
            env: Arc::new(env),
        })
    }

    /// The first entry whose domains match the URL's host decides the headers.
    /// Only values that come from environment variables count as secrets.
    pub fn for_url(&self, url: &Url) -> Result<Injection, FetchError> {
        let Some(host) = url.host() else {
            return Ok(Injection::default());
        };
        let Some(rule) = self.rules.iter().find(|rule| {
            (rule.allow_http || url.scheme() == "https")
                && rule.domains.iter().any(|d| d.matches(&host))
        }) else {
            return Ok(Injection::default());
        };
        let host = host.to_string();

        let mut injection = Injection::default();
        for (name, parts) in &rule.headers {
            let mut value = String::new();
            let mut from_env = false;
            for part in parts {
                match part {
                    Part::Literal(text) => value.push_str(text),
                    Part::Env(var) => {
                        let secret =
                            (self.env)(var).filter(|v| !v.is_empty()).ok_or_else(|| {
                                FetchError::MissingCredential {
                                    host: host.clone(),
                                    var: var.clone(),
                                }
                            })?;
                        value.push_str(&secret);
                        injection.secrets.push(secret);
                        from_env = true;
                    }
                }
            }
            let mut header_value =
                HeaderValue::from_str(&value).map_err(|_| FetchError::InvalidCredential {
                    host: host.clone(),
                    header: name.to_string(),
                })?;
            header_value.set_sensitive(true);
            if from_env {
                injection.secrets.push(value);
            }
            injection.headers.push((name.clone(), header_value));
        }
        Ok(injection)
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("domains", &self.domains)
            .field("allow_http", &self.allow_http)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Rule {
    fn parse(config: &CredentialConfig) -> anyhow::Result<Self> {
        if config.domains.is_empty() {
            bail!("credentials entry needs at least one domain");
        }
        if config.headers.is_empty() {
            bail!(
                "credentials entry for {} needs at least one header",
                config.domains.join(", ")
            );
        }
        let domains = config
            .domains
            .iter()
            .map(String::as_str)
            .map(Pattern::parse)
            .collect::<anyhow::Result<_>>()?;
        let headers = config
            .headers
            .iter()
            .map(|(name, template)| {
                let header_name = HeaderName::from_bytes(name.trim().as_bytes())
                    .with_context(|| format!("invalid credentials header name {name:?}"))?;
                let parts = parse_template(template)
                    .with_context(|| format!("invalid value for credentials header {name:?}"))?;
                Ok((header_name, parts))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            domains,
            allow_http: config.allow_http,
            headers,
        })
    }
}

impl Pattern {
    /// Domains are converted to their ASCII (punycode) form; IPv6 may be written with
    /// or without brackets.
    fn parse(raw: &str) -> anyhow::Result<Self> {
        let pattern = raw.trim().trim_end_matches('.');
        let (wildcard, base) = match pattern.strip_prefix("*.") {
            Some(base) => (true, base),
            None => (false, pattern),
        };
        let host = match base.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Host::Ipv4(ip),
            Ok(IpAddr::V6(ip)) => Host::Ipv6(ip),
            Err(_) => {
                Host::parse(base).with_context(|| format!("invalid credentials domain {raw:?}"))?
            }
        };
        Ok(match (host, wildcard) {
            (Host::Domain(name), false) => Pattern::Domain(name),
            (Host::Domain(name), true) => Pattern::Subdomains(name),
            (Host::Ipv4(ip), false) => Pattern::Ip(ip.into()),
            (Host::Ipv6(ip), false) => Pattern::Ip(ip.into()),
            (_, true) => bail!("credentials domain {raw:?}: a wildcard cannot cover an IP address"),
        })
    }

    fn matches(&self, host: &Host<&str>) -> bool {
        match (self, host) {
            (Pattern::Ip(ip), Host::Ipv4(addr)) => *ip == IpAddr::V4(*addr),
            (Pattern::Ip(ip), Host::Ipv6(addr)) => *ip == IpAddr::V6(*addr),
            (Pattern::Domain(name), Host::Domain(domain)) => {
                domain.trim_end_matches('.').eq_ignore_ascii_case(name)
            }
            (Pattern::Subdomains(base), Host::Domain(domain)) => {
                let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                domain == *base
                    || domain
                        .strip_suffix(base.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
            _ => false,
        }
    }
}

fn parse_template(template: &str) -> anyhow::Result<Vec<Part>> {
    let mut parts = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("${") {
        if start > 0 {
            parts.push(Part::Literal(rest[..start].to_string()));
        }
        let after = &rest[start + 2..];
        let end = after.find('}').context("unclosed ${")?;
        let var = &after[..end];
        let valid = var
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            bail!("invalid environment variable name {var:?}");
        }
        parts.push(Part::Env(var.to_string()));
        rest = &after[end + 1..];
    }
    if !rest.is_empty() {
        parts.push(Part::Literal(rest.to_string()));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(domains: &[&str], headers: &[(&str, &str)]) -> CredentialConfig {
        CredentialConfig {
            domains: domains.iter().map(|d| d.to_string()).collect(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            allow_http: false,
        }
    }

    fn credentials(configs: &[CredentialConfig]) -> Credentials {
        Credentials::with_env(configs, |name| match name {
            "TOKEN" => Some("s3cret".into()),
            "EMPTY" => Some(String::new()),
            _ => None,
        })
        .unwrap()
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn secrets(values: &[&str]) -> Secrets {
        Secrets::new(values.iter().map(|v| v.to_string()))
    }

    #[test]
    fn templates() {
        assert_eq!(
            parse_template("Bearer ${TOKEN}").unwrap(),
            vec![Part::Literal("Bearer ".into()), Part::Env("TOKEN".into())]
        );
        assert_eq!(
            parse_template("${A}:${B_2}").unwrap(),
            vec![
                Part::Env("A".into()),
                Part::Literal(":".into()),
                Part::Env("B_2".into())
            ]
        );
        assert_eq!(
            parse_template("cost $5").unwrap(),
            vec![Part::Literal("cost $5".into())]
        );
        for bad in ["${TOKEN", "${}", "${1X}", "${A-B}"] {
            assert!(parse_template(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn injects_for_matching_https_hosts_only() {
        let creds = credentials(&[config(
            &["*.slack.com"],
            &[("Authorization", "Bearer ${TOKEN}")],
        )]);
        for matching in ["https://slack.com/api", "https://files.SLACK.com./x"] {
            let injection = creds.for_url(&url(matching)).unwrap();
            assert_eq!(injection.headers.len(), 1, "{matching}");
            assert_eq!(injection.headers[0].1, "Bearer s3cret");
            assert!(injection.headers[0].1.is_sensitive());
        }
        for other in [
            "https://notslack.com/",
            "https://slack.com.evil.example/",
            "http://slack.com/",
        ] {
            assert!(
                creds.for_url(&url(other)).unwrap().headers.is_empty(),
                "{other}"
            );
        }
    }

    #[test]
    fn matches_ip_and_international_hosts() {
        let creds = credentials(&[config(
            &["::1", "[::2]", "10.0.0.1", "*.bücher.example"],
            &[("X-Key", "${TOKEN}")],
        )]);
        for matching in [
            "https://[::1]:8443/",
            "https://[::2]/",
            "https://10.0.0.1/",
            "https://xn--bcher-kva.example/",
            "https://shop.bücher.example/",
        ] {
            assert_eq!(
                creds.for_url(&url(matching)).unwrap().headers.len(),
                1,
                "{matching}"
            );
        }
        assert!(
            creds
                .for_url(&url("https://10.0.0.10/"))
                .unwrap()
                .headers
                .is_empty()
        );
    }

    #[test]
    fn first_matching_entry_wins() {
        let creds = credentials(&[
            config(&["api.example.com"], &[("X-Key", "first")]),
            config(&["*.example.com"], &[("X-Key", "second")]),
        ]);
        let injection = creds.for_url(&url("https://api.example.com/")).unwrap();
        assert_eq!(injection.headers[0].1, "first");
        let injection = creds.for_url(&url("https://www.example.com/")).unwrap();
        assert_eq!(injection.headers[0].1, "second");
    }

    #[test]
    fn only_environment_values_are_secrets() {
        let creds = credentials(&[config(
            &["api.example.com"],
            &[
                ("Accept", "application/json"),
                ("Authorization", "Bearer ${TOKEN}"),
            ],
        )]);
        let injection = creds.for_url(&url("https://api.example.com/")).unwrap();
        assert_eq!(injection.headers.len(), 2);
        assert_eq!(
            injection
                .secrets
                .redact("application/json Bearer s3cret s3cret"),
            "application/json [REDACTED] [REDACTED]"
        );
    }

    #[test]
    fn missing_or_empty_variable_is_an_error() {
        let creds = credentials(&[
            config(&["a.example"], &[("Authorization", "Bearer ${UNSET}")]),
            config(&["b.example"], &[("Authorization", "Bearer ${EMPTY}")]),
        ]);
        for target in ["https://a.example/", "https://b.example/"] {
            let err = creds.for_url(&url(target)).unwrap_err();
            assert!(matches!(err, FetchError::MissingCredential { .. }), "{err}");
        }
    }

    #[test]
    fn invalid_entries_are_rejected() {
        assert!(Credentials::new(&[config(&[], &[("X-Key", "v")])]).is_err());
        assert!(Credentials::new(&[config(&["a.example"], &[])]).is_err());
        assert!(Credentials::new(&[config(&["a.example"], &[("Bad Name", "v")])]).is_err());
        assert!(Credentials::new(&[config(&["a.example"], &[("X-Key", "${")])]).is_err());
        for bad in ["*.0.0.1", "*.::1", "", "a b.example"] {
            assert!(
                Credentials::new(&[config(&[bad], &[("X-Key", "v")])]).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn debug_output_hides_header_values() {
        let configs = [config(&["a.example"], &[("X-Key", "literal-secret")])];
        let debug = format!("{:?} {:?}", configs[0], credentials(&configs));
        assert!(!debug.contains("literal-secret"), "{debug}");
        assert!(
            debug.contains("x-key") || debug.contains("X-Key"),
            "{debug}"
        );
        let debug = format!("{:?}", secrets(&["s3cret"]));
        assert!(!debug.contains("s3cret"), "{debug}");
    }

    #[test]
    fn redaction() {
        let secrets = secrets(&["s3cret", "Bearer s3cret"]);
        assert_eq!(
            secrets.redact("auth=Bearer s3cret, token s3cret"),
            "auth=[REDACTED], token [REDACTED]"
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-echo", HeaderValue::from_static("Bearer s3cret"));
        headers.insert("x-other", HeaderValue::from_static("fine"));
        secrets.redact_headers(&mut headers);
        assert_eq!(headers["x-echo"], REDACTED);
        assert_eq!(headers["x-other"], "fine");
    }

    #[test]
    fn redacts_encoded_secrets() {
        let secrets = secrets(&["ab+cd/ef=="]);
        for encoded in [
            "k=ab%2Bcd%2Fef%3D%3D",
            "k=ab%2bcd%2fef%3d%3d",
            "k=ab%2Bcd%2Fef%3D%3D&x",
        ] {
            assert!(
                secrets.redact(encoded).starts_with("k=[REDACTED]"),
                "{encoded}"
            );
        }
        let secrets = self::secrets(&["tok en"]);
        assert_eq!(
            secrets.redact("a=tok+en b=tok%20en"),
            "a=[REDACTED] b=[REDACTED]"
        );
    }

    #[test]
    fn redacts_a_cut_off_secret() {
        let secrets = secrets(&["tok-123456789"]);
        assert_eq!(secrets.redact_cut("auth: tok-1234"), "auth: [REDACTED]");
        assert_eq!(secrets.redact_cut("auth: none"), "auth: none");
        assert_eq!(secrets.redact_cut("tok-123456789 x"), "[REDACTED] x");
    }

    #[test]
    fn header_that_cannot_hold_the_redacted_value_is_replaced() {
        let secrets = secrets(&["s3cret"]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-debug",
            HeaderValue::from_bytes(b"user=Jos\xe9 s3cret").unwrap(),
        );
        secrets.redact_headers(&mut headers);
        let value = String::from_utf8_lossy(headers["x-debug"].as_bytes()).into_owned();
        assert!(!value.contains("s3cret"), "{value}");
    }
}
