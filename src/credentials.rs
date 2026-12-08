use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, bail};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use url::Url;

use crate::error::FetchError;
use crate::policy::domain_matches;

pub const REDACTED: &str = "[REDACTED]";

/// Headers that surfshield adds itself to requests for matching hosts.
#[derive(Debug, Clone, Deserialize)]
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

type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Clone)]
pub struct Credentials {
    rules: Vec<Rule>,
    env: EnvLookup,
}

#[derive(Debug, Clone)]
struct Rule {
    domains: Vec<String>,
    allow_http: bool,
    headers: Vec<(HeaderName, Vec<Part>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Env(String),
}

/// Headers to add to one request, and the secret strings to keep out of the output.
#[derive(Debug, Default)]
pub struct Injection {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub secrets: Vec<String>,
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
    pub fn for_url(&self, url: &Url) -> Result<Injection, FetchError> {
        let Some(host) = url.host_str() else {
            return Ok(Injection::default());
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let Some(rule) = self.rules.iter().find(|rule| {
            (rule.allow_http || url.scheme() == "https")
                && rule.domains.iter().any(|d| domain_matches(&host, d))
        }) else {
            return Ok(Injection::default());
        };

        let mut injection = Injection::default();
        for (name, parts) in &rule.headers {
            let mut value = String::new();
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
                    }
                }
            }
            let mut header_value =
                HeaderValue::from_str(&value).map_err(|_| FetchError::InvalidCredential {
                    host: host.clone(),
                    header: name.to_string(),
                })?;
            header_value.set_sensitive(true);
            injection.secrets.push(value);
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
            domains: config.domains.clone(),
            allow_http: config.allow_http,
            headers,
        })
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

/// Replaces every occurrence of a secret, longest first so a full header value
/// is not left half redacted by one of its parts.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut sorted: Vec<&String> = secrets.iter().filter(|s| !s.is_empty()).collect();
    sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut text = text.to_string();
    for secret in sorted {
        if text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), REDACTED);
        }
    }
    text
}

pub fn redact_headers(headers: &mut HeaderMap, secrets: &[String]) {
    if secrets.is_empty() {
        return;
    }
    for value in headers.values_mut() {
        let redacted = redact(&String::from_utf8_lossy(value.as_bytes()), secrets);
        if redacted.as_bytes() != value.as_bytes()
            && let Ok(new_value) = HeaderValue::from_str(&redacted)
        {
            *value = new_value;
        }
    }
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
    }

    #[test]
    fn redaction() {
        let secrets = vec!["s3cret".to_string(), "Bearer s3cret".to_string()];
        assert_eq!(
            redact("auth=Bearer s3cret, token s3cret", &secrets),
            "auth=[REDACTED], token [REDACTED]"
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-echo", HeaderValue::from_static("Bearer s3cret"));
        headers.insert("x-other", HeaderValue::from_static("fine"));
        redact_headers(&mut headers, &secrets);
        assert_eq!(headers["x-echo"], REDACTED);
        assert_eq!(headers["x-other"], "fine");
    }
}
