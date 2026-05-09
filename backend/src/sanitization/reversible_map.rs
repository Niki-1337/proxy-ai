use std::collections::HashMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ReversibleMap {
    by_original: HashMap<String, String>,
    by_replacement: HashMap<String, String>,
    counters: HashMap<String, usize>,
}

impl ReversibleMap {
    pub fn replacement_for(&mut self, original: &str, replacement: &str) -> String {
        if is_gateway_placeholder(original) {
            return original.to_string();
        }
        if let Some(existing) = self.by_original.get(original) {
            return existing.clone();
        }

        let replacement = self.unique_replacement(original, replacement);
        self.by_replacement
            .entry(replacement.clone())
            .or_insert_with(|| original.to_string());
        self.index_structured_replacement(original, &replacement);
        self.by_original
            .insert(original.to_string(), replacement.clone());
        replacement
    }

    pub fn restore_text(&self, text: &str) -> String {
        let mut restored = text.to_string();
        let replacements = self.restoration_pairs();
        for (replacement, original) in replacements {
            restored = restore_common_placeholder_mutations(&restored, &replacement, &original);
            restored = restored.replace(&replacement, &original);
        }
        restored = restore_generic_gateway_placeholder_mentions(&restored);
        restored = remove_gateway_placeholder_orphans(&restored);
        restored = self.semantic_restore_database_urls(&restored);
        restored = dedupe_database_url_env_prefixes(&restored);
        restored
    }

    pub fn is_empty(&self) -> bool {
        self.by_replacement.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_replacement.len()
    }

    pub fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(input: &str) -> serde_json::Result<Self> {
        serde_json::from_str(input)
    }

    fn unique_replacement(&mut self, original: &str, template: &str) -> String {
        if first_placeholder_name(template).is_none() {
            return template.to_string();
        }
        suffix_placeholders(template, original, &mut self.counters)
    }

    fn index_structured_replacement(&mut self, original: &str, replacement: &str) {
        if let Some(parts) = parse_database_url(original) {
            let mappings = [
                ("DB_USER", parts.user),
                ("DB_PASSWORD", parts.password),
                ("INTERNAL_IP", parts.host),
                ("INTERNAL_HOST", parts.host),
                ("DB_NAME", parts.database),
            ];
            for (base, value) in mappings {
                if let Some(placeholder) = find_gwv1_placeholder_for_base(replacement, base) {
                    self.by_replacement
                        .entry(placeholder)
                        .or_insert_with(|| value.to_string());
                }
            }
        }
    }

    fn restoration_pairs(&self) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = self
            .by_replacement
            .iter()
            .map(|(replacement, original)| (replacement.clone(), original.clone()))
            .collect();

        for (replacement, original) in &self.by_replacement {
            let Some(parts) = parse_database_url(original) else {
                continue;
            };
            let mappings = [
                ("DB_USER", parts.user),
                ("DB_PASSWORD", parts.password),
                ("INTERNAL_IP", parts.host),
                ("INTERNAL_HOST", parts.host),
                ("DB_NAME", parts.database),
            ];
            for (base, value) in mappings {
                if let Some(placeholder) = find_gwv1_placeholder_for_base(replacement, base) {
                    pairs.push((placeholder, value.to_string()));
                }
            }
        }

        pairs.sort_by_key(|(replacement, _)| std::cmp::Reverse(replacement.len()));
        pairs.dedup_by(|(left, _), (right, _)| left == right);
        pairs
    }

    fn semantic_restore_database_urls(&self, text: &str) -> String {
        let candidates = self.database_url_candidates();
        if candidates.is_empty() {
            return text.to_string();
        }
        restore_partial_database_urls(text, &candidates)
    }

    fn database_url_candidates(&self) -> Vec<DatabaseUrlCandidate> {
        let mut candidates = Vec::new();
        for original in self.by_original.keys().chain(self.by_replacement.values()) {
            let Some(parts) = parse_database_url(original) else {
                continue;
            };
            let Some(url) = database_url_text(original) else {
                continue;
            };
            if candidates
                .iter()
                .any(|candidate: &DatabaseUrlCandidate| candidate.url == url)
            {
                continue;
            }
            candidates.push(DatabaseUrlCandidate {
                url: url.to_string(),
                user: parts.user.to_string(),
                password: parts.password.to_string(),
                host: parts.host.to_string(),
                port: parts.port.map(str::to_string),
                database: parts.database.to_string(),
            });
        }
        candidates
    }
}

fn first_placeholder_name(template: &str) -> Option<String> {
    let regex = Regex::new(r"\[([A-Z][A-Z0-9_]*)\]").ok()?;
    regex
        .captures(template)
        .and_then(|captures| captures.get(1).map(|m| m.as_str().to_string()))
}

fn suffix_placeholders(
    template: &str,
    original: &str,
    counters: &mut HashMap<String, usize>,
) -> String {
    let Ok(regex) = Regex::new(r"\[([A-Z][A-Z0-9_]*)\]") else {
        return template.to_string();
    };
    let db_parts = parse_database_url(original);
    regex
        .replace_all(template, |captures: &regex::Captures<'_>| {
            let base = captures[1].to_string();
            let next = counters.entry(base.clone()).or_insert(0);
            *next += 1;
            let value = structured_value_for_signature(&base, original, db_parts.as_ref());
            signed_placeholder(&base, *next, value)
        })
        .to_string()
}

fn structured_value_for_signature<'a>(
    base: &str,
    original: &'a str,
    db_parts: Option<&DatabaseUrlParts<'a>>,
) -> &'a str {
    let Some(parts) = db_parts else {
        return original;
    };
    match base {
        "DB_USER" => parts.user,
        "DB_PASSWORD" => parts.password,
        "INTERNAL_IP" | "INTERNAL_HOST" => parts.host,
        "DB_NAME" => parts.database,
        _ => original,
    }
}

fn signed_placeholder(base: &str, index: usize, original: &str) -> String {
    format!(
        "__GWV1_{}_{:04}_{}__",
        base,
        index,
        placeholder_signature(base, index, original)
    )
}

fn placeholder_signature(base: &str, index: usize, original: &str) -> String {
    let digest = Sha256::digest(format!("GWV1|{base}|{index}|{original}").as_bytes());
    hex::encode_upper(&digest[..2])
}

fn find_gwv1_placeholder_for_base(text: &str, base: &str) -> Option<String> {
    let regex = Regex::new(&format!(
        r"__GWV1_{}_\d{{4}}_[A-F0-9]{{4}}__",
        regex::escape(base)
    ))
    .ok()?;
    regex.find(text).map(|m| m.as_str().to_string())
}

fn is_gateway_placeholder(value: &str) -> bool {
    gateway_placeholder_parts(value).is_some()
}

fn gateway_placeholder_parts(value: &str) -> Option<(String, usize)> {
    let core = value
        .strip_prefix("__GWV1_")
        .and_then(|v| v.strip_suffix("__"))?;
    let (without_sig, _sig) = core.rsplit_once('_')?;
    let (base, index) = without_sig.rsplit_once('_')?;
    let index = index.parse().ok()?;
    Some((base.to_string(), index))
}

fn restore_common_placeholder_mutations(text: &str, replacement: &str, original: &str) -> String {
    let Some(core) = replacement
        .strip_prefix("__GWV1_")
        .and_then(|value| value.strip_suffix("__"))
    else {
        return text.to_string();
    };
    let mut restored = text.to_string();

    if let Ok(bracketed) = Regex::new(&format!(
        r"\[\s*{}\s*\](?:_[A-Z0-9]+)?\]?",
        regex::escape(replacement)
    )) {
        restored = bracketed.replace_all(&restored, original).to_string();
    }

    if let Ok(spaced) = Regex::new(&format!(r"__\s+GWV1_{}\s+__", regex::escape(core))) {
        restored = spaced.replace_all(&restored, original).to_string();
    }

    if let Ok(single_leading) = Regex::new(&format!(r"(^|[^_])_GWV1_{}__", regex::escape(core))) {
        restored = single_leading
            .replace_all(&restored, |captures: &regex::Captures<'_>| {
                let prefix = captures.get(1).map_or("", |m| m.as_str());
                format!("{prefix}{original}")
            })
            .to_string();
    }

    restored
}

fn restore_generic_gateway_placeholder_mentions(text: &str) -> String {
    let Ok(regex) = Regex::new(r"`?(?:__|_)GWV1_(?:\.\.\.|[A-Z0-9_]+)_\d{4}_[A-F0-9]{4}__`?")
    else {
        return text.to_string();
    };
    regex
        .replace_all(text, "санитизированными плейсхолдерами")
        .to_string()
}

fn remove_gateway_placeholder_orphans(text: &str) -> String {
    let mut restored = text.to_string();
    let patterns = [
        r"_[A-Z0-9]+_\d{4}_[A-F0-9]{4}__",
        r"_\d{4}_[A-F0-9]{4}__",
        r"_[A-F0-9]{4}__",
    ];
    for pattern in patterns {
        if let Ok(regex) = Regex::new(pattern) {
            restored = regex.replace_all(&restored, "").to_string();
        }
    }
    if let Ok(regex) = Regex::new(r"(^|[:/@=])[A-F0-9]{4}__") {
        restored = regex.replace_all(&restored, "$1").to_string();
    }
    restored
}

struct DatabaseUrlParts<'a> {
    user: &'a str,
    password: &'a str,
    host: &'a str,
    port: Option<&'a str>,
    database: &'a str,
}

struct DatabaseUrlCandidate {
    url: String,
    user: String,
    password: String,
    host: String,
    port: Option<String>,
    database: String,
}

fn parse_database_url(value: &str) -> Option<DatabaseUrlParts<'_>> {
    let after_scheme = value.split_once("://")?.1;
    let (credentials, after_at) = after_scheme.split_once('@')?;
    let (user, password) = credentials.split_once(':')?;
    let (host_port, path) = after_at.split_once('/')?;
    let (host, port) = host_port
        .split_once(':')
        .map_or((host_port, None), |(host, port)| (host, Some(port)));
    let database = path
        .split(['?', '#'])
        .next()
        .filter(|database| !database.is_empty())?;
    Some(DatabaseUrlParts {
        user,
        password,
        host,
        port,
        database,
    })
}

fn database_url_text(value: &str) -> Option<&str> {
    let start = value.find("postgres://")?;
    Some(&value[start..])
}

fn restore_partial_database_urls(text: &str, candidates: &[DatabaseUrlCandidate]) -> String {
    let restored = restore_database_url_shape(
        text,
        candidates,
        r#"postgres://(?P<user>[A-Za-z0-9_.-]*):(?P<password>[^\s@/`"'\)\]]*)@(?P<host>[A-Za-z0-9_.-]+)(?::(?P<port>\d+))?/(?P<database>[A-Za-z0-9_.-]*)"#,
    );
    restore_database_url_shape(
        &restored,
        candidates,
        r#"(?P<prefix>(?:^|[\s=]))//(?P<user>[A-Za-z0-9_.-]*):(?P<password>[^\s@/`"'\)\]]*)@(?P<host>[A-Za-z0-9_.-]+)(?::(?P<port>\d+))?/(?P<database>[A-Za-z0-9_.-]*)"#,
    )
}

fn restore_database_url_shape(
    text: &str,
    candidates: &[DatabaseUrlCandidate],
    pattern: &str,
) -> String {
    let Ok(regex) = Regex::new(pattern) else {
        return text.to_string();
    };

    regex
        .replace_all(text, |captures: &regex::Captures<'_>| {
            let user = captures.name("user").map_or("", |m| m.as_str());
            let password = captures.name("password").map_or("", |m| m.as_str());
            let host = captures.name("host").map_or("", |m| m.as_str());
            let port = captures.name("port").map(|m| m.as_str());
            let database = captures.name("database").map_or("", |m| m.as_str());

            let Some(candidate) =
                best_database_url_candidate(candidates, user, password, host, port, database)
            else {
                return captures[0].to_string();
            };
            let prefix = captures.name("prefix").map_or("", |m| m.as_str());
            format!("{prefix}{}", candidate.url)
        })
        .to_string()
}

fn dedupe_database_url_env_prefixes(text: &str) -> String {
    let Ok(regex) = Regex::new(r"(DATABASE_URL\s*=\s*){2,}(postgres://)") else {
        return text.to_string();
    };
    regex.replace_all(text, "DATABASE_URL=$2").to_string()
}

fn best_database_url_candidate<'a>(
    candidates: &'a [DatabaseUrlCandidate],
    user: &str,
    password: &str,
    host: &str,
    port: Option<&str>,
    database: &str,
) -> Option<&'a DatabaseUrlCandidate> {
    candidates
        .iter()
        .filter_map(|candidate| {
            if host != candidate.host {
                return None;
            }
            if let (Some(actual), Some(expected)) = (port, candidate.port.as_deref()) {
                if actual != expected {
                    return None;
                }
            }
            let mut score = 1;
            for (actual, expected) in [
                (user, candidate.user.as_str()),
                (password, candidate.password.as_str()),
                (database, candidate.database.as_str()),
            ] {
                if actual.is_empty() {
                    continue;
                }
                if actual != expected {
                    return None;
                }
                score += 1;
            }
            if score < 2 {
                return None;
            }
            Some((score, candidate))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, candidate)| candidate)
}

#[cfg(test)]
mod tests {
    use super::ReversibleMap;

    #[test]
    fn creates_unique_reversible_placeholders() {
        let mut map = ReversibleMap::default();

        let first = map.replacement_for("alpha-secret", "[SECRET_TOKEN]");
        let second = map.replacement_for("beta-secret", "[SECRET_TOKEN]");

        assert!(first.starts_with("__GWV1_SECRET_TOKEN_0001_"));
        assert!(second.starts_with("__GWV1_SECRET_TOKEN_0002_"));
        assert!(first.ends_with("__"));
        assert!(second.ends_with("__"));
        assert_eq!(
            map.restore_text(&format!("Use {first} and {second}.")),
            "Use alpha-secret and beta-secret."
        );
    }

    #[test]
    fn restores_structured_database_url_parts() {
        let mut map = ReversibleMap::default();

        let replacement = map.replacement_for(
            "postgres://admin:SuperSecret123@10.10.10.5:5432/corebank",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );

        assert!(replacement.contains("postgres://__GWV1_DB_USER_0001_"));
        assert!(replacement.contains(":__GWV1_DB_PASSWORD_0001_"));
        assert!(replacement.contains("@__GWV1_INTERNAL_IP_0001_"));
        assert!(replacement.contains(":5432/__GWV1_DB_NAME_0001_"));
        assert_eq!(
            map.restore_text(&replacement),
            "postgres://admin:SuperSecret123@10.10.10.5:5432/corebank"
        );
        assert!(map.restore_text("db user [DB_USER]").contains("[DB_USER]"));
    }

    #[test]
    fn restores_common_llm_placeholder_mutations() {
        let mut map = ReversibleMap::default();
        let replacement = map.replacement_for("paymeback", "[SECRET_PASSWORD]");
        let spaced = format!(
            "__ {} __",
            replacement.trim_start_matches("__").trim_end_matches("__")
        );

        assert_eq!(
            map.restore_text(&format!("value [{replacement}]_USERNAME] and {spaced}")),
            "value paymeback and paymeback"
        );
    }

    #[test]
    fn restores_single_leading_underscore_gateway_placeholder_mutations() {
        let mut map = ReversibleMap::default();
        let aws_access_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let api_key = map.replacement_for(&aws_access_key, "[API_KEY]");
        let secret = map.replacement_for("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "[SECRET]");
        let mutated_api_key = api_key.replacen("__GWV1_", "_GWV1_", 1);
        let mutated_secret = secret.replacen("__GWV1_", "_GWV1_", 1);

        assert_eq!(
            map.restore_text(&format!("S3 access key {mutated_api_key}")),
            format!("S3 access key {aws_access_key}")
        );
        assert_eq!(
            map.restore_text(&format!("Slack secret {mutated_secret}")),
            "Slack secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
    }

    #[test]
    fn hides_single_leading_underscore_generic_gateway_mentions() {
        let map = ReversibleMap::default();

        assert_eq!(
            map.restore_text("Актив _GWV1_API_KEY_0001_D9D9__ был скрыт."),
            "Актив санитизированными плейсхолдерами был скрыт."
        );
    }

    #[test]
    fn removes_orphaned_placeholder_fragments_from_model_mutations() {
        let map = ReversibleMap::default();

        assert_eq!(
            map.restore_text("postgres://billing_local:_E2FB__@10.12.3.44:5432/_NAME_0002_F496__"),
            "postgres://billing_local:@10.12.3.44:5432/"
        );
        assert_eq!(
            map.restore_text("DATABASE_URL: postgres://billing_local:_0001_B817__@10.12.3.44"),
            "DATABASE_URL: postgres://billing_local:@10.12.3.44"
        );
        assert_eq!(
            map.restore_text("-export postgres://B379__:LocalBill_0502@10.12.3.44"),
            "-export postgres://:LocalBill_0502@10.12.3.44"
        );
    }

    #[test]
    fn semantically_restores_partially_rehydrated_database_urls() {
        let mut map = ReversibleMap::default();
        map.replacement_for(
            "DATABASE_URL=postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local",
            "DATABASE_URL=postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );

        assert_eq!(
            map.restore_text(
                "export DATABASE_URL=postgres://billing_local:@10.12.3.44:5432/billing_local"
            ),
            "export DATABASE_URL=postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text("DATABASE_URL: postgres://:LocalBill_0502@10.12.3.44:5432/"),
            "DATABASE_URL: postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text(
                "-export postgres://:LocalBill_0502@10.12.3.44:5432/\n+export DATABASE_URL=postgres://billing_local:@10.12.3.44:5432/billing_local"
            ),
            "-export postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local\n+export DATABASE_URL=postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text(
                "+export DATABASE_URL=DATABASE_URL=postgres://billing_local:@10.12.3.44:5432/billing_local"
            ),
            "+export DATABASE_URL=postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text(
                "DATABASE_URL: //billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
            ),
            "DATABASE_URL: postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text(
                "DATABASE_URL=//billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
            ),
            "DATABASE_URL=postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text(
                "DATABASE_URL: postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
            ),
            "DATABASE_URL: postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local"
        );
    }

    #[test]
    fn does_not_semantically_restore_unrelated_database_urls() {
        let mut map = ReversibleMap::default();
        map.replacement_for(
            "postgres://billing_local:LocalBill_0502@10.12.3.44:5432/billing_local",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );

        assert_eq!(
            map.restore_text("postgres://billing_local:@10.99.3.44:5432/billing_local"),
            "postgres://billing_local:@10.99.3.44:5432/billing_local"
        );
        assert_eq!(
            map.restore_text("postgres://another_user:@10.12.3.44:5432/billing_local"),
            "postgres://another_user:@10.12.3.44:5432/billing_local"
        );
    }

    #[test]
    fn hides_generic_gateway_placeholder_mentions() {
        let map = ReversibleMap::default();

        assert_eq!(
            map.restore_text("Все значения были `__GWV1_SECRET_TOKEN_0001_ABCD__`."),
            "Все значения были санитизированными плейсхолдерами."
        );
    }

    #[test]
    fn restores_long_lived_aliases_from_later_model_responses() {
        let mut map = ReversibleMap::default();
        let aml = map.replacement_for("aml-screening.prod.local", "[INTERNAL_HOST]");
        let vault = map.replacement_for("card-vault.prod.local", "[INTERNAL_HOST]");
        let passport = map.replacement_for("AC7654321", "[PASSPORT]");
        let db = map.replacement_for(
            "postgres://payroll_admin:PayrollPass_0501@10.44.12.8:5432/payroll_payouts",
            "postgres://[DB_USER]:[DB_PASSWORD]@[INTERNAL_IP]:5432/[DB_NAME]",
        );

        let restored = map.restore_text(&format!(
            "AML https://{aml}/v2, vault https://{vault}/v1, passport {passport}, db {db}",
        ));

        assert!(restored.contains("aml-screening.prod.local"));
        assert!(restored.contains("card-vault.prod.local"));
        assert!(restored.contains("AC7654321"));
        assert!(
            restored.contains(
                "postgres://payroll_admin:PayrollPass_0501@10.44.12.8:5432/payroll_payouts"
            )
        );
        assert!(!restored.contains("__GWV1_"));
    }
}
