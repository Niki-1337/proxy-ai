#[derive(Clone, Debug, Default)]
pub struct ContextSignals {
    pub credential: bool,
    pub production: bool,
    pub internal: bool,
    pub database: bool,
    pub authorization: bool,
}

impl ContextSignals {
    pub fn from_window(window: &str) -> Self {
        let lower = window.to_lowercase();
        Self {
            credential: contains_any(
                &lower,
                &[
                    "password",
                    "passwd",
                    "pwd",
                    "secret",
                    "token",
                    "jwt",
                    "api_key",
                    "apikey",
                    "credential",
                    "auth",
                    "authorization",
                ],
            ),
            production: contains_any(&lower, &["prod", "production", "live"]),
            internal: contains_any(
                &lower,
                &["internal", ".local", ".corp", "10.", "192.168", "172.16"],
            ),
            database: contains_any(
                &lower,
                &["database", "db", "postgres", "mysql", "mongodb", "redis"],
            ),
            authorization: contains_any(&lower, &["authorization", "bearer", "basic", "header"]),
        }
    }

    pub fn from_text_at(text: &str, start: usize, end: usize) -> Self {
        let window_start = floor_char_boundary(text, start.saturating_sub(96));
        let window_end = ceil_char_boundary(text, (end + 96).min(text.len()));
        Self::from_window(&text[window_start..window_end])
    }

    pub fn risk_bonus(&self) -> i32 {
        let mut bonus = 0;
        if self.credential {
            bonus += 20;
        }
        if self.production {
            bonus += 15;
        }
        if self.internal {
            bonus += 10;
        }
        if self.database {
            bonus += 10;
        }
        if self.authorization {
            bonus += 10;
        }
        bonus
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char_boundary(text: &str, mut index: usize) -> usize {
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}
