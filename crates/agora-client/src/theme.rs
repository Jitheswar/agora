//! User themes: a validated palette of named ANSI colours. Themes are data
//! only; nothing in a theme can execute or reach the network.
use serde::Deserialize;

pub const COLORS: &[(&str, u8)] = &[
    ("black", 30), ("red", 31), ("green", 32), ("yellow", 33), ("blue", 34), ("magenta", 35), ("cyan", 36), ("white", 37),
    ("bright_black", 90), ("bright_red", 91), ("bright_green", 92), ("bright_yellow", 93), ("bright_blue", 94), ("bright_magenta", 95), ("bright_cyan", 96), ("bright_white", 97),
];

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Theme { pub title: String, pub meta: String, pub score_up: String, pub score_down: String, pub accent: String, pub warn: String, pub ascii_only: bool }

impl Default for Theme {
    fn default() -> Self { Self { title: "bright_white".into(), meta: "bright_black".into(), score_up: "green".into(), score_down: "red".into(), accent: "cyan".into(), warn: "yellow".into(), ascii_only: false } }
}

impl Theme {
    pub fn parse(src: &str) -> Result<Self, String> {
        if src.len() > 4096 { return Err("theme too large".into()); }
        let t: Theme = toml::from_str(src).map_err(|e| e.to_string())?;
        for c in [&t.title, &t.meta, &t.score_up, &t.score_down, &t.accent, &t.warn] {
            if !COLORS.iter().any(|(n, _)| n == c) { return Err(format!("unknown colour {c}")); }
        }
        Ok(t)
    }
    fn code(name: &str) -> u8 { COLORS.iter().find(|(n, _)| *n == name).map_or(39, |c| c.1) }
    /// Wrap text in an ANSI colour. Control characters in text are stripped so
    /// untrusted post content can never emit terminal escape sequences.
    pub fn paint(&self, role: &str, text: &str) -> String {
        let c = match role { "title" => &self.title, "meta" => &self.meta, "up" => &self.score_up, "down" => &self.score_down, "warn" => &self.warn, _ => &self.accent };
        format!("\x1b[{}m{}\x1b[0m", Self::code(c), strip_controls(text))
    }
}

/// Remove ANSI/terminal control characters from untrusted text.
pub fn strip_controls(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() || *c == '\n').filter(|c| !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn theme_and_escape_stripping() {
        assert!(Theme::parse("title = \"red\"").is_ok());
        assert!(Theme::parse("title = \"evil\"").is_err());
        assert!(Theme::parse("unknown = 1").is_err());
        let t = Theme::default();
        let p = t.paint("title", "hi\x1b]52;c;ZXZpbA==\x07\u{202e}x");
        assert!(!p[5..].contains("\x1b]"), "OSC escape removed");
        assert!(!p.contains('\u{202e}'));
    }
}
