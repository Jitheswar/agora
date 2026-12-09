//! HTML output helpers shared by every web front-end (the private `agora ui` and
//! the public read-only viewer). Untrusted text only ever reaches a page through [esc].
use crate::theme::strip_controls;

/// HTML-escape after removing terminal/control characters and BiDi overrides
/// (so text can't reorder the page around it, e.g. to fake a URL or a name).
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in strip_controls(s).chars() {
        match c {
            // BiDi marks (LRM, RLM, ALM): invisible and only useful for spoofing here.
            '\u{200e}' | '\u{200f}' | '\u{061c}' => {}
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Escaped multi-line text: newlines become <br>.
pub fn esc_lines(s: &str) -> String { esc(s).replace('\n', "<br>") }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_markup_controls_and_bidi() {
        assert_eq!(esc("<script>alert('x')</script>&\""), "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;");
        assert_eq!(esc("a\u{202e}b\u{2066}c\x1b[31m\u{200f}"), "abc[31m");
        assert_eq!(esc_lines("a\nb"), "a<br>b");
    }
}
