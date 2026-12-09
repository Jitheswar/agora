//! QR codes for invites and recovery kits, rendered locally (no network, no
//! external renderer). The SVG is self-contained: one path, no scripts, no links.
use qrcode::{Color, EcLevel, QrCode};

/// Module matrix (row-major, true = dark) and its width, with a 4-module quiet zone.
pub fn matrix(data: &str) -> Option<(usize, Vec<bool>)> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L).ok()?;
    let w = code.width();
    let q = 4;
    let full = w + 2 * q;
    let mut m = vec![false; full * full];
    for (i, c) in code.to_colors().into_iter().enumerate() {
        let (y, x) = (i / w, i % w);
        m[(y + q) * full + x + q] = c == Color::Dark;
    }
    Some((full, m))
}

/// A standalone SVG for the data (fails if too large for a QR code).
pub fn svg(data: &str) -> Option<String> {
    let (w, m) = matrix(data)?;
    let mut path = String::with_capacity(m.len() * 4);
    for y in 0..w {
        for x in 0..w {
            if m[y * w + x] { path.push_str(&format!("M{x} {y}h1v1h-1z")); }
        }
    }
    Some(format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {w}\" shape-rendering=\"crispEdges\"><rect width=\"{w}\" height=\"{w}\" fill=\"#fff\"/><path fill=\"#000\" d=\"{path}\"/></svg>"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn renders_and_bounds() {
        let s = super::svg("agora://c/abc").unwrap();
        assert!(s.starts_with("<svg") && !s.contains("script") && !s.contains("href"));
        assert!(super::svg(&"x".repeat(10_000)).is_none(), "too large for a QR code");
    }
}
