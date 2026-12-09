//! Custom feed rules: a tiny, total (always terminating), side-effect-free
//! language users can safely share. Example:
//!
//!   # lines starting with # are comments
//!   hide if author_age_days < 1 and score < 1
//!   boost 2 if title contains "rust" or domain == "doc.rust-lang.org"
//!   demote 0.5 if has_media and not has_link
//!
//! Evaluation is linear in rule size; inputs and outputs are bounded. Rules
//! never touch the network or storage.

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("rules: line {line}: {msg}")]
pub struct RuleError { pub line: usize, pub msg: String }

pub const MAX_SOURCE: usize = 16 * 1024;
pub const MAX_RULES: usize = 64;
pub const MAX_TOKENS: usize = 256;
pub const MAX_DEPTH: usize = 32;
pub const MAX_STR: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct RuleInput {
    pub title: String, pub body: String, pub domain: String, pub author: String, pub community: String,
    pub age_hours: f64, pub score: f64, pub comments: f64, pub author_age_days: f64, pub author_trust: f64,
    pub upvotes: f64, pub downvotes: f64, pub has_media: bool, pub has_link: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum F { Title, Body, Domain, Author, Community, AgeHours, Score, Comments, AuthorAgeDays, AuthorTrust, Up, Down, HasMedia, HasLink }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ty { Str, Num, Bool }

impl F {
    fn parse(s: &str) -> Option<F> {
        Some(match s {
            "title" => F::Title, "body" => F::Body, "domain" => F::Domain, "author" => F::Author, "community" => F::Community,
            "age_hours" => F::AgeHours, "score" => F::Score, "comments" => F::Comments, "author_age_days" => F::AuthorAgeDays,
            "author_trust" => F::AuthorTrust, "upvotes" => F::Up, "downvotes" => F::Down, "has_media" => F::HasMedia, "has_link" => F::HasLink,
            _ => return None,
        })
    }
    fn ty(self) -> Ty {
        match self { F::Title | F::Body | F::Domain | F::Author | F::Community => Ty::Str, F::HasMedia | F::HasLink => Ty::Bool, _ => Ty::Num }
    }
    fn num(self, i: &RuleInput) -> f64 {
        match self { F::AgeHours => i.age_hours, F::Score => i.score, F::Comments => i.comments, F::AuthorAgeDays => i.author_age_days, F::AuthorTrust => i.author_trust, F::Up => i.upvotes, F::Down => i.downvotes, _ => 0.0 }
    }
    fn str<'a>(self, i: &'a RuleInput) -> &'a str {
        match self { F::Title => &i.title, F::Body => &i.body, F::Domain => &i.domain, F::Author => &i.author, F::Community => &i.community, _ => "" }
    }
    fn boolean(self, i: &RuleInput) -> bool { match self { F::HasMedia => i.has_media, F::HasLink => i.has_link, _ => false } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op { Lt, Le, Gt, Ge, Eq, Ne }

#[derive(Clone, Debug)]
enum Expr { And(Box<Expr>, Box<Expr>), Or(Box<Expr>, Box<Expr>), Not(Box<Expr>), Num(F, Op, f64), Str(F, bool, String), Contains(F, String), Bool(F), Const(bool) }

#[derive(Clone, Debug)]
enum Action { Hide, Mul(f64) }

#[derive(Clone, Debug)]
pub struct Rule { action: Action, cond: Expr }

#[derive(Clone, Debug, Default)]
pub struct RuleSet { rules: Vec<Rule> }

#[derive(Clone, Debug, PartialEq)]
enum Tok { Ident(String), Num(f64), Str(String), Op(Op), LParen, RParen }

fn lex(line: &str, ln: usize) -> Result<Vec<Tok>, RuleError> {
    let err = |m: &str| RuleError { line: ln, msg: m.to_string() };
    let b = line.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        if out.len() > MAX_TOKENS { return Err(err("too many tokens")); }
        let c = b[i];
        if c.is_ascii_whitespace() { i += 1; continue; }
        if c == b'(' { out.push(Tok::LParen); i += 1; continue; }
        if c == b')' { out.push(Tok::RParen); i += 1; continue; }
        if matches!(c, b'<' | b'>' | b'=' | b'!') {
            let two = b.get(i + 1) == Some(&b'=');
            let op = match (c, two) {
                (b'<', true) => Op::Le, (b'<', false) => Op::Lt, (b'>', true) => Op::Ge, (b'>', false) => Op::Gt,
                (b'=', true) => Op::Eq, (b'!', true) => Op::Ne, _ => return Err(err("bad operator")),
            };
            out.push(Tok::Op(op));
            i += if two { 2 } else { 1 };
            continue;
        }
        if c == b'"' {
            i += 1;
            let mut s = String::new();
            loop {
                let ch = line[i..].chars().next().ok_or_else(|| err("unterminated string"))?;
                i += ch.len_utf8();
                match ch {
                    '"' => break,
                    '\\' => {
                        let n = line[i..].chars().next().ok_or_else(|| err("bad escape"))?;
                        i += n.len_utf8();
                        match n { '"' | '\\' => s.push(n), _ => return Err(err("bad escape")) }
                    }
                    _ => s.push(ch),
                }
                if s.len() > MAX_STR { return Err(err("string too long")); }
            }
            out.push(Tok::Str(s));
            continue;
        }
        if c.is_ascii_digit() || c == b'-' || c == b'.' {
            let st = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') { i += 1; }
            let n: f64 = line[st..i].parse().map_err(|_| err("bad number"))?;
            if !n.is_finite() { return Err(err("bad number")); }
            out.push(Tok::Num(n));
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
            out.push(Tok::Ident(line[st..i].to_string()));
            continue;
        }
        return Err(err("unexpected character"));
    }
    Ok(out)
}

struct Parser { toks: Vec<Tok>, pos: usize, line: usize }

impl Parser {
    fn err(&self, m: &str) -> RuleError { RuleError { line: self.line, msg: m.to_string() } }
    fn peek(&self) -> Option<&Tok> { self.toks.get(self.pos) }
    fn next(&mut self) -> Option<Tok> { let t = self.toks.get(self.pos).cloned(); self.pos += 1; t }
    fn kw(&mut self, k: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Ident(s)) if s == k) { self.pos += 1; true } else { false }
    }
    fn expr(&mut self, d: usize) -> Result<Expr, RuleError> {
        if d > MAX_DEPTH { return Err(self.err("expression too deep")); }
        let mut l = self.and(d + 1)?;
        while self.kw("or") { let r = self.and(d + 1)?; l = Expr::Or(Box::new(l), Box::new(r)); }
        Ok(l)
    }
    fn and(&mut self, d: usize) -> Result<Expr, RuleError> {
        let mut l = self.unary(d + 1)?;
        while self.kw("and") { let r = self.unary(d + 1)?; l = Expr::And(Box::new(l), Box::new(r)); }
        Ok(l)
    }
    fn unary(&mut self, d: usize) -> Result<Expr, RuleError> {
        if d > MAX_DEPTH { return Err(self.err("expression too deep")); }
        if self.kw("not") { return Ok(Expr::Not(Box::new(self.unary(d + 1)?))); }
        if self.peek() == Some(&Tok::LParen) {
            self.pos += 1;
            let e = self.expr(d + 1)?;
            if self.next() != Some(Tok::RParen) { return Err(self.err("expected )")); }
            return Ok(e);
        }
        if self.kw("true") { return Ok(Expr::Const(true)); }
        if self.kw("false") { return Ok(Expr::Const(false)); }
        let f = match self.next() { Some(Tok::Ident(s)) => F::parse(&s).ok_or_else(|| self.err("unknown field"))?, _ => return Err(self.err("expected field")) };
        match f.ty() {
            Ty::Bool => Ok(Expr::Bool(f)),
            Ty::Num => {
                let op = match self.next() { Some(Tok::Op(o)) => o, _ => return Err(self.err("expected comparison")) };
                match self.next() { Some(Tok::Num(n)) => Ok(Expr::Num(f, op, n)), _ => Err(self.err("expected number")) }
            }
            Ty::Str => {
                if self.kw("contains") {
                    return match self.next() { Some(Tok::Str(s)) => Ok(Expr::Contains(f, s.to_lowercase())), _ => Err(self.err("expected string")) };
                }
                let eq = match self.next() { Some(Tok::Op(Op::Eq)) => true, Some(Tok::Op(Op::Ne)) => false, _ => return Err(self.err("expected == != or contains")) };
                match self.next() { Some(Tok::Str(s)) => Ok(Expr::Str(f, eq, s.to_lowercase())), _ => Err(self.err("expected string")) }
            }
        }
    }
}

fn eval(e: &Expr, i: &RuleInput) -> bool {
    match e {
        Expr::And(a, b) => eval(a, i) && eval(b, i),
        Expr::Or(a, b) => eval(a, i) || eval(b, i),
        Expr::Not(a) => !eval(a, i),
        Expr::Const(b) => *b,
        Expr::Bool(f) => f.boolean(i),
        Expr::Num(f, op, n) => { let v = f.num(i); match op { Op::Lt => v < *n, Op::Le => v <= *n, Op::Gt => v > *n, Op::Ge => v >= *n, Op::Eq => v == *n, Op::Ne => v != *n } }
        Expr::Str(f, eq, s) => (f.str(i).to_lowercase() == *s) == *eq,
        Expr::Contains(f, s) => f.str(i).to_lowercase().contains(s.as_str()),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision { pub hidden: bool, pub multiplier: f64 }

impl RuleSet {
    pub fn parse(src: &str) -> Result<Self, RuleError> {
        if src.len() > MAX_SOURCE { return Err(RuleError { line: 0, msg: "rules too long".into() }); }
        let mut rules = Vec::new();
        for (n, raw) in src.lines().enumerate() {
            let ln = n + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            if rules.len() >= MAX_RULES { return Err(RuleError { line: ln, msg: "too many rules".into() }); }
            let toks = lex(line, ln)?;
            let mut p = Parser { toks, pos: 0, line: ln };
            let action = match p.next() {
                Some(Tok::Ident(a)) if a == "hide" => Action::Hide,
                Some(Tok::Ident(a)) if a == "boost" || a == "demote" => match p.next() {
                    Some(Tok::Num(n)) if n > 0.0 => Action::Mul(if a == "boost" { n.clamp(1.0, 100.0) } else { n.clamp(0.01, 1.0) }),
                    _ => return Err(p.err("expected positive factor")),
                },
                _ => return Err(p.err("expected hide | boost N | demote N")),
            };
            if !p.kw("if") { return Err(p.err("expected if")); }
            let cond = p.expr(0)?;
            if p.pos != p.toks.len() { return Err(p.err("trailing tokens")); }
            rules.push(Rule { action, cond });
        }
        Ok(Self { rules })
    }
    pub fn len(&self) -> usize { self.rules.len() }
    pub fn is_empty(&self) -> bool { self.rules.is_empty() }
    pub fn apply(&self, i: &RuleInput) -> Decision {
        let mut d = Decision { hidden: false, multiplier: 1.0 };
        for r in &self.rules {
            if eval(&r.cond, i) {
                match r.action { Action::Hide => d.hidden = true, Action::Mul(m) => d.multiplier *= m }
            }
        }
        d.multiplier = d.multiplier.clamp(1e-4, 1e4);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_and_apply() {
        let rs = RuleSet::parse("# c\nhide if author_age_days < 1 and score < 1\nboost 2 if title contains \"Rust\" or domain == \"x.org\"\ndemote 0.5 if has_media and not has_link\n").unwrap();
        assert_eq!(rs.len(), 3);
        let mut i = RuleInput { title: "I love rust".into(), author_age_days: 5.0, has_media: true, ..Default::default() };
        assert_eq!(rs.apply(&i), Decision { hidden: false, multiplier: 1.0 });
        i.author_age_days = 0.5;
        assert!(rs.apply(&i).hidden);
        assert!(RuleSet::parse("hide if score < \"x\"").is_err());
        assert!(RuleSet::parse("hide if nosuch > 1").is_err());
        let deep = format!("hide if {}true{}", "(".repeat(100), ")".repeat(100));
        assert!(RuleSet::parse(&deep).is_err());
    }
}
