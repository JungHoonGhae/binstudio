//! Pure-Rust linear-time Thompson NFA regular expression matcher.
//!
//! Avoids extra crate dependencies in `binstudio-mcp` while providing ReDoS-safe
//! `O(|pattern| * |input|)` matching for `search_strings`.

#[derive(Clone, Debug)]
enum CharMatcher {
    AnyNonNewline,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        builtins: Vec<BuiltinClass>,
    },
    Builtin(BuiltinClass),
}

#[derive(Clone, Copy, Debug)]
enum BuiltinClass {
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
}

impl BuiltinClass {
    fn matches(self, c: char) -> bool {
        match self {
            Self::Digit => c.is_ascii_digit(),
            Self::NonDigit => !c.is_ascii_digit(),
            Self::Word => c.is_ascii_alphanumeric() || c == '_',
            Self::NonWord => !(c.is_ascii_alphanumeric() || c == '_'),
            Self::Space => c.is_ascii_whitespace(),
            Self::NonSpace => !c.is_ascii_whitespace(),
        }
    }
}

impl CharMatcher {
    fn matches(&self, c: char, case_insensitive: bool) -> bool {
        match self {
            Self::AnyNonNewline => c != '\n',
            Self::Literal(expected) => eq_char(c, *expected, case_insensitive),
            Self::Builtin(b) => b.matches(c),
            Self::Class {
                negated,
                ranges,
                builtins,
            } => {
                let mut hit = builtins.iter().any(|b| b.matches(c));
                if !hit {
                    hit = ranges.iter().any(|&(lo, hi)| {
                        if case_insensitive && lo.is_ascii() && hi.is_ascii() {
                            let cl = c.to_ascii_lowercase();
                            let ll = lo.to_ascii_lowercase();
                            let hl = hi.to_ascii_lowercase();
                            cl >= ll && cl <= hl
                        } else {
                            c >= lo && c <= hi
                        }
                    });
                }
                if *negated { !hit } else { hit }
            }
        }
    }
}

fn eq_char(a: char, b: char, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

#[derive(Clone, Debug)]
enum Ast {
    Empty,
    Char(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
    },
}

#[derive(Clone, Debug)]
enum NfaState {
    Match,
    Split { out1: usize, out2: usize },
    Jump(usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Char { matcher: CharMatcher, out: usize },
}

/// Compiled linear-time NFA regular expression.
#[derive(Clone, Debug)]
pub struct MiniRegex {
    states: Vec<NfaState>,
    start: usize,
    case_insensitive: bool,
}

impl MiniRegex {
    /// Compiles a regular expression pattern into a Thompson NFA.
    pub fn compile(pattern: &str) -> Result<Self, String> {
        let mut rest = pattern;
        let mut case_insensitive = false;
        if let Some(after) = rest.strip_prefix("(?i)") {
            case_insensitive = true;
            rest = after;
        }
        let chars: Vec<char> = rest.chars().collect();
        let mut parser = Parser {
            chars: &chars,
            pos: 0,
        };
        let ast = parser.parse_alt()?;
        if parser.pos != parser.chars.len() {
            return Err(format!(
                "unexpected trailing character `{}` in regex",
                parser.chars[parser.pos]
            ));
        }

        // Unanchored search semantics unless `^` is present: wrap with `.*?` prefix
        // only at runtime via start-state re-injection, or compile unanchored prefix.
        let mut builder = NfaBuilder { states: Vec::new() };
        let end_state = builder.push(NfaState::Match);
        let start = builder.compile_ast(&ast, end_state)?;
        Ok(Self {
            states: builder.states,
            start,
            case_insensitive,
        })
    }

    /// Returns true if the pattern matches anywhere inside `haystack`.
    pub fn is_match(&self, haystack: &str) -> bool {
        let chars: Vec<char> = haystack.chars().collect();
        let n = chars.len();
        let mut current = Vec::new();
        let mut next = Vec::new();
        let mut visited = vec![0usize; self.states.len()];
        let mut generation = 1usize;

        for pos in 0..=n {
            // Unanchored start: every position can begin a match attempt.
            add_state(
                &self.states,
                self.start,
                pos,
                n,
                &mut current,
                &mut visited,
                generation,
            );

            if current
                .iter()
                .any(|&s| matches!(self.states[s], NfaState::Match))
            {
                return true;
            }
            if let Some(&ch) = chars.get(pos) {
                generation += 1;
                next.clear();
                for &state_idx in &current {
                    if let NfaState::Char { ref matcher, out } = self.states[state_idx]
                        && matcher.matches(ch, self.case_insensitive)
                    {
                        add_state(
                            &self.states,
                            out,
                            pos + 1,
                            n,
                            &mut next,
                            &mut visited,
                            generation,
                        );
                    }
                }
                std::mem::swap(&mut current, &mut next);
                next.clear();
                if current
                    .iter()
                    .any(|&s| matches!(self.states[s], NfaState::Match))
                {
                    return true;
                }
                generation += 1;
            }
        }
        false
    }
}

fn add_state(
    states: &[NfaState],
    start: usize,
    pos: usize,
    len: usize,
    list: &mut Vec<usize>,
    visited: &mut [usize],
    generation: usize,
) {
    let mut stack = vec![start];
    while let Some(idx) = stack.pop() {
        if visited[idx] == generation {
            continue;
        }
        visited[idx] = generation;
        match states[idx] {
            NfaState::Jump(out) => stack.push(out),
            NfaState::Split { out1, out2 } => {
                stack.push(out2);
                stack.push(out1);
            }
            NfaState::AnchorStart(out) => {
                if pos == 0 {
                    stack.push(out);
                }
            }
            NfaState::AnchorEnd(out) => {
                if pos == len {
                    stack.push(out);
                }
            }
            NfaState::Match | NfaState::Char { .. } => list.push(idx),
        }
    }
}

struct NfaBuilder {
    states: Vec<NfaState>,
}

impl NfaBuilder {
    fn push(&mut self, state: NfaState) -> usize {
        let idx = self.states.len();
        self.states.push(state);
        idx
    }

    fn compile_ast(&mut self, ast: &Ast, next: usize) -> Result<usize, String> {
        match ast {
            Ast::Empty => Ok(next),
            Ast::Char(matcher) => Ok(self.push(NfaState::Char {
                matcher: matcher.clone(),
                out: next,
            })),
            Ast::AnchorStart => Ok(self.push(NfaState::AnchorStart(next))),
            Ast::AnchorEnd => Ok(self.push(NfaState::AnchorEnd(next))),
            Ast::Concat(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = self.compile_ast(item, cur)?;
                }
                Ok(cur)
            }
            Ast::Alt(branches) => {
                if branches.is_empty() {
                    return Ok(next);
                }
                let mut iter = branches.iter().rev();
                let last = iter.next().unwrap();
                let mut acc = self.compile_ast(last, next)?;
                for branch in iter {
                    let b_start = self.compile_ast(branch, next)?;
                    acc = self.push(NfaState::Split {
                        out1: b_start,
                        out2: acc,
                    });
                }
                Ok(acc)
            }
            Ast::Repeat { inner, min, max } => {
                // Guard against absurd repeat counts exhausting memory.
                const MAX_BOUNDED_REPEAT: usize = 256;
                if *min > MAX_BOUNDED_REPEAT {
                    return Err(format!(
                        "repetition lower bound {min} exceeds limit {MAX_BOUNDED_REPEAT}"
                    ));
                }
                if let Some(m) = max
                    && *m > MAX_BOUNDED_REPEAT
                {
                    return Err(format!(
                        "repetition upper bound {m} exceeds limit {MAX_BOUNDED_REPEAT}"
                    ));
                }

                let mut cur = match max {
                    None => {
                        let split = self.push(NfaState::Jump(next));
                        let body = self.compile_ast(inner, split)?;
                        self.states[split] = NfaState::Split {
                            out1: body,
                            out2: next,
                        };
                        split
                    }
                    Some(m) => {
                        let extra = m.saturating_sub(*min);
                        let mut tail = next;
                        for _ in 0..extra {
                            let opt_body = self.compile_ast(inner, tail)?;
                            tail = self.push(NfaState::Split {
                                out1: opt_body,
                                out2: tail,
                            });
                        }
                        tail
                    }
                };

                for _ in 0..*min {
                    cur = self.compile_ast(inner, cur)?;
                }
                Ok(cur)
            }
        }
    }
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self) -> Result<Ast, String> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            items.push(self.parse_quantified()?);
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn parse_quantified(&mut self) -> Result<Ast, String> {
        let mut atom = self.parse_atom()?;
        while let Some(q) = self.peek() {
            match q {
                '*' | '+' | '?' => {
                    if matches!(atom, Ast::AnchorStart | Ast::AnchorEnd | Ast::Empty) {
                        return Err(format!("nothing to repeat before `{q}`"));
                    }
                    self.pos += 1;
                    // Consume optional lazy marker `?` (existence matching doesn't depend on greediness).
                    if self.peek() == Some('?') {
                        self.pos += 1;
                    }
                    let (min, max) = match q {
                        '*' => (0, None),
                        '+' => (1, None),
                        '?' => (0, Some(1)),
                        _ => unreachable!(),
                    };
                    atom = Ast::Repeat {
                        inner: Box::new(atom),
                        min,
                        max,
                    };
                }
                '{' => {
                    if matches!(atom, Ast::AnchorStart | Ast::AnchorEnd | Ast::Empty) {
                        return Err("nothing to repeat before `{`".to_string());
                    }
                    let (min, max) = self.parse_brace_quantifier()?;
                    if self.peek() == Some('?') {
                        self.pos += 1;
                    }
                    atom = Ast::Repeat {
                        inner: Box::new(atom),
                        min,
                        max,
                    };
                }
                _ => break,
            }
        }
        Ok(atom)
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), String> {
        self.pos += 1; // skip '{'
        let start_num = self.parse_digits()?;
        let Some(first) = start_num else {
            return Err("invalid `{...}` quantifier".to_string());
        };
        match self.next() {
            Some('}') => Ok((first, Some(first))),
            Some(',') => {
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok((first, None));
                }
                let second = self
                    .parse_digits()?
                    .ok_or_else(|| "invalid upper bound in `{m,n}` quantifier".to_string())?;
                if self.next() != Some('}') {
                    return Err("unclosed `{...}` quantifier".to_string());
                }
                if second < first {
                    return Err(format!("invalid quantifier range {{{first},{second}}}"));
                }
                Ok((first, Some(second)))
            }
            _ => Err("unclosed `{...}` quantifier".to_string()),
        }
    }

    fn parse_digits(&mut self) -> Result<Option<usize>, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Ok(None);
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid quantifier integer `{s}`"))
    }

    fn parse_atom(&mut self) -> Result<Ast, String> {
        let Some(c) = self.next() else {
            return Ok(Ast::Empty);
        };
        match c {
            '.' => Ok(Ast::Char(CharMatcher::AnyNonNewline)),
            '^' => Ok(Ast::AnchorStart),
            '$' => Ok(Ast::AnchorEnd),
            '(' => {
                if self.chars.get(self.pos..self.pos + 2) == Some(&['?', ':']) {
                    self.pos += 2;
                }
                let inner = self.parse_alt()?;
                if self.next() != Some(')') {
                    return Err("unclosed group `(` in regex".to_string());
                }
                Ok(inner)
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' | '{' | ')' | '|' => Err(format!("unexpected `{c}` in regex")),
            other => Ok(Ast::Char(CharMatcher::Literal(other))),
        }
    }

    fn parse_escape(&mut self) -> Result<Ast, String> {
        let Some(c) = self.next() else {
            return Err("trailing `\\` in regex".to_string());
        };
        let matcher = match c {
            'd' => CharMatcher::Builtin(BuiltinClass::Digit),
            'D' => CharMatcher::Builtin(BuiltinClass::NonDigit),
            'w' => CharMatcher::Builtin(BuiltinClass::Word),
            'W' => CharMatcher::Builtin(BuiltinClass::NonWord),
            's' => CharMatcher::Builtin(BuiltinClass::Space),
            'S' => CharMatcher::Builtin(BuiltinClass::NonSpace),
            'n' => CharMatcher::Literal('\n'),
            'r' => CharMatcher::Literal('\r'),
            't' => CharMatcher::Literal('\t'),
            'x' => {
                let h1 = self
                    .next()
                    .ok_or_else(|| "incomplete \\xHH escape".to_string())?;
                let h2 = self
                    .next()
                    .ok_or_else(|| "incomplete \\xHH escape".to_string())?;
                let mut hex = String::with_capacity(2);
                hex.push(h1);
                hex.push(h2);
                let byte = u8::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid hex escape `\\x{hex}`"))?;
                CharMatcher::Literal(byte as char)
            }
            other => CharMatcher::Literal(other),
        };
        Ok(Ast::Char(matcher))
    }

    fn parse_char_class(&mut self) -> Result<Ast, String> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut builtins = Vec::new();
        let mut first = true;

        loop {
            let Some(c) = self.next() else {
                return Err("unclosed character class `[` in regex".to_string());
            };
            if c == ']' && !first {
                break;
            }
            first = false;
            let item = if c == '\\' {
                match self.next() {
                    Some('d') => {
                        builtins.push(BuiltinClass::Digit);
                        continue;
                    }
                    Some('D') => {
                        builtins.push(BuiltinClass::NonDigit);
                        continue;
                    }
                    Some('w') => {
                        builtins.push(BuiltinClass::Word);
                        continue;
                    }
                    Some('W') => {
                        builtins.push(BuiltinClass::NonWord);
                        continue;
                    }
                    Some('s') => {
                        builtins.push(BuiltinClass::Space);
                        continue;
                    }
                    Some('S') => {
                        builtins.push(BuiltinClass::NonSpace);
                        continue;
                    }
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some(other) => other,
                    None => return Err("trailing `\\` in character class".to_string()),
                }
            } else {
                c
            };

            if self.peek() == Some('-') && self.chars.get(self.pos + 1).copied() != Some(']') {
                self.pos += 1; // skip '-'
                let end_ch = match self.next() {
                    Some('\\') => self
                        .next()
                        .ok_or_else(|| "trailing `\\` in range".to_string())?,
                    Some(ch) => ch,
                    None => return Err("unclosed character range in `[`".to_string()),
                };
                if end_ch < item {
                    return Err(format!("invalid character range `{item}-{end_ch}`"));
                }
                ranges.push((item, end_ch));
            } else {
                ranges.push((item, item));
            }
        }

        Ok(Ast::Char(CharMatcher::Class {
            negated,
            ranges,
            builtins,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_anchors_alternation_classes_quantifiers_and_case_insensitive() {
        let re = MiniRegex::compile(r"^token-[0-9]{4}(-[a-z]+)?$").unwrap();
        assert!(re.is_match("token-2026"));
        assert!(re.is_match("token-0042-prod"));
        assert!(!re.is_match("prefix-token-2026"));
        assert!(!re.is_match("token-202"));

        let alt = MiniRegex::compile(r"(?i)(aes|chacha)_(gcm|poly\d+)").unwrap();
        assert!(alt.is_match("x_AES_GCM_init"));
        assert!(alt.is_match("ChaCha_poly1305"));
        assert!(!alt.is_match("rsa_pkcs1"));

        let neg = MiniRegex::compile(r"[^a-z]+").unwrap();
        assert!(neg.is_match("123"));
        assert!(!neg.is_match("abc"));
    }

    #[test]
    fn rejects_malformed_patterns_cleanly() {
        assert!(MiniRegex::compile("[abc").is_err());
        assert!(MiniRegex::compile("(abc").is_err());
        assert!(MiniRegex::compile("*abc").is_err());
        assert!(MiniRegex::compile(r"abc\").is_err());
        assert!(MiniRegex::compile("a{5,2}").is_err());
    }
}
