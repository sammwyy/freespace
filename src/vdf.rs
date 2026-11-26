use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Map(BTreeMap<String, Value>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m.get(key).or_else(|| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v)),
            Value::Str(_) => None,
        }
    }

    pub fn path(&self, keys: &[&str]) -> Option<&Value> {
        keys.iter().try_fold(self, |v, k| v.get(k))
    }

    pub fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            Value::Map(_) => None,
        }
    }

    pub fn entries(&self) -> Vec<(&String, &Value)> {
        match self {
            Value::Map(m) => m.iter().collect(),
            Value::Str(_) => Vec::new(),
        }
    }
}

fn tokens(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = src.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            '"' => {
                chars.next();
                let mut s = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = chars.next() {
                                s.push(match n {
                                    'n' => '\n',
                                    't' => '\t',
                                    other => other,
                                });
                            }
                        }
                        '"' => break,
                        other => s.push(other),
                    }
                }
                out.push(format!("s{s}"));
            }
            '{' | '}' => {
                chars.next();
                out.push(c.to_string());
            }
            '/' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            c if c.is_whitespace() => {
                chars.next();
            }
            _ => {
                let mut s = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || c == '{' || c == '}' || c == '"' {
                        break;
                    }
                    s.push(c);
                    chars.next();
                }
                out.push(format!("s{s}"));
            }
        }
    }
    out
}

pub fn parse(src: &str) -> Value {
    let toks = tokens(src);
    let mut pos = 0;
    Value::Map(parse_map(&toks, &mut pos))
}

fn parse_map(toks: &[String], pos: &mut usize) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    while *pos < toks.len() {
        let t = &toks[*pos];
        if t == "}" {
            *pos += 1;
            break;
        }
        let Some(key) = t.strip_prefix('s') else {
            *pos += 1;
            continue;
        };
        *pos += 1;
        match toks.get(*pos).map(String::as_str) {
            Some("{") => {
                *pos += 1;
                let child = parse_map(toks, pos);
                map.insert(key.to_string(), Value::Map(child));
            }
            Some(v) if v.starts_with('s') => {
                map.insert(key.to_string(), Value::Str(v[1..].to_string()));
                *pos += 1;
            }
            _ => {}
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_library_folders() {
        let src = r#""libraryfolders" { "0" { "path" "C:\\Program Files (x86)\\Steam" "apps" { "228980" "123" } } }"#;
        let v = parse(src);
        assert_eq!(v.path(&["libraryfolders", "0", "path"]).and_then(Value::str), Some("C:\\Program Files (x86)\\Steam"));
        assert_eq!(v.path(&["libraryfolders", "0", "apps", "228980"]).and_then(Value::str), Some("123"));
    }
}
