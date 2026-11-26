use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub type FormatFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn is_date(s: &str) -> bool {
    if s.len() != 10 {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        s[0..4].parse::<u32>(),
        s[5..7].parse::<u32>(),
        s[8..10].parse::<u32>(),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

fn is_time(s: &str) -> bool {
    if s.len() < 9 {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes[2] != b':' || bytes[5] != b':' {
        return false;
    }
    let (Ok(hour), Ok(min), Ok(sec)) = (
        s[0..2].parse::<u32>(),
        s[3..5].parse::<u32>(),
        s[6..8].parse::<u32>(),
    ) else {
        return false;
    };
    if hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    let mut rest = &s[8..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        if digits == 0 {
            return false;
        }
        rest = &after_dot[digits..];
    }
    if rest.eq_ignore_ascii_case("z") {
        return true;
    }
    if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
        && let (Ok(oh), Ok(om)) = (rest[1..3].parse::<u32>(), rest[4..6].parse::<u32>())
    {
        return oh <= 23 && om <= 59;
    }
    false
}

fn is_date_time(s: &str) -> bool {
    if s.len() < 20 {
        return false;
    }
    let sep = s.as_bytes()[10];
    if !matches!(sep, b'T' | b't' | b' ') {
        return false;
    }
    is_date(&s[..10]) && is_time(&s[11..])
}

fn is_duration(s: &str) -> bool {
    let Some(body) = s.strip_prefix('P') else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    if let Some(weeks) = body.strip_suffix('W') {
        return !weeks.is_empty() && weeks.bytes().all(|b| b.is_ascii_digit());
    }
    let (date_part, time_part) = match body.split_once('T') {
        Some((d, t)) => {
            if t.is_empty() {
                return false;
            }
            (d, Some(t))
        }
        None => (body, None),
    };
    let check_units = |segment: &str, units: &[u8]| -> bool {
        if segment.is_empty() {
            return true;
        }
        let mut cursor = 0usize;
        let bytes = segment.as_bytes();
        let mut last_unit_pos = None;
        while cursor < bytes.len() {
            let digits = bytes[cursor..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if digits == 0 {
                return false;
            }
            cursor += digits;
            let Some(&u) = bytes.get(cursor) else {
                return false;
            };
            let Some(pos) = units.iter().position(|&cand| cand == u) else {
                return false;
            };
            if last_unit_pos.is_some_and(|prev| pos <= prev) {
                return false;
            }
            last_unit_pos = Some(pos);
            cursor += 1;
        }
        true
    };
    if !check_units(date_part, b"YMD") {
        return false;
    }
    if let Some(tp) = time_part
        && !check_units(tp, b"HMS")
    {
        return false;
    }
    true
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (idx, b) in s.bytes().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() {
        return false;
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    let valid_local = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || b"!#$%&'*+/=?^_`{|}~-.".contains(&b)
    });
    valid_local && is_hostname(domain)
}

fn is_uri(s: &str) -> bool {
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return false;
    }
    !rest.is_empty() && !rest.chars().any(char::is_whitespace)
}

fn is_uri_reference(s: &str) -> bool {
    !s.chars().any(char::is_whitespace)
}

fn is_json_pointer(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if !s.starts_with('/') {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            if !matches!(bytes.get(i + 1), Some(b'0' | b'1')) {
                return false;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    true
}

fn is_relative_json_pointer(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || (digits > 1 && bytes[0] == b'0') {
        return false;
    }
    let rest = &s[digits..];
    rest == "#" || is_json_pointer(rest)
}

pub fn check_builtin_format(format: &str, value: &str) -> Option<bool> {
    let ok = match format {
        "date" => is_date(value),
        "date-time" => is_date_time(value),
        "time" => is_time(value),
        "duration" => is_duration(value),
        "email" | "idn-email" => is_email(value),
        "hostname" | "idn-hostname" => is_hostname(value),
        "ipv4" => value.parse::<Ipv4Addr>().is_ok(),
        "ipv6" => value.parse::<Ipv6Addr>().is_ok(),
        "uuid" => is_uuid(value),
        "uri" | "url" | "iri" => is_uri(value),
        "uri-reference" | "uri-template" | "iri-reference" => is_uri_reference(value),
        "json-pointer" => is_json_pointer(value),
        "json-pointer-uri-fragment" => {
            value == "#" || value.strip_prefix('#').is_some_and(is_json_pointer)
        }
        "relative-json-pointer" => is_relative_json_pointer(value),
        "regex" => regex::Regex::new(value).is_ok(),
        _ => return None,
    };
    Some(ok)
}

pub fn builtin_formats() -> BTreeMap<String, FormatFn> {
    let names = [
        "date",
        "date-time",
        "time",
        "duration",
        "email",
        "idn-email",
        "hostname",
        "idn-hostname",
        "ipv4",
        "ipv6",
        "uuid",
        "uri",
        "uri-reference",
        "uri-template",
        "url",
        "iri",
        "iri-reference",
        "json-pointer",
        "json-pointer-uri-fragment",
        "relative-json-pointer",
        "regex",
    ];
    let mut map = BTreeMap::new();
    for name in names {
        let owned = name.to_owned();
        map.insert(
            name.to_owned(),
            Arc::new(move |val: &str| check_builtin_format(&owned, val).unwrap_or(true))
                as FormatFn,
        );
    }
    map
}
