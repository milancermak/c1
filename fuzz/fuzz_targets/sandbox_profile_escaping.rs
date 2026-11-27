#![no_main]

use std::path::Path;

use arbitrary::Arbitrary;
use c1_execd::sandbox::{escape_sbpl_string, is_valid_env_key, validate_sbpl_path};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct SandboxFuzzInput {
    path_str: String,
    raw_sbpl: String,
    env_key: String,
}

fuzz_target!(|input: SandboxFuzzInput| {
    // 1. SBPL path validator must never allow NUL, CR, or LF.
    if let Ok(validated) = validate_sbpl_path(Path::new(&input.path_str)) {
        assert!(
            !validated.contains('\0') && !validated.contains('\n') && !validated.contains('\r'),
            "control character survived validate_sbpl_path: {validated:?}"
        );
        let escaped = escape_sbpl_string(&validated);
        assert!(
            !escaped.contains('\0') && !escaped.contains('\n') && !escaped.contains('\r'),
            "control character in escaped validated SBPL string: {escaped:?}"
        );
    }

    // 2. SBPL string escaping invariant: every `"` in the escaped string is preceded by an odd
    //    number of `\`, and the string never ends with an unescaped `\` (prevents quote breakout).
    let escaped = escape_sbpl_string(&input.raw_sbpl);
    let mut consecutive_backslashes = 0usize;
    for ch in escaped.chars() {
        match ch {
            '\\' => consecutive_backslashes += 1,
            '"' => {
                assert_eq!(
                    consecutive_backslashes % 2,
                    1,
                    "unescaped double-quote in escape_sbpl_string({:?}) -> {:?}",
                    input.raw_sbpl,
                    escaped
                );
                consecutive_backslashes = 0;
            }
            _ => consecutive_backslashes = 0,
        }
    }
    assert_eq!(
        consecutive_backslashes % 2,
        0,
        "dangling unescaped trailing backslash in escape_sbpl_string({:?}) -> {:?}",
        input.raw_sbpl,
        escaped
    );

    // 3. Env key validator: strict POSIX identifier subset only.
    if is_valid_env_key(&input.env_key) {
        let mut bytes = input.env_key.bytes();
        let first = bytes.next().expect("valid env key must be non-empty");
        assert!(
            first.is_ascii_alphabetic() || first == b'_',
            "invalid leading char in env key: {:?}",
            input.env_key
        );
        assert!(
            bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid char in env key: {:?}",
            input.env_key
        );
    }
});
