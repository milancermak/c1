/// Strips unpaired UTF-16 high (`0xD800..=0xDBFF`) and low (`0xDC00..=0xDFFF`) surrogates
/// from a raw UTF-16 code-unit sequence while preserving valid surrogate pairs (such as emoji).
pub fn sanitize_utf16_surrogates(units: &[u16]) -> String {
    let mut cleaned = Vec::with_capacity(units.len());
    let mut idx = 0usize;
    while idx < units.len() {
        let u = units[idx];
        if (0xD800..=0xDBFF).contains(&u) {
            if let Some(&low) = units.get(idx + 1)
                && (0xDC00..=0xDFFF).contains(&low)
            {
                cleaned.push(u);
                cleaned.push(low);
                idx += 2;
                continue;
            }
            // Drop unpaired high surrogate.
            idx += 1;
            continue;
        }
        if (0xDC00..=0xDFFF).contains(&u) {
            // Drop unpaired low surrogate.
            idx += 1;
            continue;
        }
        cleaned.push(u);
        idx += 1;
    }
    String::from_utf16_lossy(&cleaned)
}

/// Sanitizes UTF-8 text via UTF-16 surrogate validation (`sanitizeSurrogates` in upstream `pi-ai`).
pub fn sanitize_surrogates(text: &str) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    sanitize_utf16_surrogates(&units)
}
