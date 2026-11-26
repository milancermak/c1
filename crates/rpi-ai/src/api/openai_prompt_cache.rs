pub const OPENAI_PROMPT_CACHE_KEY_MAX_LENGTH: usize = 64;

/// Clamps an optional OpenAI `prompt_cache_key` to 64 Unicode scalar values.
pub fn clamp_openai_prompt_cache_key(key: Option<&str>) -> Option<String> {
    let raw = key.filter(|s| !s.is_empty())?;
    let mut chars = raw.chars();
    let clamped: String = chars.by_ref().take(OPENAI_PROMPT_CACHE_KEY_MAX_LENGTH).collect();
    if chars.next().is_none() {
        Some(raw.to_owned())
    } else {
        Some(clamped)
    }
}
