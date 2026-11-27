#![no_main]

use arbitrary::Arbitrary;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use c1_cored::malleability::{is_safe_module_id, is_safe_tool_name};
use c1_cored::module_share::{MODULE_BUNDLE_FORMAT, parse_module_bundle_or_link};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct ModuleShareFuzzInput {
    raw_input: String,
    bundle_bytes: Vec<u8>,
    sha_hex: String,
}

fn check_parsed(raw: &str) {
    if let Ok(parsed) = parse_module_bundle_or_link(raw) {
        assert_eq!(parsed.bundle.format, MODULE_BUNDLE_FORMAT);
        assert_eq!(parsed.bundle.sha256.len(), 64);
        assert!(
            parsed
                .bundle
                .sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit()),
            "non-hex sha256 accepted: {}",
            parsed.bundle.sha256
        );
        assert!(
            is_safe_module_id(&parsed.bundle.module_id),
            "unsafe module_id accepted: {:?}",
            parsed.bundle.module_id
        );
        for tool in &parsed.bundle.tools {
            assert!(
                is_safe_tool_name(&tool.name),
                "unsafe tool name accepted: {:?}",
                tool.name
            );
        }
        // Tampering with the sha256 must always fail verification.
        let mut tampered = parsed.bundle.clone();
        tampered.sha256 = "0".repeat(64);
        if tampered.sha256 != parsed.bundle.sha256 {
            let tampered_json = serde_json::to_string(&tampered).expect("serialize tampered");
            assert!(
                parse_module_bundle_or_link(&tampered_json).is_err(),
                "tampered sha256 unexpectedly accepted"
            );
        }
    }
}

fuzz_target!(|input: ModuleShareFuzzInput| {
    // 1. Raw input (JSON or deep link).
    check_parsed(&input.raw_input);

    // 2. Structured deep link wrapper to reach deeper base64/JSON/hash branches quickly.
    if input.bundle_bytes.len() <= 20 * 1024 {
        let encoded = URL_SAFE_NO_PAD.encode(&input.bundle_bytes);
        let link = format!("c1mod://install?bundle={encoded}&sha256={}", input.sha_hex);
        check_parsed(&link);
    }
});
