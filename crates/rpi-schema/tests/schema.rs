#![allow(clippy::expect_used, clippy::unwrap_used)]

use rpi_schema::{
    CompileOptions, NumberOptions, StringOptions, UnresolvedRefPolicy, arr, bool_schema, compile,
    format_validation_path, int_schema, lit, map_schema, nullable, num_with, obj, obj_open, one_of,
    opt, recursive, req, str_schema, str_with, tuple_schema, union_of, validate_tool_arguments,
};
use serde_json::json;

#[test]
fn builders_validator_formats_and_decimal_multiple_of() {
    let schema = obj([
        (
            "id",
            req(str_with(StringOptions {
                format: Some("uuid".to_owned()),
                ..StringOptions::default()
            })),
        ),
        (
            "step",
            req(num_with(NumberOptions {
                minimum: Some(0.0),
                multiple_of: Some(0.0001),
                ..NumberOptions::default()
            })),
        ),
        ("tags", opt(arr(str_schema()))),
        ("pair", opt(tuple_schema(vec![str_schema(), int_schema()]))),
        ("meta", opt(map_schema(bool_schema()))),
        ("note", opt(nullable(str_schema()))),
        (
            "mode",
            req(one_of(vec![json!("fast"), json!("thorough")])),
        ),
    ]);

    let validator = compile(
        schema,
        CompileOptions {
            enable_builtin_formats: true,
            ..CompileOptions::default()
        },
    )
    .expect("compile");

    // 0.0075 / 0.0001 is 74.99999999999999 in IEEE-754 float, must pass exact decimal multipleOf!
    let valid = json!({
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "step": 0.0075,
        "tags": ["rust", "pi"],
        "pair": ["line", 10],
        "meta": {"cached": true},
        "note": null,
        "mode": "fast"
    });
    assert!(validator.check(&valid));
    assert!(validator.errors(&valid).is_empty());

    let invalid = json!({
        "id": "not-a-uuid",
        "step": 0.00755,
        "mode": "unknown",
        "extra": 1
    });
    assert!(!validator.check(&invalid));
    let errs = validator.errors(&invalid);
    assert!(errs.iter().any(|e| e.path == "/id" && e.keyword == "format"));
    assert!(errs.iter().any(|e| e.path == "/step" && e.keyword == "multipleOf"));
    assert!(errs.iter().any(|e| e.path == "/mode" && e.keyword == "enum"));
    assert!(
        errs.iter()
            .any(|e| e.path == "/extra" && e.keyword == "additionalProperties")
    );
}

#[test]
fn recursive_schemas_tagged_unions_and_dangling_ref_policy() {
    let tree_schema = recursive("Tree", |self_ref| {
        obj([
            ("name", req(str_schema())),
            ("children", req(arr(self_ref))),
        ])
    });
    let tree_validator = compile(tree_schema, CompileOptions::default()).expect("compile tree");
    assert!(tree_validator.check(&json!({
        "name": "root",
        "children": [
            { "name": "leaf", "children": [] }
        ]
    })));
    assert!(!tree_validator.check(&json!({
        "name": "root",
        "children": [
            { "name": 123, "children": [] }
        ]
    })));

    // Tagged union blames only the matching tag branch.
    let block_schema = union_of(vec![
        obj([("type", req(lit("text"))), ("text", req(str_schema()))]),
        obj([
            ("type", req(lit("image"))),
            ("mimeType", req(str_schema())),
        ]),
    ]);
    let block_validator = compile(block_schema, CompileOptions::default()).expect("compile union");
    let errs = block_validator.errors(&json!({ "type": "image", "mimeType": 42 }));
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].path, "/mimeType");
    assert_eq!(errs[0].keyword, "type");

    // Dangling $ref with UnresolvedRefPolicy::Reject allows unaffected fields to pass while rejecting at $ref.
    let mcp_schema = json!({
        "type": "object",
        "properties": {
            "query": { "type": "string" },
            "broken": { "$ref": "#/$defs/MissingDef" }
        },
        "required": ["query"]
    });
    let lenient = compile(
        mcp_schema,
        CompileOptions {
            unresolved_refs: UnresolvedRefPolicy::Reject,
            ..CompileOptions::default()
        },
    )
    .expect("compile with reject policy");
    assert!(lenient.check(&json!({ "query": "ok" })));
    assert!(!lenient.check(&json!({ "query": "ok", "broken": "anything" })));
}

#[test]
fn three_pass_coercion_and_tool_argument_validation() {
    let tool_schema = obj_open([
        ("query", req(str_schema())),
        ("limit", opt(int_schema())),
        ("includeSchema", opt(bool_schema())),
        ("servers", opt(arr(str_schema()))),
    ]);

    // Model sends stringified int `"8"`, stringified bool `"true"`, single string `"github"` for array,
    // and `null` for an omitted optional field: all coerce cleanly!
    let raw_args = json!({
        "query": "issues",
        "limit": "8",
        "includeSchema": "true",
        "servers": "github"
    });
    let validated =
        validate_tool_arguments("tool_search", &tool_schema, &raw_args, None).expect("coerced");
    assert_eq!(
        validated,
        json!({
            "query": "issues",
            "limit": 8,
            "includeSchema": true,
            "servers": ["github"]
        })
    );

    // Optional null is dropped when schema rejects null.
    let with_null = json!({
        "query": "issues",
        "limit": null
    });
    let validated_null =
        validate_tool_arguments("tool_search", &tool_schema, &with_null, None).expect("drop null");
    assert_eq!(validated_null, json!({ "query": "issues" }));

    // Uncoercible error formatting matches `@earendil-works/pi-ai/utils/validation`.
    let bad_args = json!({ "limit": "not-an-int" });
    let err_msg = validate_tool_arguments("tool_search", &tool_schema, &bad_args, None)
        .expect_err("must fail");
    assert!(err_msg.contains("Validation failed for tool \"tool_search\":"));
    assert!(err_msg.contains("- query: missing"));
    assert!(err_msg.contains("- limit: expected integer, got string"));
    assert_eq!(format_validation_path("/edits/0/old~1Text"), "edits.0.old/Text");
    assert_eq!(format_validation_path(""), "root");
}

#[test]
fn exact_decimal_multiple_of_edge_cases() {
    use rpi_schema::checks::is_multiple_of;

    // Classic IEEE-754 decimal pitfalls that must be exact multiples.
    let multiples = [
        (0.0, 0.1),
        (-0.0, 0.1),
        (0.0075, 0.0001),
        (-0.0075, 0.0001),
        (0.3, 0.1),
        (0.6, 0.2),
        (1.2, 0.2),
        (12.34, 0.01),
        (10.0, 2.5),
        (-10.0, 2.5),
        (1e-5, 1e-7),
        (1e20, 0.5),
        (1e20, 0.25),
        (1e30, 1e-5),
        (1e300, 1e298),
        (1e308, 1e307),
        (1e308, 1e-308),
        (1e-300, 1e-305),
        (5e-324, 5e-324),
        (1.234567890123456, 1e-15),
        (9_007_199_254_740_992.0, 2.0),
        (7.5, 0.0001),
        (1.5e-20, 5e-22),
    ];
    for (value, divisor) in multiples {
        assert!(
            is_multiple_of(value, divisor),
            "expected {value} to be a multiple of {divisor}"
        );
    }

    // Non-multiples & invalid inputs that must be rejected.
    let non_multiples = [
        (0.00751, 0.0001),
        (0.00755, 0.0001),
        (0.3, 0.2),
        (1.0, 0.3),
        (0.1, 1.0),
        (1e-5, 1e-4),
        (1e-300, 1e-299),
        (9_007_199_254_740_991.0, 2.0),
        (1.234567890123456, 1e-14),
        (0.0, 0.0),
        (1.0, 0.0),
        (1.0, -0.5),
        (f64::NAN, 1.0),
        (1.0, f64::NAN),
        (f64::INFINITY, 1.0),
        (f64::NEG_INFINITY, 1.0),
        (1.0, f64::INFINITY),
    ];
    for (value, divisor) in non_multiples {
        assert!(
            !is_multiple_of(value, divisor),
            "expected {value} NOT to be a multiple of {divisor}"
        );
    }

    // Full JSON Schema validator check on scientific and fractional multiples.
    let v = compile(
        json!({ "type": "number", "multipleOf": 0.01 }),
        CompileOptions::default(),
    )
    .expect("compile multipleOf");
    assert!(v.check(&json!(0.0)));
    assert!(v.check(&json!(19.99)));
    assert!(v.check(&json!(-0.07)));
    assert!(v.check(&json!(1e18)));
    assert!(!v.check(&json!(19.991)));
    assert!(!v.check(&json!(0.005)));
}
