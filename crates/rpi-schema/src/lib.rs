pub mod builders;
pub mod checks;
pub mod coerce;
pub mod explain;
pub mod formats;
pub mod resolver;
pub mod validator;

pub use builders::{
    ArrayOptions, NumberOptions, ObjectOptions, Prop, StringOptions, arr, arr_with, bool_desc,
    bool_schema, int_schema, int_with, lit, map_schema, nul_schema, nullable, num_schema, num_with,
    obj, obj_open, obj_with, one_of, opt, recursive, req, str_desc, str_schema, str_with,
    tuple_schema, union_of, unknown_schema,
};
pub use checks::deep_equal;
pub use formats::{FormatFn, builtin_formats, check_builtin_format};
pub use resolver::{SchemaDraft, UnresolvedRefPolicy};
pub use validator::{
    CompileOptions, ParseResult, SchemaCompileError, ValidationError, Validator, compile,
    format_validation_path, validate_tool_arguments,
};

pub type JsonSchema = serde_json::Value;
