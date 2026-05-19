use jsonschema::JSONSchema;
use once_cell::sync::Lazy;
use serde_json::Value;

const SCHEMA_BYTES: &[u8] = include_bytes!("../schema/capability-v1.json");

static VALIDATOR: Lazy<JSONSchema> = Lazy::new(|| {
    let schema: Value = serde_json::from_slice(SCHEMA_BYTES).expect("schema is valid JSON");
    // The schema declares "$schema": ".../draft/2020-12/schema"; jsonschema picks it up.
    JSONSchema::compile(&schema).expect("schema compiles")
});

pub struct SchemaValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
}

pub fn validate_capability_vc(value: &Value) -> SchemaValidationResult {
    match VALIDATOR.validate(value) {
        Ok(_) => SchemaValidationResult { valid: true, errors: vec![] },
        Err(errors) => {
            let errs: Vec<String> = errors
                .map(|e| {
                    let path = if e.instance_path.to_string().is_empty() {
                        "/".to_string()
                    } else {
                        e.instance_path.to_string()
                    };
                    format!("{path} {e}")
                })
                .collect();
            SchemaValidationResult { valid: false, errors: errs }
        }
    }
}
