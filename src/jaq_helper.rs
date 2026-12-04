//! Helper functions for running jaq filters safely.
//!
//! `jaq` is used in the codebase in trusted ways (modifying payloads when
//! making API requests to LLM providers) and untrusted ways (`reader_view` in
//! asset metadata).
//!
//! This module modestly attempts to make untrusted filters safer.
//!
//! FUTURE: Resource exhaustion (unbounded output size) and unbounded time.
//! Handling will require spawning a separate process.
use jaq_core::{Compiler, Ctx, Vars, data};
use jaq_json::Val;
use serde_json::Value;

/// `jaq` filters that are unsafe to expose to untrusted filters
const JAQ_DENIED_FUNS: &[&str] = &[
    // Leaks env vars
    "env",
    // Terminates process
    "halt",
    // Writes to stderr
    "stderr_empty",
    // Writes to stdout
    "debug_empty",
    // Reads additional inputs
    "input",
    "inputs",
];

/// jq-language definitions that depend on denied natives.
const JAQ_DENIED_DEFS: &[&str] = &["halt", "halt_error", "stderr", "debug", "input", "inputs"];

pub fn run_jaq(query: &str, input: &Value) -> Result<Value, String> {
    let program = jaq_core::load::File {
        code: query,
        path: (),
    };

    // Filter out dangerous builtins.
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs())
        .filter(|def| !JAQ_DENIED_DEFS.contains(&def.name));
    let funs = jaq_core::funs()
        .chain(jaq_std::funs())
        .chain(jaq_json::funs())
        .filter(|(name, _, _)| !JAQ_DENIED_FUNS.contains(name));

    let loader = jaq_core::load::Loader::new(defs);
    let arena = jaq_core::load::Arena::default();

    // Parse filter
    let modules = loader.load(&arena, program).map_err(|errs| {
        errs.into_iter()
            .map(|(_file, e)| format!("{:?}", e))
            .collect::<Vec<_>>()
            .join(", ")
    })?;

    // Compile filter
    let filter = Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map_err(|errs| {
            errs.into_iter()
                .flat_map(|(_file, es)| es)
                .map(|(name, undefined)| format!("undefined {:?}: {}", undefined, name))
                .collect::<Vec<_>>()
                .join(", ")
        })?;

    let input: Val = serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;

    let ctx = Ctx::<data::JustLut<Val>>::new(&filter.lut, Vars::new([]));
    let mut out = filter.id.run((ctx, input));
    match out.next() {
        Some(Ok(val)) => serde_json::from_str(&val.to_string()).map_err(|e| e.to_string()),
        Some(Err(exn)) => Err(match exn.get_err() {
            Ok(e) => e.to_string(),
            Err(exn) => match exn.get_halt() {
                Ok(code) => format!("halt({}) is not allowed", code),
                Err(_) => "unexpected jq exception".to_string(),
            },
        }),
        None => Ok(Value::Null),
    }
}

// --

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_jaq_denied_builtins() {
        let input = serde_json::json!({"a": 1});
        for q in [
            "env",
            "$ENV",
            "env.PATH",
            "halt",
            "halt(1)",
            "halt_error",
            "halt_error(1)",
            "stderr",
            "stderr_empty",
            "debug",
            "debug(.)",
            "debug_empty",
            "input",
            "inputs",
        ] {
            assert!(run_jaq(q, &input).is_err(), "expected `{}` to be denied", q);
        }
        // Safe builtins still work.
        assert_eq!(
            run_jaq("[limit(2; range(10))] | length", &input).unwrap(),
            serde_json::json!(2)
        );
        assert!(run_jaq("now", &input).unwrap().is_number());
        assert_eq!(
            run_jaq("\"a,b\" | split(\",\")", &input).unwrap(),
            serde_json::json!(["a", "b"])
        );
    }
}
