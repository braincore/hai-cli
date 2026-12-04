//! Reader views: Pruned renderings of assets.
//!
//! The primary motivation is to make it easier for LLM consumption of assets
//! that are either:
//!
//! 1. Large with lots of mark up that's irrelevant for knowledge extraction.
//! 2. Binary and therefore requires a transformation to be consumable.
//!
//! The initial use case is offering a reader-view for JSON assets, namely the
//! JSON that describes chat logs.
//!
//! A reader view is declared in one of two ways:
//!
//! 1. `reader_view` metadata key directly on the asset.
//! 2. `format_reader_view` key on the asset's `format_doc` asset's metadata.
//!
//! Reader view transformations are done via a sequence of steps. A step is a
//! an `engine` and an expression that the engine applies. Currently, the only
//! supported engine is `jq` because it's embedded as a library already.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::api::client::HaiClient;
use crate::asset_cache::AssetBlobCache;
use crate::asset_reader;
use crate::feature::access::Perm;

pub const READER_VIEW_MD_KEY: &str = "reader_view";
pub const FORMAT_DOC_READER_VIEW_MD_KEY: &str = "format_reader_view";
pub const FORMAT_DOC_KEY: &str = "format_doc";

/// Upper bound on how long a filter pipeline may run.
/// Filters can be pulled from anywhere and it's important to prevent pseudo
/// denial-of-service attacks.
const FILTER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    /// Input: JSON; Output: JSON.
    /// If the result is a JSON string, it's emitted raw as text.
    Jq,
}

impl Engine {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "jq" => Some(Engine::Jq),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Engine::Jq => "jq",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Step {
    pub engine: Engine,
    pub expr: String,
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.engine.name(), self.expr)
    }
}

/// Parse the value of the reader view key. `null` is treated as missing.
pub fn parse_spec(v: &Value, md_key: &str) -> Result<Option<Vec<Step>>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Object(_) => Ok(Some(vec![parse_step(v, md_key)?])),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(format!("`{}` array must not be empty", md_key));
            }
            let steps = arr
                .iter()
                .map(|v| parse_step(v, md_key))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Some(steps))
        }
        _ => Err(format!(
            "`{}` must be an object or an array of objects",
            md_key
        )),
    }
}

fn parse_step(v: &Value, md_key: &str) -> Result<Step, String> {
    let engine = v
        .get("engine")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{}` step missing string `engine`", md_key))?;
    let expr = v
        .get("expr")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{}` step missing string `expr`", md_key))?;
    let engine = Engine::parse(engine)
        .ok_or_else(|| format!("`{}`: unsupported engine `{}`", md_key, engine))?;
    Ok(Step {
        engine,
        expr: expr.to_string(),
    })
}

/// Where a reader view was found.
#[derive(Clone, Debug)]
pub enum Source {
    Asset,
    FormatDoc(String),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Asset => write!(f, "asset metadata"),
            Source::FormatDoc(name) => write!(f, "format_doc {}", name),
        }
    }
}

pub enum ReaderViewResolution {
    /// Neither the asset nor its format_doc defines a reader view.
    None,
    Steps(Vec<Step>, Source),
    /// The reader view is malformed or the format_doc couldn't be fetched.
    Invalid(String, Source),
}

/// Caches format_doc -> reader view spec. Intended to live for the duration
/// of a single command so that batched reads of assets sharing a format only
/// fetch the format doc's metadata once. (Separately, metadata blobs are
/// cached by `AssetBlobCache`).
pub type FormatDocCache = HashMap<String, Result<Option<Vec<Step>>, String>>;

/// Resolves the reader view for an asset given its parsed metadata.
///
/// Precedence: asset's `reader_view` > format_doc's `format_reader_view`
pub async fn resolve(
    asset_md: Option<&Value>,
    format_doc_cache: &mut FormatDocCache,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    access: Option<&[&Perm]>,
) -> ReaderViewResolution {
    let Some(md) = asset_md else {
        return ReaderViewResolution::None;
    };
    // Check asset's metadata
    if let Some(v) = md.get(READER_VIEW_MD_KEY) {
        match parse_spec(v, READER_VIEW_MD_KEY) {
            Ok(None) => {}
            Ok(Some(steps)) => return ReaderViewResolution::Steps(steps, Source::Asset),
            Err(e) => return ReaderViewResolution::Invalid(e, Source::Asset),
        }
    }
    // Check format_doc's metadata
    let Some(format_doc) = md.get(FORMAT_DOC_KEY).and_then(Value::as_str) else {
        return ReaderViewResolution::None;
    };
    let res = match format_doc_cache.get(format_doc) {
        Some(cached) => cached.clone(),
        None => {
            let res = fetch_format_doc_spec(format_doc, asset_blob_cache, api_client, access).await;
            format_doc_cache.insert(format_doc.to_string(), res.clone());
            res
        }
    };
    let source = Source::FormatDoc(format_doc.to_string());
    match res {
        Ok(None) => ReaderViewResolution::None,
        Ok(Some(steps)) => ReaderViewResolution::Steps(steps, source),
        Err(e) => ReaderViewResolution::Invalid(e, source),
    }
}

async fn fetch_format_doc_spec(
    format_doc: &str,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    access: Option<&[&Perm]>,
) -> Result<Option<Vec<Step>>, String> {
    match asset_reader::get_only_asset_metadata(
        asset_blob_cache,
        api_client,
        format_doc,
        false,
        access,
    )
    .await
    {
        Ok((None, _)) => Ok(None),
        Ok((Some(md_bytes), _)) => {
            let md: Value = serde_json::from_slice(&md_bytes)
                .map_err(|e| format!("format_doc metadata is not valid JSON: {}", e))?;
            match md.get(FORMAT_DOC_READER_VIEW_MD_KEY) {
                Some(v) => parse_spec(v, FORMAT_DOC_READER_VIEW_MD_KEY),
                None => Ok(None),
            }
        }
        Err(e) => Err(format!("failed to fetch format_doc metadata: {}", e)),
    }
}

/// Steps are applied in a separate task for two reasons:
///
/// 1. Avoid blocking async runtime.
/// 2. Enforce a timeout.
///
/// The `jq` filter cannot be trusted to not run indefinitely. Don't want
/// filters to become a potential attack surface.
pub async fn apply(steps: &[Step], input: String) -> Result<String, String> {
    let steps = steps.to_vec();
    let task = tokio::task::spawn_blocking(move || apply_sync(&steps, input));
    match tokio::time::timeout(FILTER_TIMEOUT, task).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => Err(format!("filter crashed: {}", e)),
        Err(_) => Err(format!(
            "filter timed out after {}s",
            FILTER_TIMEOUT.as_secs()
        )),
    }
}

pub fn apply_sync(steps: &[Step], input: String) -> Result<String, String> {
    let mut cur = input;
    for step in steps {
        cur = run_step(step, &cur)?;
    }
    let trimmed = cur.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Err("filter produced empty output".to_string());
    }
    Ok(cur)
}

fn run_step(step: &Step, input: &str) -> Result<String, String> {
    match step.engine {
        Engine::Jq => {
            let json: Value = serde_json::from_str(input)
                .map_err(|e| format!("jq: input is not valid JSON: {}", e))?;
            let out =
                crate::jaq_helper::run_jaq(&step.expr, &json).map_err(|e| format!("jq: {}", e))?;
            Ok(match out {
                // Simplify a JSON string to raw text
                Value::String(s) => s,
                other => serde_json::to_string(&other)
                    .map_err(|e| format!("jq: failed to serialize output: {}", e))?,
            })
        }
    }
}

/// Notice placed at the top of a reader view so the LLM knows the content is
/// lossy and must not be written back.
pub fn mk_notice(steps: &[Step], source: &Source, raw_len: usize, view_len: usize) -> String {
    let filters = steps
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "<<<READER VIEW: This is NOT the raw asset. Do NOT use this content \
        with /asset-write or /asset-patch. Pruned from {} -> {} bytes by the \
        following {} filters:\n{}>>>",
        raw_len, view_len, source, filters
    )
}
