use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::LazyLock;

use crate::{errorln, io::Out};

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    pub default_ai_model: Option<String>,
    pub default_incognito_ai_model: Option<String>,
    #[serde(default = "default_true")]
    pub default_ai_temperature_to_absolute_zero: bool,
    /// The editor (e.g. vim, emacs, nano) to edit assets with
    pub default_editor: Option<String>,
    /// The shell (e.g. bash, zsh, fish, nu, powershell) to use for !sh tool
    pub default_shell: Option<String>,
    /// Start new conversations without the !hai tool
    default_empty_toolbox: Option<bool>,
    #[serde(default)]
    pub tool_confirm: bool,
    #[serde(default = "default_true")]
    pub check_for_updates: bool,
    #[serde(default = "default_true")]
    pub use_os_keyring: bool,
    /// Asset blob cache size in bytes (default: 1GB, 0 = disabled)
    #[serde(default = "default_cache_size")]
    pub asset_blob_cache_size: u64,
    pub openai: Option<OpenAiConfig>,
    pub anthropic: Option<AnthropicConfig>,
    pub llama_cpp: Option<LlamaCppConfig>,
    pub ollama: Option<OllamaConfig>,
    pub google: Option<GoogleConfig>,
    pub deepseek: Option<DeepSeekConfig>,
    pub xai: Option<XaiConfig>,
    #[serde(default)]
    pub haivars: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub starred_task: Vec<StarredTask>,
}

impl Config {
    pub fn default_empty_toolbox(&self) -> bool {
        self.default_empty_toolbox.unwrap_or(false)
    }
}

impl Default for Config {
    fn default() -> Self {
        toml::from_str("").expect("Config must be constructible from an empty document")
    }
}

const fn default_true() -> bool {
    true
}

const fn default_cache_size() -> u64 {
    1024 * 1024 * 1024 // 1GB
}

#[derive(Clone, Debug, Deserialize)]
pub struct AnthropicConfig {
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GoogleConfig {
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OpenAiConfig {
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LlamaCppConfig {
    /// If unspecified, defaults to "http://127.0.0.1:8080"
    pub base_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OllamaConfig {
    /// If unspecified, defaults to "http://localhost:11434"
    pub base_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DeepSeekConfig {
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct XaiConfig {
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct StarredTask {
    pub task: String,
    pub shortcut: String,
}

// --

pub fn ai_model_from_string(ai_model: &str) -> Option<AiModel> {
    // Parse out a string by splitting 0 or more commas after the ai_model
    // which are parameters to the ai_model like `reasoning_effort`
    // e.g. "gpt-4,reasoning=high,verbosity=low"
    let mut opts: Vec<&str> = ai_model.split(',').collect();
    let model_name = opts.first()?.replace("-", "").replace(".", "");
    opts.remove(0);
    match model_name.as_str() {
        "chatgpt4o" => Some(AiModel::OpenAi(OpenAiModel::ChatGpt4o)),
        // v3 / r1 for migrating deprecated models
        "ds" | "deepseek" | "deepseek4" | "deepseek4flash" | "ds4" | "ds4f" | "v3" | "r1" => {
            Some(AiModel::DeepSeek(DeepSeekModel::DeepSeekV41Flash(
                parse_deepseek_v4_opts(opts),
            )))
        }
        "deepseek4pro" | "ds4p" | "dsp" => Some(AiModel::DeepSeek(DeepSeekModel::DeepSeekV4Pro(
            parse_deepseek_v4_opts(opts),
        ))),
        "flash15" | "gemini15flash" => Some(AiModel::Google(GoogleModel::Gemini15Flash)),
        "flash158b" | "gemini15flash8b" => Some(AiModel::Google(GoogleModel::Gemini15Flash8B)),
        "flash20" | "gemini20flash" => Some(AiModel::Google(GoogleModel::Gemini20Flash)),
        "flash25" | "gemini25flash" => Some(AiModel::Google(GoogleModel::Gemini25Flash)),
        "flash3" | "gemini3flash" => Some(AiModel::Google(GoogleModel::Gemini3Flash(
            parse_gemini_opts(opts),
        ))),
        "flashlite31" | "gemini31flashlite" => Some(AiModel::Google(
            GoogleModel::Gemini31FlashLite(parse_gemini_opts(opts)),
        )),
        "flashlite" | "flashlite35" | "geminiflashlite" | "gemini35flashlite" => Some(
            AiModel::Google(GoogleModel::Gemini35FlashLite(parse_gemini_opts(opts))),
        ),
        "flash35" | "gemini35flash" => Some(AiModel::Google(GoogleModel::Gemini35Flash(
            parse_gemini_opts(opts),
        ))),
        "flash36" | "gemini36flash" => Some(AiModel::Google(GoogleModel::Gemini36Flash(
            parse_gemini_opts(opts),
        ))),
        "flash37" | "gemini37flash" => Some(AiModel::Google(GoogleModel::Gemini37Flash(
            parse_gemini_opts(opts),
        ))),
        "flash" | "flash38" | "geminiflash" | "gemini38flash" => Some(AiModel::Google(
            GoogleModel::Gemini38Flash(parse_gemini_opts(opts)),
        )),
        "carbon" | "gemini4carbon" | "g4carbon" => Some(AiModel::Google(
            GoogleModel::Gemini4Carbon(parse_gemini_opts(opts)),
        )),
        "neon" | "gemini4neon" | "g4neon" => Some(AiModel::Google(GoogleModel::Gemini4Neon(
            parse_gemini_opts(opts),
        ))),
        "hydrogen" | "gemini4hydrogen" | "g4hydrogen" => Some(AiModel::Google(
            GoogleModel::Gemini4Hydrogen(parse_gemini_opts(opts)),
        )),
        "helium" | "gemini4helium" | "g4helium" => Some(AiModel::Google(
            GoogleModel::Gemini4Helium(parse_gemini_opts(opts)),
        )),
        "gemini15pro" => Some(AiModel::Google(GoogleModel::Gemini15Pro)),
        "gemini25pro" => Some(AiModel::Google(GoogleModel::Gemini25Pro)),
        "gemini3pro" => Some(AiModel::Google(GoogleModel::Gemini3Pro(parse_gemini_opts(
            opts,
        )))),
        "geminipro" | "gemini31pro" => Some(AiModel::Google(GoogleModel::Gemini31Pro(
            parse_gemini_opts(opts),
        ))),
        "gemma3" | "gemma" => Some(AiModel::Ollama(OllamaModel::Gemma3)),
        "gpt41" | "41" => Some(AiModel::OpenAi(OpenAiModel::Gpt41)),
        "gpt41mini" | "41mini" | "41m" => Some(AiModel::OpenAi(OpenAiModel::Gpt41Mini)),
        "gpt41nano" | "41nano" | "41n" => Some(AiModel::OpenAi(OpenAiModel::Gpt41Nano)),
        "gpt5" | "g5" | "5" => Some(AiModel::OpenAi(OpenAiModel::Gpt5(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt5chat" | "g5chat" | "g5c" | "5chat" | "5c" => {
            Some(AiModel::OpenAi(OpenAiModel::Gpt5Chat))
        }
        "gpt5mini" | "g5mini" | "g5m" | "5m" => Some(AiModel::OpenAi(OpenAiModel::Gpt5Mini(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt5nano" | "g5nano" | "g5n" | "5n" => Some(AiModel::OpenAi(OpenAiModel::Gpt5Nano(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt51" | "g51" | "51" => Some(AiModel::OpenAi(OpenAiModel::Gpt51(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt51chat" | "g51chat" | "g51c" | "51chat" | "51c" => {
            Some(AiModel::OpenAi(OpenAiModel::Gpt51Chat))
        }
        "gpt52" | "g52" | "52" => Some(AiModel::OpenAi(OpenAiModel::Gpt52(parse_gpt5_opts(
            opts, true,
        )))),
        "gpt52chat" | "g52chat" | "g52c" | "52chat" | "52c" => {
            Some(AiModel::OpenAi(OpenAiModel::Gpt52Chat))
        }
        "gpt53chat" | "g53chat" | "g53c" | "53chat" | "53c" => {
            Some(AiModel::OpenAi(OpenAiModel::Gpt53Chat))
        }
        "gpt54" | "g54" => Some(AiModel::OpenAi(OpenAiModel::Gpt54(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt54mini" | "g54mini" | "g54m" | "54m" => Some(AiModel::OpenAi(OpenAiModel::Gpt54Mini(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt54nano" | "g54nano" | "g54n" | "54n" => Some(AiModel::OpenAi(OpenAiModel::Gpt54Nano(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt55" | "g55" => Some(AiModel::OpenAi(OpenAiModel::Gpt55(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt56luna" | "luna56" => Some(AiModel::OpenAi(OpenAiModel::Gpt56Luna(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt56terra" | "terra56" => Some(AiModel::OpenAi(OpenAiModel::Gpt56Terra(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt56sol" | "sol56" => Some(AiModel::OpenAi(OpenAiModel::Gpt56Sol(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt6sol" | "sol6" => Some(AiModel::OpenAi(OpenAiModel::Gpt6Sol(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt6luna" | "luna6" | "luna" => Some(AiModel::OpenAi(OpenAiModel::Gpt6Luna(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt6astra" | "astra6" => Some(AiModel::OpenAi(OpenAiModel::Gpt6Astra(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt61sol" | "sol61" => Some(AiModel::OpenAi(OpenAiModel::Gpt61Sol(parse_gpt5_opts(
            opts, false,
        )))),
        "gpt61terra" | "terra61" | "terra" => Some(AiModel::OpenAi(OpenAiModel::Gpt61Terra(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt62sol" | "sol62" | "sol" => Some(AiModel::OpenAi(OpenAiModel::Gpt62Sol(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt62astra" | "astra62" => Some(AiModel::OpenAi(OpenAiModel::Gpt62Astra(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt63astra" | "astra63" | "astra" => Some(AiModel::OpenAi(OpenAiModel::Gpt63Astra(
            parse_gpt5_opts(opts, false),
        ))),
        "gpt4o" | "4o" => Some(AiModel::OpenAi(OpenAiModel::Gpt4o)),
        "gpt4omini" | "4omini" | "4om" => Some(AiModel::OpenAi(OpenAiModel::Gpt4oMini)),
        "gptoss" | "oss" => Some(AiModel::Ollama(OllamaModel::GptOss20b)),
        "grok3" => Some(AiModel::Xai(XaiModel::Grok3)),
        "grok3fast" | "grok3f" => Some(AiModel::Xai(XaiModel::Grok3Fast)),
        "grok3mini" | "grok3m" => Some(AiModel::Xai(XaiModel::Grok3Mini)),
        "grok3minifast" | "grok3mf" => Some(AiModel::Xai(XaiModel::Grok3MiniFast)),
        "grok4" => Some(AiModel::Xai(XaiModel::Grok4)),
        "grok46" => Some(AiModel::Xai(XaiModel::Grok46)),
        "grok" | "grok47" => Some(AiModel::Xai(XaiModel::Grok47)),
        "o1" => Some(AiModel::OpenAi(OpenAiModel::O1)),
        "o1mini" | "o1m" => Some(AiModel::OpenAi(OpenAiModel::O1Mini)),
        "o3" => Some(AiModel::OpenAi(OpenAiModel::O3)),
        "o3mini" | "o3m" => Some(AiModel::OpenAi(OpenAiModel::O3Mini)),
        "o4mini" | "o4m" => Some(AiModel::OpenAi(OpenAiModel::O4Mini)),
        "haiku35" => Some(AiModel::Anthropic(AnthropicModel::Haiku35)),
        "haiku" | "haiku55" => Some(AiModel::Anthropic(AnthropicModel::Haiku55(
            parse_anthropic46_opts(opts),
        ))),
        "llama" | "llama32" => Some(AiModel::Ollama(OllamaModel::Llama32)),
        "llamavision" | "llama32vision" => Some(AiModel::Ollama(OllamaModel::Llama32Vision)),
        "fable" | "fable51" => Some(AiModel::Anthropic(AnthropicModel::Fable51(
            parse_anthropic46_opts(opts),
        ))),
        "opus4" => Some(AiModel::Anthropic(AnthropicModel::Opus4(
            parse_anthropic_opts(opts),
        ))),
        "opus4thinking" => Some(AiModel::Anthropic(AnthropicModel::Opus4(true))),
        "opus41" => Some(AiModel::Anthropic(AnthropicModel::Opus41(
            parse_anthropic_opts(opts),
        ))),
        "opus41thinking" => Some(AiModel::Anthropic(AnthropicModel::Opus41(true))),
        "opus45" => Some(AiModel::Anthropic(AnthropicModel::Opus45(
            parse_anthropic_opts(opts),
        ))),
        "opus46" => Some(AiModel::Anthropic(AnthropicModel::Opus46(
            parse_anthropic46_opts(opts),
        ))),
        "opus47" => Some(AiModel::Anthropic(AnthropicModel::Opus47(
            parse_anthropic46_opts(opts),
        ))),
        "opus48" => Some(AiModel::Anthropic(AnthropicModel::Opus48(
            parse_anthropic46_opts(opts),
        ))),
        "opus5" => Some(AiModel::Anthropic(AnthropicModel::Opus5(
            parse_anthropic46_opts(opts),
        ))),
        "opus55" => Some(AiModel::Anthropic(AnthropicModel::Opus55(
            parse_anthropic46_opts(opts),
        ))),
        "opus" | "opus56" => Some(AiModel::Anthropic(AnthropicModel::Opus56(
            parse_anthropic46_opts(opts),
        ))),
        "sonnet35" => Some(AiModel::Anthropic(AnthropicModel::Sonnet35)),
        "sonnet37" => Some(AiModel::Anthropic(AnthropicModel::Sonnet37(
            parse_anthropic_opts(opts),
        ))),
        "sonnet37thinking" => Some(AiModel::Anthropic(AnthropicModel::Sonnet37(true))),
        "sonnet4" => Some(AiModel::Anthropic(AnthropicModel::Sonnet4(
            parse_anthropic_opts(opts),
        ))),
        "sonnet4thinking" => Some(AiModel::Anthropic(AnthropicModel::Sonnet4(true))),
        "sonnet45" => Some(AiModel::Anthropic(AnthropicModel::Sonnet45(
            parse_anthropic_opts(opts),
        ))),
        "sonnetthinking" | "sonnet45thinking" => {
            Some(AiModel::Anthropic(AnthropicModel::Sonnet45(true)))
        }
        "sonnet46" => Some(AiModel::Anthropic(AnthropicModel::Sonnet46(
            parse_anthropic46_opts(opts),
        ))),
        "sonnet5" => Some(AiModel::Anthropic(AnthropicModel::Sonnet5(
            parse_anthropic46_opts(opts),
        ))),
        "sonnet55" => Some(AiModel::Anthropic(AnthropicModel::Sonnet55(
            parse_anthropic46_opts(opts),
        ))),
        "sonnet" | "sonnet56" => Some(AiModel::Anthropic(AnthropicModel::Sonnet56(
            parse_anthropic46_opts(opts),
        ))),
        "llamacpp" => Some(AiModel::LlamaCpp(LlamaCppModel::Other("n/a".to_string()))),
        _ => {
            let openai_regex = Regex::new(r"^openai/(\S+)$").unwrap();
            if let Some(captures) = openai_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::OpenAi(OpenAiModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            let anthropic_regex = Regex::new(r"^anthropic/(\S+)$").unwrap();
            if let Some(captures) = anthropic_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::Anthropic(AnthropicModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            // The model is for display purposes only. llama.cpp server ignores
            // the model parameter.
            let llama_cpp_regex = Regex::new(r"^llamacpp/(\S+)$").unwrap();
            if let Some(captures) = llama_cpp_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::LlamaCpp(LlamaCppModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            let ollama_regex = Regex::new(r"^ollama/(\S+)$").unwrap();
            if let Some(captures) = ollama_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::Ollama(OllamaModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            let google_regex = Regex::new(r"^google/(\S+)$").unwrap();
            if let Some(captures) = google_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::Google(GoogleModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            let deepseek_regex = Regex::new(r"^deepseek/(\S+)$").unwrap();
            if let Some(captures) = deepseek_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::DeepSeek(DeepSeekModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            let xai_regex = Regex::new(r"^xai/(\S+)$").unwrap();
            if let Some(captures) = xai_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::Xai(XaiModel::Other(submodel.as_str().to_string())));
            }
            let void_regex = Regex::new(r"^void/(\S+)$").unwrap();
            if let Some(captures) = void_regex.captures(ai_model)
                && let Some(submodel) = captures.get(1)
            {
                return Some(AiModel::Void(VoidModel::Other(
                    submodel.as_str().to_string(),
                )));
            }
            None
        }
    }
}

pub static AUTOCOMPLETE_AI_MODEL_SUGGESTIONS: &[&str] = &[
    // OpenAI models
    "astra",
    "sol",
    "terra",
    "luna",
    // Anthropic models
    "fable",
    "opus",
    "sonnet",
    "haiku",
    // Gemini models
    "carbon",
    "neon",
    "helium",
    // DeepSeek models
    "deepseek",
    // xAI models
    "grok",
    // Providers
    "openai/",
    "anthropic/",
    "google/",
    "xai/",
    "ollama/",
    "llamacpp",
];

pub fn parse_gpt5_opts(opts: Vec<&str>, support_gpt52: bool) -> Gpt5Options {
    let mut reasoning_effort = None;
    let mut verbosity = None;
    for opt in opts {
        let mut kv = opt.split('=');
        let key = match kv.next() {
            Some(k) => k,
            None => continue,
        };
        let value = match kv.next() {
            Some(v) => v,
            None => continue,
        };
        match key {
            "r" | "reasoning" => {
                reasoning_effort = match value {
                    "n" | "none" => {
                        if support_gpt52 {
                            Some(OpenAiReasoningEffort::None)
                        } else {
                            println!("ignoring reasoning effort 'none'");
                            continue;
                        }
                    }
                    "min" | "minimal" => Some(OpenAiReasoningEffort::Minimal),
                    "l" | "low" => Some(OpenAiReasoningEffort::Low),
                    "m" | "medium" => Some(OpenAiReasoningEffort::Medium),
                    "h" | "high" => Some(OpenAiReasoningEffort::High),
                    "xh" | "xhigh" => {
                        if support_gpt52 {
                            Some(OpenAiReasoningEffort::Xhigh)
                        } else {
                            println!("ignoring reasoning effort 'xhigh'");
                            continue;
                        }
                    }
                    _ => {
                        println!("ignoring unknown reasoning effort: {}", value);
                        continue;
                    }
                };
            }
            "v" | "verbosity" => match value {
                "l" | "low" => verbosity = Some(OpenAiVerbosity::Low),
                "m" | "medium" => verbosity = Some(OpenAiVerbosity::Medium),
                "h" | "high" => verbosity = Some(OpenAiVerbosity::High),
                _ => {
                    println!("ignoring unknown verbosity level: {}", value);
                    continue;
                }
            },
            _ => {
                println!("ignoring unknown option: {}", key);
            }
        }
    }
    Gpt5Options {
        reasoning_effort,
        verbosity,
    }
}

pub fn parse_deepseek_v4_opts(opts: Vec<&str>) -> DeepSeekV4Options {
    let mut reasoning_effort = None;
    let mut visible_reasoning = None;
    for opt in opts {
        let mut kv = opt.split('=');
        let key = match kv.next() {
            Some(k) => k,
            None => continue,
        };
        let value = kv.next().unwrap_or("true");
        match key {
            "r" | "reasoning" => {
                reasoning_effort = match value {
                    "n" | "none" => Some(OpenAiReasoningEffort::None),
                    "min" | "minimal" => Some(OpenAiReasoningEffort::Minimal),
                    "l" | "low" => Some(OpenAiReasoningEffort::Low),
                    "m" | "medium" => Some(OpenAiReasoningEffort::Medium),
                    "h" | "high" => Some(OpenAiReasoningEffort::High),
                    "xh" | "xhigh" => Some(OpenAiReasoningEffort::Xhigh),
                    _ => {
                        println!("ignoring unknown reasoning effort: {}", value);
                        continue;
                    }
                };
            }
            "l" | "loud" => {
                visible_reasoning = match value {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => {
                        println!("ignoring unknown loud value: {}", value);
                        continue;
                    }
                };
            }
            _ => {
                println!("ignoring unknown option: {}", key);
            }
        }
    }
    DeepSeekV4Options {
        reasoning_effort,
        visible_reasoning,
    }
}

pub fn parse_gemini_opts(opts: Vec<&str>) -> GeminiOptions {
    let mut thinking_level = None;
    for opt in opts {
        let mut kv = opt.split('=');
        let key = match kv.next() {
            Some(k) => k,
            None => continue,
        };
        let value = match kv.next() {
            Some(v) => v,
            None => continue,
        };
        match key {
            "r" | "reasoning" => {
                thinking_level = match value {
                    "min" | "minimal" => Some(OpenAiReasoningEffort::Minimal),
                    "l" | "low" => Some(OpenAiReasoningEffort::Low),
                    "m" | "medium" => Some(OpenAiReasoningEffort::Medium),
                    "h" | "high" => Some(OpenAiReasoningEffort::High),
                    _ => {
                        println!("ignoring unknown reasoning effort: {}", value);
                        continue;
                    }
                };
            }
            _ => {
                println!("ignoring unknown option: {}", key);
            }
        }
    }
    GeminiOptions { thinking_level }
}

pub fn parse_anthropic_opts(opts: Vec<&str>) -> bool {
    for opt in opts {
        let mut kv = opt.split('=');
        let key = match kv.next() {
            Some(k) => k,
            None => continue,
        };
        let value = kv.next().unwrap_or("true");
        match key {
            "t" | "thinking" => {
                match value {
                    "true" => return true,
                    "false" => return false,
                    _ => {
                        println!("ignoring unknown thinking value: {}", value);
                        continue;
                    }
                };
            }
            _ => {
                println!("ignoring unknown option: {}", key);
            }
        }
    }
    false
}

pub fn parse_anthropic46_opts(opts: Vec<&str>) -> Anthropic46Options {
    let mut effort = None;
    let mut thinking = None;
    let mut thinking_display = None;
    for opt in opts {
        let mut kv = opt.split('=');
        let key = match kv.next() {
            Some(k) => k,
            None => continue,
        };
        let value = kv.next().unwrap_or("true");
        match key {
            "t" | "thinking" => {
                match value {
                    "true" => thinking = Some(true),
                    "false" => thinking = Some(false),
                    _ => {
                        println!("ignoring unknown thinking value: {}", value);
                        continue;
                    }
                };
            }
            "e" | "effort" => {
                match value {
                    "l" | "low" => effort = Some(AnthropicEffort::Low),
                    "m" | "medium" => effort = Some(AnthropicEffort::Medium),
                    "h" | "high" => effort = Some(AnthropicEffort::High),
                    "max" => effort = Some(AnthropicEffort::Max),
                    _ => {
                        println!("ignoring unknown effort level: {}", value);
                        continue;
                    }
                };
            }
            "s" | "summarize" => {
                match value {
                    "true" => thinking_display = Some(true),
                    "false" => thinking_display = Some(false),
                    _ => {
                        println!("ignoring unknown thinking_display value: {}", value);
                        continue;
                    }
                };
            }
            _ => {
                println!("ignoring unknown option: {}", key);
            }
        }
    }
    Anthropic46Options {
        effort,
        thinking,
        thinking_display,
    }
}

// --

/// Returns a String that `hai` can parse to identify the exact LLM model and
/// configuration.
pub fn ai_model_to_string(ai_model: &AiModel) -> String {
    match ai_model {
        // Anthropic models
        AiModel::Anthropic(model) => match model {
            AnthropicModel::Fable51(opts) => {
                let base = "fable-5.1".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Haiku35 => "haiku-3.5".to_string(),
            AnthropicModel::Haiku55(opts) => {
                let base = "haiku-5.5".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Opus4(thinking) => {
                if *thinking {
                    "opus-4,thinking=true".to_string()
                } else {
                    "opus-4".to_string()
                }
            }
            AnthropicModel::Opus41(thinking) => {
                if *thinking {
                    "opus-4.1,thinking=true".to_string()
                } else {
                    "opus-4.1".to_string()
                }
            }
            AnthropicModel::Opus45(thinking) => {
                if *thinking {
                    "opus-4.5,thinking=true".to_string()
                } else {
                    "opus-4.5".to_string()
                }
            }
            AnthropicModel::Opus46(opts) => {
                let base = "opus-4.6".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Opus47(opts) => {
                let base = "opus-4.7".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Opus48(opts) => {
                let base = "opus-4.8".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Opus5(opts) => {
                let base = "opus-5".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Opus55(opts) => {
                let base = "opus-5.5".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Opus56(opts) => {
                let base = "opus-5.6".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Sonnet35 => "sonnet-3.5".to_string(),
            AnthropicModel::Sonnet37(thinking) => {
                if *thinking {
                    "sonnet-3.7,thinking=true".to_string()
                } else {
                    "sonnet-3.7".to_string()
                }
            }
            AnthropicModel::Sonnet4(thinking) => {
                if *thinking {
                    "sonnet-4,thinking=true".to_string()
                } else {
                    "sonnet-4".to_string()
                }
            }
            AnthropicModel::Sonnet45(thinking) => {
                if *thinking {
                    "sonnet-4.5,thinking=true".to_string()
                } else {
                    "sonnet-4.5".to_string()
                }
            }
            AnthropicModel::Sonnet46(opts) => {
                let base = "sonnet-4.6".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Sonnet5(opts) => {
                let base = "sonnet-5".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Sonnet55(opts) => {
                let base = "sonnet-5.5".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Sonnet56(opts) => {
                let base = "sonnet-5.6".to_string();
                append_anthropic46_opts(base, opts)
            }
            AnthropicModel::Other(name) => format!("anthropic/{}", name),
        },

        // DeepSeek models
        AiModel::DeepSeek(model) => match model {
            DeepSeekModel::DeepSeekV4Pro(opts) => {
                let base = "deepseek-v4-pro".to_string();
                append_deepseek_v4_opts(base, opts)
            }
            DeepSeekModel::DeepSeekV41Flash(opts) => {
                let base = "deepseek-v4.1-flash".to_string();
                append_deepseek_v4_opts(base, opts)
            }
            DeepSeekModel::Other(name) => format!("deepseek/{}", name),
        },

        // Google models
        AiModel::Google(model) => match model {
            GoogleModel::Gemini15Flash => "gemini-1.5-flash".to_string(),
            GoogleModel::Gemini15Flash8B => "gemini-1.5-flash-8b".to_string(),
            GoogleModel::Gemini15Pro => "gemini-1.5-pro".to_string(),
            GoogleModel::Gemini20Flash => "gemini-2.0-flash".to_string(),
            GoogleModel::Gemini25Flash => "gemini-2.5-flash".to_string(),
            GoogleModel::Gemini25Pro => "gemini-2.5-pro".to_string(),
            GoogleModel::Gemini3Flash(opts) => {
                let base = "gemini-3-flash".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini3Pro(opts) => {
                let base = "gemini-3-pro".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini31FlashLite(opts) => {
                let base = "gemini-3.1-flash-lite".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini31Pro(opts) => {
                let base = "gemini-3.1-pro".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini35Flash(opts) => {
                let base = "gemini-3.5-flash".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini35FlashLite(opts) => {
                let base = "gemini-3.5-flash-lite".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini36Flash(opts) => {
                let base = "gemini-3.6-flash".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini37Flash(opts) => {
                let base = "gemini-3.7-flash".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini38Flash(opts) => {
                let base = "gemini-3.8-flash".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini4Carbon(opts) => {
                let base = "gemini-4-carbon".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini4Neon(opts) => {
                let base = "gemini-4-neon".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini4Hydrogen(opts) => {
                let base = "gemini-4-hydrogen".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Gemini4Helium(opts) => {
                let base = "gemini-4-helium".to_string();
                append_gemini_opts(base, opts)
            }
            GoogleModel::Other(name) => format!("google/{}", name),
        },

        // LlamaCpp models
        AiModel::LlamaCpp(model) => match model {
            LlamaCppModel::Other(name) if name == "n/a" => "llamacpp".to_string(),
            LlamaCppModel::Other(name) => format!("llamacpp/{}", name),
        },

        // Ollama models
        AiModel::Ollama(model) => match model {
            OllamaModel::Gemma3 => "gemma-3".to_string(),
            OllamaModel::GptOss20b => "gpt-oss".to_string(),
            OllamaModel::Llama32 => "llama-3.2".to_string(),
            OllamaModel::Llama32Vision => "llama-3.2-vision".to_string(),
            OllamaModel::Other(name) => format!("ollama/{}", name),
        },

        // OpenAI models
        AiModel::OpenAi(model) => match model {
            OpenAiModel::ChatGpt4o => "chatgpt-4o".to_string(),
            OpenAiModel::Gpt41 => "gpt-4.1".to_string(),
            OpenAiModel::Gpt41Mini => "gpt-4.1-mini".to_string(),
            OpenAiModel::Gpt41Nano => "gpt-4.1-nano".to_string(),
            OpenAiModel::Gpt5(opts) => {
                let base = "gpt-5".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt5Chat => "gpt-5-chat".to_string(),
            OpenAiModel::Gpt5Mini(opts) => {
                let base = "gpt-5-mini".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt5Nano(opts) => {
                let base = "gpt-5-nano".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt51(opts) => {
                let base = "gpt-5.1".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt51Chat => "gpt-5.1-chat".to_string(),
            OpenAiModel::Gpt52(opts) => {
                let base = "gpt-5.2".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt52Chat => "gpt-5.2-chat".to_string(),
            OpenAiModel::Gpt53Chat => "gpt-5.3-chat".to_string(),
            OpenAiModel::Gpt54(opts) => {
                let base = "gpt-5.4".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt54Mini(opts) => {
                let base = "gpt-5.4-mini".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt54Nano(opts) => {
                let base = "gpt-5.4-nano".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt55(opts) => {
                let base = "gpt-5.5".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt56Sol(opts) => {
                let base = "gpt-5.6-sol".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt56Terra(opts) => {
                let base = "gpt-5.6-terra".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt56Luna(opts) => {
                let base = "gpt-5.6-luna".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt6Astra(opts) => {
                let base = "gpt-6-astra".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt6Sol(opts) => {
                let base = "gpt-6-sol".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt6Luna(opts) => {
                let base = "gpt-6-luna".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt61Sol(opts) => {
                let base = "gpt-6.1-sol".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt61Terra(opts) => {
                let base = "gpt-6.1-terra".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt62Sol(opts) => {
                let base = "gpt-6.2-sol".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt62Astra(opts) => {
                let base = "gpt-6.2-astra".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt63Astra(opts) => {
                let base = "gpt-6.3-astra".to_string();
                append_gpt5_opts(base, opts)
            }
            OpenAiModel::Gpt4o => "gpt-4o".to_string(),
            OpenAiModel::Gpt4oMini => "gpt-4o-mini".to_string(),
            OpenAiModel::O1 => "o1".to_string(),
            OpenAiModel::O1Mini => "o1-mini".to_string(),
            OpenAiModel::O3 => "o3".to_string(),
            OpenAiModel::O3Mini => "o3-mini".to_string(),
            OpenAiModel::O4Mini => "o4-mini".to_string(),
            OpenAiModel::Other(name) => format!("openai/{}", name),
        },

        // xAI models
        AiModel::Xai(model) => match model {
            XaiModel::Grok3 => "grok-3".to_string(),
            XaiModel::Grok3Fast => "grok-3-fast".to_string(),
            XaiModel::Grok3Mini => "grok-3-mini".to_string(),
            XaiModel::Grok3MiniFast => "grok-3-mini-fast".to_string(),
            XaiModel::Grok4 => "grok-4".to_string(),
            XaiModel::Grok46 => "grok-4.6".to_string(),
            XaiModel::Grok47 => "grok-4.7".to_string(),
            XaiModel::Other(name) => format!("xai/{}", name),
        },

        // Void models (testing only)
        AiModel::Void(model) => match model {
            VoidModel::Other(name) => format!("void/{}", name),
        },
    }
}

fn append_anthropic46_opts(base: String, opts: &Anthropic46Options) -> String {
    let mut result = base;
    if let Some(ref thinking) = opts.thinking {
        result.push_str(",thinking=");
        result.push_str(&thinking.to_string());
    }
    if let Some(ref thinking_display) = opts.thinking_display {
        result.push_str(",thinking_display=");
        result.push_str(&thinking_display.to_string());
    }
    if let Some(ref effort) = opts.effort {
        result.push_str(",effort=");
        result.push_str(anthropic_effort_to_string(effort));
    }
    result
}

fn append_gemini_opts(base: String, opts: &GeminiOptions) -> String {
    let mut result = base;
    if let Some(ref thinking_level) = opts.thinking_level {
        result.push_str(",thinking=");
        result.push_str(reasoning_effort_to_string(thinking_level));
    }
    result
}

fn append_gpt5_opts(base: String, opts: &Gpt5Options) -> String {
    let mut result = base;
    if let Some(ref reasoning_effort) = opts.reasoning_effort {
        result.push_str(",reasoning=");
        result.push_str(reasoning_effort_to_string(reasoning_effort));
    }
    if let Some(ref verbosity) = opts.verbosity {
        result.push_str(",verbosity=");
        result.push_str(verbosity_to_string(verbosity));
    }
    result
}

fn append_deepseek_v4_opts(base: String, opts: &DeepSeekV4Options) -> String {
    let mut result = base;
    if let Some(ref reasoning_effort) = opts.reasoning_effort {
        result.push_str(",reasoning=");
        result.push_str(reasoning_effort_to_string(reasoning_effort));
    }
    result
}

fn anthropic_effort_to_string(effort: &AnthropicEffort) -> &'static str {
    match effort {
        AnthropicEffort::Low => "low",
        AnthropicEffort::Medium => "medium",
        AnthropicEffort::High => "high",
        AnthropicEffort::Max => "max",
    }
}

fn reasoning_effort_to_string(effort: &OpenAiReasoningEffort) -> &'static str {
    match effort {
        OpenAiReasoningEffort::None => "none",
        OpenAiReasoningEffort::Minimal => "minimal",
        OpenAiReasoningEffort::Low => "low",
        OpenAiReasoningEffort::Medium => "medium",
        OpenAiReasoningEffort::High => "high",
        OpenAiReasoningEffort::Xhigh => "xhigh",
    }
}

fn verbosity_to_string(verbosity: &OpenAiVerbosity) -> &'static str {
    match verbosity {
        OpenAiVerbosity::Low => "low",
        OpenAiVerbosity::Medium => "medium",
        OpenAiVerbosity::High => "high",
    }
}

// --

impl Config {
    pub fn reload(
        &mut self,
        config_path_override: Option<&str>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let new_config: Config = toml::from_str(&read_config_as_string_create_if_missing(
            config_path_override,
        )?)?;
        *self = new_config;
        Ok(())
    }
}

pub fn get_default_config_path() -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("hai.toml");
    path
}

pub fn read_config_as_string_create_if_missing(
    config_path_override: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let config_path = if let Some(config_path) = config_path_override {
        config_path.to_string()
    } else {
        let path = get_default_config_path();
        if !path.exists() {
            // Everything is commented out so that it does not override a value
            // set in a remote config.
            let default_config = r#"
# The default AI model to use.
#default_ai_model = "opus"

# The default AI model in incognito mode.
#default_incognito_ai_model = "gpt-oss:20b"

# The default editor to use for modifying assets (default: vim)
#default_editor = "vim"

# The default shell to use for the !sh tool (default: bash, powershell)
#default_shell = "bash"

# Temperature ranges differ by model, but 0 is generally best for math/coding (default: true)
#default_ai_temperature_to_absolute_zero = true

# Start new conversations without the !hai tool (default: false)
#default_empty_toolbox = false

# Whether or not to confirm tool actions (default: false).
#tool_confirm = false

# Whether to automatically check for client updates (default: true)
# Setting this to `false` disables hai's only unprompted service request. This
# may be of interest to the privacy conscious.
#check_for_updates = true

# Whether to remember asset encryption passwords between sessions (default: true)
#use_os_keyring = true

# Asset blob cache size in bytes (default: 1GB, 0 = disabled)
#asset_blob_cache_size = 1073741824

#[openai]
# Your OpenAI API key (required to use OpenAI models).
#api_key = ""

#[anthropic]
# Your Anthropic API key (required to use Anthropic models).
#api_key = ""

#[llama_cpp]
# Base URL for the llama.cpp server (default: http://127.0.0.1:8080).
#base_url = ""

#[ollama]
# Base URL for the Ollama API (default: http://localhost:11434).
#base_url = ""

#[google]
# Your Google API key (required to use Google AI models).
#api_key = ""

#[deepseek]
# Your DeepSeek API key (required to use DeepSeek models).
#api_key = ""

#[xai]
# Your xAI API key (required to use xAI models).
#api_key = ""
"#;
            write_config(&path.to_string_lossy(), default_config);
        }
        path.to_str().unwrap().to_string()
    };
    Ok(fs::read_to_string(&config_path)?)
}

pub fn get_config_create_if_missing(
    config_path_override: Option<&str>,
) -> Result<Config, Box<dyn std::error::Error>> {
    Ok(toml::from_str(&read_config_as_string_create_if_missing(
        config_path_override,
    )?)?)
}

// --

pub fn read_config_as_string(
    config_path_override: Option<&str>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let config_path = if let Some(config_path) = config_path_override {
        config_path.to_string()
    } else {
        let path = get_default_config_path();
        if !path.exists() {
            return Ok(None);
        }
        path.to_str().unwrap().to_string()
    };
    Ok(Some(fs::read_to_string(&config_path)?))
}

pub fn get_config(
    config_path_override: Option<&str>,
) -> Result<Option<Config>, Box<dyn std::error::Error>> {
    if let Some(config) = read_config_as_string(config_path_override)? {
        Ok(toml::from_str(&config)?)
    } else {
        Ok(None)
    }
}

// --

pub fn create_config_dir_if_missing() -> Result<(), Box<dyn Error>> {
    let path = get_config_folder_path();
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

pub fn get_config_folder_path() -> PathBuf {
    let mut path = PathBuf::new();
    path.push(dirs::home_dir().unwrap());
    path.push(".hai");
    path
}

pub fn read_config_from_bytes(bytes: &[u8]) -> Result<Config, Box<dyn std::error::Error>> {
    let config_str = str::from_utf8(bytes)?;
    Ok(toml::from_str(config_str)?)
}

// ---

pub fn write_config(path: &str, cfg: &str) {
    if let Err(e) = fs::write(path, cfg) {
        eprintln!("Failed to write to config file: {}", e);
    }
}

fn write_config_doc(config_path_override: Option<&str>, doc: &DocumentMut) {
    let config_path = config_path_override
        .map(|s| s.to_string())
        .unwrap_or(get_default_config_path().to_str().unwrap().to_string());

    write_config(&config_path, doc.to_string().as_str());
}

pub fn insert_config_kv(
    config_path_override: Option<&str>,
    section: Option<&str>,
    key: &str,
    val: &str,
) {
    let cfg = read_config_as_string_create_if_missing(config_path_override).unwrap();
    let mut doc = cfg.parse::<toml_edit::DocumentMut>().expect("invalid doc");
    if let Some(section_name) = section {
        if !doc.contains_key(section_name) {
            // Use Table so that it uses the prettier [table] syntax
            doc[section_name] = Item::Table(Table::new());
        }
        doc[section_name][key] = value(val);
    } else {
        doc[key] = toml_edit::value(val);
    }
    write_config_doc(config_path_override, &doc);
}

// --

//
// HEP 70: Merging configs
//

/// Local wins if present, else remote.
fn pick<T: Clone>(local: &Option<T>, remote: &Option<T>) -> Option<T> {
    local.clone().or_else(|| remote.clone())
}

/// Remote entries first, local overwrites on key collision.
fn merge_map(
    local: &HashMap<String, String>,
    remote: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut out = remote.clone();
    out.extend(local.iter().map(|(k, v)| (k.clone(), v.clone())));
    out
}

/// Unique by `shortcut`; local entries win and keep their order, then any
/// remote entries whose shortcut isn't already claimed.
fn merge_starred(local: &[StarredTask], remote: &[StarredTask]) -> Vec<StarredTask> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<StarredTask> = Vec::with_capacity(local.len() + remote.len());

    for t in local.iter().chain(remote.iter()) {
        if seen.insert(t.shortcut.as_str()) {
            out.push(t.clone());
        }
    }
    out
}

pub fn merge_configs(local: &Config, remote: &Config) -> Config {
    Config {
        default_ai_model: pick(&local.default_ai_model, &remote.default_ai_model),
        default_incognito_ai_model: pick(
            &local.default_incognito_ai_model,
            &remote.default_incognito_ai_model,
        ),
        default_ai_temperature_to_absolute_zero: local.default_ai_temperature_to_absolute_zero,
        default_editor: pick(&local.default_editor, &remote.default_editor),
        default_shell: pick(&local.default_shell, &remote.default_shell),
        default_empty_toolbox: pick(&local.default_empty_toolbox, &remote.default_empty_toolbox),
        tool_confirm: local.tool_confirm,
        check_for_updates: local.check_for_updates,
        use_os_keyring: local.use_os_keyring,
        asset_blob_cache_size: local.asset_blob_cache_size,

        openai: pick(&local.openai, &remote.openai),
        anthropic: pick(&local.anthropic, &remote.anthropic),
        llama_cpp: pick(&local.llama_cpp, &remote.llama_cpp),
        ollama: pick(&local.ollama, &remote.ollama),
        google: pick(&local.google, &remote.google),
        deepseek: pick(&local.deepseek, &remote.deepseek),
        xai: pick(&local.xai, &remote.xai),

        haivars: merge_map(&local.haivars, &remote.haivars),
        starred_task: merge_starred(&local.starred_task, &remote.starred_task),
    }
}

// --

//
// Starred items
//

use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

pub fn insert_config_starred_task_and_write(
    config_path_override: Option<&str>,
    task_fqn: &str,
    shortcut: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = read_config_as_string_create_if_missing(config_path_override).unwrap();
    let mut doc = cfg.parse::<DocumentMut>().expect("invalid doc");

    insert_config_starred_task(&mut doc, task_fqn, shortcut)?;

    write_config_doc(config_path_override, &doc);

    Ok(())
}

pub fn insert_config_starred_task(
    doc: &mut DocumentMut,
    task_fqn: &str,
    shortcut: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let root = doc.as_table_mut();
    let aot = ensure_array_of_tables(root, "starred_task");

    // Check if task or shortcut already present
    for table in aot.iter_mut() {
        let cur_task_fqn = table.get("task").and_then(|item| item.as_str());
        let task_has_shortcut_already = cur_task_fqn == Some(task_fqn);
        if task_has_shortcut_already {
            let shortcut = table
                .get("shortcut")
                .and_then(|item| item.as_str())
                .unwrap_or("");
            return Err(format!(
                "Task '{}' already has a shortcut '{}'. Remove with: `/star-remove {}`",
                task_fqn, shortcut, shortcut
            )
            .into());
        }
        let shortcut_in_use =
            table.get("shortcut").and_then(|item| item.as_str()) == Some(shortcut);
        if shortcut_in_use {
            return Err(format!(
                "Shortcut '{}' is already assigned to task '{}'. Remove with: `/star-remove {}`",
                shortcut,
                cur_task_fqn.unwrap_or(""),
                shortcut
            )
            .into());
        }
    }

    let mut task = Table::new();
    task["task"] = value(task_fqn);
    task["shortcut"] = value(shortcut);
    aot.push(task);

    Ok(())
}

pub fn remove_config_starred_shortcut_and_write(
    config_path_override: Option<&str>,
    shortcut: &str,
) {
    let cfg = read_config_as_string_create_if_missing(config_path_override).unwrap();
    let mut doc = cfg.parse::<DocumentMut>().expect("invalid doc");

    remove_config_starred_shortcut(&mut doc, shortcut);

    write_config_doc(config_path_override, &doc);
}

pub fn remove_config_starred_shortcut(doc: &mut DocumentMut, shortcut: &str) {
    let root = doc.as_table_mut();

    let Some(item) = root.get_mut("starred_task") else {
        return;
    };

    let Some(aot) = item.as_array_of_tables_mut() else {
        // If not an array of tables, delete the section to try to salvage the
        // config.
        root.remove("starred_task");
        return;
    };

    let indexes_to_remove: Vec<usize> = aot
        .iter()
        .enumerate()
        .filter_map(|(idx, table)| {
            let matches = table.get("shortcut").and_then(|item| item.as_str()) == Some(shortcut);

            if matches { Some(idx) } else { None }
        })
        .collect();

    for idx in indexes_to_remove.into_iter().rev() {
        aot.remove(idx);
    }

    if aot.is_empty() {
        root.remove("starred_task");
    }
}

fn ensure_array_of_tables<'a>(table: &'a mut Table, key: &str) -> &'a mut ArrayOfTables {
    let should_create = match table.get(key) {
        None => true,

        Some(item) if item.is_none() => true,

        Some(item) if item.as_array_of_tables().is_some() => false,

        // Replace `xyz = []` with `[[xyz]]`.
        Some(item) if item.as_array().map(|arr| arr.is_empty()).unwrap_or(false) => true,

        Some(_) => {
            // If the key exists but is not an array of tables, remove it and
            // create a new array of tables.
            table.remove(key);
            true
        }
    };

    if should_create {
        table.insert(key, Item::ArrayOfTables(ArrayOfTables::new()));
    }

    table
        .get_mut(key)
        .unwrap()
        .as_array_of_tables_mut()
        .unwrap()
}

impl Config {
    pub fn get_starred_shortcuts(&self) -> Vec<String> {
        self.starred_task
            .iter()
            .map(|s| s.shortcut.clone())
            .collect()
    }

    pub fn is_starred_shortcut_match(&self, input: &str) -> Option<String> {
        let input_trimmed = input.trim_end();
        for s in &self.starred_task {
            if s.shortcut == input_trimmed {
                return Some(format!("/task {}", s.task.clone()));
            }
        }
        None
    }
}

// ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModelVersion {
    pub major: u32,
    pub minor: u32,
}

impl ModelVersion {
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }
}

// Version with a dot separator: gpt-5.6-terra
static VERSION_DOT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\D)(\d{1,2})\.(\d{1,2})(?:\D|$)").unwrap());

// Version with a dash separator: claude-opus-5-5
static VERSION_DASH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\D)(\d{1,2})-(\d{1,2})(?:\D|$)").unwrap());

/// Ignore nums that look like YYYY-MM-DD or MMDD or similar
static PROBABLY_DATE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{4,}").unwrap());

pub fn guess_version(name: &str) -> Option<ModelVersion> {
    // Drop date-looking suffixes
    let name = PROBABLY_DATE_RE
        .find(name)
        .map_or(name, |m| &name[..m.start()]);

    [&*VERSION_DOT_RE, &*VERSION_DASH_RE]
        .into_iter()
        .find_map(|re| {
            re.captures(name)
                .map(|c| ModelVersion::new(c[1].parse().unwrap(), c[2].parse().unwrap()))
        })
}

// --

#[derive(Debug)]
pub enum AiModel {
    Anthropic(AnthropicModel),
    DeepSeek(DeepSeekModel),
    Google(GoogleModel),
    LlamaCpp(LlamaCppModel),
    Ollama(OllamaModel),
    OpenAi(OpenAiModel),
    /// For testing only
    Void(VoidModel),
    Xai(XaiModel),
}

#[derive(Debug)]
pub enum AnthropicModel {
    Fable51(Anthropic46Options),
    Haiku35,
    Haiku55(Anthropic46Options),
    Opus4(bool),  // If true, enables thinking
    Opus41(bool), // If true, enables thinking
    Opus45(bool), // If true, enables thinking
    Opus46(Anthropic46Options),
    Opus47(Anthropic46Options),
    Opus48(Anthropic46Options),
    Opus5(Anthropic46Options),
    Opus55(Anthropic46Options),
    Opus56(Anthropic46Options),
    Sonnet35,
    Sonnet37(bool), // If true, enables thinking
    Sonnet4(bool),  // If true, enables thinking
    Sonnet45(bool), // If true, enables thinking
    Sonnet46(Anthropic46Options),
    Sonnet5(Anthropic46Options),
    Sonnet55(Anthropic46Options),
    Sonnet56(Anthropic46Options),
    Other(String),
}

#[derive(Debug)]
pub struct Anthropic46Options {
    pub effort: Option<AnthropicEffort>,
    pub thinking: Option<bool>,
    pub thinking_display: Option<bool>, // If true, summarize
}

#[derive(Debug)]
pub enum AnthropicEffort {
    Low,
    Medium,
    High,
    Max,
}

impl AnthropicModel {
    pub fn version(&self) -> Option<ModelVersion> {
        use AnthropicModel::*;
        let v = match self {
            Fable51(_) => (5, 1),
            Haiku35 => (3, 5),
            Haiku55(_) => (5, 5),
            Opus4(_) => (4, 0),
            Opus41(_) => (4, 1),
            Opus45(_) => (4, 5),
            Opus46(_) => (4, 6),
            Opus47(_) => (4, 7),
            Opus48(_) => (4, 8),
            Opus5(_) => (5, 0),
            Opus55(_) => (5, 5),
            Opus56(_) => (5, 6),
            Sonnet35 => (3, 5),
            Sonnet37(_) => (3, 7),
            Sonnet4(_) => (4, 0),
            Sonnet45(_) => (4, 5),
            Sonnet46(_) => (4, 6),
            Sonnet5(_) => (5, 0),
            Sonnet55(_) => (5, 5),
            Sonnet56(_) => (5, 6),
            Other(s) => return guess_version(s),
        };
        Some(ModelVersion::new(v.0, v.1))
    }

    pub fn get_anthropic46_options(&self) -> Option<&Anthropic46Options> {
        use AnthropicModel::*;
        match self {
            Fable51(opts) | Haiku55(opts) | Opus46(opts) | Opus47(opts) | Opus48(opts)
            | Opus5(opts) | Opus55(opts) | Opus56(opts) | Sonnet46(opts) | Sonnet5(opts)
            | Sonnet55(opts) | Sonnet56(opts) => Some(opts),
            Haiku35 | Opus4(_) | Opus41(_) | Opus45(_) | Sonnet35 | Sonnet37(_) | Sonnet4(_)
            | Sonnet45(_) | Other(_) => None,
        }
    }
}

#[derive(Debug)]
pub struct DeepSeekV4Options {
    pub reasoning_effort: Option<OpenAiReasoningEffort>,
    pub visible_reasoning: Option<bool>,
}

#[derive(Debug)]
pub enum DeepSeekModel {
    DeepSeekV4Pro(DeepSeekV4Options),
    DeepSeekV41Flash(DeepSeekV4Options),
    Other(String),
}

impl DeepSeekModel {
    pub fn version(&self) -> Option<ModelVersion> {
        use DeepSeekModel::*;
        let v = match self {
            DeepSeekV4Pro(_) => (4, 0),
            DeepSeekV41Flash(_) => (4, 1),
            Other(s) => return guess_version(s),
        };
        Some(ModelVersion::new(v.0, v.1))
    }
}

#[derive(Debug)]
pub struct GeminiOptions {
    pub thinking_level: Option<OpenAiReasoningEffort>,
}

#[derive(Debug)]
pub enum GoogleModel {
    Gemini15Flash,
    Gemini15Flash8B,
    Gemini15Pro,
    Gemini20Flash,
    Gemini25Flash,
    Gemini25Pro,
    Gemini3Pro(GeminiOptions),
    Gemini3Flash(GeminiOptions),
    Gemini31FlashLite(GeminiOptions),
    Gemini31Pro(GeminiOptions),
    Gemini35Flash(GeminiOptions),
    Gemini35FlashLite(GeminiOptions),
    Gemini36Flash(GeminiOptions),
    Gemini37Flash(GeminiOptions),
    Gemini38Flash(GeminiOptions),
    Gemini4Carbon(GeminiOptions),
    Gemini4Neon(GeminiOptions),
    Gemini4Hydrogen(GeminiOptions),
    Gemini4Helium(GeminiOptions),
    Other(String),
}

impl GoogleModel {
    pub fn version(&self) -> Option<ModelVersion> {
        use GoogleModel::*;
        let v = match self {
            Gemini15Flash => (1, 5),
            Gemini15Flash8B => (1, 5),
            Gemini15Pro => (1, 5),
            Gemini20Flash => (2, 0),
            Gemini25Flash => (2, 5),
            Gemini25Pro => (2, 5),
            Gemini3Pro(_) => (3, 0),
            Gemini3Flash(_) => (3, 0),
            Gemini31FlashLite(_) => (3, 1),
            Gemini31Pro(_) => (3, 1),
            Gemini35Flash(_) => (3, 5),
            Gemini35FlashLite(_) => (3, 5),
            Gemini36Flash(_) => (3, 6),
            Gemini37Flash(_) => (3, 7),
            Gemini38Flash(_) => (3, 8),
            Gemini4Carbon(_) | Gemini4Neon(_) | Gemini4Hydrogen(_) | Gemini4Helium(_) => (4, 0),
            Other(s) => return guess_version(s),
        };
        Some(ModelVersion::new(v.0, v.1))
    }

    pub fn get_gemini3_options(&self) -> Option<&GeminiOptions> {
        use GoogleModel::*;
        match self {
            Gemini3Pro(opts)
            | Gemini3Flash(opts)
            | Gemini31FlashLite(opts)
            | Gemini31Pro(opts)
            | Gemini35Flash(opts)
            | Gemini35FlashLite(opts)
            | Gemini36Flash(opts)
            | Gemini37Flash(opts)
            | Gemini38Flash(opts)
            | Gemini4Carbon(opts)
            | Gemini4Neon(opts)
            | Gemini4Hydrogen(opts)
            | Gemini4Helium(opts) => Some(opts),
            Gemini15Flash | Gemini15Flash8B | Gemini15Pro | Gemini20Flash | Gemini25Flash
            | Gemini25Pro | Other(_) => None,
        }
    }
}

#[derive(Debug)]
pub enum LlamaCppModel {
    Other(String),
}

#[derive(Debug)]
pub enum OllamaModel {
    Gemma3,
    GptOss20b,
    Llama32,
    Llama32Vision,
    Other(String),
}

#[derive(Debug)]
pub enum OpenAiReasoningEffort {
    None, // Only for GPT-5.2
    Minimal,
    Low,
    Medium,
    High,
    Xhigh, // Only for GPT-5.2
}

#[derive(Debug)]
pub enum OpenAiVerbosity {
    Low,
    Medium,
    High,
}

#[derive(Debug)]
pub struct Gpt5Options {
    pub reasoning_effort: Option<OpenAiReasoningEffort>,
    pub verbosity: Option<OpenAiVerbosity>,
}

#[derive(Debug)]
pub enum OpenAiModel {
    ChatGpt4o,
    Gpt41,
    Gpt41Mini,
    Gpt41Nano,
    Gpt5(Gpt5Options),
    Gpt5Chat,
    Gpt5Mini(Gpt5Options),
    Gpt5Nano(Gpt5Options),
    Gpt51(Gpt5Options),
    Gpt51Chat,
    Gpt52(Gpt5Options),
    Gpt52Chat,
    Gpt53Chat,
    Gpt54(Gpt5Options),
    Gpt54Mini(Gpt5Options),
    Gpt54Nano(Gpt5Options),
    Gpt55(Gpt5Options),
    Gpt56Sol(Gpt5Options),
    Gpt56Terra(Gpt5Options),
    Gpt56Luna(Gpt5Options),
    Gpt6Astra(Gpt5Options),
    Gpt6Sol(Gpt5Options),
    Gpt6Luna(Gpt5Options),
    Gpt61Sol(Gpt5Options),
    Gpt61Terra(Gpt5Options),
    Gpt62Sol(Gpt5Options),
    Gpt62Astra(Gpt5Options),
    Gpt63Astra(Gpt5Options),
    Gpt4o,
    Gpt4oMini,
    O1,
    O1Mini,
    O3,
    O3Mini,
    O4Mini,
    Other(String),
}

impl OpenAiModel {
    /// `None` for models outside the primary GPT line
    pub fn version(&self) -> Option<ModelVersion> {
        use OpenAiModel::*;
        let v = match self {
            ChatGpt4o | Gpt4o | Gpt4oMini => (4, 0),
            Gpt41 | Gpt41Mini | Gpt41Nano => (4, 1),
            Gpt5(_) | Gpt5Chat | Gpt5Mini(_) | Gpt5Nano(_) => (5, 0),
            Gpt51(_) | Gpt51Chat => (5, 1),
            Gpt52(_) | Gpt52Chat => (5, 2),
            Gpt53Chat => (5, 3),
            Gpt54(_) | Gpt54Mini(_) | Gpt54Nano(_) => (5, 4),
            Gpt55(_) => (5, 5),
            Gpt56Sol(_) | Gpt56Terra(_) | Gpt56Luna(_) => (5, 6),
            Gpt6Astra(_) | Gpt6Sol(_) | Gpt6Luna(_) => (6, 0),
            Gpt61Sol(_) | Gpt61Terra(_) => (6, 1),
            Gpt62Sol(_) | Gpt62Astra(_) => (6, 2),
            Gpt63Astra(_) => (6, 3),
            O1 | O1Mini | O3 | O3Mini | O4Mini => return None,
            Other(s) => return guess_version(s),
        };
        Some(ModelVersion::new(v.0, v.1))
    }

    pub fn get_gpt5_options(&self) -> Option<&Gpt5Options> {
        use OpenAiModel::*;
        match self {
            Gpt5(opts) | Gpt5Mini(opts) | Gpt5Nano(opts) | Gpt51(opts) | Gpt52(opts)
            | Gpt54(opts) | Gpt54Mini(opts) | Gpt54Nano(opts) | Gpt55(opts) | Gpt56Sol(opts)
            | Gpt56Terra(opts) | Gpt56Luna(opts) | Gpt6Astra(opts) | Gpt6Sol(opts)
            | Gpt6Luna(opts) | Gpt61Sol(opts) | Gpt61Terra(opts) | Gpt62Sol(opts)
            | Gpt62Astra(opts) | Gpt63Astra(opts) => Some(opts),
            Gpt5Chat | Gpt51Chat | Gpt52Chat | Gpt53Chat | ChatGpt4o | Gpt4o | Gpt4oMini
            | Gpt41 | Gpt41Mini | Gpt41Nano | O1 | O1Mini | O3 | O3Mini | O4Mini | Other(_) => None,
        }
    }
}

#[derive(Debug)]
pub enum XaiModel {
    Grok3,
    Grok3Fast,
    Grok3Mini,
    Grok3MiniFast,
    Grok4,
    Grok46,
    Grok47,
    Other(String),
}

impl XaiModel {
    pub fn version(&self) -> Option<ModelVersion> {
        use XaiModel::*;
        let v = match self {
            Grok3 => (3, 0),
            Grok3Fast => (3, 0),
            Grok3Mini => (3, 0),
            Grok3MiniFast => (3, 0),
            Grok4 => (4, 0),
            Grok46 => (4, 6),
            Grok47 => (4, 7),
            Other(s) => return guess_version(s),
        };
        Some(ModelVersion::new(v.0, v.1))
    }
}

#[derive(Debug)]
pub enum VoidModel {
    Other(String),
}

pub fn get_ai_model_provider_name(ai_model: &AiModel) -> &str {
    match ai_model {
        AiModel::Anthropic(model) => match model {
            AnthropicModel::Fable51(_) => "claude-fable-5-1",
            AnthropicModel::Haiku35 => "claude-3-5-haiku-20241022",
            AnthropicModel::Haiku55(_) => "claude-haiku-5-5",
            AnthropicModel::Opus4(_) => "claude-opus-4-20250514",
            AnthropicModel::Opus41(_) => "claude-opus-4-1-20250805",
            AnthropicModel::Opus45(_) => "claude-opus-4-5-20251101",
            AnthropicModel::Opus46(_) => "claude-opus-4-6",
            AnthropicModel::Opus47(_) => "claude-opus-4-7",
            AnthropicModel::Opus48(_) => "claude-opus-4-8",
            AnthropicModel::Opus5(_) => "claude-opus-5",
            AnthropicModel::Opus55(_) => "claude-opus-5-5",
            AnthropicModel::Opus56(_) => "claude-opus-5-6",
            AnthropicModel::Sonnet35 => "claude-3-5-sonnet-20241022",
            AnthropicModel::Sonnet37(_) => "claude-3-7-sonnet-20250219",
            AnthropicModel::Sonnet4(_) => "claude-sonnet-4-20250514",
            AnthropicModel::Sonnet45(_) => "claude-sonnet-4-5-20250929",
            AnthropicModel::Sonnet46(_) => "claude-sonnet-4-6",
            AnthropicModel::Sonnet5(_) => "claude-sonnet-5",
            AnthropicModel::Sonnet55(_) => "claude-sonnet-5-5",
            AnthropicModel::Sonnet56(_) => "claude-sonnet-5-6",
            AnthropicModel::Other(name) => name,
        },
        AiModel::DeepSeek(model) => match model {
            DeepSeekModel::DeepSeekV4Pro(_) => "deepseek-v4-pro",
            DeepSeekModel::DeepSeekV41Flash(_) => "deepseek-flash",
            DeepSeekModel::Other(name) => name,
        },
        AiModel::Google(model) => match model {
            GoogleModel::Gemini15Flash => "gemini-1.5-flash",
            GoogleModel::Gemini15Flash8B => "gemini-1.5-flash-8b",
            GoogleModel::Gemini15Pro => "gemini-1.5-pro",
            GoogleModel::Gemini20Flash => "gemini-2.0-flash",
            GoogleModel::Gemini25Flash => "gemini-2.5-flash",
            GoogleModel::Gemini25Pro => "gemini-2.5-pro",
            GoogleModel::Gemini3Flash(_) => "gemini-3-flash-preview",
            GoogleModel::Gemini3Pro(_) => "gemini-3-pro-preview",
            GoogleModel::Gemini31FlashLite(_) => "gemini-3.1-flash-lite",
            GoogleModel::Gemini31Pro(_) => "gemini-3.1-pro-preview",
            GoogleModel::Gemini35Flash(_) => "gemini-3.5-flash",
            GoogleModel::Gemini35FlashLite(_) => "gemini-3.5-flash-lite",
            GoogleModel::Gemini36Flash(_) => "gemini-3.6-flash",
            GoogleModel::Gemini37Flash(_) => "gemini-3.7-flash",
            GoogleModel::Gemini38Flash(_) => "gemini-3.8-flash",
            GoogleModel::Gemini4Carbon(_) => "gemini-4-carbon",
            GoogleModel::Gemini4Neon(_) => "gemini-4-neon",
            GoogleModel::Gemini4Hydrogen(_) => "gemini-4-hydrogen",
            GoogleModel::Gemini4Helium(_) => "gemini-4-helium",
            GoogleModel::Other(name) => name,
        },
        AiModel::LlamaCpp(model) => match model {
            LlamaCppModel::Other(name) => name,
        },
        AiModel::Ollama(model) => match model {
            OllamaModel::Gemma3 => "gemma3:27b",
            OllamaModel::GptOss20b => "gpt-oss:20b",
            OllamaModel::Llama32 => "llama3.2",
            OllamaModel::Llama32Vision => "llama3.2-vision",
            OllamaModel::Other(name) => name,
        },
        AiModel::OpenAi(model) => match model {
            OpenAiModel::ChatGpt4o => "chatgpt-4o-latest",
            OpenAiModel::Gpt41 => "gpt-4.1-2025-04-14",
            OpenAiModel::Gpt41Mini => "gpt-4.1-mini-2025-04-14",
            OpenAiModel::Gpt41Nano => "gpt-4.1-nano-2025-04-14",
            OpenAiModel::Gpt5(_) => "gpt-5-2025-08-07",
            OpenAiModel::Gpt5Chat => "gpt-5-chat-latest",
            OpenAiModel::Gpt5Mini(_) => "gpt-5-mini-2025-08-07",
            OpenAiModel::Gpt5Nano(_) => "gpt-5-nano-2025-08-07",
            OpenAiModel::Gpt51(_) => "gpt-5.1-2025-11-13",
            OpenAiModel::Gpt51Chat => "gpt-5.1-chat-latest",
            OpenAiModel::Gpt52(_) => "gpt-5.2-2025-12-11",
            OpenAiModel::Gpt52Chat => "gpt-5.2-chat-latest",
            OpenAiModel::Gpt53Chat => "gpt-5.3-chat-latest",
            OpenAiModel::Gpt54(_) => "gpt-5.4-2026-03-05",
            OpenAiModel::Gpt54Mini(_) => "gpt-5.4-mini-2026-03-17",
            OpenAiModel::Gpt54Nano(_) => "gpt-5.4-nano-2026-03-17",
            OpenAiModel::Gpt55(_) => "gpt-5.5-2026-04-23",
            OpenAiModel::Gpt56Sol(_) => "gpt-5.6-sol",
            OpenAiModel::Gpt56Terra(_) => "gpt-5.6-terra",
            OpenAiModel::Gpt56Luna(_) => "gpt-5.6-luna",
            OpenAiModel::Gpt6Astra(_) => "gpt-6-astra",
            OpenAiModel::Gpt6Sol(_) => "gpt-6-sol",
            OpenAiModel::Gpt6Luna(_) => "gpt-6-luna",
            OpenAiModel::Gpt61Sol(_) => "gpt-6.1-sol",
            OpenAiModel::Gpt61Terra(_) => "gpt-6.1-terra",
            OpenAiModel::Gpt62Sol(_) => "gpt-6.2-sol",
            OpenAiModel::Gpt62Astra(_) => "gpt-6.2-astra",
            OpenAiModel::Gpt63Astra(_) => "gpt-6.3-astra",
            OpenAiModel::Gpt4o => "gpt-4o-2024-11-20",
            OpenAiModel::Gpt4oMini => "gpt-4o-mini-2024-07-18",
            OpenAiModel::O1 => "o1-2024-12-17",
            OpenAiModel::O1Mini => "o1-mini-2024-09-12",
            OpenAiModel::O3 => "o3-2025-04-16",
            OpenAiModel::O3Mini => "o3-mini-2025-01-31",
            OpenAiModel::O4Mini => "o4-mini-2025-04-16",
            OpenAiModel::Other(name) => name,
        },
        AiModel::Void(model) => match model {
            VoidModel::Other(name) => name,
        },
        AiModel::Xai(model) => match model {
            XaiModel::Grok3 => "grok-3",
            XaiModel::Grok3Fast => "grok-3-fast",
            XaiModel::Grok3Mini => "grok-3-mini",
            XaiModel::Grok3MiniFast => "grok-3-mini-fast",
            XaiModel::Grok4 => "grok-4-0709",
            XaiModel::Grok46 => "grok-4.6",
            XaiModel::Grok47 => "grok-4.7",
            XaiModel::Other(name) => name,
        },
    }
}

pub fn get_ai_model_display_name(ai_model: &AiModel) -> String {
    match ai_model {
        AiModel::Anthropic(model) => match model {
            AnthropicModel::Fable51(_) => "fable-5.1".to_string(),
            AnthropicModel::Haiku35 => "haiku-3.5".to_string(),
            AnthropicModel::Haiku55(_) => "haiku-5.5".to_string(),
            AnthropicModel::Opus4(false) => "opus-4".to_string(),
            AnthropicModel::Opus4(true) => "opus-4(t)".to_string(),
            AnthropicModel::Opus41(false) => "opus-4.1".to_string(),
            AnthropicModel::Opus41(true) => "opus-4.1(t)".to_string(),
            AnthropicModel::Opus45(false) => "opus-4.5".to_string(),
            AnthropicModel::Opus45(true) => "opus-4.5(t)".to_string(),
            AnthropicModel::Opus46(opts) => {
                format!("opus-4.6{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Opus47(opts) => {
                format!("opus-4.7{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Opus48(opts) => {
                format!("opus-4.8{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Opus5(opts) => {
                format!("opus-5{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Opus55(opts) => {
                format!("opus-5.5{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Opus56(opts) => {
                format!("opus-5.6{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Sonnet35 => "sonnet-3.5".to_string(),
            AnthropicModel::Sonnet37(false) => "sonnet-3.7".to_string(),
            AnthropicModel::Sonnet37(true) => "sonnet-3.7(t)".to_string(),
            AnthropicModel::Sonnet4(false) => "sonnet-4".to_string(),
            AnthropicModel::Sonnet4(true) => "sonnet-4(t)".to_string(),
            AnthropicModel::Sonnet45(false) => "sonnet-4.5".to_string(),
            AnthropicModel::Sonnet45(true) => "sonnet-4.5(t)".to_string(),
            AnthropicModel::Sonnet46(opts) => {
                format!("sonnet-4.6{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Sonnet5(opts) => {
                format!("sonnet-5{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Sonnet55(opts) => {
                format!("sonnet-5.5{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Sonnet56(opts) => {
                format!("sonnet-5.6{}", get_anthropic46_opts_display(opts))
            }
            AnthropicModel::Other(name) => name.clone(),
        },
        AiModel::DeepSeek(model) => match model {
            DeepSeekModel::DeepSeekV4Pro(opts) => {
                format!("deepseek-v4-pro{}", get_deepseek_v4_opts_display(opts))
            }
            DeepSeekModel::DeepSeekV41Flash(opts) => {
                format!("deepseek-v4.1-flash{}", get_deepseek_v4_opts_display(opts))
            }
            DeepSeekModel::Other(name) => name.clone(),
        },
        AiModel::Google(model) => match model {
            GoogleModel::Gemini15Flash => "flash-1.5".to_string(),
            GoogleModel::Gemini15Flash8B => "flash-1.5-8b".to_string(),
            GoogleModel::Gemini15Pro => "gemini-1.5-pro".to_string(),
            GoogleModel::Gemini20Flash => "flash-2.0".to_string(),
            GoogleModel::Gemini25Flash => "gemini-2.5-flash".to_string(),
            GoogleModel::Gemini25Pro => "gemini-2.5-pro".to_string(),
            GoogleModel::Gemini3Flash(opts) => {
                format!("gemini-3-flash{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini3Pro(opts) => {
                format!("gemini-3-pro{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini31FlashLite(opts) => {
                format!("gemini-3.1-flash-lite{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini31Pro(opts) => {
                format!("gemini-3.1-pro{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini35Flash(opts) => {
                format!("gemini-3.5-flash{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini35FlashLite(opts) => {
                format!("gemini-3.5-flash-lite{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini36Flash(opts) => {
                format!("gemini-3.6-flash{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini37Flash(opts) => {
                format!("gemini-3.7-flash{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini38Flash(opts) => {
                format!("gemini-3.8-flash{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini4Carbon(opts) => {
                format!("gemini-4-carbon{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini4Neon(opts) => {
                format!("gemini-4-neon{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini4Hydrogen(opts) => {
                format!("gemini-4-hydrogen{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Gemini4Helium(opts) => {
                format!("gemini-4-helium{}", get_gemini_opts_display(opts))
            }
            GoogleModel::Other(name) => name.clone(),
        },
        AiModel::LlamaCpp(model) => match model {
            LlamaCppModel::Other(name) => name.clone(),
        },
        AiModel::Ollama(model) => match model {
            OllamaModel::Gemma3 => "gemma3:27b".to_string(),
            OllamaModel::GptOss20b => "gpt-oss:20b".to_string(),
            OllamaModel::Llama32 => "llama3.2".to_string(),
            OllamaModel::Llama32Vision => "llama3.2-vision".to_string(),
            OllamaModel::Other(name) => name.clone(),
        },
        AiModel::OpenAi(model) => match model {
            OpenAiModel::ChatGpt4o => "chatgpt-4o".to_string(),
            OpenAiModel::Gpt41 => "gpt-4.1".to_string(),
            OpenAiModel::Gpt41Mini => "gpt-4.1-mini".to_string(),
            OpenAiModel::Gpt41Nano => "gpt-4.1-nano".to_string(),
            OpenAiModel::Gpt5(opts) => format!("gpt-5{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt5Chat => "gpt-5-chat".to_string(),
            OpenAiModel::Gpt5Mini(opts) => format!("gpt-5-mini{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt5Nano(opts) => format!("gpt-5-nano{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt51(opts) => format!("gpt-5.1{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt51Chat => "gpt-5.1-chat".to_string(),
            OpenAiModel::Gpt52(opts) => format!("gpt-5.2{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt52Chat => "gpt-5.2-chat".to_string(),
            OpenAiModel::Gpt53Chat => "gpt-5.3-chat".to_string(),
            OpenAiModel::Gpt54(opts) => format!("gpt-5.4{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt54Mini(opts) => format!("gpt-5.4-mini{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt54Nano(opts) => format!("gpt-5.4-nano{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt55(opts) => format!("gpt-5.5{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt56Sol(opts) => format!("gpt-5.6-sol{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt56Terra(opts) => {
                format!("gpt-5.6-terra{}", get_gpt5_opts_display(opts))
            }
            OpenAiModel::Gpt56Luna(opts) => format!("gpt-5.6-luna{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt6Astra(opts) => format!("gpt-6-astra{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt6Sol(opts) => format!("gpt-6-sol{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt6Luna(opts) => format!("gpt-6-luna{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt61Sol(opts) => format!("gpt-6.1-sol{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt61Terra(opts) => {
                format!("gpt-6.1-terra{}", get_gpt5_opts_display(opts))
            }
            OpenAiModel::Gpt62Sol(opts) => format!("gpt-6.2-sol{}", get_gpt5_opts_display(opts)),
            OpenAiModel::Gpt62Astra(opts) => {
                format!("gpt-6.2-astra{}", get_gpt5_opts_display(opts))
            }
            OpenAiModel::Gpt63Astra(opts) => {
                format!("gpt-6.3-astra{}", get_gpt5_opts_display(opts))
            }
            OpenAiModel::Gpt4o => "gpt-4o".to_string(),
            OpenAiModel::Gpt4oMini => "gpt-4o-mini".to_string(),
            OpenAiModel::O1 => "o1".to_string(),
            OpenAiModel::O1Mini => "o1-mini".to_string(),
            OpenAiModel::O3 => "o3".to_string(),
            OpenAiModel::O3Mini => "o3-mini".to_string(),
            OpenAiModel::O4Mini => "o4-mini".to_string(),
            OpenAiModel::Other(name) => name.clone(),
        },
        AiModel::Void(model) => match model {
            VoidModel::Other(name) => name.clone(),
        },
        AiModel::Xai(model) => match model {
            XaiModel::Grok3 => "grok-3".to_string(),
            XaiModel::Grok3Fast => "grok-3-fast".to_string(),
            XaiModel::Grok3Mini => "grok-3-mini".to_string(),
            XaiModel::Grok3MiniFast => "grok-3-mini-fast".to_string(),
            XaiModel::Grok4 => "grok-4".to_string(),
            XaiModel::Grok46 => "grok-4.6".to_string(),
            XaiModel::Grok47 => "grok-4.7".to_string(),
            XaiModel::Other(name) => name.clone(),
        },
    }
}

pub fn get_gpt5_opts_display(opts: &Gpt5Options) -> String {
    let mut parts = Vec::new();

    if let Some(ref r) = opts.reasoning_effort {
        let r_str = match r {
            OpenAiReasoningEffort::None => "none",
            OpenAiReasoningEffort::Minimal => "min",
            OpenAiReasoningEffort::Low => "l",
            OpenAiReasoningEffort::Medium => "m",
            OpenAiReasoningEffort::High => "h",
            OpenAiReasoningEffort::Xhigh => "xh",
        };
        if !matches!(r, OpenAiReasoningEffort::None) {
            parts.push(format!("r={}", r_str));
        }
    }

    if let Some(ref v) = opts.verbosity {
        let v_str = match v {
            OpenAiVerbosity::Low => "l",
            OpenAiVerbosity::Medium => "m",
            OpenAiVerbosity::High => "h",
        };
        parts.push(format!("v={}", v_str));
    }

    if parts.is_empty() {
        String::new()
    } else {
        format!("({})", parts.join(","))
    }
}

pub fn get_anthropic46_opts_display(opts: &Anthropic46Options) -> String {
    let mut parts = Vec::new();
    if let Some(true) = opts.thinking {
        parts.push("t".to_string());
    }
    if let Some(true) = opts.thinking_display {
        parts.push("s".to_string());
    }
    if let Some(ref e) = opts.effort {
        let e_str = match e {
            &AnthropicEffort::Low => "l",
            &AnthropicEffort::Medium => "m",
            &AnthropicEffort::High => "h",
            &AnthropicEffort::Max => "max",
        };
        parts.push(format!("e={}", e_str));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("({})", parts.join(","))
    }
}

pub fn get_gemini_opts_display(opts: &GeminiOptions) -> String {
    let mut parts = Vec::new();
    if let Some(ref r) = opts.thinking_level {
        let r_str = match r {
            OpenAiReasoningEffort::None => "none-n/a", // Unexpected
            OpenAiReasoningEffort::Minimal => "min",
            OpenAiReasoningEffort::Low => "l",
            OpenAiReasoningEffort::Medium => "m",
            OpenAiReasoningEffort::High => "h",
            OpenAiReasoningEffort::Xhigh => "xh-n/a", // Unexpected
        };
        parts.push(format!("r={}", r_str));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("({})", parts.join(","))
    }
}

pub fn get_deepseek_v4_opts_display(opts: &DeepSeekV4Options) -> String {
    let mut parts = Vec::new();
    if let Some(ref r) = opts.reasoning_effort {
        let r_str = match r {
            OpenAiReasoningEffort::None => "none",
            OpenAiReasoningEffort::Minimal => "none", // Unexpected
            OpenAiReasoningEffort::Low
            | OpenAiReasoningEffort::Medium
            | OpenAiReasoningEffort::High => "h",
            OpenAiReasoningEffort::Xhigh => "xh",
        };
        parts.push(format!("r={}", r_str));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("({})", parts.join(","))
    }
}

#[derive(Debug)]
pub struct AiModelCapability {
    pub image: Option<AiModelImageCapability>,
    pub tool: bool,
}

#[derive(Debug)]
pub struct AiModelImageCapability {
    pub auto_resize: bool,
}

pub fn get_ai_model_capability(ai_model: &AiModel) -> AiModelCapability {
    match ai_model {
        AiModel::Anthropic(_) => AiModelCapability {
            image: Some(AiModelImageCapability { auto_resize: false }),
            tool: true,
        },
        AiModel::DeepSeek(model) => match model {
            DeepSeekModel::DeepSeekV41Flash(_) => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: false }),
                tool: true,
            },
            _ => AiModelCapability {
                image: None,
                tool: true,
            },
        },
        AiModel::Google(_) => AiModelCapability {
            image: Some(AiModelImageCapability { auto_resize: false }),
            tool: true,
        },
        AiModel::LlamaCpp(model) => match model {
            LlamaCppModel::Other(_) => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: false }),
                tool: true,
            },
        },
        AiModel::Ollama(model) => match model {
            OllamaModel::Gemma3 => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: false }),
                tool: false,
            },
            OllamaModel::GptOss20b => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: false }),
                tool: true,
            },
            OllamaModel::Llama32 => AiModelCapability {
                image: None,
                tool: true,
            },
            OllamaModel::Llama32Vision => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: true }),
                tool: false,
            },
            OllamaModel::Other(_) => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: false }),
                tool: true,
            },
        },
        AiModel::OpenAi(model) => match model {
            OpenAiModel::O1Mini => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: true }),
                tool: false,
            },
            OpenAiModel::O3Mini => AiModelCapability {
                image: None,
                tool: true,
            },
            _ => AiModelCapability {
                image: Some(AiModelImageCapability { auto_resize: true }),
                tool: true,
            },
        },
        AiModel::Void(_) => AiModelCapability {
            image: Some(AiModelImageCapability { auto_resize: true }),
            tool: true,
        },
        AiModel::Xai(_) => AiModelCapability {
            image: Some(AiModelImageCapability { auto_resize: false }),
            tool: true,
        },
    }
}

/// Maximum number of output tokens (`max_tokens` / `max_output_tokens` /
/// `max_completion_tokens`) to request for a model.
///
/// Returns `None` when setting a max isn't applicable (local LLMs).
pub fn get_ai_model_max_output_tokens(ai_model: &AiModel) -> Option<u32> {
    let n = match ai_model {
        AiModel::Anthropic(model) => match model {
            AnthropicModel::Haiku35 | AnthropicModel::Sonnet35 => 8_192,
            AnthropicModel::Opus4(_) | AnthropicModel::Opus41(_) => 32_000,
            AnthropicModel::Sonnet37(_)
            | AnthropicModel::Sonnet4(_)
            | AnthropicModel::Sonnet45(_)
            | AnthropicModel::Opus45(_) => 64_000,
            AnthropicModel::Fable51(_)
            | AnthropicModel::Haiku55(_)
            | AnthropicModel::Sonnet46(_)
            | AnthropicModel::Sonnet5(_)
            | AnthropicModel::Sonnet55(_)
            | AnthropicModel::Sonnet56(_)
            | AnthropicModel::Opus46(_)
            | AnthropicModel::Opus47(_)
            | AnthropicModel::Opus48(_)
            | AnthropicModel::Opus5(_)
            | AnthropicModel::Opus55(_)
            | AnthropicModel::Opus56(_) => 128_000,
            AnthropicModel::Other(_) => match model.version() {
                Some(v) if v < ModelVersion::new(5, 0) => 32_000,
                _ => 64_000,
            },
        },
        AiModel::DeepSeek(model) => match model {
            DeepSeekModel::DeepSeekV4Pro(_) | DeepSeekModel::DeepSeekV41Flash(_) => 384_000,
            DeepSeekModel::Other(_) => 384_000,
        },
        AiModel::Google(model) => match model {
            GoogleModel::Gemini15Flash
            | GoogleModel::Gemini15Flash8B
            | GoogleModel::Gemini15Pro
            | GoogleModel::Gemini20Flash => 8_192,
            GoogleModel::Gemini25Flash
            | GoogleModel::Gemini25Pro
            | GoogleModel::Gemini3Pro(_)
            | GoogleModel::Gemini3Flash(_)
            | GoogleModel::Gemini31FlashLite(_)
            | GoogleModel::Gemini31Pro(_)
            | GoogleModel::Gemini35Flash(_)
            | GoogleModel::Gemini35FlashLite(_)
            | GoogleModel::Gemini36Flash(_)
            | GoogleModel::Gemini37Flash(_)
            | GoogleModel::Gemini38Flash(_)
            | GoogleModel::Gemini4Carbon(_)
            | GoogleModel::Gemini4Neon(_)
            | GoogleModel::Gemini4Hydrogen(_)
            | GoogleModel::Gemini4Helium(_) => 65_536,
            GoogleModel::Other(_) => match model.version() {
                Some(v) if v >= ModelVersion::new(2, 5) => 65_536,
                _ => 8_192,
            },
        },
        AiModel::LlamaCpp(_) => return None,
        AiModel::Ollama(_) => return None,
        AiModel::OpenAi(model) => match model {
            OpenAiModel::ChatGpt4o | OpenAiModel::Gpt4o | OpenAiModel::Gpt4oMini => 16_384,
            OpenAiModel::Gpt41 | OpenAiModel::Gpt41Mini | OpenAiModel::Gpt41Nano => 32_768,
            OpenAiModel::O1Mini => 65_536,
            OpenAiModel::O1 | OpenAiModel::O3 | OpenAiModel::O3Mini | OpenAiModel::O4Mini => {
                100_000
            }
            OpenAiModel::Gpt5Chat | OpenAiModel::Gpt51Chat | OpenAiModel::Gpt52Chat => 16_384,
            OpenAiModel::Gpt5(_)
            | OpenAiModel::Gpt5Mini(_)
            | OpenAiModel::Gpt5Nano(_)
            | OpenAiModel::Gpt51(_)
            | OpenAiModel::Gpt52(_) => 128_000,
            OpenAiModel::Gpt53Chat => 16_384,
            OpenAiModel::Gpt54(_)
            | OpenAiModel::Gpt54Mini(_)
            | OpenAiModel::Gpt54Nano(_)
            | OpenAiModel::Gpt55(_)
            | OpenAiModel::Gpt56Sol(_)
            | OpenAiModel::Gpt56Terra(_)
            | OpenAiModel::Gpt56Luna(_)
            | OpenAiModel::Gpt6Astra(_)
            | OpenAiModel::Gpt6Sol(_)
            | OpenAiModel::Gpt6Luna(_)
            | OpenAiModel::Gpt61Sol(_)
            | OpenAiModel::Gpt61Terra(_)
            | OpenAiModel::Gpt62Sol(_)
            | OpenAiModel::Gpt62Astra(_)
            | OpenAiModel::Gpt63Astra(_) => 128_000,
            OpenAiModel::Other(name) => match model.version() {
                Some(v) if v >= ModelVersion::new(5, 0) && !name.contains("chat") => 128_000,
                Some(v) if v >= ModelVersion::new(4, 1) => 16_384,
                _ => 4_096,
            },
        },
        AiModel::Void(_) => return None,
        AiModel::Xai(model) => match model {
            // No official limits
            XaiModel::Grok3
            | XaiModel::Grok3Fast
            | XaiModel::Grok3Mini
            | XaiModel::Grok3MiniFast
            | XaiModel::Grok4
            | XaiModel::Grok46
            | XaiModel::Grok47 => 128_000,
            XaiModel::Other(_) => 128_000,
        },
    };
    Some(n)
}

/// Whether the model can be used via the hai-ai-router
pub fn is_ai_model_supported_by_hai_router(ai_model: &AiModel) -> bool {
    match ai_model {
        AiModel::Anthropic(model) => {
            matches!(
                model,
                AnthropicModel::Fable51(_)
                    | AnthropicModel::Haiku35
                    | AnthropicModel::Haiku55(_)
                    | AnthropicModel::Opus4(_)
                    | AnthropicModel::Opus41(_)
                    | AnthropicModel::Opus45(_)
                    | AnthropicModel::Opus46(_)
                    | AnthropicModel::Opus47(_)
                    | AnthropicModel::Opus48(_)
                    | AnthropicModel::Opus5(_)
                    | AnthropicModel::Opus55(_)
                    | AnthropicModel::Opus56(_)
                    | AnthropicModel::Sonnet35
                    | AnthropicModel::Sonnet37(_)
                    | AnthropicModel::Sonnet4(_)
                    | AnthropicModel::Sonnet45(_)
                    | AnthropicModel::Sonnet46(_)
                    | AnthropicModel::Sonnet5(_)
                    | AnthropicModel::Sonnet55(_)
                    | AnthropicModel::Sonnet56(_)
            )
        }
        AiModel::DeepSeek(model) => matches!(
            model,
            DeepSeekModel::DeepSeekV4Pro(_) | DeepSeekModel::DeepSeekV41Flash(_)
        ),
        AiModel::Google(model) => matches!(
            model,
            GoogleModel::Gemini3Flash(_)
                | GoogleModel::Gemini15Flash
                | GoogleModel::Gemini15Flash8B
                | GoogleModel::Gemini15Pro
                | GoogleModel::Gemini20Flash
                | GoogleModel::Gemini25Flash
                | GoogleModel::Gemini25Pro
                | GoogleModel::Gemini3Pro(_)
                | GoogleModel::Gemini31FlashLite(_)
                | GoogleModel::Gemini31Pro(_)
                | GoogleModel::Gemini35Flash(_)
                | GoogleModel::Gemini35FlashLite(_)
                | GoogleModel::Gemini36Flash(_)
                | GoogleModel::Gemini37Flash(_)
                | GoogleModel::Gemini38Flash(_)
                | GoogleModel::Gemini4Carbon(_)
                | GoogleModel::Gemini4Neon(_)
                | GoogleModel::Gemini4Hydrogen(_)
                | GoogleModel::Gemini4Helium(_)
        ),
        AiModel::LlamaCpp(_) => false,
        AiModel::Ollama(_) => false,
        AiModel::OpenAi(model) => matches!(
            model,
            OpenAiModel::Gpt41
                | OpenAiModel::Gpt41Mini
                | OpenAiModel::Gpt41Nano
                | OpenAiModel::Gpt5(_)
                | OpenAiModel::Gpt5Chat
                | OpenAiModel::Gpt5Mini(_)
                | OpenAiModel::Gpt5Nano(_)
                | OpenAiModel::Gpt51(_)
                | OpenAiModel::Gpt51Chat
                | OpenAiModel::Gpt52(_)
                | OpenAiModel::Gpt52Chat
                | OpenAiModel::Gpt53Chat
                | OpenAiModel::Gpt54(_)
                | OpenAiModel::Gpt54Mini(_)
                | OpenAiModel::Gpt54Nano(_)
                | OpenAiModel::Gpt55(_)
                | OpenAiModel::Gpt56Sol(_)
                | OpenAiModel::Gpt56Terra(_)
                | OpenAiModel::Gpt56Luna(_)
                | OpenAiModel::Gpt6Astra(_)
                | OpenAiModel::Gpt6Sol(_)
                | OpenAiModel::Gpt6Luna(_)
                | OpenAiModel::Gpt61Sol(_)
                | OpenAiModel::Gpt61Terra(_)
                | OpenAiModel::Gpt62Sol(_)
                | OpenAiModel::Gpt62Astra(_)
                | OpenAiModel::Gpt63Astra(_)
                | OpenAiModel::Gpt4o
                | OpenAiModel::Gpt4oMini
                | OpenAiModel::O1
                | OpenAiModel::O1Mini
                | OpenAiModel::O3
                | OpenAiModel::O3Mini
                | OpenAiModel::O4Mini
        ),
        AiModel::Void(_) => false,
        AiModel::Xai(model) => matches!(
            model,
            XaiModel::Grok3
                | XaiModel::Grok3Fast
                | XaiModel::Grok3Mini
                | XaiModel::Grok3MiniFast
                | XaiModel::Grok4
                | XaiModel::Grok46
                | XaiModel::Grok47
        ),
    }
}

// --

pub fn openai_compat_reasoning_effort(model: &AiModel) -> &Option<OpenAiReasoningEffort> {
    match model {
        AiModel::OpenAi(openai_model) => &openai_model
            .get_gpt5_options()
            .map(|opts| &opts.reasoning_effort)
            .unwrap_or(&None),
        AiModel::Google(gemini_model) => &gemini_model
            .get_gemini3_options()
            .map(|opts| &opts.thinking_level)
            .unwrap_or(&None),
        AiModel::DeepSeek(
            DeepSeekModel::DeepSeekV4Pro(opts) | DeepSeekModel::DeepSeekV41Flash(opts),
        ) => &opts.reasoning_effort,
        _ => &None,
    }
}

pub fn openai_compat_verbosity(model: &AiModel) -> &Option<OpenAiVerbosity> {
    match model {
        AiModel::OpenAi(model) => &model
            .get_gpt5_options()
            .map(|opts| &opts.verbosity)
            .unwrap_or(&None),
        _ => &None,
    }
}

/// Use the OpenAI Responses API for newer models because they removed support
/// for simultaneous tool-use + reasoning from the chat completions API.
pub fn openai_use_responses_api(model: &AiModel) -> bool {
    match model {
        AiModel::OpenAi(model) => model.version() >= Some(ModelVersion::new(5, 6)),
        AiModel::DeepSeek(DeepSeekModel::DeepSeekV41Flash(_)) => true,
        _ => false,
    }
}

pub fn openai_temperature_deprecated(model: &AiModel) -> bool {
    match model {
        AiModel::OpenAi(OpenAiModel::O1)
        | AiModel::OpenAi(OpenAiModel::O1Mini)
        | AiModel::OpenAi(OpenAiModel::O3)
        | AiModel::OpenAi(OpenAiModel::O3Mini)
        | AiModel::OpenAi(OpenAiModel::O4Mini) => true,
        AiModel::OpenAi(OpenAiModel::Other(name)) => {
            name.starts_with('o') || name.starts_with("gpt-5")
        }
        AiModel::OpenAi(openai_model) => openai_model.version() >= Some(ModelVersion::new(5, 0)),
        _ => false,
    }
}

// --

pub fn visible_reasoning(model: &AiModel) -> bool {
    match model {
        AiModel::DeepSeek(DeepSeekModel::DeepSeekV41Flash(opts)) => {
            opts.visible_reasoning.unwrap_or(false)
        }
        // FUTURE: Add config parameter for local LLMs
        AiModel::LlamaCpp(_) | AiModel::Ollama(_) => true,
        _ => false,
    }
}

// --

/// # Returns
/// (Option<thinking>, Option<thinking_display>, Option<effort>)
pub fn anthropic_model_modern_opts(
    anthropic_model: &AnthropicModel,
) -> (Option<bool>, Option<bool>, Option<&AnthropicEffort>) {
    anthropic_model
        .get_anthropic46_options()
        .map(|opts| (opts.thinking, opts.thinking_display, opts.effort.as_ref()))
        .unwrap_or((None, None, None))
}

/// Newer anthropic models do not support forcing a specific tool.
pub fn anthropic_model_cannot_force_tool(anthropic_model: &AnthropicModel) -> bool {
    anthropic_model.version() >= Some(ModelVersion::new(5, 5))
}

pub fn anthropic_model_temperature_deprecated(anthropic_model: &AnthropicModel) -> bool {
    anthropic_model.version() >= Some(ModelVersion::new(4, 7))
}

/// This is the old thinking flag which is now deprecated.
pub fn anthropic_model_use_deprecated_thinking(anthropic_model: &AnthropicModel) -> bool {
    match anthropic_model {
        AnthropicModel::Opus4(use_thinking)
        | AnthropicModel::Opus41(use_thinking)
        | AnthropicModel::Opus45(use_thinking)
        | AnthropicModel::Sonnet37(use_thinking)
        | AnthropicModel::Sonnet4(use_thinking)
        | AnthropicModel::Sonnet45(use_thinking) => *use_thinking,
        _ => false,
    }
}

// --

/// Determines if the `prompt_cache` session setting is relevant for a given
/// model. For now, this is Anthropic specific when setting `cache_control`.
pub fn model_can_turn_on_prompt_cache(model: &AiModel) -> bool {
    match model {
        AiModel::Anthropic(_) => true,
        AiModel::OpenAi(openai_model) => openai_model.version() >= Some(ModelVersion::new(5, 6)),
        _ => false,
    }
}

/// Determines the default agentic behavior for a given AI model.
///
/// This list is constructed based on personal experience and performance on
/// TERMINAL-BENCH 4.0.
///
/// # Returns
///
/// `true` if the model is considered agentic by default, `false` otherwise.
pub fn model_default_agentic(model: &AiModel) -> bool {
    match model {
        AiModel::Anthropic(
            AnthropicModel::Fable51(_)
            | AnthropicModel::Opus48(_)
            | AnthropicModel::Opus5(_)
            | AnthropicModel::Opus55(_)
            | AnthropicModel::Opus56(_)
            | AnthropicModel::Sonnet55(_)
            | AnthropicModel::Sonnet56(_),
        ) => true,
        AiModel::OpenAi(
            OpenAiModel::Gpt56Sol(_)
            | OpenAiModel::Gpt56Terra(_)
            | OpenAiModel::Gpt6Astra(_)
            | OpenAiModel::Gpt6Sol(_)
            | OpenAiModel::Gpt61Sol(_)
            | OpenAiModel::Gpt61Terra(_)
            | OpenAiModel::Gpt62Astra(_)
            | OpenAiModel::Gpt62Sol(_)
            | OpenAiModel::Gpt63Astra(_),
        ) => true,
        AiModel::Google(
            GoogleModel::Gemini38Flash(_)
            | GoogleModel::Gemini4Carbon(_)
            | GoogleModel::Gemini4Neon(_)
            | GoogleModel::Gemini4Hydrogen(_)
            | GoogleModel::Gemini4Helium(_),
        ) => true,
        AiModel::DeepSeek(DeepSeekModel::DeepSeekV41Flash(_)) => true,
        AiModel::Xai(XaiModel::Grok47) => true,
        _ => false,
    }
}

// --

#[derive(Debug, Deserialize)]
pub struct HaiTask {
    pub name: String,
    pub version: String,
    #[allow(dead_code)]
    pub description: String,
    #[allow(dead_code)]
    pub dependencies: Option<Vec<String>>,
    pub steps: Vec<String>,
}

pub fn parse_haitask_config(contents: &str) -> Result<HaiTask, Box<dyn std::error::Error>> {
    Ok(toml::from_str(contents)?)
}

/// Reads haitask from arbitrary path
pub fn read_haitask(task_path: &str) -> Result<(String, HaiTask), Box<dyn std::error::Error>> {
    let haitask_contents = fs::read_to_string(task_path)?;
    let haitask: HaiTask = toml::from_str(&haitask_contents)?;
    Ok((haitask_contents, haitask))
}

/// Given a fully-qualified task name with version, returns the assigned path
/// for it in the config cache whether or not the task is actually cached.
///
/// Caller is responsible for validating task_fqn is valid/isn't dangerous.
///
/// # Arguments
/// - `username`: The logged-in user. Not necesssarily the task publisher.
pub fn get_versioned_task_cache_path(username: &str, task_fqn: &str, version: &str) -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("cache/task");
    path.push(username);
    path.push(format!("{}@{}.toml", task_fqn, version));
    path
}

/// Given a fully-qualified task name, returns a cached path for the task if a
/// valid candidate exists.
///
/// If no version is specified, the latest cached version is the primary
/// candidate. If a version is specified, the cached version must match.
///
/// # Arguments
/// - `username`: The logged-in user. Not necessarily the task publisher.
pub fn get_task_cache_path_candidate(
    username: &str,
    task_fqn_versionless: &str,
    version: Option<&str>,
) -> Option<PathBuf> {
    let Some((task_publisher, task_name, _, _)) = is_valid_task_fqn(task_fqn_versionless) else {
        // Caller should have done validation, so panic if invalid.
        panic!("error: invalid task name");
    };

    // Version specified: check cache for matching candidate.
    if let Some(version) = version {
        let path = get_task_cache_version_path(username, &task_publisher, &task_name, version);
        return path.is_file().then_some(path);
    }

    // No version specified: pick the highest semver.
    list_cached_task_versions(username, &task_publisher, &task_name)
        .ok()?
        .into_iter()
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(_, path)| path)
}

/// # Returns
///
/// `Some((username, name, task_fqn_without_version, version))` if the task FQN is
/// valid, otherwise `None`.
pub fn is_valid_task_fqn(task_fqn: &str) -> Option<(String, String, String, Option<String>)> {
    if let Some((username, name_with_version)) = task_fqn.split_once("/") {
        let (name, version) = if let Some((name, version)) = name_with_version.split_once("@") {
            (name, Some(version.to_string()))
        } else {
            (name_with_version, None)
        };
        if username.len() < 3 {
            return None;
        }
        if name.is_empty() {
            return None;
        }
        if username.contains(".") || name.contains(".") {
            return None;
        }
        if username.contains("/") || name.contains("/") {
            return None;
        }
        if username.contains("\\") || name.contains("\\") {
            return None;
        }
        Some((
            username.into(),
            name.into(),
            format!("{}/{}", username, name),
            version,
        ))
    } else {
        None
    }
}

pub fn mk_task_cache_publisher_path(
    username: &str,
    task_publisher: &str,
) -> Result<(), Box<dyn Error>> {
    let mut path = get_config_folder_path();
    path.push("cache/task");
    path.push(username);
    path.push(task_publisher);
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

pub fn write_task_to_cache_path(
    username: Option<&str>,
    task_fqn_versionless: &str,
    task_version: &str,
    config: &str,
) -> Result<(), Box<dyn Error>> {
    // Don't cache if there isn't a logged-in user.
    let Some(username) = username else {
        return Ok(());
    };
    // Caller should have done validation, so panic if invalid.
    let (task_publisher, _task_name, _task_fqn_versionless, version) =
        is_valid_task_fqn(task_fqn_versionless).expect("error: invalid task name");
    if version.is_some() {
        panic!("error: unexpected version specification");
    }
    mk_task_cache_publisher_path(username, &task_publisher)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(get_versioned_task_cache_path(
            username,
            task_fqn_versionless,
            task_version,
        ))?;
    file.write_all(config.as_bytes())?;
    Ok(())
}

/// Removes cached copies of a task.
///
/// If no version is specified, every cached version of the task is removed. If
/// a version is specified, only that exact version is removed.
///
/// # Arguments
/// - `username`: The logged-in user.
pub fn purge_cached_task(username: &str, task_fqn: &str) -> Result<(), Box<dyn Error>> {
    let Some((task_publisher, task_name, _task_fqn_versionless, version)) =
        is_valid_task_fqn(task_fqn)
    else {
        // Caller should have done validation, so panic if invalid.
        panic!("error: invalid task name");
    };

    // Version specified: remove just that one, if it exists.
    if let Some(version) = version {
        let path = get_task_cache_version_path(username, &task_publisher, &task_name, &version);
        if path.is_file() {
            fs::remove_file(path)?;
        }
        return Ok(());
    }

    // No version specified: remove every cached version of this task.
    for (_, path) in list_cached_task_versions(username, &task_publisher, &task_name)? {
        match fs::remove_file(&path) {
            Ok(()) => {}
            // Raced with someone else removing it
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }

    Ok(())
}

// --

/// Folder caching `task_publisher`'s tasks for `username`.
fn get_task_cache_folder_path(username: &str, task_publisher: &str) -> PathBuf {
    let mut dir = get_config_folder_path();
    dir.push("cache/task");
    dir.push(username);
    dir.push(task_publisher);
    dir
}

/// Path a specific cached version of a task would live at (may not exist).
fn get_task_cache_version_path(
    username: &str,
    task_publisher: &str,
    task_name: &str,
    version: &str,
) -> PathBuf {
    get_task_cache_folder_path(username, task_publisher).join(format!("{task_name}@{version}.toml"))
}

/// Lists every cached version of a task (publisher, name).
///
/// Only regular files named `{task_name}@{semver}.toml` are returned; anything
/// else in the folder is ignored.
fn list_cached_task_versions(
    username: &str,
    task_publisher: &str,
    task_name: &str,
) -> Result<Vec<(semver::Version, PathBuf)>, Box<dyn Error>> {
    let dir = get_task_cache_folder_path(username, task_publisher);

    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        // Nothing cached for this publisher/user.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };

    let prefix = format!("{task_name}@");
    let mut found = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(rest) = name.strip_prefix(&prefix) else {
            // Different task
            continue;
        };
        let Some(ver_str) = rest.strip_suffix(".toml") else {
            // Not a task
            continue;
        };
        let Ok(ver) = semver::Version::parse(ver_str) else {
            // Invalid task in cache dir
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }

        found.push((ver, path));
    }

    Ok(found)
}

// ---

pub fn get_sqlite_db_path() -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("data.db");
    path
}

// ---

pub fn get_history_path() -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("history");
    path
}

// --

pub fn get_openai_api_key(cfg: &Config) -> Option<String> {
    std::env::var("OPENAI_API_KEY").ok().or(cfg
        .openai
        .as_ref()
        .and_then(|c| c.api_key.as_ref())
        .map(|s| s.to_string()))
}

pub fn get_anthropic_api_key(cfg: &Config) -> Option<String> {
    std::env::var("ANTHROPIC_API_KEY").ok().or(cfg
        .anthropic
        .as_ref()
        .and_then(|c| c.api_key.as_ref())
        .map(|s| s.to_string()))
}

pub fn get_google_api_key(cfg: &Config) -> Option<String> {
    std::env::var("GOOGLE_API_KEY").ok().or(cfg
        .google
        .as_ref()
        .and_then(|c| c.api_key.as_ref())
        .map(|s| s.to_string()))
}

pub fn get_deepseek_api_key(cfg: &Config) -> Option<String> {
    std::env::var("DEEPSEEK_API_KEY").ok().or(cfg
        .deepseek
        .as_ref()
        .and_then(|c| c.api_key.as_ref())
        .map(|s| s.to_string()))
}

pub fn get_xai_api_key(cfg: &Config) -> Option<String> {
    std::env::var("XAI_API_KEY").ok().or(cfg
        .xai
        .as_ref()
        .and_then(|c| c.api_key.as_ref())
        .map(|s| s.to_string()))
}

/// Returns the `/set-key` provider name for models that require an API key.
pub fn api_key_provider(ai: &AiModel) -> Option<&'static str> {
    match ai {
        AiModel::OpenAi(_) => Some("openai"),
        AiModel::Anthropic(_) => Some("anthropic"),
        AiModel::DeepSeek(_) => Some("deepseek"),
        AiModel::Google(_) => Some("google"),
        AiModel::Xai(_) => Some("xai"),
        AiModel::LlamaCpp(_) | AiModel::Ollama(_) | AiModel::Void(_) => None,
    }
}

/// Returns if the API key for the given AI model is set.
pub fn check_api_key(out: &Out, ai: &AiModel, cfg: &Config, print_err: bool) -> bool {
    match ai {
        AiModel::OpenAi(_) => {
            if get_openai_api_key(cfg).is_none() {
                if print_err {
                    errorln!(
                        out,
                        "model '{}' requires an OpenAI API Key: `/set-key openai <key>` OR `/hai-router on`",
                        get_ai_model_display_name(ai)
                    );
                }
                return false;
            }
        }
        AiModel::Anthropic(_) => {
            if get_anthropic_api_key(cfg).is_none() {
                if print_err {
                    errorln!(
                        out,
                        "model '{}' requires an Anthropic API Key: `/set-key anthropic <key>` OR `/hai-router on`",
                        get_ai_model_display_name(ai)
                    );
                }
                return false;
            }
        }
        AiModel::DeepSeek(_) => {
            if get_deepseek_api_key(cfg).is_none() {
                if print_err {
                    errorln!(
                        out,
                        "model '{}' requires a DeepSeek API Key: `/set-key deepseek <key>` OR `/hai-router on`",
                        get_ai_model_display_name(ai)
                    );
                }
                return false;
            }
        }
        AiModel::Google(_) => {
            if get_google_api_key(cfg).is_none() {
                if print_err {
                    errorln!(
                        out,
                        "model '{}' requires a Google API Key: `/set-key google <key>` OR `/hai-router on`",
                        get_ai_model_display_name(ai)
                    );
                }
                return false;
            }
        }
        AiModel::Xai(_) => {
            if get_xai_api_key(cfg).is_none() {
                if print_err {
                    errorln!(
                        out,
                        "model '{}' requires an xAI API Key: `/set-key xai <key>` OR `/hai-router on`",
                        get_ai_model_display_name(ai)
                    );
                }
                return false;
            }
        }
        AiModel::LlamaCpp(_) | AiModel::Ollama(_) | AiModel::Void(_) => {
            // No auth needed
        }
    };
    true
}

/// Choose AI to initialize REPL with.
pub fn choose_init_ai_model(cfg: &Config) -> AiModel {
    let default_ai_model = if let Some(ref ai_model_unmatched_str) = cfg.default_ai_model {
        ai_model_from_string(ai_model_unmatched_str).or_else(|| {
            eprintln!("error: unknown model {}", ai_model_unmatched_str);
            None
        })
    } else {
        None
    };
    if let Some(ai_model) = default_ai_model {
        ai_model
    } else if get_openai_api_key(cfg).is_some() {
        AiModel::OpenAi(OpenAiModel::Gpt62Sol(Gpt5Options {
            reasoning_effort: None,
            verbosity: None,
        }))
    } else if get_anthropic_api_key(cfg).is_some() {
        AiModel::Anthropic(AnthropicModel::Sonnet56(Anthropic46Options {
            effort: None,
            thinking: None,
            thinking_display: None,
        }))
    } else if get_deepseek_api_key(cfg).is_some() {
        AiModel::DeepSeek(DeepSeekModel::DeepSeekV41Flash(DeepSeekV4Options {
            reasoning_effort: None,
            visible_reasoning: None,
        }))
    } else if get_google_api_key(cfg).is_some() {
        AiModel::Google(GoogleModel::Gemini4Neon(GeminiOptions {
            thinking_level: None,
        }))
    } else if get_xai_api_key(cfg).is_some() {
        AiModel::Xai(XaiModel::Grok47)
    } else {
        // Do not default to a llama.cpp or ollama model since there are too
        // many options and it is not clear which one to use.
        AiModel::OpenAi(OpenAiModel::Gpt62Sol(Gpt5Options {
            reasoning_effort: None,
            verbosity: None,
        }))
    }
}

// --

pub fn get_machine_os_arch() -> String {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "unknown"
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(all(target_arch = "arm", target_feature = "v7")) {
        "armv7"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "unknown"
    };
    format!("{}-{}", os, arch)
}

// --

pub fn mk_asset_blob_cache() -> Result<PathBuf, Box<dyn Error>> {
    let path = get_asset_blob_cache_path();
    if !path.exists() {
        fs::create_dir_all(&path)?;
    }
    Ok(path)
}

pub fn get_asset_blob_cache_path() -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("cache/asset-blob");
    path
}

// --

pub fn get_bot_pid_path() -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("bot.pid");
    path
}

pub fn get_bot_log_path() -> PathBuf {
    let mut path = get_config_folder_path();
    path.push("bot.log");
    path
}
