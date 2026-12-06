use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::error::Error;
use tokio_util::sync::CancellationToken;

use crate::ai_provider::{
    AiProviderResponse,
    usage::TokenUsage,
    util::{JsonObjectAccumulator, TextAccumulator, remove_nulls},
};
use crate::chat;
use crate::config::{OpenAiReasoningEffort, OpenAiVerbosity};
use crate::ctrlc_handler::CtrlcHandler;
use crate::jaq_helper::run_jaq;
use crate::{errorln, io::Out, out, outln};

//
// Start OpenAI Response Types
// - Some bozos "designed" their types
//

#[derive(Clone, Serialize, Deserialize, Debug)]
struct ToolCallResponse {
    // After first response, it's empty.
    id: Option<String>,
    // The default is only required for Google Gemini's OpenAI compat endpoint.
    // It's omitted.
    #[serde(default)]
    index: u32,
    // AFAICT it's "function" on first response, then empty
    #[serde(rename = "type")]
    pub type_: Option<String>,
    function: FunctionResponse,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
struct ToolCallNonStreamingResponse {
    id: String,
    function: FunctionResponse,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
struct FunctionResponse {
    name: Option<String>, // after first response, this is empty
    arguments: String,
}

//
// End OpenAI Response Types
//

#[allow(clippy::too_many_arguments)]
pub async fn send_to_openai(
    out: &Out,
    base_url: Option<&str>,
    api_key: &str,
    provider_header: Option<String>,
    model: &str,
    temperature: Option<f32>,
    temperature_deprecated: bool,
    history: &[chat::Message],
    tool_schemas: &[Value],
    force_tool_api_name: Option<String>,
    // FIXME: Function doesn't work (exits immediately) if None
    ctrlc_handler: Option<&mut CtrlcHandler>,
    masked_strings: &Vec<String>,
    #[allow(unused_variables)] debug: bool,
    reasoning_effort: &Option<OpenAiReasoningEffort>,
    verbosity: &Option<OpenAiVerbosity>,
    visible_reasoning: bool,
    deepseek_flatten_nonuser_content: bool, // DeepSeek specific
) -> Result<AiProviderResponse, Box<dyn Error>> {
    let messages: Vec<_> = history.iter().map(|msg| json!(msg)).collect();

    // Register ctrl+c interrupt handler
    let cancel_info = if let Some(handler) = ctrlc_handler {
        let parent_cancel_token = CancellationToken::new();
        let cancel_token_child = parent_cancel_token.clone();
        let handler_id = handler.add_handler(move || {
            // Signal handler kept light to avoid deadlocking by printing to
            // `out`.
            cancel_token_child.cancel();
        });
        Some((parent_cancel_token, handler_id, handler))
    } else {
        None
    };

    // Create JSON payload
    let stream = !model.starts_with("o1"); // o1 model does not support streaming
    let mut request_body = json!({
        "model": model,
        "messages": messages,
        "stream": stream,
    });
    if let Some(request_obj) = request_body.as_object_mut() {
        if stream {
            request_obj.insert(
                "stream_options".to_string(),
                json!({
                    "include_usage": true,
                }),
            );
        }
        if !temperature_deprecated {
            request_obj.insert("temperature".to_string(), json!(temperature));
        }
        if !tool_schemas.is_empty() {
            // OpenAI has a wrapping over each tool schema.
            let function_wrappers: Vec<serde_json::Value> = tool_schemas
                .into_iter()
                .map(|value| {
                    json!({
                        "type": "function",
                        "function": value,
                    })
                })
                .collect();
            request_obj.insert("tools".to_string(), json!(function_wrappers));
            if let Some(force_tool_api_name) = &force_tool_api_name {
                request_obj.insert(
                    "tool_choice".to_string(),
                    json!({ "type": "function", "function": { "name": force_tool_api_name } }),
                );
            } else {
                request_obj.insert("tool_choice".to_string(), json!("auto"));
            }
            request_obj.insert("parallel_tool_calls".to_string(), json!(true));
        }
        if let Some(reasoning_effort) = reasoning_effort {
            let reasoning_effort_str = match reasoning_effort {
                OpenAiReasoningEffort::None => "none",
                OpenAiReasoningEffort::Minimal => "minimal",
                OpenAiReasoningEffort::Low => "low",
                OpenAiReasoningEffort::Medium => "medium",
                OpenAiReasoningEffort::High => "high",
                OpenAiReasoningEffort::Xhigh => "xhigh",
            };
            request_obj.insert("reasoning_effort".to_string(), json!(reasoning_effort_str));
            if model.starts_with("deepseek-v4-") || model == "deepseek-flash" {
                if matches!(reasoning_effort, OpenAiReasoningEffort::None) {
                    request_obj.remove("reasoning_effort");
                    request_obj.insert("thinking".to_string(), json!({"type": "disabled"}));
                } else {
                    request_obj.insert("thinking".to_string(), json!({"type": "enabled"}));
                }
            }
        }
        if let Some(verbosity) = verbosity {
            let verbosity_str = match verbosity {
                OpenAiVerbosity::Low => "low",
                OpenAiVerbosity::Medium => "medium",
                OpenAiVerbosity::High => "high",
            };
            request_obj.insert("verbosity".to_string(), json!(verbosity_str));
        }
    }
    remove_nulls(&mut request_body);

    let mut jq_transforms = vec![
        // Truncate tool ID: Non-OpenAI APIs can return longer than 40 char tool
        // IDs which cause OpenAI to error out. This filter simply truncates
        // the tool ID.
        r#".messages |= map(
            (
                if has("tool_calls") and .tool_calls != null then
                    .tool_calls |= map(.id |= (.[:40]))
                else
                    .
                end)
            |
            (   if has("tool_call_id") then
                    .tool_call_id |= if . != null then .[:40]
                else
                    .
                end
            else
                .
            end)
            )
        "#,
        // Remove `id` from image_url content blocks, since that's for internal
        // use (attachment reference) only.
        r#".messages[].content[] |= (
            if .type == "image_url" then
                del(.id)
            else
                .
            end
        )
        "#,
    ];

    if deepseek_flatten_nonuser_content {
        jq_transforms.push(
            // Deepseek requires assistant & tool messages to have `content`
            // as a string. The OpenAI list format is not accepted.
            r#".messages |= map(
                if (.role == "assistant" or .role == "tool") then
                    .content |= (
                    map(
                        if .type == "text" then .text else . end
                    ) | map(select(type == "string")) | join("")
                    )
                else
                    .
                end
                )
            "#,
        );
    }

    for jq_transform in jq_transforms {
        request_body = run_jaq(jq_transform, &request_body).unwrap();
    }

    //
    // Make API request
    //

    // rustls-tls is required to work with Google Gemini's OpenAI-compat API.
    // native-tls fails with "Request contains an invalid argument."
    let client = reqwest::Client::builder().use_rustls_tls().build()?;
    let request_setup = client
        .post(format!(
            "{}/chat/completions",
            base_url.unwrap_or("https://api.openai.com/v1")
        ))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", api_key))?,
        );
    let request = if let Some(provider_header) = provider_header {
        request_setup
            .header(
                USER_AGENT,
                HeaderValue::from_str(&format!("hai/{}", env!("CARGO_PKG_VERSION")))?,
            )
            .header("HAI-AI-PROVIDER", HeaderValue::from_str(&provider_header)?)
            .json(&request_body)
    } else {
        request_setup.json(&request_body)
    };

    let fat_res = tokio::select! {
        // Send the request and wait for the result
        res = request.send() => {
            res
        }

        // If a cancellation signal is received, exit early
        _ = async {
            if let Some((cancel_token, _, _)) = cancel_info.as_ref() {
                cancel_token.cancelled().await;
            }
        } => {
            if let Some((cancel_token, handler_id, handler)) = cancel_info {
                cancel_token.cancelled().await;
                handler.remove_handler(handler_id);
            }
            outln!(out, "AI Interrupted");
            return Ok(AiProviderResponse::interrupted(String::new()));
        }
    };
    let mut res = fat_res?;

    // Buffer of top-level JSON blobs that haven't been processed
    let mut buffer = String::new();
    let mut text_accumulator = TextAccumulator::new(masked_strings.clone());
    let mut tool_calls = HashMap::<u32, JsonObjectAccumulator>::new();

    // Deepseek-reasoner only
    let mut reasoning_accumulator = TextAccumulator::new(masked_strings.clone());

    // Reported in the final chunk (stream_options.include_usage) or in the
    // non-streaming response body.
    let mut usage: Option<TokenUsage> = None;

    let _span = tracing::debug_span!("--- openai").entered();

    out.code_reset();

    if res.status() != reqwest::StatusCode::OK {
        let err_msg = format!(
            "{}: {}",
            res.status(),
            String::from_utf8_lossy(&res.chunk().await?.unwrap_or_default())
        );
        return Err(err_msg.into());
    }
    while let Some(chunk) = tokio::select! {
        chunk = res.chunk() => chunk?,
        _ = async {
            if let Some((cancel_token, _, _)) = cancel_info.as_ref() {
                cancel_token.cancelled().await;
            }
        } => {
            if let Some((cancel_token, handler_id, handler)) = cancel_info {
                cancel_token.cancelled().await;
                handler.remove_handler(handler_id);
            }
            if !out.is_terminal() {
                // If over websockets, emulate the ^C interrupt.
                out!(out, "^C");
            }
            outln!(out, "AI Interrupted");
            if !tool_calls.is_empty() {
                let (_key, tool_call) = tool_calls.into_iter().next().unwrap();
                return Ok(AiProviderResponse::interrupted(tool_call.printed_text))
            } else {
                return Ok(AiProviderResponse::interrupted(text_accumulator.printed_text))
            }
        }
    } {
        let chunk_str = String::from_utf8_lossy(&chunk);
        tracing::debug!(%chunk_str, "openai chunk");
        buffer.push_str(&chunk_str);
        loop {
            let json_start = buffer.find('{');
            if let Some(json_start_index) = json_start {
                let mut json_length = None;
                for (i, ch) in buffer.char_indices() {
                    if i <= json_start_index {
                        continue;
                    }
                    if ch != '}' {
                        continue;
                    }
                    if let Ok(json_data) =
                        serde_json::from_str::<serde_json::Value>(&buffer[json_start_index..=i])
                    {
                        json_length = Some(i + 1);
                        if let Some(u) = TokenUsage::from_openai_chat(&json_data["usage"]) {
                            usage = Some(u);
                        }
                        if let Ok(tool_response) = serde_json::from_value::<ToolCallResponse>(
                            json_data["choices"][0]["delta"]["tool_calls"][0].clone(),
                        ) {
                            if let Some(tool_id) = tool_response.id
                                && let Some(tool_name) = tool_response.function.name
                            {
                                if !tool_calls.is_empty() {
                                    outln!(out);
                                    outln!(out);
                                    outln!(out, "‖");
                                    outln!(out);
                                } else if !text_accumulator.printed_text.is_empty() {
                                    // For cases where a tool-response follows a text-response, add
                                    // a newline to make the output clearer.
                                    // AFAICT, both responses will have index=0 set so delineating
                                    // between the two that way isn't doable.
                                    outln!(out);
                                } else if !reasoning_accumulator.printed_text.is_empty() {
                                    if visible_reasoning {
                                        outln!(out);
                                        outln!(out);
                                        outln!(out, "🧠 end");
                                        outln!(out);
                                    }
                                }
                                // Gemini returns an empty string as the
                                // tool ID which the Anthropic API is not
                                // happy with.
                                let tool_id = if tool_id.is_empty() {
                                    "gemini-is-bad".to_string()
                                } else {
                                    tool_id
                                };
                                let sh_lang_token =
                                    crate::tool_schema::get_syntax_highlighter_token_from_tool_name(
                                        &tool_name,
                                    );
                                tool_calls.insert(
                                    tool_response.index,
                                    JsonObjectAccumulator::new(
                                        tool_id.clone(),
                                        tool_name,
                                        sh_lang_token,
                                        masked_strings.clone(),
                                    ),
                                );
                                tracing::debug!(tool_id, "found tool");
                            }
                            if let Some(json_accumulator) = tool_calls.get_mut(&tool_response.index)
                            {
                                json_accumulator.acc(&tool_response.function.arguments, out);
                            } else {
                                errorln!(out, "unexpected tool call ID: {}", tool_response.index);
                            }
                        } else if let Some(content) =
                            json_data["choices"][0]["delta"]["content"].as_str()
                        {
                            if text_accumulator.printed_text.is_empty()
                                && !reasoning_accumulator.printed_text.is_empty()
                                // Sometimes the content is simply a no-op empty string (deepseek)
                                && !content.is_empty()
                            {
                                if visible_reasoning {
                                    outln!(out);
                                    outln!(out);
                                    outln!(out, "🧠 end");
                                    outln!(out);
                                }
                            }
                            text_accumulator.acc(content, out);
                        } else if let Some(content) =
                            json_data["choices"][0]["delta"]["reasoning_content"].as_str()
                        {
                            if reasoning_accumulator.printed_text.is_empty() && !content.is_empty()
                            {
                                if visible_reasoning {
                                    outln!(out, "🧠 begin");
                                    outln!(out);
                                }
                            }
                            let noop_out = Out::noop();
                            reasoning_accumulator
                                .acc(content, if visible_reasoning { out } else { &noop_out });
                        } else if let Some(content) =
                            json_data["choices"][0]["message"]["content"].as_str()
                        {
                            // This is for non-streaming cases
                            text_accumulator.acc(content, out);
                        } else if let Ok(tool_response) =
                            serde_json::from_value::<ToolCallNonStreamingResponse>(
                                json_data["choices"][0]["message"]["tool_calls"][0].clone(),
                            )
                        {
                            // This is for non-streaming cases
                            if let Some(tool_name) = tool_response.function.name {
                                let sh_lang_token =
                                    crate::tool_schema::get_syntax_highlighter_token_from_tool_name(
                                        &tool_name,
                                    );
                                let mut json_accumulator = JsonObjectAccumulator::new(
                                    tool_response.id,
                                    tool_name,
                                    sh_lang_token,
                                    masked_strings.clone(),
                                );
                                json_accumulator.acc(&tool_response.function.arguments, out);
                                tool_calls.insert(0, json_accumulator);
                            }
                        } else if let Some(message) = json_data["error"]["message"].as_str() {
                            errorln!(out, "unexpected error: {}", message);
                        }
                        break;
                    }
                }
                // If we found a JSON blob, remove it from the buffer
                if let Some(length) = json_length {
                    buffer.drain(0..length);
                } else {
                    // No valid JSON blob found; wait for more strings
                    break;
                }
            } else {
                break;
            }
        }
    }
    // Mark accumulators as done to clear buffers
    text_accumulator.end(out);
    for tool_call in tool_calls.values_mut() {
        tool_call.end(out);
    }

    // Final newline post-response-stream
    outln!(out);
    if let Some((_, handler_id, handler)) = cancel_info {
        handler.remove_handler(handler_id);
    }
    let mut responses = vec![];
    if !text_accumulator.printed_text.is_empty() {
        responses.push(chat::ChatCompletionResponse::Message {
            text: text_accumulator.printed_text,
        });
    }
    if !tool_calls.is_empty() {
        // Convert the map entries to a vector so we can sort them
        let mut tool_call_entries: Vec<_> = tool_calls.into_iter().collect();
        // Sort by key (assuming keys are integers)
        tool_call_entries.sort_by_key(|(key, _)| *key);

        // Add each tool call to responses in sorted order
        for (_, tool_call) in tool_call_entries {
            responses.push(chat::ChatCompletionResponse::Tool {
                tool_id: tool_call.tool_id,
                tool_name: tool_call.tool_name,
                arg: tool_call.buffer,
            });
        }
    }
    Ok(AiProviderResponse { responses, usage })
}
