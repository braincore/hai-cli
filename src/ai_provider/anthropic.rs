use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::error::Error;
use tokio_util::sync::CancellationToken;

use crate::ai_provider::{
    AiProviderResponse,
    usage::{TokenUsage, merge_usage_json},
    util::{JsonObjectAccumulator, TextAccumulator, remove_nulls},
};
use crate::chat;
use crate::config;
use crate::ctrlc_handler::CtrlcHandler;
use crate::jaq_helper::run_jaq;
use crate::{errorln, io::Out, out, outln};

//
// Begin Anthropic Response Types
//

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
#[serde(rename_all = "snake_case")]
pub enum MessageStreamResponse {
    ContentBlockDelta {
        index: u32,
        delta: ContentDelta,
    },
    ContentBlockStart {
        index: u32,
        content_block: ContentBlockType,
    },
    ContentBlockStop {
        index: u32,
    },
    MessageDelta {
        delta: MessageDeltaInfo,
        /// Cumulative usage.
        #[serde(default)]
        usage: Option<Value>,
    },
    MessageStart {
        message: MessageStart,
    },
    MessageStop {},
    Ping,
    Error {
        error: ErrorResponse,
    },
}

#[allow(clippy::enum_variant_names)]
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
#[serde(rename_all = "snake_case")]
pub enum ContentDelta {
    TextDelta { text: String },
    ThinkingDelta { thinking: String },
    InputJsonDelta { partial_json: String },
    SignatureDelta { signature: String },
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
#[serde(rename_all = "snake_case")]
pub enum ContentBlockType {
    Text { text: String },
    ToolUse { id: String, name: String },
    Thinking { thinking: String, signature: String },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct MessageDeltaInfo {
    #[serde(default)]
    pub stop_reason: Option<StopReason>,
    pub stop_details: Option<StopDetails>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
#[serde(from = "String", into = "String")]
pub enum StopReason {
    EndTurn,
    MaxTokens,
    StopSequence,
    ToolUse,
    PauseTurn,
    Refusal,
    ModelContextWindowExceeded,
    Other(String),
}

impl StopReason {
    pub fn as_str(&self) -> &str {
        match self {
            Self::EndTurn => "end_turn",
            Self::MaxTokens => "max_tokens",
            Self::StopSequence => "stop_sequence",
            Self::ToolUse => "tool_use",
            Self::PauseTurn => "pause_turn",
            Self::Refusal => "refusal",
            Self::ModelContextWindowExceeded => "model_context_window_exceeded",
            Self::Other(s) => s,
        }
    }
}

impl From<String> for StopReason {
    fn from(s: String) -> Self {
        match s.as_str() {
            "end_turn" => Self::EndTurn,
            "max_tokens" => Self::MaxTokens,
            "stop_sequence" => Self::StopSequence,
            "tool_use" => Self::ToolUse,
            "pause_turn" => Self::PauseTurn,
            "refusal" => Self::Refusal,
            "model_context_window_exceeded" => Self::ModelContextWindowExceeded,
            _ => Self::Other(s),
        }
    }
}

impl From<StopReason> for String {
    fn from(r: StopReason) -> Self {
        match r {
            StopReason::Other(s) => s,
            known => known.as_str().to_owned(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct StopDetails {
    #[serde(rename = "type")]
    type_: Option<String>,
    category: Option<String>,
    explanation: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct MessageStart {
    id: String,
    role: chat::MessageRole,
    model: String,
    #[serde(default)]
    usage: Option<Value>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ErrorResponse {
    #[serde(rename = "type")]
    type_: String,
    message: String,
}

//
// End Anthropic Response Types
//

#[allow(clippy::too_many_arguments)]
pub async fn send_to_anthropic(
    out: &Out,
    api_url: Option<&str>,
    api_key: &str,
    provider_header: Option<String>,
    model: &str,
    use_thinking: bool,
    use_thinking46: Option<bool>,
    thinking_display_summarized: Option<bool>,
    use_effort: Option<&config::AnthropicEffort>,
    use_automatic_caching: bool,
    temperature: Option<f32>,
    temperature_deprecated: bool,
    max_tokens: Option<u32>,
    history: &[chat::Message],
    tool_schemas: &[Value],
    force_tool_api_name: Option<String>,
    // FIXME: Function doesn't work (exits immediately) if None
    ctrlc_handler: Option<&mut CtrlcHandler>,
    masked_strings: &Vec<String>,
    #[allow(unused_variables)] debug: bool,
) -> Result<AiProviderResponse, Box<dyn Error>> {
    // Prepare messages in Anthropic format
    // Assuming similar format, modify as per actual API requirements if needed
    let messages: Vec<_> = history
        .iter()
        .map(|msg| {
            // Transform or use directly if compatible
            json!(msg)
        })
        .collect();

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

    // Set up HTTP headers
    let mut headers = HeaderMap::new();
    headers.insert("anthropic-version", HeaderValue::from_str("2023-06-01")?);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(provider_header) = provider_header {
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&format!("hai/{}", env!("CARGO_PKG_VERSION")))?,
        );
        headers.insert("HAI-AI-PROVIDER", HeaderValue::from_str(&provider_header)?);
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", api_key))?,
        );
    } else {
        headers.insert("x-api-key", HeaderValue::from_str(api_key)?);
    }

    // Create the JSON payload
    let tool_choice = if !tool_schemas.is_empty() {
        if let Some(force_tool_api_name) = force_tool_api_name {
            Some(json!({"type": "tool", "name": force_tool_api_name}))
        } else {
            Some(json!({"type": "auto"}))
        }
    } else {
        None
    };
    let mut request_body = if tool_schemas.is_empty() {
        json!({
            "model": model,
            "temperature": temperature,
            "messages": messages,
            "stream": true,
        })
    } else {
        json!({
            "model": model,
            "temperature": temperature,
            "messages": messages,
            "stream": true,
            "tools": tool_schemas,
            "tool_choice": tool_choice,
        })
    };
    if let Some(request_obj) = request_body.as_object_mut() {
        if use_automatic_caching {
            request_obj.insert("cache_control".to_string(), json!({"type": "ephemeral"}));
        }
        if use_thinking {
            request_obj.insert(
                "thinking".to_string(),
                json!({
                    "type": "enabled",
                    "budget_tokens": 4096,
                }),
            );
            // API requires temperature to be set to 1 if thinking is enabled.
            request_obj.insert("temperature".to_string(), json!(1));
        }
        if let Some(use_thinking46) = use_thinking46 {
            if use_thinking46 {
                let thinking_value =
                    if let Some(thinking_display_summarized) = thinking_display_summarized {
                        if thinking_display_summarized {
                            json!({
                                "type": "adaptive",
                                "display": "summarized",
                            })
                        } else {
                            json!({
                                "type": "adaptive",
                                "display": "omitted",
                            })
                        }
                    } else {
                        json!({
                            "type": "adaptive",
                        })
                    };
                request_obj.insert("thinking".to_string(), thinking_value);
                // API requires temperature to be set to 1 if thinking is enabled.
                request_obj.insert("temperature".to_string(), json!(1));
            }
        }
        if temperature_deprecated {
            // Opus 4.7+ deprecated temperature
            request_obj.remove("temperature");
        }
        if let Some(effort) = use_effort {
            request_obj.insert(
                "output_config".to_string(),
                json!({
                    "effort": match effort {
                        config::AnthropicEffort::Low => json!("low"),
                        config::AnthropicEffort::Medium => json!("medium"),
                        config::AnthropicEffort::High => json!("high"),
                        config::AnthropicEffort::Max => json!("max"),
                    },
                }),
            );
        }
        if let Some(max_tokens) = max_tokens {
            request_obj.insert("max_tokens".to_string(), json!(max_tokens));
        }
    }
    remove_nulls(&mut request_body);

    let jq_transforms = [
        // System prompt transform: If the first message is a system message,
        // extract text content into the `system` field and remove it from the
        // messages array.
        r#"
        . as $root
        | ($root.messages[0] | if .role == "system" then .content | map(select(.type == "text") | .text) | join("\n") else null end) as $sys
        | if $sys then
            .system = $sys
            | .messages = .messages[1:]
        else
            .
        end
        "#,
        // Remove `id` from image_url content blocks, since that's for internal
        // use (attachment reference) only.
        r#"
        .messages[].content[] |= (
            if .type == "image_url" then
                del(.id)
            else
                .
            end
        )
        "#,
        // Image transform
        r#"
        .messages[] |=
            .content |= map(
                if .type == "image_url" then
                {
                    type: "image",
                    source: {
                    type: "base64",
                    media_type: (.image_url.url | split(";")[0] | split(":")[1]),
                    data: (.image_url.url | split(",")[1])
                    }
                }
                else
                . # Keep the original object if not an image_url
                end
        )"#,
        // Tool result transform
        r#"
        def to_blocks:
        if . == null then []
        elif type == "string" then (if . == "" then [] else [{type: "text", text: .}] end)
        else . end;

        .messages |= (
        reduce .[] as $m ([];
            if $m.role == "tool" then
            {type: "tool_result", tool_use_id: $m.tool_call_id, content: ($m.content // "")} as $tr
            | if length > 0 and .[-1]._tool_results == true
                then .[-1].content += [$tr]
                else . + [{role: "user", content: [$tr], _tool_results: true}]
                end
            elif $m.role == "user" and length > 0 and .[-1]._tool_results == true then
            .[-1].content += ($m.content | to_blocks)
            | del(.[-1]._tool_results)
            else
            . + [$m]
            end
        )
        | map(del(._tool_results))
        )
        "#,
        // Tool calls transform
        r#"
        def to_blocks:
        if . == null then []
        elif type == "string" then (if . == "" then [] else [{type: "text", text: .}] end)
        else . end;

        .messages |= map(
        if .role == "assistant" and has("tool_calls") then
            .content = (
            (.content | to_blocks)
            + ((.tool_calls // []) | map({
                type: "tool_use",
                id: .id,
                name: .function.name,
                input: (.function.arguments
                        | if . == null or . == "" then {} else fromjson end)
                }))
            )
            | del(.tool_calls)
        else . end
        )
        "#,
    ];

    for jq_transform in jq_transforms {
        request_body = run_jaq(jq_transform, &request_body).unwrap();
    }

    // Make the HTTP request
    let client = reqwest::Client::new();
    let request = client
        .post(api_url.unwrap_or("https://api.anthropic.com/v1/messages"))
        .headers(headers)
        .json(&request_body);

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
            if !out.is_terminal() {
                // If over websockets, emulate the ^C interrupt.
                out!(out, "^C");
            }
            outln!(out, "AI Interrupted");
            return Ok(AiProviderResponse::interrupted(String::new()));
        }
    };
    let mut res = fat_res?;

    let mut buffer = String::new();
    // Used to sanity check that content_block_data.index is monotonically
    // increasing. Unclear if this is actually an invariant.
    let mut cur_content_block_index = 0;

    let mut content_blocks = HashMap::<u32, ContentBlockType>::new();
    let mut text_accumulator = TextAccumulator::new(masked_strings.clone());
    let mut thinking_accumulator = TextAccumulator::new(masked_strings.clone());
    let mut tool_calls = HashMap::<u32, JsonObjectAccumulator>::new();

    // Usage arrives in `message_start` and is updated (cumulatively) by
    // `message_delta`.
    let mut usage_raw = serde_json::Map::new();

    let _span = tracing::debug_span!("--- anthropic").entered();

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
        tracing::debug!(%chunk_str, "anthropic chunk");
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
                    if let Ok(stream_resp) =
                        serde_json::from_str::<MessageStreamResponse>(&buffer[json_start_index..=i])
                    {
                        json_length = Some(i + 1);
                        match stream_resp {
                            MessageStreamResponse::ContentBlockDelta { index, delta } => {
                                if index < cur_content_block_index {
                                    errorln!(out, "unexpected index went backwards: {}", index);
                                } else {
                                    cur_content_block_index = index;
                                }
                                match delta {
                                    ContentDelta::TextDelta { text: delta_text } => {
                                        text_accumulator.acc(&delta_text, out);
                                    }
                                    ContentDelta::ThinkingDelta {
                                        thinking: delta_thinking,
                                    } => {
                                        // Observed in the wild (very common),
                                        // which is odd since it's:
                                        // "content_block":{"type":"thinking","thinking":"","signature":""}
                                        // followed by:
                                        // "delta":{"type":"thinking_delta","thinking":""}
                                        // and ends with a proper `signature_delta`.
                                        if !delta_thinking.is_empty() {
                                            if thinking_accumulator.printed_text.is_empty() {
                                                outln!(out, "{}", "🧠 begin");
                                                outln!(out);
                                            }
                                            thinking_accumulator.acc(&delta_thinking, out);
                                        }
                                    }
                                    ContentDelta::InputJsonDelta { partial_json } => {
                                        if let Some(json_accumulator) = tool_calls.get_mut(&index) {
                                            json_accumulator.acc(&partial_json, out)
                                        } else {
                                            errorln!(out, "unexpected tool call ID: {}", index);
                                        }
                                    }
                                    ContentDelta::SignatureDelta { .. } => {}
                                }
                            }
                            MessageStreamResponse::ContentBlockStart {
                                index,
                                content_block,
                            } => {
                                out.code_reset();
                                if index < cur_content_block_index {
                                    errorln!(out, "unexpected index went backwards: {}", index);
                                } else {
                                    cur_content_block_index = index;
                                }
                                content_blocks.insert(index, content_block.clone());
                                if index > 0 {
                                    let prev_empty_thinking =
                                        if let Some(ContentBlockType::Thinking { .. }) =
                                            content_blocks.get(&(index - 1))
                                        {
                                            thinking_accumulator.printed_text.is_empty()
                                        } else {
                                            false
                                        };
                                    if !prev_empty_thinking {
                                        // Space out from previous content block
                                        outln!(out);
                                    }
                                }
                                match content_block {
                                    ContentBlockType::Text {
                                        text: content_block_text,
                                    } => {
                                        text_accumulator.acc(&content_block_text, out);
                                    }
                                    ContentBlockType::Thinking { .. } => {
                                        // If `display` is set to `omitted`,
                                        // the block is empty. So, it's better
                                        // to wait until thinking delta to
                                        // print the "begin" message.
                                    }
                                    ContentBlockType::ToolUse { id, name } => {
                                        if !tool_calls.is_empty() {
                                            outln!(out);
                                            outln!(out, "‖");
                                            outln!(out);
                                        }
                                        let sh_lang_token = crate::tool_schema::get_syntax_highlighter_token_from_tool_name(&name);
                                        tool_calls.insert(
                                            index,
                                            JsonObjectAccumulator::new(
                                                id,
                                                name,
                                                sh_lang_token,
                                                masked_strings.clone(),
                                            ),
                                        );
                                    }
                                }
                            }
                            MessageStreamResponse::ContentBlockStop { index } => {
                                if let Some(ContentBlockType::Text { .. }) =
                                    content_blocks.get(&index)
                                {
                                    text_accumulator.end(out);
                                } else if let Some(ContentBlockType::Thinking { .. }) =
                                    content_blocks.get(&index)
                                {
                                    if !thinking_accumulator.printed_text.is_empty() {
                                        thinking_accumulator.end(out);
                                        outln!(out);
                                        outln!(out);
                                        outln!(out, "🧠 end");
                                    }
                                } else if let Some(ContentBlockType::ToolUse { .. }) =
                                    content_blocks.get(&index)
                                {
                                    if let Some(tool_call) = tool_calls.get_mut(&index) {
                                        tool_call.end(out);
                                    }
                                }
                            }
                            MessageStreamResponse::Error { error } => {
                                errorln!(out, "unexpected: {}: {}", error.type_, error.message);
                            }
                            MessageStreamResponse::MessageDelta { delta, usage } => {
                                if let Some(usage) = &usage {
                                    merge_usage_json(&mut usage_raw, usage);
                                }
                                if let Some(stop_reason) = delta.stop_reason {
                                    let mut unexpected = false;
                                    if matches!(
                                        stop_reason,
                                        StopReason::MaxTokens
                                            | StopReason::Refusal
                                            | StopReason::ModelContextWindowExceeded
                                    ) {
                                        unexpected = true;
                                        errorln!(out, "stop reason: {:?}", stop_reason);
                                    } else if let StopReason::Other(other_err) = stop_reason {
                                        unexpected = true;
                                        errorln!(out, "stop reason: {}", other_err);
                                    }
                                    if unexpected && let Some(stop_details) = delta.stop_details {
                                        errorln!(out, "stop details: {:?}", stop_details);
                                    }
                                }
                            }
                            MessageStreamResponse::MessageStart { message } => {
                                if let Some(usage) = &message.usage {
                                    merge_usage_json(&mut usage_raw, usage);
                                }
                            }
                            _ => {}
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

    // Final newline after streaming is complete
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
    let usage = if usage_raw.is_empty() {
        None
    } else {
        TokenUsage::from_anthropic(&Value::Object(usage_raw))
    };
    Ok(AiProviderResponse { responses, usage })
}
