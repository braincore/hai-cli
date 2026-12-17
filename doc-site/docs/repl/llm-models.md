# LLM models

`hai` supports models from OpenAI, Anthropic, DeepSeek, Google, and xAI. Local
models served via llama.cpp or Ollama are supported as well.

![](../image/hai-multi-ai.gif)

## Default model

The default model is the active model when a new instance of `hai` is launched.

Select a default model with:

```
/ai-default <model>
```

This writes to your `hai.toml` [config](../config.md#default-ai-model) which
can also be changed manually:

```toml
default_ai_model = "gpt-5.6-terra"
```

If a default model isn't set, it's automatically chosen based on API key
availability.

## Switching models

Switching is as easy as:

```
/ai <model>
```

Models can even be switched mid-conversation as long as the target model
supports all the capabilities (images, tools) utilized in the conversation.

## Notable models

| Provider   | Notable Models (Not Comprehensive)      |
|------------|-----------------------------------------|
| OpenAI     | gpt-6.3-astra (`astra`), gpt-6.2-sol (`sol`), gpt-6.1-terra (`terra`), gpt-6-luna (`luna`) |
| Anthropic  | opus-5.5 (`opus`), sonnet-5.5 (`sonnet`)    |
| Google     | gemini-4-carbon (`carbon`), gemini-4-neon (`neon`), gemini-4-hydrogen (`hydrogen`) |
| DeepSeek   | v4.1-flash (`ds`)                       |
| xAI        | grok-4.7 (`grok`)                       |
| Ollama     | gemma4:26b, gpt-oss:20b                 |

If a model doesn’t have a built-in shortcut, or if you want to use a specific
version, you can specify it as `<ai_provider>/<official_model_name>`.

### `llama.cpp` server

`llama-server` serves only one model per instance decided by the command-line
arguments. Because the `model` parameter in the API request is ignored,
`llamacpp` can be specified as the `<ai_provider>` without any model name.

```
/ai llamacpp
```

## Model-specific options

Some models support additional options. These are specified as a list of comma-
delimited keys or key-values following the model name:

```
/ai <model>,<option1>[=<value1>],...
```

| Model      | Option key        | Accepted Values                                             |
|------------|-------------------|-------------------------------------------------------------|
| GPT-6      | `reasoning` (`r`) | `minimal` (`min`), `low` (`l`), `medium` (`m`), `high` (`h`)|
| GPT-6      | `verbosity` (`v`) | `low` (`l`), `medium` (`m`), `high` (`h`)                   |
| GPT-5      | `reasoning` (`r`) | `minimal` (`min`), `low` (`l`), `medium` (`m`), `high` (`h`)|
| GPT-5      | `verbosity` (`v`) | `low` (`l`), `medium` (`m`), `high` (`h`)                   |
| GPT-5.2    | `reasoning` (`r`) | GPT-5 reasoning options, `none` (`n`), `xhigh` (`xh`)       |
| Gemini-4   | `reasoning` (`r`) | `minimal` (`min`), `low` (`l`), `medium` (`m`), `high` (`h`)|
| Gemini-3   | `reasoning` (`r`) | `minimal` (`min`), `low` (`l`), `medium` (`m`), `high` (`h`)|
| Sonnet-5.x | `thinking` (`t`)  | none, setting key alone is sufficient                       |
| Sonnet-5.x | `summarize` (`s`) | none, setting key alone is sufficient                       |
| Sonnet-4.x | `thinking` (`t`)  | none, setting key alone is sufficient                       |
| Sonnet-4.x | `summarize` (`s`) | none, setting key alone is sufficient                       |
| Sonnet-3.7 | `thinking` (`t`)  | none, setting key alone is sufficient                       |
| Opus-5.x   | `thinking` (`t`)  | none, setting key alone is sufficient                       |
| Opus-5.x   | `summarize` (`s`) | none, setting key alone is sufficient                       |
| Opus-4.x   | `thinking` (`t`)  | none, setting key alone is sufficient                       |
| Opus-4.x   | `summarize` (`s`) | none, setting key alone is sufficient                       |
| DeepSeek   | `reasoning` (`r`) | `low` (`l`), `medium` (`m`), `high` (`h`)                   |
| DeepSeek   | `loud` (`l`)      | setting key prints reasoning tokens                         |

Examples:

```
/ai terra,reasoning=low,verbosity=medium
/ai terra,r=l,v=m
/ai terra,r=h
/ai flash3,r=h
/ai sonnet,thinking
/ai sonnet,t
/ai opus,t,s
```
