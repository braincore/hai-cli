use jaq_interpret::{Ctx, FilterT, ParseCtx, RcIter, Val};
use serde_json::Value;
use std::io;

use crate::term_color;
use crate::{errorln, io::Out, out, outln};

/// If json is an object, removes top-level keys that are null.
pub fn remove_nulls(json: &mut Value) {
    if let Value::Object(map) = json {
        map.retain(|_, v| !v.is_null());
    }
}

pub fn run_jaq(query: &str, input: &Value) -> Result<Value, String> {
    let mut ctx = ParseCtx::new(Vec::new());
    ctx.insert_natives(jaq_core::core());
    ctx.insert_defs(jaq_std::std());
    let (f, errs) = jaq_parse::parse(query, jaq_parse::main());
    if !errs.is_empty() {
        let error_message = errs
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(error_message);
    }
    let f = ctx.compile(f.unwrap());
    let inputs = RcIter::new(core::iter::empty());
    let mut out = f.run((Ctx::new([], &inputs), Val::from(input.clone())));
    match out.next() {
        Some(Ok(val)) => Ok(val.into()),
        Some(Err(e)) => Err(e.to_string()),
        None => Ok(Value::Null),
    }
}

pub struct TextAccumulator {
    printer: MaskedPrinter,
    // The printed text is masked
    pub printed_text: String,
    // An unmasked version of the printed text
    pub unmasked_printed_text: String,
}

impl TextAccumulator {
    pub fn new(masked_strings: Vec<String>) -> Self {
        TextAccumulator {
            printer: MaskedPrinter::new(masked_strings),
            printed_text: String::new(),
            unmasked_printed_text: String::new(),
        }
    }

    pub fn acc(&mut self, next: &str, out: &Out) {
        let acc_result = self.printer.acc(next, out);
        self.printed_text.push_str(&acc_result.printed_text_chunk);
        self.unmasked_printed_text
            .push_str(&acc_result.unmasked_printed_text_chunk);
    }

    pub fn end(&mut self, out: &Out) {
        let acc_result = self.printer.end(out);
        self.printed_text.push_str(&acc_result.printed_text_chunk);
        self.unmasked_printed_text
            .push_str(&acc_result.unmasked_printed_text_chunk);
    }
}

/// Responsible for printing output while masking specified strings which may
/// necessitate it buffer while checking for incoming string matches.
pub struct MaskedPrinter {
    sh_printer: SyntaxHighlighterPrinter,
    buffer: String,
    masked_buffer: String,
    masked_strings: Vec<String>,
}

impl MaskedPrinter {
    pub fn new(masked_strings: Vec<String>) -> Self {
        MaskedPrinter {
            sh_printer: SyntaxHighlighterPrinter::new(false, None),
            buffer: String::new(),
            masked_buffer: String::new(),
            masked_strings,
        }
    }

    pub fn acc(&mut self, next: &str, out: &Out) -> PrinterAccResult {
        self.buffer.push_str(next);
        self.masked_buffer.push_str(next);
        let mut printable_length = self.buffer.len();
        for masked_string in &self.masked_strings {
            if self.buffer.contains(masked_string) {
                let mask: String = "*".repeat(masked_string.len());
                self.masked_buffer = self.masked_buffer.replace(masked_string, &mask);
            }
            // Compare with masked buffer since we don't need to buffer parts
            // that have already been blotted out.
            printable_length = std::cmp::min(
                printable_length,
                self.masked_buffer.len()
                    - longest_prefix_of_s1_matching_s2_suffix(masked_string, &self.masked_buffer),
            );
        }
        let printable_unmasked_text = self.buffer[..printable_length].to_string();
        let printable_masked_text = self.masked_buffer[..printable_length].to_string();
        self.sh_printer.acc(&printable_masked_text, out);
        remove_first_n_chars(&mut self.buffer, printable_length);
        remove_first_n_chars(&mut self.masked_buffer, printable_length);

        PrinterAccResult {
            printed_text_chunk: printable_masked_text,
            unmasked_printed_text_chunk: printable_unmasked_text,
            remaining: None,
        }
    }

    pub fn end(&mut self, out: &Out) -> PrinterAccResult {
        self.sh_printer.acc(&self.masked_buffer, out);
        self.sh_printer.end(out);
        PrinterAccResult {
            printed_text_chunk: self.masked_buffer.clone(),
            unmasked_printed_text_chunk: self.buffer.clone(),
            remaining: Some("".to_string()),
        }
    }
}

// --

use two_face::re_exports::syntect::highlighting::Color;

/// Characters that commonly wrap a path but aren't part of it.
fn trim_path_noise(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | ':'
        )
    })
}

/// Find a syntect-compatible lang token from a file extension on the line.
/// Prefers the last token, but scans backwards in case there are tail
/// arguments that aren't releevant.
fn lang_from_line_extension(line: &str) -> Option<String> {
    let ss = term_color::get_syntax_set();
    for raw in line.split_whitespace().rev() {
        let token = trim_path_noise(raw);
        // Strip directory part (unix or windows separators)
        let filename = token.rsplit(['/', '\\']).next().unwrap_or(token);

        // Try the extension first (`foo.rs` -> `rs`, `.bashrc` -> `bashrc`).
        if let Some((_, ext)) = filename.rsplit_once('.')
            && !ext.is_empty()
            && ext
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-'))
            && ss.find_syntax_by_extension(ext).is_some()
        {
            return Some(ext.to_string());
        }

        // Extensionless names that syntect supports (`Makefile`, `Dockerfile`,
        // ...).
        if !filename.is_empty() && ss.find_syntax_by_extension(filename).is_some() {
            return Some(filename.to_string());
        }
    }
    None
}

pub struct SyntaxHighlighterPrinter {
    buffer: String,
    lang_token: Option<String>,
    default_lang_token: Option<String>,
    background_color: Option<Color>,
    cur_line_partial: bool,
    one_shot: bool,
}

impl SyntaxHighlighterPrinter {
    pub fn new(one_shot: bool, lang: Option<&str>) -> Self {
        SyntaxHighlighterPrinter {
            buffer: String::new(),
            lang_token: Some(lang.unwrap_or("markdown").to_string()),
            // The default_lang_token starts out as the "active" lang token.
            default_lang_token: None,
            background_color: None,
            cur_line_partial: false,
            one_shot,
        }
    }

    pub fn set_background_color(&mut self, r: u8, g: u8, b: u8, a: u8) {
        self.background_color = Some(Color { r, g, b, a });
    }

    /// The configured background color as an RGB triple, for passing to
    /// `Out::code_bg`.
    fn bg_rgb(&self) -> Option<(u8, u8, u8)> {
        self.background_color.map(|c| (c.r, c.g, c.b))
    }

    pub fn set_lang_token(&mut self, token: &str) {
        // jsx isn't supported by two_face, but tsx is.
        let token = if token == "jsx" { "tsx" } else { token };
        if self.default_lang_token.is_none() {
            self.default_lang_token = Some(
                self.lang_token
                    .take()
                    .expect("Default lang token is missing"),
            );
        }
        self.lang_token = Some(token.to_string());
    }

    pub fn set_lang_token_default(&mut self) {
        if let Some(lang_token) = self.default_lang_token.take() {
            self.lang_token = Some(lang_token);
        }
    }

    pub fn lang_token_check_start(&mut self, line: &str) {
        if self.lang_token.as_deref() == Some(term_color::HAIREPL_LANG_TOKEN) {
            match lang_from_line_extension(line) {
                Some(lang) => self.set_lang_token(&lang),
                None => self.set_lang_token("markdown"),
            }
        } else if let Some(captures) = term_color::get_markdown_code_block_re().captures(line)
            && let Some(lang) = captures.get(1)
        {
            self.set_lang_token(lang.as_str());
        }
    }

    pub fn lang_token_check_end(&mut self, line: &str) {
        if self.default_lang_token.is_some()
            && self.lang_token.is_some()
            && line.trim_ascii() == "```"
        {
            self.set_lang_token_default();
        }
    }

    /// Responsible for printing text at any increment (letters, words, or
    /// lines). Syntax highlighting is applied after a line is complete,
    /// which involves rewinding the cursor and reprinting the entire line with
    /// syntax highlighting. This approach is taken since syntax highlighting
    /// works best one-line-at-a-time.
    ///
    /// There are a couple of optimizations:
    ///
    /// First, if `next` is composed of multiple lines, then only the first
    /// line is reprinted with syntax highlighting, while the rest of the lines
    /// are printed with syntax highlighting the first time.
    ///
    /// Second, if `acc()`` is called for the first time and `next` has at
    /// least one line, then even that first line isn't reprinted but instead
    /// printed with syntax highlighting the first time.
    ///
    /// So, if you want to print a prefix (e.g. line prompt >>>) prior to
    /// outputting with the syntax highlighter, you can as long as you pass
    /// the entire first line as `next` or you set `one_shot` to `true` in
    /// `new()` so that it syntax highlights regardless of an explicit newline
    /// end.
    ///
    /// Perspective on terminal-out, non-terminal-out, and transcript
    /// recordings:
    ///
    /// - Recorded transcripts of output shouldn't be used since `printed_text`
    ///   is comprehensive and does not mask strings.
    /// - Non-terminal output is printed entirely with out()/code() calls.
    ///   code() can fallback to out().
    /// - Terminals with cursor support have additional terminal_transient()
    ///   calls which aren't recorded. These lines are replaced with code().
    pub fn acc(&mut self, next: &str, out: &Out) {
        let bg = self.bg_rgb();
        let mut stdout = io::stdout().lock();

        let lines: Vec<String> = next.split('\n').map(|s| s.to_string()).collect();
        if lines.len() > 1 {
            // Record the position in case we need to reprint it.
            let cursor_pos_preprint = if out.can_cursor() {
                crossterm::cursor::position().ok()
            } else {
                None
            };

            let full_first_line = format!("{}{}", self.buffer, &lines[0]);
            self.buffer.clear();

            let need_reprint = if !self.cur_line_partial
                && let Some(lang) = self.lang_token.as_mut()
            {
                let line_with_ending = format!("{}\n", full_first_line);
                out.code_bg(&line_with_ending, Some(lang), bg);
                false
            } else {
                // Either finishing the current line or there was no highlighter set
                if let Some(lang) = self.lang_token.as_deref() {
                    // If output was able to be printed transiently, then we
                    // mark it as requiring reprint.
                    let line_with_ending = format!("{}\n", &lines[0]);
                    let printed = out.terminal_transient(&line_with_ending);
                    if printed {
                        true
                    } else {
                        out.code_bg(&line_with_ending, Some(lang), bg);
                        false
                    }
                } else {
                    outln!(out, "{}", &lines[0]);
                    false
                }
            };

            // If this line is the end of a code block, end it before
            // triggering the highlight logic.
            self.lang_token_check_end(&full_first_line);

            // If reprint is needed, clear the previous line and reprint with
            // colors.
            if need_reprint
                && let Some(lang) = self.lang_token.as_mut()
                && let Some((_cursor_x_preprint, cursor_y_preprint)) = cursor_pos_preprint.as_ref()
            {
                debug_assert!(
                    out.can_cursor(),
                    "unexpected: reprint set without terminal cursor capability"
                );
                let line_width = ansi_width::ansi_width(full_first_line.as_str()) as u16;
                let (terminal_width, terminal_height) = crossterm::terminal::size().unwrap();
                // This is a bit tricky.
                // Let W be the terminal_width. If W characters are
                // printed, the cursor will report its position as W-1.
                // Therefore, if W characters are printed, we want the
                // division to be 0: (W-1)/W.
                let height = if line_width == 0 {
                    1
                } else {
                    ((line_width - 1) / terminal_width) + 1
                };

                tracing::debug!(%full_first_line, "acc first line");
                tracing::debug!(
                    cursor_x = _cursor_x_preprint,
                    cursor_y = cursor_y_preprint,
                    terminal_width,
                    terminal_height,
                    line_width,
                    height,
                    "acc term"
                );

                // For rewriting the line with syntax highlighting.
                crossterm::queue!(stdout, crossterm::cursor::MoveUp(height),).unwrap();

                let line_with_ending = format!("{}\n", full_first_line);
                out.code_bg(&line_with_ending, Some(lang), bg);
            }

            // It's important to activate highlighting after the start so that
            // the ``` isn't treated as part of the code. Otherwise, in some
            // languages it will be interpreted as a multi-line comment.
            self.lang_token_check_start(&full_first_line);

            // All lines in the middle are printed fully
            for middle_line in &lines[1..lines.len() - 1] {
                tracing::debug!(%middle_line, "acc mid line");
                self.lang_token_check_end(middle_line);
                let middle_line_with_ending = format!("{}\n", middle_line);
                out.code_bg(&middle_line_with_ending, self.lang_token.as_deref(), bg);
                self.lang_token_check_start(middle_line);
            }

            // The last line is only partial (unless this is the last acc() call)
            let last_line_partial = &lines[lines.len() - 1].to_owned();
            tracing::debug!(%last_line_partial, "acc last line");
            if self.one_shot {
                out.code_bg(last_line_partial, self.lang_token.as_deref(), bg);
            } else {
                // terminal_transient() flushes which will skip line-buffer
                if !out.terminal_transient(&last_line_partial) {
                    out.code_bg(last_line_partial, self.lang_token.as_deref(), bg);
                }
            }
            self.cur_line_partial = !last_line_partial.is_empty();
            self.buffer.push_str(last_line_partial);
        } else if self.one_shot {
            out.code_bg(next, self.lang_token.as_deref(), bg);
        } else {
            self.cur_line_partial = true;
            self.buffer.push_str(next);
            // terminal_transient() flushes which will skip line-buffer
            if !out.terminal_transient(&next) {
                out.code_bg(next, self.lang_token.as_deref(), bg);
            }
        }
    }

    pub fn end(&mut self, out: &Out) {
        let bg = self.bg_rgb();
        if self.one_shot {
            return;
        }
        if self.buffer.is_empty() {
            return;
        }
        let mut stdout = io::stdout().lock();
        // If there are characters left in the buffer, and highlighting is
        // activated, the current line should be cleared and reprinted with
        // highlighting. This is only an issue when the output ends with ```
        // w/o a trailing newline.
        if out.can_cursor()
            && let Some(lang) = self.lang_token.as_mut()
        {
            let line_width = ansi_width::ansi_width(self.buffer.as_str()) as u16;
            let (terminal_width, _terminal_height) = crossterm::terminal::size().unwrap();
            let height = if line_width == 0 {
                0
            } else {
                (line_width - 1) / terminal_width
            };

            tracing::debug!(%line_width, height, %self.buffer, "acc unclosed end");

            // WARN: In some terminals, MoveToPreviousLine(0) will
            // default to 1 which is undesirable so it's handled
            // separately.
            if height > 0 {
                crossterm::queue!(stdout, crossterm::cursor::MoveToPreviousLine(height)).unwrap();
            } else {
                crossterm::queue!(stdout, crossterm::cursor::MoveToColumn(0)).unwrap();
            }

            out.code_bg(&self.buffer, Some(lang), bg);
            self.buffer.clear();
        }
    }
}

// --

pub struct PrinterAccResult {
    printed_text_chunk: String,
    unmasked_printed_text_chunk: String,
    // If set, the printer has completed processing and returned the remaining
    // string to the buffer.
    remaining: Option<String>,
}

/// Responsible for printing output while masking specified strings which may
/// necessitate it buffer while checking for incoming string matches.
pub struct MaskedJsonStringPrinter {
    /// If set, nothing is printed. The buffer will continue to be populated
    /// and the print cursor advanced as if output was being printed.
    mute: bool,
    buffer: String,
    // Must be sorted by length descending in case a mask is a left-aligned
    // subset of another.
    masked_strings: Vec<String>,
    /// The offset into buffer that has been printed to screen
    buffer_print_cursor: usize,

    // The printed text is masked
    pub printed_text: String,
    // An unmasked version of the printed text
    pub unmasked_printed_text: String,

    sh_printer: SyntaxHighlighterPrinter,
}

impl MaskedJsonStringPrinter {
    pub fn new(mute: bool, masked_strings: Vec<String>) -> MaskedJsonStringPrinter {
        MaskedJsonStringPrinter {
            mute,
            buffer: String::new(),
            masked_strings,
            buffer_print_cursor: 0,
            printed_text: String::new(),
            unmasked_printed_text: String::new(),
            sh_printer: SyntaxHighlighterPrinter::new(false, None),
        }
    }

    pub fn set_lang_token(&mut self, token: &str) {
        self.sh_printer.set_lang_token(token);
    }

    /// Accumulates next chunk of text into its buffer and prints as much of
    /// the buffer that it can while respecting masked-strings and JSON
    /// escaping.
    pub fn acc(&mut self, next: &str, out: &Out) -> PrinterAccResult {
        self.buffer.push_str(next);
        if !self.buffer.is_empty() && self.buffer_print_cursor == 0 {
            // Skip to 1 since the input is guaranteed to be a double-quote
            // which won't be printed.
            self.buffer_print_cursor = 1;
        }

        //
        // Check if the entire JSON-string is accumulated to mark printer as
        // done by setting a remainder and truncating the buffer so it does not
        // have excess of the JSON-string.
        //
        let mut remaining = None;
        let mut index = 0;
        while index < self.buffer.len() {
            if self.buffer.as_bytes()[index] == b'"' {
                let maybe_json = &self.buffer[..index + 1];
                if serde_json::from_str::<Value>(maybe_json).is_ok() {
                    remaining = Some(if index + 1 < self.buffer.len() {
                        self.buffer[index + 1..self.buffer.len()].to_string()
                    } else {
                        "".to_string()
                    });
                    self.buffer = self.buffer[..index + 1].to_string();
                    break;
                }
            }
            index += 1;
        }

        // We start with the assumption that the entire buffer is printable and
        // chip away at it with some conservatism.
        let mut buffer_printable_length = self.buffer.len();

        //
        // IMPORTANT: While the buffer is encoded-JSON, the mask is applied to
        // decoded JSON. And, of course, the printed text is decoded JSON.
        //
        // The unprinted buffer may end with an escape char "\" that requires
        // the next chunk to disambiguate. But be careful, it could be a "\\",
        // which means the escaping is complete.
        //
        let mut decoded_next_chunk = None;
        let mut test_end_index = buffer_printable_length;
        while test_end_index > self.buffer_print_cursor {
            let test_chunk_deser = "\"".to_string()
                + &self.buffer[self.buffer_print_cursor..test_end_index]
                + (if remaining.is_none() { "\"" } else { "" });
            if let Ok(Value::String(s)) =
                serde_json::from_str::<serde_json::Value>(&test_chunk_deser)
            {
                decoded_next_chunk = Some(s);
                break;
            }
            test_end_index -= 1;
        }
        buffer_printable_length = test_end_index;

        if decoded_next_chunk.is_none() {
            return PrinterAccResult {
                printed_text_chunk: "".to_string(),
                unmasked_printed_text_chunk: "".to_string(),
                remaining,
            };
        }

        let decoded_next_chunk = decoded_next_chunk.unwrap();
        let mut masked_decoded_next_chunk = decoded_next_chunk.clone();

        //
        // Apply masking to the decoded chunk and identify whether it's
        // printable since it may contain the beginning of text that must be
        // masked.
        //
        for masked_string in &self.masked_strings {
            if decoded_next_chunk.contains(masked_string) {
                let mask: String = "*".repeat(masked_string.len());
                masked_decoded_next_chunk = masked_decoded_next_chunk.replace(masked_string, &mask);
            }
            if remaining.is_none() {
                // Because the buffer is encoded-JSON but the mask prefix-
                // suffix matching is decoded-JSON, it's easier to withhold
                // printing any part of the decoded-chunk rather than being
                // clever and printing some prefix of it.
                if longest_prefix_of_s1_matching_s2_suffix(
                    masked_string,
                    &masked_decoded_next_chunk,
                ) > 0
                {
                    return PrinterAccResult {
                        printed_text_chunk: "".to_string(),
                        unmasked_printed_text_chunk: "".to_string(),
                        remaining,
                    };
                }
            }
        }

        self.buffer_print_cursor = buffer_printable_length;

        if self.mute {
            PrinterAccResult {
                printed_text_chunk: "".to_string(),
                unmasked_printed_text_chunk: "".to_string(),
                remaining,
            }
        } else {
            self.sh_printer.acc(&masked_decoded_next_chunk, out);
            self.printed_text.push_str(&masked_decoded_next_chunk);
            self.unmasked_printed_text.push_str(&decoded_next_chunk);
            PrinterAccResult {
                printed_text_chunk: masked_decoded_next_chunk,
                unmasked_printed_text_chunk: decoded_next_chunk,
                remaining,
            }
        }
    }

    pub fn end(&mut self, out: &Out) {
        self.sh_printer.end(out);
    }
}

fn longest_prefix_of_s1_matching_s2_suffix(s1: &str, s2: &str) -> usize {
    let mut max_length = 0;

    // Iterate over all possible prefixes of `s1`.
    for i in 1..=s1.len() {
        let prefix = &s1[..i];

        // Check if the prefix matches the suffix of `s2`.
        if s2.ends_with(prefix) {
            max_length = prefix.len();
        }
    }

    max_length
}

fn remove_first_n_chars(buffer: &mut String, n: usize) {
    // Find byte offset for the n-th character
    if let Some((byte_index, _)) = buffer.char_indices().nth(n) {
        buffer.drain(..byte_index);
    } else {
        buffer.clear();
    }
}

// --

enum Printer {
    String(MaskedJsonStringPrinter),
    Array(JsonArrayAccumulator),
}

const LANG_TAG: &str = "_lang_tag";
const CONTINUE_TAG: &str = "_continue";

// FIXME: Remove tool_id
pub struct JsonObjectAccumulator {
    pub tool_id: String,
    pub tool_name: String,
    /// When set, enables syntax highlighting.
    pub sh_lang_token: Option<String>,
    /// All partial jsons concatenated
    pub buffer: String,
    /// The offset into buffer that has been printed to screen
    buffer_print_cursor: usize,
    /// The printed text is the buffer without JSON markup and masked.
    pub printed_text: String,
    /// What would have been the printed text without masking.
    pub unmasked_printed_text: String,
    masked_strings: Vec<String>,
    cur_printer: Option<Printer>,
    key_search_start_index: usize,
    first_unmuted_key_found: bool,
    cur_key_name: Option<String>,
}

impl JsonObjectAccumulator {
    pub fn new(
        id: String,
        name: String,
        sh_lang_token: Option<String>,
        masked_strings: Vec<String>,
    ) -> JsonObjectAccumulator {
        JsonObjectAccumulator {
            tool_id: id,
            tool_name: name,
            sh_lang_token,
            buffer: String::new(),
            buffer_print_cursor: 0,
            printed_text: String::new(),
            unmasked_printed_text: String::new(),
            masked_strings,
            cur_printer: None,
            key_search_start_index: 0,
            first_unmuted_key_found: false,
            cur_key_name: None,
        }
    }

    pub fn acc(&mut self, next: &str, out: &Out) {
        self.buffer.push_str(next);
        loop {
            if self.buffer_print_cursor <= self.key_search_start_index {
                // This is triggered while we haven't yet identified the full
                // "input" key in the JSON response.

                // Unfortunately, the spacing in the prefix differs between
                // services and is unreliable to depend on anyway.
                // In fact, I've observed that as a conversation gets longer,
                // progressively weirder formatting is used with a mix of newlines,
                // whitespace, and indentation before the "input" key is finally
                // specified.

                // Find the second occurrence of `"` to be agnostic to spacing. This
                // should match the opening of the value of the "input" key.
                let mut quote_indices = self
                    .buffer
                    .char_indices()
                    .skip_while(|&(i, _)| i < self.key_search_start_index)
                    .filter(|&(_, c)| c == '"');

                let first_quote_index = quote_indices.next().map(|(i, _)| i);
                let second_quote_index = quote_indices.next().map(|(i, _)| i);
                if let (Some(first_quote_index), Some(second_quote_index)) =
                    (first_quote_index, second_quote_index)
                {
                    self.cur_key_name =
                        Some(self.buffer[first_quote_index + 1..second_quote_index].to_string());
                    let mute_kv = self.cur_key_name == Some(LANG_TAG.to_string())
                        || self.cur_key_name == Some(CONTINUE_TAG.to_string());
                    let third_quote_index = self
                        .buffer
                        .char_indices()
                        .skip_while(|&(i, _)| i < second_quote_index + 1)
                        .filter(|&(_, c)| c == '"')
                        .nth(0)
                        .map(|(index, _)| index);
                    let array_open_index = self
                        .buffer
                        .char_indices()
                        .skip_while(|&(i, _)| i < second_quote_index + 1)
                        .filter(|&(_, c)| c == '[')
                        .nth(0)
                        .map(|(index, _)| index);

                    let (printer, index) = match (third_quote_index, array_open_index) {
                        (Some(third_quote_index), Some(array_open_index)) => {
                            if third_quote_index < array_open_index {
                                let mut printer = MaskedJsonStringPrinter::new(
                                    mute_kv,
                                    self.masked_strings.clone(),
                                );
                                if let Some(sh_lang_token) = self.sh_lang_token.as_ref() {
                                    printer.set_lang_token(sh_lang_token);
                                }
                                (Printer::String(printer), third_quote_index)
                            } else {
                                (
                                    Printer::Array(JsonArrayAccumulator::new(
                                        self.masked_strings.clone(),
                                        self.sh_lang_token.clone(),
                                    )),
                                    third_quote_index,
                                )
                            }
                        }
                        (Some(third_quote_index), None) => {
                            let mut printer =
                                MaskedJsonStringPrinter::new(mute_kv, self.masked_strings.clone());
                            if let Some(sh_lang_token) = self.sh_lang_token.as_ref() {
                                printer.set_lang_token(sh_lang_token);
                            }
                            (Printer::String(printer), third_quote_index)
                        }
                        (None, Some(array_open_index)) => (
                            Printer::Array(JsonArrayAccumulator::new(
                                self.masked_strings.clone(),
                                self.sh_lang_token.clone(),
                            )),
                            array_open_index,
                        ),
                        (None, None) => {
                            // Keep accumulating
                            return;
                        }
                    };
                    self.buffer_print_cursor = index;
                    self.cur_printer = Some(printer);

                    if self.first_unmuted_key_found {
                        let blank_lines = "\n\n";
                        self.printed_text.push_str(blank_lines);
                        self.unmasked_printed_text.push_str(blank_lines);
                        out!(out, "{}", blank_lines);
                    }
                    // FUTURE: Generalize this based on tool-type.
                    match self.cur_key_name.as_deref() {
                        Some("cmds") | Some("input") | None => {
                            self.first_unmuted_key_found = true;
                        }
                        Some(LANG_TAG) | Some(CONTINUE_TAG) => {}
                        Some(key_name) => {
                            self.first_unmuted_key_found = true;
                            let key_label = format!("{}:\n", key_name);
                            self.printed_text.push_str(&key_label);
                            self.unmasked_printed_text.push_str(&key_label);
                            out!(out, "{}", key_label);
                        }
                    }
                } else {
                    // Keep accumulating
                    return;
                }
            }

            if self.buffer_print_cursor == self.key_search_start_index {
                return;
            }

            let next_chunk_to_print = &self.buffer[self.buffer_print_cursor..];
            if let Some(Printer::String(printer)) = &mut self.cur_printer {
                let acc_result = printer.acc(next_chunk_to_print, out);
                self.printed_text.push_str(&acc_result.printed_text_chunk);
                self.unmasked_printed_text
                    .push_str(&acc_result.unmasked_printed_text_chunk);
                self.buffer_print_cursor = self.buffer.len();
                if let Some(remaining) = acc_result.remaining {
                    if self.cur_key_name == Some(LANG_TAG.to_string()) {
                        self.sh_lang_token =
                            Some(printer.buffer[1..printer.buffer.len() - 1].to_string());
                    }
                    self.buffer_print_cursor -= remaining.len();
                    printer.end(out);
                    self.cur_printer = None;
                    self.key_search_start_index = self.buffer_print_cursor;
                }
            } else if let Some(Printer::Array(printer)) = &mut self.cur_printer {
                let acc_result = printer.acc(next_chunk_to_print, out);
                self.printed_text.push_str(&acc_result.printed_text_chunk);
                self.unmasked_printed_text
                    .push_str(&acc_result.unmasked_printed_text_chunk);
                self.buffer_print_cursor = self.buffer.len();
                if let Some(remaining) = acc_result.remaining {
                    self.buffer_print_cursor -= remaining.len();
                    self.cur_printer = None;
                    self.key_search_start_index = self.buffer_print_cursor;
                }
            }
            if self.buffer_print_cursor == self.buffer.len() {
                break;
            }
        }
    }

    pub fn end(&mut self, out: &Out) {
        if let Some(Printer::String(printer)) = &mut self.cur_printer {
            printer.end(out);
            errorln!(out, "bad json deserialization of object");
        }
    }
}

// --

pub struct JsonArrayAccumulator {
    /// Unprocessed parts of the array (prefix, suffix, and in-between strings)
    pub buffer: String,
    /// The printed text is the buffer without JSON markup and masked.
    pub printed_text: String,
    /// What would have been the printed text without masking.
    pub unmasked_printed_text: String,
    masked_strings: Vec<String>,
    cur_printer: Option<MaskedJsonStringPrinter>,
    items: usize,
    lang_token: Option<String>,
}

impl JsonArrayAccumulator {
    pub fn new(masked_strings: Vec<String>, lang_token: Option<String>) -> Self {
        Self {
            buffer: String::new(),
            printed_text: String::new(),
            unmasked_printed_text: String::new(),
            masked_strings,
            cur_printer: None,
            items: 0,
            lang_token,
        }
    }

    pub fn acc(&mut self, next: &str, out: &Out) -> PrinterAccResult {
        self.buffer.push_str(next);
        let mut printed_text_chunk = String::new();
        let mut unmasked_printed_text_chunk = String::new();

        loop {
            if let Some(printer) = &mut self.cur_printer {
                let acc_res = printer.acc(&self.buffer, out);
                printed_text_chunk.push_str(&acc_res.printed_text_chunk);
                unmasked_printed_text_chunk.push_str(&acc_res.unmasked_printed_text_chunk);
                if let Some(remaining) = acc_res.remaining {
                    self.cur_printer = None;
                    self.buffer = remaining;
                    printed_text_chunk.push('\n');
                    unmasked_printed_text_chunk.push('\n');
                    outln!(out);
                } else {
                    // JSON-String Printer absorbed entire buffer and we need
                    // keep accumulating
                    self.buffer.clear();
                    break;
                }
            } else {
                // No active printer, try to find start of next json-string
                let quote_index = self
                    .buffer
                    .char_indices()
                    .filter(|&(_, c)| c == '"')
                    .nth(0)
                    .map(|(index, _)| index);
                let close_bracket_index = self
                    .buffer
                    .char_indices()
                    .filter(|&(_, c)| c == ']')
                    .nth(0)
                    .map(|(index, _)| index);
                if let Some(close_bracket_index) = close_bracket_index {
                    // Janky way to avoid an additional nest and duplicated code
                    if close_bracket_index < quote_index.unwrap_or(close_bracket_index + 1) {
                        let remaining = if close_bracket_index < self.buffer.len() - 1 {
                            Some(self.buffer[close_bracket_index + 1..].to_string())
                        } else {
                            Some("".to_string())
                        };
                        self.printed_text.push_str(&printed_text_chunk);
                        self.unmasked_printed_text
                            .push_str(&unmasked_printed_text_chunk);
                        return PrinterAccResult {
                            printed_text_chunk,
                            unmasked_printed_text_chunk,
                            remaining,
                        };
                    }
                }
                if let Some(quote_index) = quote_index {
                    let mut item_printer =
                        MaskedJsonStringPrinter::new(false, self.masked_strings.clone());

                    // Unfortunately, for hai repl commands, it's too hard to
                    // know which lang is being used. Can be markdown or code.
                    // FUTURE: Try best effort detection of file extensions in
                    // the first line?
                    if let Some(lang_token) = self.lang_token.as_deref() {
                        item_printer.set_lang_token(lang_token);
                    }

                    remove_first_n_chars(&mut self.buffer, quote_index);

                    // Use {index} format because it matches !hai sub-index
                    // format AND it doesn't get rendered as a markdown bullet
                    // point.
                    let bullet = format!("{{{}}} ", self.items);

                    // Inject bullet after the opening quote.
                    // After making some mistakes, this is the least intrusive
                    // way of injecting it.
                    self.buffer.insert_str(1, &bullet);
                    self.items += 1;
                    self.cur_printer = Some(item_printer);
                } else {
                    // Keep accumulating
                    break;
                }
            }
        }
        self.printed_text.push_str(&printed_text_chunk);
        self.unmasked_printed_text
            .push_str(&unmasked_printed_text_chunk);
        PrinterAccResult {
            printed_text_chunk,
            unmasked_printed_text_chunk,
            remaining: None,
        }
    }
}

// --

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_array_acc_basic() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut accumulator = JsonArrayAccumulator::new(masked_strings, None);
        let input1 = r#"["mango", "pear"]"#;
        let acc_res = accumulator.acc(input1, &out);
        assert_eq!(acc_res.printed_text_chunk, "{0} mango\n{1} pear\n");
        assert_eq!(acc_res.unmasked_printed_text_chunk, "{0} mango\n{1} pear\n");
        assert_eq!(acc_res.remaining, Some("".to_string()));
        assert_eq!(accumulator.printed_text, "{0} mango\n{1} pear\n");
        assert_eq!(accumulator.unmasked_printed_text, "{0} mango\n{1} pear\n");

        // Test with masks
        let masked_strings = vec!["ear".to_string()];
        let mut accumulator = JsonArrayAccumulator::new(masked_strings, None);
        let input1 = r#"["mango", "pear"]"#;
        let acc_res = accumulator.acc(input1, &out);
        assert_eq!(accumulator.printed_text, "{0} mango\n{1} p***\n");
        assert_eq!(accumulator.unmasked_printed_text, "{0} mango\n{1} pear\n");
        assert_eq!(acc_res.remaining, Some("".to_string()));
    }

    #[test]
    fn test_json_array_acc_odd_spacing() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut accumulator = JsonArrayAccumulator::new(masked_strings, None);
        let input1 = "[    \n   \"mango\"     , \n     \"pear\"      ]    ";
        accumulator.acc(input1, &out);
        assert_eq!(accumulator.printed_text, "{0} mango\n{1} pear\n");
        assert_eq!(accumulator.unmasked_printed_text, "{0} mango\n{1} pear\n");
    }

    #[test]
    fn test_json_array_acc_many_pieces() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut accumulator = JsonArrayAccumulator::new(masked_strings, None);
        let input1 = r#"["#;
        let input2 = r#""mang"#;
        let input3 = r#"o","#;
        let input4 = r#" "pea"#;
        let input5 = r#"r"#;
        let input6 = r#""]  , "#;
        accumulator.acc(input1, &out);
        accumulator.acc(input2, &out);
        accumulator.acc(input3, &out);
        accumulator.acc(input4, &out);
        accumulator.acc(input5, &out);
        let acc_res = accumulator.acc(input6, &out);
        assert_eq!(accumulator.printed_text, "{0} mango\n{1} pear\n");
        assert_eq!(accumulator.unmasked_printed_text, "{0} mango\n{1} pear\n");
        assert_eq!(acc_res.remaining, Some("  , ".to_string()));
    }

    #[test]
    fn test_json_obj_acc_basic() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        let input1 = r#"{"input": "Hello "#;
        let input2 = r#"World!"}"#;
        accumulator.acc(input1, &out);
        accumulator.acc(input2, &out);

        assert_eq!(accumulator.printed_text, "Hello World!");
        assert_eq!(accumulator.buffer, r#"{"input": "Hello World!"}"#);
        assert!(serde_json::from_str::<Value>(&accumulator.buffer).is_ok());
    }

    #[test]
    fn test_json_obj_acc_many_pieces() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        accumulator.acc(r#"{""#, &out);
        accumulator.acc(r#"in"#, &out);
        accumulator.acc(r#"p"#, &out);
        accumulator.acc(r#"ut"#, &out);
        accumulator.acc(r#"""#, &out);
        accumulator.acc(r#": "#, &out);
        accumulator.acc(r#""H"#, &out);
        accumulator.acc(r#"e"#, &out);
        accumulator.acc(r#"ll"#, &out);
        accumulator.acc(r#"o"#, &out);
        accumulator.acc(r#""}"#, &out);

        assert_eq!(accumulator.printed_text, "Hello");
        assert_eq!(accumulator.buffer, r#"{"input": "Hello"}"#);
        assert!(serde_json::from_str::<Value>(&accumulator.buffer).is_ok());
    }

    #[test]
    fn test_json_obj_acc_odd_spacing() {
        let out = Out::stdio();
        let masked_strings = vec!["secret".to_string()];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        let input1 = r#"        {       "input"     :        "Hello "#;
        let input2 = r#"World!"     }      "#;
        accumulator.acc(input1, &out);
        accumulator.acc(input2, &out);

        assert_eq!(accumulator.printed_text, "Hello World!");
        assert_eq!(accumulator.buffer, format!("{}{}", input1, input2));
        assert!(serde_json::from_str::<Value>(&accumulator.buffer).is_ok());
    }

    #[test]
    fn test_json_obj_acc_with_array() {
        let out = Out::stdio();
        let masked_strings = vec!["secret".to_string()];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        let input1 = r#"        {  "cmds"     :        ["Hello "#;
        let input2 = r#"World!"  ]   }      "#;
        accumulator.acc(input1, &out);
        accumulator.acc(input2, &out);

        assert_eq!(accumulator.printed_text, "{0} Hello World!\n");
    }

    #[test]
    fn test_json_obj_acc_multikey() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        let input1 = r#"{"input": "Hello "#;
        let input2 = r#"World!",   "lang": "en"}"#;
        accumulator.acc(input1, &out);
        accumulator.acc(input2, &out);

        assert_eq!(accumulator.printed_text, "Hello World!\n\nlang:\nen");
        assert_eq!(
            accumulator.buffer,
            r#"{"input": "Hello World!",   "lang": "en"}"#
        );
        assert!(serde_json::from_str::<Value>(&accumulator.buffer).is_ok());

        // Test more parts
        let masked_strings = vec![];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        let input1 = r#"{"input": "Hello "#;
        let input2 = r#"World!",   "#;
        let input3 = r#"""#;
        let input4 = r#"lang": "en"}"#;
        accumulator.acc(input1, &out);
        accumulator.acc(input2, &out);
        accumulator.acc(input3, &out);
        accumulator.acc(input4, &out);

        assert_eq!(accumulator.printed_text, "Hello World!\n\nlang:\nen");
        assert_eq!(
            accumulator.buffer,
            r#"{"input": "Hello World!",   "lang": "en"}"#
        );
        assert!(serde_json::from_str::<Value>(&accumulator.buffer).is_ok());

        // Test muted special key _lang_tag
        let masked_strings = vec![];
        let mut accumulator =
            JsonObjectAccumulator::new("id".to_string(), "name".to_string(), None, masked_strings);

        let input1 = r#"{"_lang_tag": "en", "input": "Hello, World!"}"#;
        accumulator.acc(input1, &out);
        assert_eq!(accumulator.printed_text, "Hello, World!");
        assert!(serde_json::from_str::<Value>(&accumulator.buffer).is_ok());
    }

    #[test]
    fn test_basic_masking() {
        let out = Out::stdio();
        let masked_strings = vec!["hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result = printer.acc("\"hello world\"", &out);
        assert_eq!(result.printed_text_chunk, "***** world");
        assert_eq!(result.unmasked_printed_text_chunk, "hello world");
        assert_eq!(printer.printed_text, "***** world");
        assert_eq!(printer.unmasked_printed_text, "hello world");
    }

    #[test]
    fn test_multiple_masked_strings() {
        let out = Out::stdio();
        let masked_strings = vec!["hello".to_string(), "world".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result = printer.acc("\"hello world\"", &out);
        assert_eq!(result.printed_text_chunk, "***** *****");
        assert_eq!(result.unmasked_printed_text_chunk, "hello world");
        assert_eq!(printer.printed_text, "***** *****");
        assert_eq!(printer.unmasked_printed_text, "hello world");
    }

    #[test]
    fn test_json_string_encoding() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);
        let result = printer.acc("\"hello \\\"world\"", &out);
        assert_eq!(result.printed_text_chunk, "hello \"world");
        assert_eq!(result.unmasked_printed_text_chunk, "hello \"world");
        assert_eq!(printer.printed_text, "hello \"world");
        assert_eq!(printer.unmasked_printed_text, "hello \"world");
    }

    #[test]
    fn test_partial_string_accumulation() {
        let out = Out::stdio();
        let masked_strings = vec!["hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result1 = printer.acc("\"hel", &out);
        let result2 = printer.acc("lo", &out);
        let result3 = printer.acc(" world\"", &out);

        assert_eq!(result1.printed_text_chunk, ""); // Nothing printed yet due to potential masking
        assert_eq!(result1.remaining, None);
        assert_eq!(result2.printed_text_chunk, "*****");
        assert_eq!(result2.unmasked_printed_text_chunk, "hello");
        assert_eq!(result2.remaining, None);
        assert_eq!(result3.printed_text_chunk, " world");
        assert_eq!(result3.remaining, Some("".to_string()));

        //
        // Test with lots of remaining text
        //

        let masked_strings = vec!["hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result1 = printer.acc("\"hel", &out);
        let result2 = printer.acc("lo", &out);
        let result3 = printer.acc(" world\",    \"", &out);

        assert_eq!(result1.printed_text_chunk, "");
        assert_eq!(result1.remaining, None);
        assert_eq!(result2.printed_text_chunk, "*****");
        assert_eq!(result2.unmasked_printed_text_chunk, "hello");
        assert_eq!(result2.remaining, None);
        assert_eq!(result3.printed_text_chunk, " world");
        assert_eq!(result3.remaining, Some(",    \"".to_string()));

        //
        // Test all done in one
        //
        let masked_strings = vec!["hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result1 = printer.acc("\"hel\", ", &out);

        assert_eq!(result1.printed_text_chunk, "hel");
        assert_eq!(result1.unmasked_printed_text_chunk, "hel");
        assert_eq!(result1.remaining, Some(", ".to_string()));

        //
        // Test empty
        //
        let masked_strings = vec!["hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);
        let result1 = printer.acc("\"\", ", &out);
        assert_eq!(result1.printed_text_chunk, "");
        assert_eq!(result1.remaining, Some(", ".to_string()));

        let masked_strings = vec!["hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);
        let result1 = printer.acc("\"\"", &out);
        assert_eq!(result1.printed_text_chunk, "");
        assert_eq!(result1.remaining, Some("".to_string()));
    }

    #[test]
    fn test_partial_string_accumulation_escaping() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result1 = printer.acc("\"hello\\", &out);
        let result2 = printer.acc("n\"", &out);

        assert_eq!(result1.printed_text_chunk, "hello");
        assert_eq!(result1.remaining, None);
        assert_eq!(result2.printed_text_chunk, "\n");
        assert_eq!(result2.remaining, Some("".to_string()));
    }

    #[test]
    fn test_overlapping_masked_strings() {
        let out = Out::stdio();
        // Manually maintain the longest-first order
        let masked_strings = vec!["hello".to_string(), "hell".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result = printer.acc("\"hello there\"", &out);
        assert_eq!(result.printed_text_chunk, "***** there");
        assert_eq!(result.unmasked_printed_text_chunk, "hello there");
        assert_eq!(printer.printed_text, "***** there");
        assert_eq!(printer.unmasked_printed_text, "hello there");
    }

    #[test]
    fn test_no_masked_strings() {
        let out = Out::stdio();
        let masked_strings = vec![];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result = printer.acc("\"hello world\"", &out);
        assert_eq!(result.printed_text_chunk, "hello world");
        assert_eq!(result.unmasked_printed_text_chunk, "hello world");
    }

    #[test]
    fn test_multiple_occurrences() {
        let out = Out::stdio();
        let masked_strings = vec!["test".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result = printer.acc("\"test test test\"", &out);
        assert_eq!(result.printed_text_chunk, "**** **** ****");
        assert_eq!(result.unmasked_printed_text_chunk, "test test test");
        assert_eq!(result.remaining, Some("".to_string()));
    }

    #[test]
    fn test_case_sensitivity() {
        let out = Out::stdio();
        let masked_strings = vec!["Hello".to_string()];
        let mut printer = MaskedJsonStringPrinter::new(false, masked_strings);

        let result = printer.acc("\"hello HELLO Hello\"", &out);
        assert_eq!(result.printed_text_chunk, "hello HELLO *****");
        assert_eq!(result.unmasked_printed_text_chunk, "hello HELLO Hello");
    }
}
