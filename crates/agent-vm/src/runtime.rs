//! The production entry points for Tokio runtime construction.
//!
//! #879's config-free routes must construct no runtime at all. Keeping every
//! production constructor here gives the source-audit test one place to find
//! them and lets the debug-only observation seam below record real runtime
//! creation in subprocess tests.

use anyhow::{Context, Result};

#[cfg(debug_assertions)]
fn record_runtime_for_test(kind: &str) {
    let Some(path) = std::env::var_os("AGENT_VM_TEST_RUNTIME_RECORD") else {
        return;
    };
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap_or_else(|error| {
            panic!(
                "runtime record {}: {error}",
                crate::one_line::path(std::path::Path::new(&path))
            )
        });
    let who = std::env::var("AGENT_VM_TEST_RUNTIME_LABEL").unwrap_or_default();
    writeln!(file, "{kind}:{who}").unwrap_or_else(|error| {
        panic!(
            "runtime record {}: {error}",
            crate::one_line::path(std::path::Path::new(&path))
        )
    });
}

#[cfg(not(debug_assertions))]
fn record_runtime_for_test(_kind: &str) {}

/// The shared multi-thread runtime (`main`'s launch/setup/image runtime).
pub(crate) fn multi_thread() -> Result<tokio::runtime::Runtime> {
    record_runtime_for_test("multi_thread");
    tokio::runtime::Runtime::new().context("starting tokio runtime")
}

/// A bounded current-thread runtime (only the `msb` DB guard remains).
pub(crate) fn current_thread(context: &'static str) -> Result<tokio::runtime::Runtime> {
    record_runtime_for_test("current_thread");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context(context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(debug_assertions)]
    #[test]
    fn runtime_constructor_records_the_kind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.log");
        let mut guard = crate::test_env::guard();
        guard.set_var("AGENT_VM_TEST_RUNTIME_RECORD", &path);
        guard.remove_var("AGENT_VM_TEST_RUNTIME_LABEL");
        multi_thread().unwrap();
        current_thread("test").unwrap();
        let recorded = std::fs::read_to_string(&path).unwrap();
        assert_eq!(recorded, "multi_thread:\ncurrent_thread:\n");
    }

    #[cfg(debug_assertions)]
    #[test]
    fn runtime_record_write_failure_panics() {
        let dir = tempfile::tempdir().unwrap();
        let unwritable = dir.path().join("missing-directory").join("runtime.log");
        let mut guard = crate::test_env::guard();
        guard.set_var("AGENT_VM_TEST_RUNTIME_RECORD", &unwritable);
        let outcome = std::panic::catch_unwind(multi_thread);
        assert!(outcome.is_err(), "an unwritable record path must panic");
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn runtime_record_is_compiled_out_in_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.log");
        let unwritable = dir.path().join("missing-directory").join("runtime.log");
        let mut guard = crate::test_env::guard();
        guard.set_var("AGENT_VM_TEST_RUNTIME_RECORD", &path);
        multi_thread().unwrap();
        current_thread("release").unwrap();
        assert!(!path.exists(), "a release build writes no runtime record");
        guard.set_var("AGENT_VM_TEST_RUNTIME_RECORD", &unwritable);
        multi_thread().unwrap();
        current_thread("release").unwrap();
    }

    fn production_files(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if name == "tests" {
                    continue;
                }
                production_files(&path, root, out);
                continue;
            }
            let test_only = name == "tests.rs"
                || name.ends_with("_tests.rs")
                || matches!(
                    name.as_str(),
                    "signal_cases.rs" | "test_env.rs" | "test_fixtures.rs"
                );
            if !name.ends_with(".rs") || test_only {
                continue;
            }
            out.push(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }

    fn raw_string_bounds(bytes: &[u8], index: usize) -> Option<usize> {
        if index > 0 && matches!(bytes[index - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_') {
            return None;
        }
        let mut cursor = index;
        if matches!(bytes.get(cursor), Some(b'b' | b'c')) {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'r') {
            return None;
        }
        cursor += 1;
        let mut hashes = 0usize;
        while bytes.get(cursor) == Some(&b'#') {
            hashes += 1;
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'"') {
            return None;
        }
        cursor += 1;
        while cursor < bytes.len() {
            if bytes[cursor] == b'"' {
                let mut closing = 0usize;
                while closing < hashes && bytes.get(cursor + 1 + closing) == Some(&b'#') {
                    closing += 1;
                }
                if closing == hashes {
                    return Some(cursor + 1 + hashes);
                }
            }
            cursor += 1;
        }
        Some(bytes.len())
    }

    /// Replace comments and literals with spaces, preserving byte offsets, so
    /// structural scanning cannot mistake text for code.
    fn mask_code(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut masked = bytes.to_vec();
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'/') {
                while index < bytes.len() && bytes[index] != b'\n' {
                    masked[index] = b' ';
                    index += 1;
                }
                continue;
            }
            if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                let mut depth = 1usize;
                masked[index] = b' ';
                masked[index + 1] = b' ';
                index += 2;
                while index < bytes.len() && depth > 0 {
                    if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                        depth += 1;
                        masked[index] = b' ';
                        masked[index + 1] = b' ';
                        index += 2;
                    } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        depth -= 1;
                        masked[index] = b' ';
                        masked[index + 1] = b' ';
                        index += 2;
                    } else {
                        if bytes[index] != b'\n' {
                            masked[index] = b' ';
                        }
                        index += 1;
                    }
                }
                continue;
            }
            if let Some(end) = raw_string_bounds(bytes, index) {
                for slot in &mut masked[index..end] {
                    if *slot != b'\n' {
                        *slot = b' ';
                    }
                }
                index = end;
                continue;
            }
            if bytes[index] == b'"' {
                masked[index] = b' ';
                index += 1;
                while index < bytes.len() {
                    let byte = bytes[index];
                    masked[index] = if byte == b'\n' { b'\n' } else { b' ' };
                    index += 1;
                    if byte == b'\\' && index < bytes.len() {
                        if bytes[index] != b'\n' {
                            masked[index] = b' ';
                        }
                        index += 1;
                    } else if byte == b'"' {
                        break;
                    }
                }
                continue;
            }
            if bytes[index] == b'\'' {
                let mut end = None;
                if bytes.get(index + 1) == Some(&b'\\') {
                    let mut cursor = index + 2;
                    while cursor < bytes.len() && cursor < index + 16 {
                        if bytes[cursor] == b'\'' {
                            end = Some(cursor + 1);
                            break;
                        }
                        cursor += 1;
                    }
                } else if bytes.get(index + 2) == Some(&b'\'') {
                    end = Some(index + 3);
                }
                if let Some(end) = end {
                    for slot in &mut masked[index..end] {
                        *slot = b' ';
                    }
                    index = end;
                    continue;
                }
            }
            index += 1;
        }
        masked
    }

    fn matching_delimiter(
        bytes: &[u8],
        open: usize,
        open_byte: u8,
        close_byte: u8,
    ) -> Option<usize> {
        let mut depth = 0usize;
        for (offset, byte) in bytes.iter().enumerate().skip(open) {
            if *byte == open_byte {
                depth += 1;
            } else if *byte == close_byte {
                depth -= 1;
                if depth == 0 {
                    return Some(offset + 1);
                }
            }
        }
        None
    }

    enum CfgPredicate {
        Test,
        All(Vec<CfgPredicate>),
        Any(Vec<CfgPredicate>),
        Not,
        Other,
    }

    fn parse_cfg_predicate(bytes: &[u8], index: &mut usize) -> CfgPredicate {
        *index = skip_whitespace(bytes, *index);
        let (word, end) = word_at(bytes, *index);
        *index = end;
        if word == "test" {
            return CfgPredicate::Test;
        }
        if matches!(word, "all" | "any" | "not") {
            *index = skip_whitespace(bytes, *index);
            if bytes.get(*index) != Some(&b'(') {
                return CfgPredicate::Other;
            }
            *index += 1;
            let mut items = Vec::new();
            loop {
                *index = skip_whitespace(bytes, *index);
                match bytes.get(*index) {
                    None => break,
                    Some(b')') => {
                        *index += 1;
                        break;
                    }
                    _ => {}
                }
                items.push(parse_cfg_predicate(bytes, index));
                *index = skip_whitespace(bytes, *index);
                match bytes.get(*index) {
                    Some(b',') => *index += 1,
                    Some(b')') => {
                        *index += 1;
                        break;
                    }
                    _ => {}
                }
            }
            return match word {
                "all" => CfgPredicate::All(items),
                "any" => CfgPredicate::Any(items),
                _ => CfgPredicate::Not,
            };
        }
        // Other predicates (unix, feature = "...", target_os = "...", ...):
        // skip to the terminating comma or close paren.
        let mut depth = 0usize;
        while *index < bytes.len() {
            match bytes[*index] {
                b'(' => {
                    depth += 1;
                    *index += 1;
                }
                b')' if depth == 0 => break,
                b')' => {
                    depth -= 1;
                    *index += 1;
                }
                b',' if depth == 0 => break,
                _ => *index += 1,
            }
        }
        CfgPredicate::Other
    }

    fn cfg_predicate_is_test_only(predicate: &CfgPredicate) -> bool {
        match predicate {
            CfgPredicate::Test => true,
            CfgPredicate::All(items) => items.iter().any(cfg_predicate_is_test_only),
            CfgPredicate::Any(items) => {
                !items.is_empty() && items.iter().all(cfg_predicate_is_test_only)
            }
            CfgPredicate::Not | CfgPredicate::Other => false,
        }
    }

    fn is_test_cfg_attribute(attribute: &[u8]) -> bool {
        let mut index = skip_whitespace(attribute, 0);
        if attribute.get(index) != Some(&b'#') {
            return false;
        }
        index = skip_whitespace(attribute, index + 1);
        if attribute.get(index) != Some(&b'[') {
            return false;
        }
        index = skip_whitespace(attribute, index + 1);
        let (word, end) = word_at(attribute, index);
        if word != "cfg" {
            return false;
        }
        index = skip_whitespace(attribute, end);
        if attribute.get(index) != Some(&b'(') {
            return false;
        }
        index += 1;
        let predicate = parse_cfg_predicate(attribute, &mut index);
        cfg_predicate_is_test_only(&predicate)
    }

    fn word_at(bytes: &[u8], start: usize) -> (&str, usize) {
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        (std::str::from_utf8(&bytes[start..end]).unwrap_or(""), end)
    }

    fn skip_whitespace(bytes: &[u8], mut index: usize) -> usize {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        index
    }

    fn test_item_end(bytes: &[u8], start: usize) -> Option<usize> {
        let mut cursor = start;
        loop {
            let (word, end) = word_at(bytes, cursor);
            if matches!(word, "pub" | "unsafe" | "async" | "default") {
                cursor = skip_whitespace(bytes, end);
                if word == "pub" && bytes.get(cursor) == Some(&b'(') {
                    cursor = matching_delimiter(bytes, cursor, b'(', b')')?;
                    cursor = skip_whitespace(bytes, cursor);
                }
                continue;
            }
            if word == "const" {
                let after = skip_whitespace(bytes, end);
                let (next, _) = word_at(bytes, after);
                if next == "fn" {
                    cursor = after;
                    continue;
                }
            }
            break;
        }
        let (keyword, _) = word_at(bytes, cursor);
        if keyword == "use" {
            let mut index = cursor;
            let mut brace = 0usize;
            let mut paren = 0usize;
            let mut bracket = 0usize;
            while index < bytes.len() {
                match bytes[index] {
                    b'{' => brace += 1,
                    b'}' => brace = brace.saturating_sub(1),
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b';' if brace == 0 && paren == 0 && bracket == 0 => {
                        return Some(index + 1);
                    }
                    _ => {}
                }
                index += 1;
            }
            return Some(bytes.len());
        }
        if matches!(
            keyword,
            "mod"
                | "fn"
                | "impl"
                | "struct"
                | "enum"
                | "union"
                | "trait"
                | "macro_rules"
                | "extern"
        ) {
            let mut index = cursor;
            let mut paren = 0usize;
            let mut bracket = 0usize;
            while index < bytes.len() {
                match bytes[index] {
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b';' if paren == 0 && bracket == 0 => return Some(index + 1),
                    b'{' if paren == 0 && bracket == 0 => {
                        return matching_delimiter(bytes, index, b'{', b'}');
                    }
                    _ => {}
                }
                index += 1;
            }
            return Some(bytes.len());
        }
        if matches!(keyword, "const" | "static" | "type" | "let") {
            let mut index = cursor;
            let mut brace = 0usize;
            let mut paren = 0usize;
            let mut bracket = 0usize;
            while index < bytes.len() {
                match bytes[index] {
                    b'{' => brace += 1,
                    b'}' => brace = brace.saturating_sub(1),
                    b'(' => paren += 1,
                    b')' => paren = paren.saturating_sub(1),
                    b'[' => bracket += 1,
                    b']' => bracket = bracket.saturating_sub(1),
                    b';' if brace == 0 && paren == 0 && bracket == 0 => {
                        return Some(index + 1);
                    }
                    _ => {}
                }
                index += 1;
            }
            return Some(bytes.len());
        }
        // A cfg(test) field, parameter, or expression fragment: stop at its
        // comma/semicolon or at the enclosing close delimiter.
        let mut index = cursor;
        let mut brace = 0usize;
        let mut paren = 0usize;
        let mut bracket = 0usize;
        while index < bytes.len() {
            match bytes[index] {
                b'{' => brace += 1,
                b'}' if brace > 0 => brace -= 1,
                b'(' => paren += 1,
                b')' if paren > 0 => paren -= 1,
                b'[' => bracket += 1,
                b']' if bracket > 0 => bracket -= 1,
                b',' | b';' if brace == 0 && paren == 0 && bracket == 0 => {
                    return Some(index + 1);
                }
                b')' | b'}' if brace == 0 && paren == 0 && bracket == 0 => {
                    return Some(index);
                }
                _ => {}
            }
            index += 1;
        }
        Some(bytes.len())
    }

    fn production_region(text: &str) -> String {
        let masked = mask_code(text);
        let mut spans = Vec::new();
        let mut index = 0usize;
        while index + 1 < masked.len() {
            if masked[index] == b'#' && masked[index + 1] == b'[' {
                let Some(attribute_end) = matching_delimiter(&masked, index + 1, b'[', b']') else {
                    break;
                };
                if is_test_cfg_attribute(&masked[index..attribute_end]) {
                    let mut item_start = skip_whitespace(&masked, attribute_end);
                    while item_start + 1 < masked.len()
                        && masked[item_start] == b'#'
                        && masked[item_start + 1] == b'['
                    {
                        let Some(end) = matching_delimiter(&masked, item_start + 1, b'[', b']')
                        else {
                            break;
                        };
                        item_start = skip_whitespace(&masked, end);
                    }
                    if let Some(item_end) = test_item_end(&masked, item_start) {
                        spans.push((index, item_end));
                        index = item_end;
                        continue;
                    }
                }
            }
            index += 1;
        }
        let mut production = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (start, end) in spans {
            if start > cursor {
                production.push_str(&text[cursor..start]);
            }
            cursor = end;
        }
        production.push_str(&text[cursor..]);
        production
    }

    fn lex_tokens(text: &str) -> Vec<String> {
        let masked = mask_code(text);
        let mut tokens = Vec::new();
        let mut index = 0usize;
        while index < masked.len() {
            let byte = masked[index];
            if byte.is_ascii_whitespace() {
                index += 1;
            } else if byte.is_ascii_alphanumeric() || byte == b'_' {
                let start = index;
                while index < masked.len()
                    && (masked[index].is_ascii_alphanumeric() || masked[index] == b'_')
                {
                    index += 1;
                }
                tokens.push(String::from_utf8_lossy(&masked[start..index]).into_owned());
            } else if byte == b':' && masked.get(index + 1) == Some(&b':') {
                tokens.push("::".to_string());
                index += 2;
            } else {
                tokens.push((byte as char).to_string());
                index += 1;
            }
        }
        tokens
    }

    struct UseEntry {
        path: Vec<String>,
        alias: Option<String>,
    }

    fn parse_alias(tokens: &[String], index: &mut usize) -> Option<String> {
        if tokens.get(*index).map(String::as_str) != Some("as") {
            return None;
        }
        *index += 1;
        let alias = tokens.get(*index).cloned();
        *index += 1;
        alias
    }

    fn parse_use_item(
        tokens: &[String],
        index: &mut usize,
        mut prefix: Vec<String>,
        out: &mut Vec<UseEntry>,
    ) {
        match tokens.get(*index).map(String::as_str) {
            Some("*") => {
                prefix.push("*".to_string());
                out.push(UseEntry {
                    path: prefix,
                    alias: None,
                });
                *index += 1;
            }
            Some("{") => {
                *index += 1;
                while let Some(token) = tokens.get(*index) {
                    if token == "}" {
                        *index += 1;
                        break;
                    }
                    parse_use_item(tokens, index, prefix.clone(), out);
                    if tokens.get(*index).map(String::as_str) == Some(",") {
                        *index += 1;
                    }
                }
            }
            Some("self") => {
                *index += 1;
                let alias = parse_alias(tokens, index);
                out.push(UseEntry {
                    path: prefix,
                    alias,
                });
            }
            Some(_) => loop {
                let segment = tokens[*index].clone();
                if segment == "self" {
                    *index += 1;
                    let alias = parse_alias(tokens, index);
                    out.push(UseEntry {
                        path: prefix,
                        alias,
                    });
                    return;
                }
                prefix.push(segment);
                *index += 1;
                if tokens.get(*index).map(String::as_str) == Some("::") {
                    *index += 1;
                    if tokens.get(*index).map(String::as_str) == Some("{") {
                        parse_use_item(tokens, index, prefix, out);
                        return;
                    }
                    if tokens.get(*index).map(String::as_str) == Some("*") {
                        prefix.push("*".to_string());
                        out.push(UseEntry {
                            path: prefix,
                            alias: None,
                        });
                        *index += 1;
                        return;
                    }
                    continue;
                }
                let alias = parse_alias(tokens, index);
                out.push(UseEntry {
                    path: prefix,
                    alias,
                });
                return;
            },
            None => {}
        }
    }

    fn resolve_use_aliases(entries: &mut [UseEntry]) {
        use std::collections::HashMap;
        for _ in 0..16 {
            let mut aliases: HashMap<String, Vec<String>> = HashMap::new();
            for entry in entries.iter() {
                if let Some(alias) = &entry.alias
                    && !entry.path.is_empty()
                    && !entry.path.iter().any(|segment| segment == "*")
                {
                    aliases.insert(alias.clone(), entry.path.clone());
                }
            }
            let mut changed = false;
            for entry in entries.iter_mut() {
                if entry.path.is_empty() {
                    continue;
                }
                let first = entry.path[0].clone();
                let Some(replacement) = aliases.get(&first) else {
                    continue;
                };
                if replacement.first() == Some(&first) {
                    continue;
                }
                let mut resolved = replacement.clone();
                resolved.extend_from_slice(&entry.path[1..]);
                if resolved != entry.path {
                    entry.path = resolved;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn audit_production_source(relative: &str, text: &str) -> Vec<String> {
        let production = production_region(text);
        let tokens = lex_tokens(&production);
        let mut uses = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            if token == "use" {
                let mut cursor = index + 1;
                parse_use_item(&tokens, &mut cursor, Vec::new(), &mut uses);
            }
        }
        resolve_use_aliases(&mut uses);
        let mut tokio_aliases = std::collections::HashSet::new();
        let mut tokio_main_names = std::collections::HashSet::new();
        let mut runtime_module_aliases = std::collections::HashSet::new();
        let mut runtime_type_aliases = std::collections::HashSet::new();
        let mut builder_type_aliases = std::collections::HashSet::new();
        let mut violations = Vec::new();
        for entry in &uses {
            if entry.path.first().map(String::as_str) == Some("tokio") {
                if entry.path == ["tokio"]
                    && let Some(alias) = &entry.alias
                {
                    tokio_aliases.insert(alias.clone());
                }
                if entry.path == ["tokio", "main"] {
                    tokio_main_names
                        .insert(entry.alias.clone().unwrap_or_else(|| "main".to_string()));
                }
                if entry
                    .path
                    .iter()
                    .skip(1)
                    .any(|segment| segment == "runtime")
                {
                    let leaf = entry.path.last().map(String::as_str).unwrap_or("");
                    let is_runtime_module = entry.path == ["tokio", "runtime"];
                    if is_runtime_module || matches!(leaf, "Runtime" | "Builder" | "*") {
                        violations.push(format!(
                            "{relative}: imports tokio runtime ({})",
                            entry.path.join("::")
                        ));
                    }
                    if is_runtime_module {
                        if let Some(alias) = &entry.alias {
                            runtime_module_aliases.insert(alias.clone());
                        }
                    } else if leaf == "Runtime" {
                        if let Some(alias) = &entry.alias {
                            runtime_type_aliases.insert(alias.clone());
                        }
                    } else if leaf == "Builder"
                        && let Some(alias) = &entry.alias
                    {
                        builder_type_aliases.insert(alias.clone());
                    }
                }
            }
        }
        let at = |index: usize| tokens.get(index).map(String::as_str);
        for (index, token) in tokens.iter().enumerate() {
            let token = token.as_str();
            if token == "#" && at(index + 1) == Some("[") {
                let mut cursor = index + 2;
                let mut path = Vec::new();
                if let Some(segment) = at(cursor)
                    && segment != "]"
                {
                    path.push(segment.to_string());
                    cursor += 1;
                    while at(cursor) == Some("::") {
                        let Some(segment) = at(cursor + 1) else {
                            break;
                        };
                        path.push(segment.to_string());
                        cursor += 2;
                    }
                }
                let is_tokio_main = match path.as_slice() {
                    [root, segment] => {
                        segment == "main" && (root == "tokio" || tokio_aliases.contains(root))
                    }
                    [name] => tokio_main_names.contains(name),
                    _ => false,
                };
                if is_tokio_main {
                    violations.push(format!("{relative}: uses #[{}]", path.join("::")));
                }
            }
            if (token == "tokio" || tokio_aliases.contains(token))
                && at(index + 1) == Some("::")
                && at(index + 2) == Some("runtime")
                && at(index + 3) == Some("::")
                && matches!(at(index + 4), Some("Runtime" | "Builder"))
            {
                violations.push(format!("{relative}: constructs tokio runtime path"));
            }
            if runtime_module_aliases.contains(token)
                && at(index + 1) == Some("::")
                && matches!(at(index + 2), Some("Runtime" | "Builder"))
            {
                violations.push(format!("{relative}: constructs tokio runtime via alias"));
            }
            if (token == "Runtime" || runtime_type_aliases.contains(token))
                && at(index + 1) == Some("::")
                && matches!(at(index + 2), Some("new" | "builder"))
            {
                violations.push(format!(
                    "{relative}: constructs a Tokio runtime via Runtime::new"
                ));
            }
            if (token == "Builder" || builder_type_aliases.contains(token))
                && at(index + 1) == Some("::")
                && matches!(
                    at(index + 2),
                    Some("new_current_thread" | "new_multi_thread")
                )
            {
                violations.push(format!("{relative}: constructs a Tokio runtime builder"));
            }
        }
        violations
    }

    #[test]
    fn production_sources_construct_tokio_runtimes_only_in_runtime_rs() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        production_files(&src, &src, &mut files);
        files.sort();
        for required in [
            "cli/resolve.rs",
            "session_control/client.rs",
            "access_cmd/egress.rs",
            "access_cmd/ignores.rs",
            "intercept_hook.rs",
            "main.rs",
            "config_cmd.rs",
        ] {
            assert!(
                files.iter().any(|file| file == required),
                "the audit must cover {required}: {files:?}"
            );
        }
        for relative in files {
            if relative == "runtime.rs" {
                continue;
            }
            let text = std::fs::read_to_string(src.join(&relative)).unwrap();
            let violations = audit_production_source(&relative, &text);
            assert!(
                violations.is_empty(),
                "{relative} constructs a Tokio runtime outside runtime.rs: {violations:?}"
            );
        }
    }

    #[test]
    fn production_audit_keeps_items_after_cfg_test_module_declaration() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/config_cmd.rs");
        let text = std::fs::read_to_string(path).unwrap();
        let production = production_region(&text);
        assert!(
            production.contains("fn parse_pin_alias"),
            "production after #[cfg(test)] mod tests; must remain in the audit"
        );
        let injected = format!(
            "{text}\nfn injected_runtime() {{ let _ = tokio::runtime::Runtime::new(); }}\n"
        );
        let violations = audit_production_source("config_cmd.rs", &injected);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("tokio")),
            "an injected runtime after the test module declaration must be caught: {violations:?}"
        );
    }

    #[test]
    fn production_audit_catches_composed_aliases_and_keeps_production_cfg() {
        for source in [
            "use tokio as t;\nuse t::{runtime::Runtime as Rt};\nfn f() { let _ = Rt::new(); }\n",
            "#[cfg(any(test, unix))]\nfn f() { let _ = tokio::runtime::Runtime::new(); }\n",
            "use tokio as t;\n#[t::main]\nasync fn f() {}\n",
            "use tokio as t;\nuse t::runtime::Runtime as Rt;\nuse Rt as R2;\nfn f() { let _ = R2::new(); }\n",
            "use tokio::main as tm;\n#[tm]\nasync fn f() {}\n",
        ] {
            let violations = audit_production_source("synthetic.rs", source);
            assert!(
                !violations.is_empty(),
                "the audit must catch this source: {source}"
            );
        }
        for safe in [
            "#[cfg(all(test, unix))]\nfn f() { let _ = tokio::runtime::Runtime::new(); }\n",
            "#[cfg(any(test, unix))]\nfn f() { let _ = tokio::runtime::Handle::try_current(); }\n",
            "use tokio as t;\nuse t::sync::Mutex;\nfn f() { let _ = Mutex::new(()); }\n",
            "use tokio::main as tm;\nasync fn f() {}\n",
        ] {
            let violations = audit_production_source("synthetic.rs", safe);
            assert!(violations.is_empty(), "{safe}: {violations:?}");
        }
        let production = production_region(
            "#[cfg(any(test, unix))]\nfn f() {}\n#[cfg(all(test, unix))]\nfn g() {}\n",
        );
        assert!(production.contains("fn f"), "{production}");
        assert!(!production.contains("fn g"), "{production}");
        let not_test = audit_production_source(
            "synthetic.rs",
            "#[cfg(not(test))]\nfn f() { let _ = tokio::runtime::Runtime::new(); }\n",
        );
        assert!(!not_test.is_empty(), "{not_test:?}");
    }

    #[test]
    fn production_audit_catches_grouped_and_aliased_runtime_imports() {
        for source in [
            "use tokio::{runtime::Runtime, sync::Mutex};\n",
            "use tokio::runtime::{Builder as B, Runtime};\n",
            "use tokio::{runtime as tr};\nfn f() { let _ = tr::Runtime::new(); }\n",
            "use tokio::runtime::Runtime as Rt;\nfn f() { let _ = Rt::new(); }\n",
            "use tokio::{runtime::Builder as B};\nfn f() { let _ = B::new_current_thread(); }\n",
            "use tokio as t;\nfn f() { let _ = t::runtime::Runtime::new(); }\n",
            "#[tokio::main]\nasync fn main() {}\n",
            "fn f() { let _ = tokio::runtime::Runtime::new(); }\n",
        ] {
            let violations = audit_production_source("synthetic.rs", source);
            assert!(
                !violations.is_empty(),
                "the audit must catch this source: {source}"
            );
        }
        for safe in [
            "use tokio::sync::Mutex;\n",
            "use tokio::runtime::Handle;\nfn f() { let _ = Handle::try_current(); }\n",
            "#[cfg(test)]\nmod tests { fn f() { tokio::runtime::Runtime::new(); } }\nfn prod() {}\n",
            "#[cfg(test)]\nmod tests;\nfn f() { let _ = tokio::runtime::Handle::try_current(); }\n",
        ] {
            let violations = audit_production_source("synthetic.rs", safe);
            assert!(violations.is_empty(), "{safe}: {violations:?}");
        }
    }
}
