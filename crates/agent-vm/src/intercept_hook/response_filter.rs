//! Keeps GitHub's `temp_clone_token`, a live clone credential that repository
//! objects carry, out of every `api.github.com` response the guest receives.
//!
//! The guest picks `Accept`, so a response's media type alone never proves it is
//! not an API object. Only the endpoints that serve a file's bytes are trusted
//! with it. Elsewhere a JSON response that cannot be inspected is withheld, and
//! any other media type is redacted if its body turns out to be JSON.

use std::io::Read as _;

use anyhow::{Context, Result};

use super::UpstreamResponse;

const CREDENTIAL_KEY: &str = "temp_clone_token";

/// Bound on the decompressed copy of a gzip response. The wire body is already
/// capped, but gzip expands it by up to about a thousandfold.
const MAX_DECODED_BYTES: usize = 32 * 1024 * 1024;

/// The `Accept-Encoding` to send upstream for the guest's values: nothing this
/// module cannot decode. `gzip` is kept because it is what lets a large response
/// fit the buffered-body cap.
pub(super) fn upstream_accept_encoding<'a>(guest: impl Iterator<Item = &'a str>) -> &'static str {
    let accepts_gzip = guest.flat_map(|value| value.split(',')).any(|coding| {
        let mut parts = coding.split(';').map(str::trim);
        let name = parts.next().unwrap_or("");
        let refused = parts.any(|parameter| {
            parameter
                .strip_prefix("q=")
                .and_then(|q| q.parse::<f32>().ok())
                == Some(0.0)
        });
        name.eq_ignore_ascii_case("gzip") && !refused
    });
    if accepts_gzip { "gzip" } else { "identity" }
}

/// How far a response is inspected.
#[derive(Clone, Copy)]
enum Inspection {
    /// A file's bytes: forwarded unread.
    Skip,
    /// Labelled as something other than JSON. Redacted if it parses as JSON,
    /// and forwarded as it came otherwise.
    IfJson,
    /// Could be an API object: withheld if it cannot be inspected.
    Required,
}

/// Return `response` with every `temp_clone_token` value replaced by `null`.
///
/// A response without one comes back byte-identical, still compressed. A
/// rewritten one is sent uncompressed. `Err` means the response must not reach
/// the guest. `method` and `target` are those of the upstream request.
pub(super) fn redact(
    mut response: UpstreamResponse,
    method: &str,
    target: &str,
) -> Result<UpstreamResponse> {
    if response.body.is_empty() {
        return Ok(response);
    }
    let inspection = inspection(&response.headers, serves_file_bytes(method, target))?;
    if matches!(inspection, Inspection::Skip) {
        return Ok(response);
    }
    // A range can cut out the token alone, which parses as a harmless string.
    anyhow::ensure!(response.status != 206, "partial response");
    match (redacted_body(&response), inspection) {
        (Ok(Some(redacted)), _) => {
            response.body = redacted;
            describe_rewritten_body(&mut response.headers);
        }
        (Err(why), Inspection::Required) => return Err(why),
        _ => {}
    }
    Ok(response)
}

/// The decoded body with the credential nulled, or `None` if it holds none.
fn redacted_body(response: &UpstreamResponse) -> Result<Option<Vec<u8>>> {
    let decoded;
    let body = match content_encoding(&response.headers)? {
        Encoding::Identity => &response.body,
        Encoding::Gzip => {
            decoded = decode_gzip(&response.body)?;
            &decoded
        }
    };
    null_credential_values(body)
}

/// Whether `target` is a REST endpoint that returns a file's own bytes or its
/// rendering. Only a plain spelling of the route counts, so that no server-side
/// normalization can turn a match into another route.
fn serves_file_bytes(method: &str, target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let segments: Vec<&str> = path.split('/').collect();
    let plain = |segment: &&str| {
        let decoded: Vec<u8> = percent_encoding::percent_decode_str(segment).collect();
        let twice: Vec<u8> = percent_encoding::percent_decode(&decoded).collect();
        !matches!(decoded.as_slice(), b"" | b"." | b"..")
            && !decoded.iter().any(|byte| b"/\\".contains(byte))
            // A second round of decoding would read it differently.
            && twice == decoded
    };
    method == "GET"
        && segments.iter().skip(1).all(plain)
        && matches!(
            segments.as_slice(),
            ["", "repos", _, _, "contents", _, ..]
                | ["", "repos", _, _, "readme", ..]
                | ["", "repos", _, _, "license"]
                | ["", "repos", _, _, "git", "blobs", _]
        )
}

fn header_values<'a>(
    headers: &'a [(String, String)],
    name: &'static str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// A missing or repeated `Content-Type` proves nothing, so it requires
/// inspection even on a file endpoint.
fn inspection(headers: &[(String, String)], file_endpoint: bool) -> Result<Inspection> {
    let types: Vec<String> = header_values(headers, "content-type")
        .map(|value| {
            let essence = value.split(';').next().unwrap_or("");
            essence.trim().to_ascii_lowercase()
        })
        .collect();
    // `?callback=` makes GitHub wrap the object in a script (JSONP), and a
    // multipart range response holds slices of one.
    anyhow::ensure!(
        !types
            .iter()
            .any(|t| t.ends_with("javascript") || t.starts_with("multipart/")),
        "JSONP or multipart response"
    );
    Ok(match types.as_slice() {
        [only] if !only.is_empty() => {
            let json = only.ends_with("/json") || only.ends_with("+json");
            match (file_endpoint, json) {
                (true, false) => Inspection::Skip,
                (true, true) if is_file_rendering(only) => Inspection::Skip,
                (false, false) => Inspection::IfJson,
                (_, true) => Inspection::Required,
            }
        }
        _ => Inspection::Required,
    })
}

/// GitHub labels a file's own bytes, and its HTML rendering, with these media
/// types even when they end in `+json`.
fn is_file_rendering(media_type: &str) -> bool {
    let Some(rest) = media_type.strip_prefix("application/vnd.github.") else {
        return false;
    };
    let rest = rest.strip_prefix("v3.").unwrap_or(rest);
    matches!(rest.strip_suffix("+json"), Some("raw" | "html"))
}

enum Encoding {
    Identity,
    Gzip,
}

fn content_encoding(headers: &[(String, String)]) -> Result<Encoding> {
    let mut values = header_values(headers, "content-encoding");
    let first = values.next().unwrap_or("").trim().to_ascii_lowercase();
    anyhow::ensure!(values.next().is_none(), "repeated Content-Encoding");
    match first.as_str() {
        "" | "identity" => Ok(Encoding::Identity),
        "gzip" | "x-gzip" => Ok(Encoding::Gzip),
        _ => anyhow::bail!("unsupported Content-Encoding"),
    }
}

fn decode_gzip(body: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    // Multi-member, so nothing the guest would decompress goes unread.
    flate2::read::MultiGzDecoder::new(body)
        .take(MAX_DECODED_BYTES as u64 + 1)
        .read_to_end(&mut decoded)
        .context("invalid gzip response")?;
    anyhow::ensure!(
        decoded.len() <= MAX_DECODED_BYTES,
        "response exceeds {MAX_DECODED_BYTES} bytes decompressed"
    );
    Ok(decoded)
}

fn describe_rewritten_body(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("content-encoding")
            && !name.eq_ignore_ascii_case("accept-ranges")
    });
    // The body is no longer byte-equal to GitHub's, only equivalent. GitHub
    // compares `If-None-Match` weakly, so revalidation still works.
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("etag") && !value.starts_with("W/") {
            value.insert_str(0, "W/");
        }
    }
}

/// Replace the value of every `temp_clone_token` member with `null`, leaving
/// all other bytes alone. `None` means there was nothing to replace.
///
/// This edits the text instead of re-serializing a parsed tree, which would
/// reformat numbers and escapes and silently merge duplicate keys.
fn null_credential_values(body: &[u8]) -> Result<Option<Vec<u8>>> {
    let text = std::str::from_utf8(body).context("JSON response is not UTF-8")?;
    // Everything below relies on the text being well-formed JSON.
    serde_json::from_str::<serde::de::IgnoredAny>(text).context("invalid JSON response")?;

    let mut out = Vec::new();
    let mut copied = 0;
    let mut index = 0;
    while let Some(&byte) = body.get(index) {
        if byte != b'"' {
            index += 1;
            continue;
        }
        let end = string_end(body, index);
        let colon = skip_whitespace(body, end);
        // In well-formed JSON only a member name is followed by a colon.
        if body.get(colon) != Some(&b':') || !is_credential_key(&text[index..end])? {
            index = end;
            continue;
        }
        let value = skip_whitespace(body, colon + 1);
        index = value_end(body, value);
        if &body[value..index] != b"null" {
            out.extend_from_slice(&body[copied..value]);
            out.extend_from_slice(b"null");
            copied = index;
        }
    }
    if copied == 0 {
        return Ok(None);
    }
    out.extend_from_slice(&body[copied..]);
    Ok(Some(out))
}

/// `quoted` is a JSON string token; `\u005f` and friends must still match.
fn is_credential_key(quoted: &str) -> Result<bool> {
    if !quoted.contains('\\') {
        return Ok(quoted.trim_matches('"') == CREDENTIAL_KEY);
    }
    let key: String = serde_json::from_str(quoted).context("undecodable JSON member name")?;
    Ok(key == CREDENTIAL_KEY)
}

/// Index just past the string whose opening quote is at `start`.
fn string_end(json: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    while let Some(&byte) = json.get(index) {
        match byte {
            b'"' => return index + 1,
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    json.len()
}

fn skip_whitespace(json: &[u8], mut index: usize) -> usize {
    while matches!(json.get(index), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        index += 1;
    }
    index
}

/// Index just past the value starting at `start`.
fn value_end(json: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut index = start;
    while let Some(&byte) = json.get(index) {
        match byte {
            b'"' => {
                index = string_end(json, index);
                if depth == 0 {
                    return index;
                }
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth == 0 => return index,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            b',' | b' ' | b'\t' | b'\r' | b'\n' if depth == 0 => return index,
            _ => {}
        }
        index += 1;
    }
    index
}

#[cfg(test)]
mod tests;
