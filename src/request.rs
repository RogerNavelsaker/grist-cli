//! Pure request construction: path/query encoding, body serialization, validation.
//! No I/O except reading files named by `--form name=@path` in `parse_form_arg`.

use crate::registry::Operation;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::HashSet;

/// Everything except RFC 3986 unreserved characters is percent-encoded.
const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Headers the caller may not set: managed by the transport or reserved for the auth milestone.
const FORBIDDEN_HEADERS: [&str; 7] = [
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "authorization",
    "cookie",
];

const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

pub const JSON: &str = "application/json";
pub const MULTIPART: &str = "multipart/form-data";

pub fn encode(s: &str) -> String {
    utf8_percent_encode(s, ENCODE).to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub enum FormValue {
    Text(String),
    File {
        filename: String,
        content_type: String,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct FormField {
    pub name: String,
    pub value: FormValue,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    None,
    Json(Vec<u8>),
    Multipart(Vec<FormField>),
}

#[derive(Debug, Default, Clone)]
pub struct Params {
    pub path: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
}

/// A fully serialized request, relative to the Grist origin.
#[derive(Debug, Clone, PartialEq)]
pub struct Prepared {
    pub method: String,
    /// Absolute path plus optional `?query`, always starting with `/api`.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

pub fn parse_kv(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("expected NAME=VALUE, got `{s}`"))
}

pub fn parse_header(s: &str) -> Result<(String, String), String> {
    let (k, v) = s
        .split_once(':')
        .ok_or_else(|| format!("expected `Name: value`, got `{s}`"))?;
    Ok((k.trim().to_string(), v.trim().to_string()))
}

fn validate_headers(headers: &[(String, String)]) -> Result<(), String> {
    for (k, v) in headers {
        let token = !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !token {
            return Err(format!("invalid header name `{k}`"));
        }
        if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!("invalid header value for `{k}`"));
        }
        if FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(format!(
                "header `{k}` is managed by grist and cannot be set"
            ));
        }
    }
    Ok(())
}

fn query_string(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn serialize_body(body: &Body) -> Result<(Option<String>, Vec<u8>), String> {
    match body {
        Body::None => Ok((None, Vec::new())),
        Body::Json(bytes) => {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .map_err(|e| format!("body is not valid JSON: {e}"))?;
            Ok((Some(JSON.to_string()), bytes.clone()))
        }
        Body::Multipart(fields) => {
            if fields.is_empty() {
                return Err("multipart body needs at least one --form field".into());
            }
            let (ct, bytes) = encode_multipart(fields)?;
            Ok((Some(ct), bytes))
        }
    }
}

/// Build a request for a registry operation. Rejects unknown/missing path
/// params, unknown query/header params, missing required query params, and
/// bodies the operation does not accept.
pub fn prepare_operation(op: &Operation, params: &Params, body: &Body) -> Result<Prepared, String> {
    for (k, _) in &params.path {
        if !op.path_params.contains(k) {
            return Err(format!("`{}` has no path parameter `{k}`", op.id));
        }
    }
    let mut path = String::from("/api");
    let mut rest = op.path.as_str();
    while let Some(start) = rest.find('{') {
        let end = rest[start..]
            .find('}')
            .map(|e| start + e)
            .ok_or_else(|| format!("registry path `{}` has an unclosed brace", op.path))?;
        let name = &rest[start + 1..end];
        let mut vals = params.path.iter().filter(|(k, _)| k == name);
        let value = vals
            .next()
            .ok_or_else(|| format!("missing path parameter `{name}` (use --path {name}=VALUE)"))?;
        if vals.next().is_some() {
            return Err(format!("path parameter `{name}` given more than once"));
        }
        if value.1.is_empty() || value.1 == "." || value.1 == ".." {
            return Err(format!(
                "path parameter `{name}` must not be empty, `.` or `..`"
            ));
        }
        path.push_str(&rest[..start]);
        path.push_str(&encode(&value.1));
        rest = &rest[end + 1..];
    }
    path.push_str(rest);

    for (k, _) in &params.query {
        if !op.query_params.contains(k) {
            return Err(format!(
                "`{}` has no query parameter `{k}` (known: {})",
                op.id,
                op.query_params.join(", ")
            ));
        }
    }
    let given: HashSet<&str> = params.query.iter().map(|(k, _)| k.as_str()).collect();
    for req in &op.required_query_params {
        if !given.contains(req.as_str()) {
            return Err(format!(
                "missing required query parameter `{req}` (use --query {req}=VALUE)"
            ));
        }
    }
    validate_headers(&params.headers)?;
    let mut headers = Vec::new();
    for (k, v) in &params.headers {
        let known = op.header_params.iter().any(|h| h.eq_ignore_ascii_case(k));
        if known || k.to_ascii_lowercase().starts_with("x-") || k.eq_ignore_ascii_case("accept") {
            headers.push((k.clone(), v.clone()));
        } else {
            return Err(format!(
                "`{}` does not declare header `{k}` (declared: {})",
                op.id,
                op.header_params.join(", ")
            ));
        }
    }

    let (content_type, bytes) = serialize_body(body)?;
    let wanted = match body {
        Body::None => None,
        Body::Json(_) => Some(JSON),
        Body::Multipart(_) => Some(MULTIPART),
    };
    match wanted {
        None if op.request_body_required => {
            return Err(format!(
                "`{}` requires a request body ({})",
                op.id,
                op.request_content_types.join(", ")
            ))
        }
        Some(w) if !op.request_content_types.iter().any(|c| c == w) => {
            return Err(format!(
                "`{}` does not accept a {w} body (accepts: {})",
                op.id,
                if op.request_content_types.is_empty() {
                    "no body".to_string()
                } else {
                    op.request_content_types.join(", ")
                }
            ))
        }
        _ => {}
    }

    let q = query_string(&params.query);
    Ok(Prepared {
        method: op.method.clone(),
        target: if q.is_empty() {
            path
        } else {
            format!("{path}?{q}")
        },
        headers,
        content_type,
        body: bytes,
    })
}

/// Build a request for an arbitrary same-origin `/api/...` path. `path` may carry
/// its own `?query` which is passed through verbatim; `params.query` is appended encoded.
pub fn prepare_raw(
    method: &str,
    path: &str,
    params: &Params,
    body: &Body,
) -> Result<Prepared, String> {
    let method = method.to_ascii_uppercase();
    if !METHODS.contains(&method.as_str()) {
        return Err(format!(
            "unsupported method `{method}` (use {})",
            METHODS.join(", ")
        ));
    }
    if !(path == "/api" || path.starts_with("/api/") || path.starts_with("/api?")) {
        return Err(format!(
            "path must be a same-origin path starting with /api, got `{path}`"
        ));
    }
    if !path.bytes().all(|b| (0x21..0x7f).contains(&b)) || path.contains(['#', '\\']) {
        return Err("path must be printable ASCII without spaces, `#` or `\\`; percent-encode special characters".into());
    }
    let (p, q) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    for seg in p.split('/') {
        let dec = seg.to_ascii_lowercase().replace("%2e", ".");
        if dec == "." || dec == ".." {
            return Err("path must not contain `.` or `..` segments".into());
        }
    }
    validate_headers(&params.headers)?;
    let (content_type, bytes) = serialize_body(body)?;
    let mut query: Vec<String> = Vec::new();
    if let Some(q) = q.filter(|q| !q.is_empty()) {
        query.push(q.to_string());
    }
    if !params.query.is_empty() {
        query.push(query_string(&params.query));
    }
    Ok(Prepared {
        method,
        target: if query.is_empty() {
            p.to_string()
        } else {
            format!("{p}?{}", query.join("&"))
        },
        headers: params.headers.clone(),
        content_type,
        body: bytes,
    })
}

/// Parse `name=value` (text) or `name=@path[;type=MIME][;filename=NAME]` (file).
pub fn parse_form_arg(arg: &str) -> Result<FormField, String> {
    let (name, rest) = parse_kv(arg)?;
    let Some(spec) = rest.strip_prefix('@') else {
        return Ok(FormField {
            name,
            value: FormValue::Text(rest),
        });
    };
    let mut parts = spec.split(';');
    let path = parts.next().unwrap_or_default();
    let mut content_type = "application/octet-stream".to_string();
    let mut filename = std::path::Path::new(path)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .ok_or_else(|| format!("form file path `{path}` has no file name"))?;
    for opt in parts {
        match opt.split_once('=') {
            Some(("type", v)) => content_type = v.to_string(),
            Some(("filename", v)) => filename = v.to_string(),
            _ => {
                return Err(format!(
                    "unknown form option `{opt}` (use type= or filename=)"
                ))
            }
        }
    }
    let data = std::fs::read(path).map_err(|e| format!("cannot read form file `{path}`: {e}"))?;
    Ok(FormField {
        name,
        value: FormValue::File {
            filename,
            content_type,
            data,
        },
    })
}

fn header_safe(s: &str, what: &str) -> Result<String, String> {
    if s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("{what} must not contain CR, LF or NUL"));
    }
    Ok(s.replace('"', "%22"))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// RFC 7578 multipart/form-data. Boundary is derived from the content so output is
/// deterministic and guaranteed absent from every part.
pub fn encode_multipart(fields: &[FormField]) -> Result<(String, Vec<u8>), String> {
    type Part<'a> = (String, Option<(String, &'a str)>, &'a [u8]);
    let mut parts: Vec<Part> = Vec::new();
    for f in fields {
        let name = header_safe(&f.name, "form field name")?;
        match &f.value {
            FormValue::Text(t) => parts.push((name, None, t.as_bytes())),
            FormValue::File {
                filename,
                content_type,
                data,
            } => {
                header_safe(content_type, "form content type")?;
                let fname = header_safe(filename, "form filename")?;
                parts.push((name, Some((fname, content_type.as_str())), data));
            }
        }
    }
    let mut seed: u64 = 0xcbf29ce484222325;
    for (n, _, d) in &parts {
        for b in n.bytes().chain(d.iter().copied()) {
            seed = (seed ^ u64::from(b)).wrapping_mul(0x100000001b3);
        }
    }
    let boundary = loop {
        let b = format!("grist-cli-{seed:016x}");
        if !parts.iter().any(|(_, _, d)| contains(d, b.as_bytes())) {
            break b;
        }
        seed = seed.wrapping_add(1);
    };
    let mut out = Vec::new();
    for (name, file, data) in parts {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match file {
            None => out.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
            Some((filename, ct)) => out.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {ct}\r\n\r\n"
                )
                .as_bytes(),
            ),
        }
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("{MULTIPART}; boundary={boundary}"), out))
}
