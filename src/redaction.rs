//! Best-effort redaction of common secret formats from text exposed by Haris.
//!
//! This is a defensive filter, not a secret scanner or a guarantee that all
//! credentials are detected. It intentionally favors common credential
//! patterns and may produce false positives.

const REDACTED: &str = "[REDACTED]";

fn sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace('-', "_");
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "authorization",
        "client_secret",
        "refresh_token",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

fn redact_assignment(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut cursor = 0;
    while cursor < bytes.len() {
        if !bytes[cursor].is_ascii_alphanumeric() && bytes[cursor] != b'_' {
            let ch = line[cursor..].chars().next().expect("valid UTF-8 boundary");
            output.push(ch);
            cursor += ch.len_utf8();
            continue;
        }

        let start = cursor;
        while cursor < bytes.len()
            && (bytes[cursor].is_ascii_alphanumeric()
                || bytes[cursor] == b'_'
                || bytes[cursor] == b'-')
        {
            cursor += 1;
        }
        let key = &line[start..cursor];
        let mut separator = cursor;
        if separator < bytes.len() && bytes[separator] == b'"' {
            separator += 1;
        }
        while separator < bytes.len() && bytes[separator].is_ascii_whitespace() {
            separator += 1;
        }
        if separator < bytes.len() && (bytes[separator] == b':' || bytes[separator] == b'=') {
            separator += 1;
            while separator < bytes.len() && bytes[separator].is_ascii_whitespace() {
                separator += 1;
            }
            if sensitive_key(key) && separator < bytes.len() {
                output.push_str(key);
                output.push_str(&line[cursor..separator]);
                if bytes[separator] == b'"' || bytes[separator] == b'\'' {
                    let quote = bytes[separator];
                    output.push(quote as char);
                    let mut end = separator + 1;
                    while end < bytes.len() {
                        if bytes[end] == quote && (end == separator + 1 || bytes[end - 1] != b'\\')
                        {
                            break;
                        }
                        end += 1;
                    }
                    output.push_str(REDACTED);
                    if end < bytes.len() {
                        output.push(quote as char);
                        cursor = end + 1;
                    } else {
                        cursor = end;
                    }
                } else {
                    let mut end = separator;
                    let authorization_value = key.eq_ignore_ascii_case("authorization");
                    while end < bytes.len()
                        && bytes[end] != b','
                        && bytes[end] != b';'
                        && (authorization_value || !bytes[end].is_ascii_whitespace())
                    {
                        end += 1;
                    }
                    output.push_str(REDACTED);
                    cursor = end;
                }
                continue;
            }
        }
        output.push_str(key);
    }
    output
}

fn redact_bearer(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut output = String::with_capacity(line.len());
    let mut cursor = 0;
    while let Some(relative) = lower[cursor..].find("bearer ") {
        let start = cursor + relative;
        output.push_str(&line[cursor..start + 7]);
        let token_start = start + 7;
        let token_end = line[token_start..]
            .find(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';')
            .map(|offset| token_start + offset)
            .unwrap_or(line.len());
        if token_end > token_start {
            output.push_str(REDACTED);
        }
        cursor = token_end;
        if cursor == line.len() {
            break;
        }
    }
    output.push_str(&line[cursor..]);
    output
}

fn looks_like_provider_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk-",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix) && token.len() >= 20)
        || (token.starts_with("AKIA") && token.len() >= 20)
}

fn redact_provider_tokens(line: &str) -> String {
    let mut output = String::with_capacity(line.len());
    let mut cursor = 0;
    for (index, ch) in line.char_indices() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')' | '(' | ']' | '[') {
            if cursor < index {
                let token = &line[cursor..index];
                if looks_like_provider_token(token) {
                    output.push_str(REDACTED);
                } else {
                    output.push_str(token);
                }
            }
            output.push(ch);
            cursor = index + ch.len_utf8();
        }
    }
    if cursor < line.len() {
        let token = &line[cursor..];
        if looks_like_provider_token(token) {
            output.push_str(REDACTED);
        } else {
            output.push_str(token);
        }
    }
    output
}

/// Redact common credential assignments, bearer credentials, provider tokens,
/// and PEM private-key blocks from human-readable text.
pub fn redact(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut in_private_key = false;
    for line in input.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            in_private_key = true;
            output.push_str("[REDACTED PRIVATE KEY]");
            if line.ends_with('\n') {
                output.push('\n');
            }
            continue;
        }
        if in_private_key {
            if trimmed.contains("-----END ") && trimmed.contains("PRIVATE KEY-----") {
                in_private_key = false;
            }
            if line.ends_with('\n') {
                output.push('\n');
            }
            continue;
        }
        let assigned = redact_assignment(trimmed);
        let bearer = redact_bearer(&assigned);
        let safe = redact_provider_tokens(&bearer);
        output.push_str(&safe);
        if line.ends_with('\n') {
            output.push('\n');
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_environment_and_json_assignments() {
        let input = "API_TOKEN=abc123\n{\"password\": \"hunter2\", \"name\": \"Ada\"}";
        let output = redact(input);
        assert!(!output.contains("abc123"));
        assert!(!output.contains("hunter2"));
        assert!(output.contains("Ada"));
    }

    #[test]
    fn redacts_bearer_and_provider_tokens() {
        let input = "Authorization: Bearer abc.def.ghi\nghp_abcdefghijklmnopqrstuvwxyz123456";
        let output = redact(input);
        assert!(!output.contains("abc.def.ghi"));
        assert!(!output.contains("Bearer"));
        assert!(!output.contains("ghp_abcdefghijklmnopqrstuvwxyz123456"));
    }

    #[test]
    fn redacts_pem_private_key_blocks() {
        let input =
            "-----BEGIN PRIVATE KEY-----\nvery-secret-material\n-----END PRIVATE KEY-----\nnext";
        let output = redact(input);
        assert!(!output.contains("very-secret-material"));
        assert!(output.contains("next"));
    }

    #[test]
    fn leaves_ordinary_text_unchanged() {
        let input = "hello world\nname=haris\n";
        assert_eq!(redact(input), input);
    }

    #[test]
    fn redacts_inline_assignment_without_eating_following_fields() {
        let output = redact("password=abc,mode=fast");
        assert_eq!(output, "password=[REDACTED],mode=fast");
    }
}
