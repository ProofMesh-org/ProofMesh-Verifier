//! Reorder display text only after the executor has classified the result.
//! Preserve multiline blocks before either the character or UTF-8 wire cap.
fn header(line: &str) -> Option<bool> {
    let line = line.trim_end_matches(['\r', '\n']);
    let label = line
        .trim_start()
        .split_once(": ")
        .and_then(|(prefix, rest)| {
            let mut fields = prefix.rsplitn(3, ':');
            let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            (fields.next().is_some_and(number)
                && fields.next().is_some_and(number)
                && fields.next().is_some_and(|name| !name.is_empty()))
            .then_some(rest)
        });
    for name in ["error", "warning", "info"] {
        if let Some(tail) = label.unwrap_or(line).strip_prefix(name) {
            if tail.starts_with([':', '('])
                || (label.is_some() && (tail.is_empty() || tail.starts_with(' ')))
            {
                return Some(name == "error");
            }
        }
    }
    None
}

pub(super) fn errors_first(message: &str) -> String {
    let mut errors = String::new();
    let mut other = String::new();
    let mut in_error = false;
    for line in message.split_inclusive('\n') {
        in_error = header(line).unwrap_or(in_error);
        if in_error {
            errors.push_str(line);
        } else {
            other.push_str(line);
        }
    }
    if !errors.is_empty() && !other.is_empty() {
        if !errors.ends_with('\n') {
            errors.push('\n');
        }
        errors.push_str(other.trim_end_matches('\n'));
        errors
    } else {
        message.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_tagged_error_before_multibyte_warning_flood() {
        let warning =
            "<stdin>:2:1: warning: quoted error: bad\n  deprecated \u{4e2d}\u{6587}\n".repeat(200);
        let tail = "<stdin>:2600:1: error(lean.foo): real error\n  line two\n";
        let msg = format!("{warning}{tail}info: more\nerror: second");
        let out = errors_first(&msg);
        assert!(out.starts_with(&format!("{tail}error: second\n{warning}")));
        assert!(out
            .chars()
            .take(300)
            .collect::<String>()
            .contains("real error"));
        assert!(out[..tail.len()].contains("2600:1:"));
    }

    #[test]
    fn no_fabricated_headers_or_reclassification() {
        for msg in [
            "warning: error: quoted\n",
            "  error: indented\n",
            "hello: error: token",
            "",
        ] {
            assert_eq!(errors_first(msg), msg);
        }
        assert_eq!(
            errors_first("warning: w\nX.lean:3:2: error: fail"),
            "X.lean:3:2: error: fail\nwarning: w"
        );
    }
}
