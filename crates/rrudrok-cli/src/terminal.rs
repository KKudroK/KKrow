//! Width-aware display. Only SGR styling can reach the terminal unescaped.

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use unicode_width::UnicodeWidthChar;

static WIDTH: AtomicUsize = AtomicUsize::new(120);

pub fn configure(width: Option<u16>) {
    let width = width
        .map(usize::from)
        .or_else(|| std::env::var("COLUMNS").ok()?.parse().ok())
        .or_else(|| terminal_size::terminal_size().map(|(w, _)| usize::from(w.0)))
        .unwrap_or(120)
        .clamp(40, 500);
    WIDTH.store(width, Ordering::Relaxed);
}

pub fn width() -> usize {
    WIDTH.load(Ordering::Relaxed)
}

pub fn display_safe(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            let mut probe = chars.clone();
            let mut sgr = String::from("\x1b");
            if probe.next() == Some('[') {
                sgr.push('[');
                while let Some(c) = probe.peek().copied() {
                    if c.is_ascii_digit() || c == ';' {
                        sgr.push(c);
                        probe.next();
                    } else {
                        break;
                    }
                }
                if probe.next() == Some('m') {
                    sgr.push('m');
                    out.push_str(&sgr);
                    chars = probe;
                    continue;
                }
            }
            out.push_str("\\u001b");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("    ");
        } else if ch != '\n'
            && (ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        {
            out.push_str(&format!("\\u{:04x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Preserve every character while wrapping Unicode and generated ANSI colors.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let safe = display_safe(text);
    let mut lines = vec![String::new()];
    let mut used = 0;
    let mut chars = safe.chars();
    let mut style = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            let mut sgr = String::from(ch);
            for c in chars.by_ref() {
                sgr.push(c);
                if c == 'm' {
                    break;
                }
            }
            if sgr == "\x1b[0m" || sgr == "\x1b[m" {
                style.clear();
            } else {
                style.push_str(&sgr);
            }
            lines.last_mut().unwrap().push_str(&sgr);
            continue;
        }
        let w = ch.width().unwrap_or(0);
        if ch == '\n' || used + w > width.max(2) {
            if !style.is_empty() {
                lines.last_mut().unwrap().push_str("\x1b[0m");
            }
            lines.push(style.clone());
            used = 0;
            if ch == '\n' {
                continue;
            }
        }
        lines.last_mut().unwrap().push(ch);
        used += w;
    }
    if !style.is_empty() {
        lines.last_mut().unwrap().push_str("\x1b[0m");
    }
    lines
}

pub fn line(args: std::fmt::Arguments<'_>) {
    write_lines(wrap(&args.to_string(), width()));
}

fn write_lines(lines: impl IntoIterator<Item = String>) {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in lines {
        if let Err(error) = writeln!(out, "{line}") {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(0);
            }
            eprintln!("output error: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wraps_wide_text_without_dropping_values_or_leaking_colors() {
        let lines = wrap("\x1b[31m한글token0123456789\x1b[0m", 8);
        assert!(lines.iter().all(|s| crate::render::visible_width(s) <= 8));
        assert_eq!(
            lines
                .iter()
                .map(|s| crate::render::strip_ansi(s))
                .collect::<String>(),
            "한글token0123456789"
        );
        assert!(lines.iter().all(|s| s.ends_with("\x1b[0m")));
    }
    #[test]
    fn terminal_controls_are_visible_and_cannot_execute() {
        let output = display_safe("token\x1b[2J\x1b]52;c;secret\x07\r\u{202e}");
        assert!(!output.contains('\x1b'));
        assert!(!output.contains('\r'));
        assert!(output.contains("secret\\u0007\\r\\u202e"));
    }
}
