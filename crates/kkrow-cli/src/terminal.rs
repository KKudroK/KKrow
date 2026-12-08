//! Width-aware display. Only SGR styling can reach the terminal unescaped.

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use unicode_width::UnicodeWidthChar;

static EXPLICIT_WIDTH: AtomicUsize = AtomicUsize::new(0);

pub fn configure(width: Option<u16>) {
    EXPLICIT_WIDTH.store(
        width.map(|w| usize::from(w).clamp(40, 500)).unwrap_or(0),
        Ordering::Relaxed,
    );
}

pub fn explicit_width() -> Option<usize> {
    let explicit = EXPLICIT_WIDTH.load(Ordering::Relaxed);
    (explicit > 0).then_some(explicit)
}

pub fn width() -> usize {
    if let Some(explicit) = explicit_width() {
        return explicit;
    }
    terminal_size::terminal_size()
        .map(|(w, _)| usize::from(w.0))
        .or_else(|| std::env::var("COLUMNS").ok().and_then(|v| v.parse().ok()))
        .unwrap_or(120)
        .clamp(40, 500)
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

/// Preserve every character while wrapping Unicode and generated ANSI colors,
/// preferring whitespace boundaries so short tokens are not split mid-word.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let limit = width.max(2);
    let safe = display_safe(text);
    let mut lines = vec![String::new()];
    let mut used = 0usize;
    let mut chars = safe.chars();
    let mut style = String::new();
    let mut last_break: Option<(usize, usize, String)> = None;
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
        if ch == '\n' {
            if !style.is_empty() {
                lines.last_mut().unwrap().push_str("\x1b[0m");
            }
            lines.push(style.clone());
            used = 0;
            last_break = None;
            continue;
        }
        if used + w > limit {
            if !ch.is_whitespace() {
                if let Some((byte_idx, break_width, break_style)) = last_break.take() {
                    let tail_width = used - break_width;
                    if tail_width + w <= limit {
                        let current = lines.last_mut().unwrap();
                        let tail = current.split_off(byte_idx);
                        if !break_style.is_empty() {
                            current.push_str("\x1b[0m");
                        }
                        let mut next_line = break_style;
                        next_line.push_str(&tail);
                        next_line.push(ch);
                        lines.push(next_line);
                        used = tail_width + w;
                        continue;
                    }
                }
            }
            if !style.is_empty() {
                lines.last_mut().unwrap().push_str("\x1b[0m");
            }
            lines.push(style.clone());
            used = 0;
            last_break = None;
        }
        let current = lines.last_mut().unwrap();
        current.push(ch);
        used += w;
        if ch == ' ' {
            last_break = Some((current.len(), used, style.clone()));
        }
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
    #[test]
    fn wraps_at_word_boundary_instead_of_splitting_status_word() {
        let lines = wrap("CLUSTER ANALYZE COMPLETE  status=complete", 40);
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|s| crate::render::visible_width(s) <= 40));
        assert_eq!(lines[1], "status=complete");
        assert_eq!(lines.concat(), "CLUSTER ANALYZE COMPLETE  status=complete");
    }
}
