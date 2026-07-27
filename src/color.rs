//! ANSI color handling for the `tl list` table.
//!
//! A [`ColorSpec`] describes how to paint a piece of text: a foreground and
//! background color from the 256-color palette plus a set of modifiers (bold,
//! blink, …). Specs are written as `foreground,background,modifier`, e.g.
//! `red,yellow,bold` or `196,238,underline`. Colors may be named (`black`,
//! `red`, `bright_blue`, …) or a numeric 256-color index.

use anyhow::{bail, Result};

/// Map a color name to its 256-color palette index, or `None` when unknown.
///
/// # Arguments
///
/// * `name` — a color name like `red` or `bright_blue`.
///
/// # Returns
///
/// The palette index (0–255) for named colors; numeric strings parse as
/// themselves.
pub fn color_index(name: &str) -> Option<u8> {
    match name {
        "black" => Some(0),
        "red" => Some(1),
        "green" => Some(2),
        "yellow" => Some(3),
        "blue" => Some(4),
        "magenta" => Some(5),
        "cyan" => Some(6),
        "white" => Some(7),
        "bright_black" | "gray" | "grey" => Some(8),
        "bright_red" => Some(9),
        "bright_green" => Some(10),
        "bright_yellow" => Some(11),
        "bright_blue" => Some(12),
        "bright_magenta" => Some(13),
        "bright_cyan" => Some(14),
        "bright_white" => Some(15),
        _ => name.parse::<u8>().ok(),
    }
}

/// Map a modifier name to its ANSI SGR code, or `None` when unknown.
///
/// # Arguments
///
/// * `name` — a modifier name like `bold` or `blink`.
///
/// # Returns
///
/// The SGR code for the modifier.
pub fn modifier_code(name: &str) -> Option<u8> {
    match name {
        "bold" => Some(1),
        "dim" => Some(2),
        "italic" => Some(3),
        "underline" => Some(4),
        "blink" => Some(5),
        "reverse" => Some(7),
        "hidden" => Some(8),
        "strikethrough" => Some(9),
        _ => None,
    }
}

/// A color + modifier specification used to paint a table cell.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ColorSpec {
    /// Foreground palette index (0–255).
    fg: Option<u8>,
    /// Background palette index (0–255).
    bg: Option<u8>,
    /// ANSI SGR modifier codes (bold, blink, …).
    modifiers: Vec<u8>,
}

impl ColorSpec {
    /// Parse a `foreground,background,modifier` specification.
    ///
    /// Colors may be named or numeric 256-color indices; modifiers are words
    /// like `bold`, `dim`, `italic`, `underline`, `blink`, `reverse`,
    /// `hidden` and `strikethrough`. An empty spec yields the default (no
    /// color). At most two colors are allowed (foreground then background).
    ///
    /// # Arguments
    ///
    /// * `spec` — the comma-separated specification.
    ///
    /// # Returns
    ///
    /// The parsed [`ColorSpec`], or an error on an unknown token.
    pub fn parse(spec: &str) -> Result<Self> {
        let mut out = ColorSpec::default();
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some(code) = modifier_code(part) {
                out.modifiers.push(code);
            } else if let Some(code) = color_index(part) {
                if out.fg.is_none() {
                    out.fg = Some(code);
                } else if out.bg.is_none() {
                    out.bg = Some(code);
                } else {
                    bail!("too many colors in `{spec}`");
                }
            } else {
                bail!("unknown color or modifier `{part}` in `{spec}`");
            }
        }
        Ok(out)
    }

    /// Whether this spec paints nothing (no color and no modifier).
    ///
    /// # Returns
    ///
    /// `true` when painting has no effect.
    pub fn is_default(&self) -> bool {
        self.fg.is_none() && self.bg.is_none() && self.modifiers.is_empty()
    }

    /// Paint `text` with this spec, wrapping it in ANSI escape codes.
    ///
    /// A default spec returns the text unchanged.
    ///
    /// # Arguments
    ///
    /// * `text` — the text to paint.
    ///
    /// # Returns
    ///
    /// The painted text.
    pub fn paint(&self, text: &str) -> String {
        if self.is_default() {
            return text.to_string();
        }
        let mut codes: Vec<String> = Vec::new();
        if let Some(fg) = self.fg {
            codes.push(format!("38;5;{fg}"));
        }
        if let Some(bg) = self.bg {
            codes.push(format!("48;5;{bg}"));
        }
        codes.extend(self.modifiers.iter().map(|m| m.to_string()));
        format!("\x1b[{}m{}\x1b[0m", codes.join(";"), text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_index_maps_names_and_numbers() {
        assert_eq!(color_index("red"), Some(1));
        assert_eq!(color_index("bright_blue"), Some(12));
        assert_eq!(color_index("196"), Some(196));
        assert_eq!(color_index("256"), None);
        assert_eq!(color_index("nope"), None);
    }

    #[test]
    fn modifier_code_maps_names() {
        assert_eq!(modifier_code("bold"), Some(1));
        assert_eq!(modifier_code("blink"), Some(5));
        assert_eq!(modifier_code("nope"), None);
    }

    #[test]
    fn spec_parses_foreground_background_modifier() {
        let spec = ColorSpec::parse("red,yellow,bold").expect("parse");
        assert_eq!(spec.fg, Some(1));
        assert_eq!(spec.bg, Some(3));
        assert_eq!(spec.modifiers, vec![1]);
    }

    #[test]
    fn spec_parses_256_colors_and_whitespace() {
        let spec = ColorSpec::parse(" 196 , 238 , underline ").expect("parse");
        assert_eq!(spec.fg, Some(196));
        assert_eq!(spec.bg, Some(238));
        assert_eq!(spec.modifiers, vec![4]);
    }

    #[test]
    fn spec_empty_is_default() {
        assert!(ColorSpec::parse("").expect("parse").is_default());
        assert!(ColorSpec::parse(" , ").expect("parse").is_default());
    }

    #[test]
    fn spec_rejects_too_many_colors() {
        assert!(ColorSpec::parse("red,green,blue").is_err());
    }

    #[test]
    fn spec_rejects_unknown_token() {
        assert!(ColorSpec::parse("chartreuse").is_err());
    }

    #[test]
    fn paint_wraps_in_ansi() {
        let spec = ColorSpec::parse("red,bold").expect("parse");
        assert_eq!(spec.paint("hi"), "\x1b[38;5;1;1mhi\x1b[0m");
    }

    #[test]
    fn paint_default_returns_text() {
        let spec = ColorSpec::default();
        assert_eq!(spec.paint("hi"), "hi");
    }
}
