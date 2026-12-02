//! The look of `wgmesh dash`: Omarchy's Tokyo Night theme, with the colours of its `colors.toml`
//! (`/usr/share/omarchy/themes/tokyo-night/colors.toml`), rounded borders and an accent on what has the
//! focus.
//!
//! The colours are written as RGB and never detected: the dashboard runs as root, and `sudo` drops
//! `COLORTERM`, by which a terminal says it draws them. Every terminal Omarchy ships draws them.

use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders, Padding};

use super::model::Tone;

/// `background`: the dashboard's ground.
pub(crate) const BACKGROUND: Color = Color::Rgb(0x1A, 0x1B, 0x26);
/// `lighter_background`: popups and the bar.
pub(crate) const RAISED: Color = Color::Rgb(0x24, 0x28, 0x3B);
/// `selection`: the selected row.
pub(crate) const SELECTION: Color = Color::Rgb(0x29, 0x2E, 0x42);
/// `muted`: borders without the focus.
pub(crate) const MUTED: Color = Color::Rgb(0x41, 0x48, 0x68);
/// `foreground`: text.
pub(crate) const FOREGROUND: Color = Color::Rgb(0xA9, 0xB1, 0xD6);
/// `dark_foreground`: labels, hints and what is absent.
pub(crate) const DIM: Color = Color::Rgb(0x56, 0x5F, 0x89);
/// `bright_foreground`: values that matter.
pub(crate) const BRIGHT: Color = Color::Rgb(0xC0, 0xCA, 0xF5);
/// `accent` and `blue`: the focus, titles and keys.
pub(crate) const ACCENT: Color = Color::Rgb(0x7A, 0xA2, 0xF7);
/// `bright_magenta`: the product's name and the selected tab.
pub(crate) const MAGENTA: Color = Color::Rgb(0xBB, 0x9A, 0xF7);
/// `bright_cyan`: numbers and addresses.
pub(crate) const CYAN: Color = Color::Rgb(0x0D, 0xB9, 0xD7);
/// `green`: what is as it should be.
pub(crate) const GREEN: Color = Color::Rgb(0x9E, 0xCE, 0x6A);
/// `yellow`: what is worth a look.
pub(crate) const YELLOW: Color = Color::Rgb(0xE0, 0xAF, 0x68);
/// `bright_yellow`: what is about to need a hand.
pub(crate) const ORANGE: Color = Color::Rgb(0xFF, 0x9E, 0x64);
/// `red`: what is wrong.
pub(crate) const RED: Color = Color::Rgb(0xF7, 0x76, 0x8E);

/// The ground every widget is drawn on.
pub(crate) fn base() -> Style {
    Style::new().fg(FOREGROUND).bg(BACKGROUND)
}

/// A value of the given tone.
pub(crate) fn tone(tone: Tone) -> Style {
    let color = match tone {
        Tone::Plain => BRIGHT,
        Tone::Dim => DIM,
        Tone::Accent => CYAN,
        Tone::Good => GREEN,
        Tone::Warn => YELLOW,
        Tone::Soon => ORANGE,
        Tone::Bad => RED,
    };
    Style::new().fg(color)
}

/// A label before a value.
pub(crate) fn label() -> Style {
    Style::new().fg(DIM)
}

/// A key in the bar and in the help.
pub(crate) fn key() -> Style {
    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
}

/// A rounded border, in the accent when it has the focus.
pub(crate) fn frame(focused: bool) -> Block<'static> {
    Block::new()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(if focused { ACCENT } else { MUTED }))
        .padding(Padding::horizontal(1))
        .style(base())
}

/// A card: a rounded border with its title, both in the accent when it has the focus.
pub(crate) fn card(title: &str, focused: bool) -> Block<'_> {
    frame(focused).title(format!(" {title} ")).title_style(
        Style::new()
            .fg(if focused { ACCENT } else { FOREGROUND })
            .add_modifier(Modifier::BOLD),
    )
}

/// A popup: a card on the raised ground.
pub(crate) fn popup(title: &str) -> Block<'_> {
    card(title, true).style(Style::new().fg(FOREGROUND).bg(RAISED))
}
