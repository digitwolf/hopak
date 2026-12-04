//! Drawing the Graph tab of `hopak dash`: the graph of [`super::graph`] in layers from the top, each node a
//! small rounded box, each edge a line coloured by how it reads, a strip that says what is selected, and a
//! legend.
//!
//! Where everything goes is a pure function of the graph, the selection, the area and the kind of box
//! ([`Scene::new`]), so the tests check it without a terminal. This computer stands alone at the top, in the
//! middle. The layers below are laid out as a tree, each node over the nodes that hang from it, so that no
//! two lines cross; when they are wider than the screen they scroll together around the selection, and a
//! layer with nodes out of sight says how many with `‹` and `›` at its edges. When the layers are taller
//! than the screen, those around the selection are shown, with `▲` and `▼` for the others. A box that does
//! not fit whole is not drawn.
//!
//! A detailed box adds the node's mesh IPv4 address and what this computer sent to it and received from it
//! (TX and RX, in all and per second, from this computer's side of its peer). An edge that carried traffic
//! over the last interval is drawn heavy.

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Padding, Paragraph, Wrap};

use super::graph::{Graph, LinkState, Node, NodeKind};
use super::model::Tone;
use super::theme;

/// Columns between two boxes of a layer.
const GAP: i32 = 2;
/// Columns kept at each side for the `‹` and `›` marks when the layers are wider than the screen.
const MARGIN: i32 = 4;
/// The narrowest and the widest inside of a compact box, in columns.
const COMPACT_INNER: (i32, i32) = (8, 16);
/// The same of a detailed box, which holds two lines of traffic.
const DETAILED_INNER: (i32, i32) = (8, 28);
/// The rows of a compact box and the rows between two layers, from the roomiest.
const COMPACT_ROWS: [(i32, i32); 4] = [(4, 3), (4, 2), (4, 1), (3, 1)];
/// The same for detailed boxes.
const DETAILED_ROWS: [(i32, i32); 3] = [(6, 3), (6, 2), (6, 1)];
/// The widths from which the legend has room for more words.
const LEGEND: (u16, u16) = (110, 145);

/// How the boxes of the graph are drawn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Boxes {
    /// Detailed where they fit, compact otherwise.
    #[default]
    Auto,
    /// The name and what the node is.
    Compact,
    /// Also its address, and its traffic in all and per second.
    Detailed,
}

fn int(count: usize) -> i32 {
    i32::try_from(count).unwrap_or(i32::MAX)
}

/// The width of `text` on the screen.
fn width(text: &str) -> i32 {
    int(Span::raw(text).width())
}

/// `text` cut to `columns`, with `…` where it was cut.
fn fit(text: &str, columns: i32) -> String {
    if width(text) <= columns {
        return text.to_owned();
    }
    let mut cut = String::new();
    let mut used: i32 = 0;
    for c in text.chars() {
        let mut buffer = [0_u8; 4];
        let wide = width(c.encode_utf8(&mut buffer));
        if used.saturating_add(wide) > columns.saturating_sub(1) {
            break;
        }
        used = used.saturating_add(wide);
        cut.push(c);
    }
    cut.push('…');
    cut
}

/// The lines of a node's box under its name, each with its style: what it is, and when `detailed` its
/// address, its traffic in all and its traffic now.
fn lines(node: &Node, detailed: bool) -> Vec<(String, Style)> {
    let (caption, tone) = node.caption();
    let style = if node.hub && node.kind() != NodeKind::This {
        Style::new().fg(theme::MAGENTA)
    } else {
        theme::tone(tone)
    };
    if !detailed {
        return vec![(caption, style)];
    }
    let caption = match node.v4 {
        Some(v4) => format!("{caption} · {v4}"),
        None => caption,
    };
    let dim = theme::tone(Tone::Dim);
    let totals = match (node.totals_line(), node.unseen_here()) {
        (Some(line), _) => (line, theme::tone(Tone::Plain)),
        (None, true) => ("no traffic seen here".to_owned(), dim),
        (None, false) => ("-".to_owned(), dim),
    };
    let moving = node.rate.is_some_and(|(rx, tx)| rx > 0 || tx > 0);
    let rate = match node.rate_line() {
        Some(line) if moving => (line, theme::tone(Tone::Good)),
        Some(line) => (line, dim),
        None if node.totals.is_some() => ("measuring…".to_owned(), dim),
        None => (String::new(), dim),
    };
    vec![(caption, style), totals, rate]
}

/// The columns the inside of a node's box needs.
fn inner_width(node: &Node, detailed: bool) -> i32 {
    lines(node, detailed)
        .iter()
        .map(|(text, _)| width(text))
        .fold(width(&node.label()).saturating_add(2), i32::max)
}

/// A layer of the scene: its first row, whether it is in sight, and how many of its nodes are out of sight
/// on each side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Band {
    /// The first row of its boxes.
    pub(crate) y: i32,
    /// Whether the layer is drawn.
    pub(crate) shown: bool,
    /// Nodes out of sight on the left.
    pub(crate) left: usize,
    /// Nodes out of sight on the right.
    pub(crate) right: usize,
}

/// One edge of a connector: the child's column, or a column just past the view on its side when the child is
/// out of sight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct End {
    child: usize,
    x: i32,
    shown: bool,
    state: LinkState,
    /// Whether it carried traffic over the last interval.
    live: bool,
}

/// The lines from a node to the nodes that hang from it: a stem from its box, a bar along the row under it,
/// and a drop into each child's box.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bus {
    /// The row under the parent's box.
    row: i32,
    /// The rows between that row and the children's boxes.
    drops: i32,
    /// The parent's middle column, or a column just past the view on its side when it is out of sight.
    stem: i32,
    /// Whether the parent's box is drawn.
    stem_shown: bool,
    ends: Vec<End>,
}

/// Where the layers go in a height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rows {
    /// The rows of a box.
    box_height: i32,
    /// The rows between two layers.
    gap: i32,
    /// The rows above the first layer shown.
    top: i32,
    /// The first layer shown.
    first: usize,
    /// How many layers are shown.
    count: usize,
}

/// Where `layers` go in `height`: all of them, as roomy as fits, with up to three rows of air above when
/// there is room to spare; or, when they do not fit, as many as fit around `focus`, the selected node's
/// layer, with the one above it where there is room.
fn rows(layers: usize, height: u16, detailed: bool, focus: usize) -> Rows {
    let sizes: &[(i32, i32)] = if detailed { &DETAILED_ROWS } else { &COMPACT_ROWS };
    let height = i32::from(height);
    let need = |count: i32, (box_height, gap): (i32, i32)| {
        count
            .saturating_mul(box_height)
            .saturating_add(count.saturating_sub(1).max(0).saturating_mul(gap))
    };
    for size in sizes {
        let need = need(int(layers), *size);
        if need <= height {
            return Rows {
                box_height: size.0,
                gap: size.1,
                top: (height.saturating_sub(need) / 4).min(3),
                first: 0,
                count: layers,
            };
        }
    }
    let (box_height, gap) = sizes.last().copied().unwrap_or((3, 1));
    let count = usize::try_from(height.saturating_add(gap) / box_height.saturating_add(gap))
        .unwrap_or(0)
        .max(1)
        .min(layers);
    Rows {
        box_height,
        gap,
        top: 0,
        first: (focus + 1)
            .saturating_sub(count)
            .min(layers.saturating_sub(count)),
        count,
    }
}

/// The width of every box below this computer: room for the longest name and lines, within bounds.
fn box_width(graph: &Graph, detailed: bool) -> i32 {
    let (least, most) = if detailed { DETAILED_INNER } else { COMPACT_INNER };
    let inner = graph
        .nodes
        .iter()
        .skip(1)
        .map(|node| inner_width(node, detailed))
        .max()
        .unwrap_or(least);
    inner.max(least).min(most).saturating_add(4)
}

/// The columns a node and the nodes below it take.
fn span(graph: &Graph, index: usize, box_width: i32) -> i32 {
    let Some(node) = graph.node(index) else {
        return box_width;
    };
    box_width.max(row_width(graph, &node.children, box_width))
}

/// The columns a row of nodes and the nodes below them take, with the gaps between them.
fn row_width(graph: &Graph, nodes: &[usize], box_width: i32) -> i32 {
    nodes
        .iter()
        .map(|index| span(graph, *index, box_width))
        .fold(None, |total: Option<i32>, span| {
            Some(
                total
                    .map(|total| total.saturating_add(GAP).saturating_add(span))
                    .unwrap_or(span),
            )
        })
        .unwrap_or(0)
}

/// Places the node at `index` and those below it from column `start` of the tree, each over the nodes that
/// hang from it.
fn place(graph: &Graph, index: usize, start: i32, box_width: i32, xs: &mut [Option<i32>]) {
    let Some(node) = graph.node(index) else {
        return;
    };
    let total = span(graph, index, box_width);
    if let Some(slot) = xs.get_mut(index) {
        *slot = Some(start.saturating_add(total.saturating_sub(box_width) / 2));
    }
    let below = row_width(graph, &node.children, box_width);
    let mut at = start.saturating_add(total.saturating_sub(below) / 2);
    for child in &node.children {
        place(graph, *child, at, box_width, xs);
        at = at
            .saturating_add(span(graph, *child, box_width))
            .saturating_add(GAP);
    }
}

fn rect(x: i32, y: i32, width: i32, height: i32) -> Option<Rect> {
    Some(Rect::new(
        u16::try_from(x).ok()?,
        u16::try_from(y).ok()?,
        u16::try_from(width).ok()?,
        u16::try_from(height).ok()?,
    ))
}

/// The number of layers of a graph.
fn layers(graph: &Graph) -> usize {
    graph
        .nodes
        .iter()
        .map(|node| node.layer)
        .max()
        .map(|layer| layer + 1)
        .unwrap_or(0)
}

/// Whether detailed boxes fit in `area`: every layer in its height, and the widest row, or at least three
/// boxes, across it.
pub(crate) fn fits_detailed(graph: &Graph, area: Rect) -> bool {
    let layers = layers(graph);
    let box_width = box_width(graph, true);
    let total = graph
        .nodes
        .first()
        .map(|root| row_width(graph, &root.children, box_width))
        .unwrap_or(0);
    let columns = i32::from(area.width);
    let three = box_width.saturating_mul(3).saturating_add(2 * GAP + 2 * MARGIN);
    rows(layers, area.height, true, 0).count == layers && (total <= columns || three <= columns)
}

/// Where everything of the graph goes in an area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scene {
    /// Each node's box, in the graph's order; `None` for one out of sight.
    pub(crate) boxes: Vec<Option<Rect>>,
    /// Each layer.
    pub(crate) bands: Vec<Band>,
    /// The rows of a box: 6 when detailed, 4 with its caption, 3 without.
    pub(crate) box_height: i32,
    /// Whether the boxes are detailed.
    detailed: bool,
    /// The columns the layers below this computer are drawn in, the end excluded.
    view: (i32, i32),
    buses: Vec<Bus>,
}

impl Scene {
    /// Lays out `graph` in `area`, scrolled around the node at `selected`, in boxes that are `detailed` or
    /// compact.
    pub(crate) fn new(graph: &Graph, selected: usize, area: Rect, detailed: bool) -> Self {
        let count = graph.nodes.len();
        let focus = graph.node(selected).map(|node| node.layer).unwrap_or(0);
        let rows = rows(layers(graph), area.height, detailed, focus);
        let box_width = box_width(graph, detailed);
        let mut xs = vec![None; count];
        let mut total = 0;
        if let Some(root) = graph.nodes.first() {
            let mut start = 0;
            for child in &root.children {
                place(graph, *child, start, box_width, &mut xs);
                start = start
                    .saturating_add(span(graph, *child, box_width))
                    .saturating_add(GAP);
            }
            total = row_width(graph, &root.children, box_width);
        }
        let (left, columns) = (i32::from(area.x), i32::from(area.width));
        // This computer and the layers below share one middle column, so that a lone peer hangs straight
        // under it.
        let middle = left.saturating_add(columns / 2);
        let (view, shift) = if total <= columns {
            (
                (left, left.saturating_add(columns)),
                middle.saturating_sub(total / 2),
            )
        } else {
            let margin = if columns >= 2 * MARGIN + box_width {
                MARGIN
            } else {
                0
            };
            let shown = columns - 2 * margin;
            // This computer is drawn apart, so with it selected the layers below show its first peer: on a
            // member, the hub, which sits over the middle of its devices.
            let first = graph
                .nodes
                .first()
                .and_then(|root| root.children.first())
                .and_then(|child| xs.get(*child).copied().flatten());
            let focus = xs
                .get(selected)
                .copied()
                .flatten()
                .or(first)
                .map(|x| x.saturating_add(box_width / 2))
                .unwrap_or(0);
            let offset = focus.saturating_sub(shown / 2).max(0).min(total - shown);
            let start = left.saturating_add(margin);
            ((start, start.saturating_add(shown)), start.saturating_sub(offset))
        };
        let bands: Vec<Band> = (0..layers(graph))
            .map(|layer| {
                let shown = layer >= rows.first && layer < rows.first + rows.count;
                let y = i32::from(area.y).saturating_add(rows.top).saturating_add(
                    int(layer.saturating_sub(rows.first))
                        .saturating_mul(rows.box_height.saturating_add(rows.gap)),
                );
                Band {
                    y,
                    shown,
                    ..Band::default()
                }
            })
            .collect();
        let mut scene = Self {
            boxes: vec![None; count],
            bands,
            box_height: rows.box_height,
            detailed,
            view,
            buses: Vec::new(),
        };
        scene.place_boxes(graph, &xs, shift, box_width, area);
        scene.buses = scene.connect(graph, &xs, shift, box_width, rows.gap, i32::from(area.bottom()));
        scene
    }

    /// Gives each node in sight its box, and counts those out of sight on each side of their layer.
    fn place_boxes(&mut self, graph: &Graph, xs: &[Option<i32>], shift: i32, box_width: i32, area: Rect) {
        let (left, columns) = (i32::from(area.x), i32::from(area.width));
        let bottom = i32::from(area.bottom());
        let box_height = self.box_height;
        let fits = |band: &Band| band.shown && band.y.saturating_add(box_height) <= bottom;
        if let (Some(root), Some(slot), Some(band)) =
            (graph.nodes.first(), self.boxes.first_mut(), self.bands.first())
        {
            let root_width = inner_width(root, self.detailed)
                .saturating_add(4)
                .max(box_width)
                .min(columns);
            let x = left.saturating_add(columns / 2).saturating_sub(root_width / 2);
            if fits(band) {
                *slot = rect(x, band.y, root_width, box_height);
            }
        }
        for (index, node) in graph.nodes.iter().enumerate().skip(1) {
            let (Some(Some(x)), Some(band)) = (xs.get(index), self.bands.get_mut(node.layer)) else {
                continue;
            };
            if !band.shown {
                continue;
            }
            let x = shift.saturating_add(*x);
            if x < self.view.0 {
                band.left += 1;
            } else if x.saturating_add(box_width) > self.view.1 {
                band.right += 1;
            } else if let Some(slot) = self.boxes.get_mut(index)
                && fits(band)
            {
                *slot = rect(x, band.y, box_width, box_height);
            }
        }
    }

    /// The column an edge meets the node at `index` in: its middle when its box is drawn, otherwise just
    /// past the view on the side it is on.
    fn anchor(&self, index: usize, virtual_x: Option<i32>, shift: i32, box_width: i32) -> (i32, bool) {
        if let Some(Some(drawn)) = self.boxes.get(index) {
            return (
                i32::from(drawn.x).saturating_add(i32::from(drawn.width) / 2),
                true,
            );
        }
        let x = virtual_x.map(|x| shift.saturating_add(x)).unwrap_or(self.view.0);
        if x < self.view.0 {
            (self.view.0.saturating_sub(1), false)
        } else if x.saturating_add(box_width) > self.view.1 {
            (self.view.1, false)
        } else {
            (x.saturating_add(box_width / 2), false)
        }
    }

    /// The connectors of every node in sight with an edge below it that is at least partly in sight.
    fn connect(
        &self,
        graph: &Graph,
        xs: &[Option<i32>],
        shift: i32,
        box_width: i32,
        gap: i32,
        bottom: i32,
    ) -> Vec<Bus> {
        let mut buses = Vec::new();
        for (index, node) in graph.nodes.iter().enumerate() {
            let Some(band) = self.bands.get(node.layer).filter(|band| band.shown) else {
                continue;
            };
            let ends: Vec<End> = node
                .children
                .iter()
                .filter_map(|child| {
                    let below = graph.node(*child)?;
                    let state = below.state()?;
                    let (x, shown) = self.anchor(*child, xs.get(*child).copied().flatten(), shift, box_width);
                    Some(End {
                        child: *child,
                        x,
                        shown,
                        state,
                        live: below.live(),
                    })
                })
                .collect();
            let (stem, stem_shown) = self.anchor(index, xs.get(index).copied().flatten(), shift, box_width);
            let row = band.y.saturating_add(self.box_height);
            if ends.is_empty() || row >= bottom || !(stem_shown || ends.iter().any(|end| end.shown)) {
                continue;
            }
            buses.push(Bus {
                row,
                drops: gap.saturating_sub(1),
                stem,
                stem_shown,
                ends,
            });
        }
        buses
    }

    /// Draws the scene: boxes, lines, and the marks of what is out of sight.
    pub(crate) fn draw(&self, frame: &mut Frame<'_>, graph: &Graph, selected: usize, area: Rect) {
        for (index, node) in graph.nodes.iter().enumerate() {
            if let Some(Some(drawn)) = self.boxes.get(index) {
                draw_box(frame, node, *drawn, index == selected, self.detailed);
            }
        }
        let buffer = frame.buffer_mut();
        for bus in &self.buses {
            self.draw_bus(buffer, bus, area);
        }
        let mark = Style::new().fg(theme::ACCENT).add_modifier(Modifier::BOLD);
        let middle = self.box_height / 2;
        for band in self.bands.iter().filter(|band| band.shown) {
            let y = band.y.saturating_add(middle);
            if band.left > 0 {
                put_str(
                    buffer,
                    area,
                    i32::from(area.x),
                    y,
                    &format!("‹{}", band.left),
                    mark,
                );
            }
            if band.right > 0 {
                let text = format!("{}›", band.right);
                let x = i32::from(area.right()).saturating_sub(width(&text));
                put_str(buffer, area, x, y, &text, mark);
            }
        }
        let above = self.bands.iter().take_while(|band| !band.shown).count();
        let below = self.bands.iter().rev().take_while(|band| !band.shown).count();
        if above > 0 {
            put_str(
                buffer,
                area,
                i32::from(area.x),
                i32::from(area.y),
                &format!("▲{above}"),
                mark,
            );
        }
        if below > 0 {
            let y = i32::from(area.bottom()).saturating_sub(1);
            put_str(buffer, area, i32::from(area.x), y, &format!("▼{below}"), mark);
        }
    }

    fn draw_bus(&self, buffer: &mut Buffer, bus: &Bus, area: Rect) {
        let anchors = bus.ends.iter().map(|end| end.x).chain([bus.stem]);
        let (Some(low), Some(high)) = (anchors.clone().min(), anchors.max()) else {
            return;
        };
        let through = |x: i32| {
            bus.ends
                .iter()
                .filter(move |end| bus.stem.min(end.x) <= x && x <= bus.stem.max(end.x))
        };
        for x in low.max(self.view.0)..=high.min(self.view.1.saturating_sub(1)) {
            let Some(state) = through(x).map(|end| end.state).max() else {
                continue;
            };
            let sides = side(bus.stem_shown && x == bus.stem, UP)
                | side(bus.ends.iter().any(|end| end.shown && end.x == x), DOWN)
                | side(x > low, LEFT)
                | side(x < high, RIGHT);
            let glyph = joint(sides, state == LinkState::Roster, through(x).any(|end| end.live));
            put(buffer, area, x, bus.row, glyph, line_style(state));
        }
        if bus.stem_shown
            && let Some(state) = bus.ends.iter().map(|end| end.state).max()
        {
            put(
                buffer,
                area,
                bus.stem,
                bus.row.saturating_sub(1),
                "┬",
                line_style(state),
            );
        }
        for end in bus.ends.iter().filter(|end| end.shown) {
            let vertical = joint(UP | DOWN, end.state == LinkState::Roster, end.live);
            for drop in 1..=bus.drops {
                put(
                    buffer,
                    area,
                    end.x,
                    bus.row.saturating_add(drop),
                    vertical,
                    line_style(end.state),
                );
            }
            if let Some(Some(child)) = self.boxes.get(end.child) {
                put(
                    buffer,
                    area,
                    end.x,
                    i32::from(child.y),
                    "┴",
                    line_style(end.state),
                );
            }
        }
    }
}

/// A side a line leaves a cell by, as a bit of the set [`joint`] takes.
const UP: u8 = 1;
const DOWN: u8 = 2;
const LEFT: u8 = 4;
const RIGHT: u8 = 8;

/// The side a line leaves by when `on`, and none otherwise.
fn side(on: bool, side: u8) -> u8 {
    if on { side } else { 0 }
}

/// The box-drawing character that joins the sides in `sides`: a straight line dotted when it is known from
/// the roster alone, and heavy when it carries traffic now.
fn joint(sides: u8, dotted: bool, heavy: bool) -> &'static str {
    match (sides, dotted, heavy) {
        (15, _, _) => "┼",
        (7, _, _) => "┤",
        (11, _, _) => "├",
        (3, true, _) => "┆",
        (3, false, true) => "┃",
        (3, false, false) => "│",
        (13, _, _) => "┴",
        (5, _, _) => "╯",
        (9, _, _) => "╰",
        (1, _, _) => "╵",
        (14, _, _) => "┬",
        (6, _, _) => "╮",
        (10, _, _) => "╭",
        (2, _, _) => "╷",
        (12, true, _) => "┄",
        (12, false, true) => "━",
        (12, false, false) => "─",
        (4, _, _) => "╴",
        (8, _, _) => "╶",
        _ => " ",
    }
}

/// The colour of a line that reads `state`.
fn line_color(state: LinkState) -> Color {
    match state {
        LinkState::Fresh => theme::GREEN,
        LinkState::Stale => theme::YELLOW,
        LinkState::Never => theme::RED,
        LinkState::Roster => theme::DIM,
    }
}

fn line_style(state: LinkState) -> Style {
    Style::new().fg(line_color(state))
}

/// Writes one symbol at a column and row of `area`, if they are in it.
fn put(buffer: &mut Buffer, area: Rect, x: i32, y: i32, symbol: &str, style: Style) {
    let (Ok(x), Ok(y)) = (u16::try_from(x), u16::try_from(y)) else {
        return;
    };
    if !area.contains((x, y).into()) {
        return;
    }
    if let Some(cell) = buffer.cell_mut((x, y)) {
        cell.set_symbol(symbol).set_style(style);
    }
}

/// Writes `text`, a character a column, from a column and row of `area`, as far as it is in it.
fn put_str(buffer: &mut Buffer, area: Rect, x: i32, y: i32, text: &str, style: Style) {
    let mut buffer_char = [0_u8; 4];
    for (column, c) in (x..).zip(text.chars()) {
        put(buffer, area, column, y, c.encode_utf8(&mut buffer_char), style);
    }
}

/// The mark before a node's name: this computer, or how its edge reads.
fn dot(node: &Node) -> (&'static str, Color) {
    if node.kind() == NodeKind::This {
        return ("◆", theme::GREEN);
    }
    match node.state() {
        Some(LinkState::Fresh) => ("●", theme::GREEN),
        Some(LinkState::Stale) => ("◐", theme::YELLOW),
        Some(LinkState::Never) => ("○", theme::RED),
        Some(LinkState::Roster) => ("○", theme::DIM),
        None => ("?", theme::DIM),
    }
}

fn draw_box(frame: &mut Frame<'_>, node: &Node, area: Rect, selected: bool, detailed: bool) {
    let (border, ground) = if selected {
        (theme::ACCENT, theme::SELECTION)
    } else {
        (theme::MUTED, theme::BACKGROUND)
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border))
        .padding(Padding::horizontal(1))
        .style(Style::new().fg(theme::FOREGROUND).bg(ground));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let columns = i32::from(inner.width);
    let (mark, color) = dot(node);
    let mut name = Style::new().fg(theme::BRIGHT);
    if selected {
        name = name.add_modifier(Modifier::BOLD);
    }
    let mut text = vec![Line::from(vec![
        Span::styled(mark, Style::new().fg(color)),
        Span::raw(" "),
        Span::styled(fit(&node.label(), columns.saturating_sub(2)), name),
    ])];
    text.extend(
        lines(node, detailed)
            .into_iter()
            .map(|(line, style)| Line::from(Span::styled(fit(&line, columns), style))),
    );
    frame.render_widget(Paragraph::new(text), inner);
}

/// Draws the Graph tab in `area`: the graph in its card in `boxes`, the strip of the selected node and the
/// legend. Whether the boxes came out detailed.
pub(crate) fn draw_graph(
    frame: &mut Frame<'_>,
    graph: &Graph,
    selected: usize,
    area: Rect,
    boxes: Boxes,
) -> bool {
    let [card, strip, legend_area] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(1), Constraint::Length(1)]).areas(area);
    let block = theme::card("Graph: the mesh as this computer sees it", true);
    let inner = block.inner(card);
    frame.render_widget(block, card);
    let detailed = match boxes {
        Boxes::Auto => fits_detailed(graph, inner),
        Boxes::Compact => false,
        Boxes::Detailed => true,
    };
    if graph.nodes.is_empty() {
        let text = "This computer is in no mesh yet, so there is nothing to draw. Space opens the menu: \
                    create a mesh, or join one with a join token.";
        frame.render_widget(
            Paragraph::new(Span::styled(text, theme::tone(Tone::Warn))).wrap(Wrap { trim: true }),
            inner,
        );
    } else {
        Scene::new(graph, selected, inner, detailed).draw(frame, graph, selected, inner);
    }
    let line = strip_line(graph.summary(selected), usize::from(strip.width));
    frame.render_widget(Paragraph::new(line), strip);
    frame.render_widget(Paragraph::new(legend(area.width)), legend_area);
    detailed
}

/// The strip under the graph: the selected node's facts, most important first, as many whole ones as fit in
/// `columns`, then the hint to press enter when it fits too. The first fact that does not fit is shown cut,
/// with `…`, when at least 8 columns are left for it.
fn strip_line(summary: Vec<(String, Tone)>, columns: usize) -> Line<'static> {
    const STRIP_CUT: usize = 8;
    const HINT: &str = "   enter: details and actions";
    let mut spans = Vec::new();
    let mut used = 0;
    for (index, (text, tone)) in summary.into_iter().enumerate() {
        let lead = if index == 0 {
            Span::styled(" ▌ ", Style::new().fg(theme::ACCENT))
        } else {
            Span::styled(" · ", theme::label())
        };
        let mut style = theme::tone(tone);
        if index == 0 {
            style = style.add_modifier(Modifier::BOLD);
        }
        let room = columns.saturating_sub(used + lead.width());
        if Span::raw(text.as_str()).width() > room {
            if room >= STRIP_CUT {
                spans.push(lead);
                spans.push(Span::styled(cut(&text, room), style));
            }
            return Line::from(spans);
        }
        used += lead.width() + Span::raw(text.as_str()).width();
        spans.push(lead);
        spans.push(Span::styled(text, style));
    }
    if !spans.is_empty() && used + HINT.len() <= columns {
        spans.push(Span::styled(HINT, theme::label()));
    }
    Line::from(spans)
}

/// `text` cut to `columns` columns, its last one `…`.
fn cut(text: &str, columns: usize) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let mut longer = out.clone();
        longer.push(c);
        if Span::raw(longer.as_str()).width() + 1 > columns {
            break;
        }
        out = longer;
    }
    out.push('…');
    out
}

/// The legend: what the colours, the lines and the arrows mean, in more words when there is room.
pub(crate) fn legend(columns: u16) -> Line<'static> {
    let (medium, wide) = (columns >= LEGEND.0, columns >= LEGEND.1);
    let mut words: Vec<(&str, &str, Color)> = vec![
        (
            "──",
            if medium { " under 3 min" } else { " <3 min" },
            theme::GREEN,
        ),
        ("──", " older", theme::YELLOW),
        ("──", " never", theme::RED),
        ("┄┄", " roster only", theme::DIM),
    ];
    if medium {
        words.push(("━━", " traffic now", theme::GREEN));
    }
    words.push(("↑", " TX sent", theme::ACCENT));
    words.push((
        "↓",
        if wide {
            " RX received, as this computer counts them"
        } else {
            " RX received"
        },
        theme::ACCENT,
    ));
    if medium {
        words.push(("◆", " this computer", theme::GREEN));
    }
    let mut spans = vec![Span::raw(" ")];
    for (index, (mark, what, color)) in words.into_iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(mark, Style::new().fg(color)));
        spans.push(Span::styled(what, theme::label()));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::dash::graph::tests::wider_hub;
    use crate::dash::model::Snapshot;
    use crate::dash::model::tests::hub;

    /// The hub of `model::tests::hub` with `count` devices on it.
    fn hub_with(count: usize) -> Graph {
        let mut status = hub();
        status["spokes"] = (0..count)
            .map(|n| {
                json!({ "node_id": 100 + n, "name": format!("dev{n}"), "gateway": 1,
                        "days_left": 30 })
            })
            .collect();
        Graph::build(&Snapshot::read(&status), None)
    }

    fn overlap(a: Rect, b: Rect) -> bool {
        a.intersects(b)
    }

    fn assert_sound(scene: &Scene, area: Rect) {
        let drawn: Vec<Rect> = scene.boxes.iter().flatten().copied().collect();
        for (index, a) in drawn.iter().enumerate() {
            assert!(
                area.contains(a.as_position()) && a.right() <= area.right(),
                "{a:?} in {area:?}"
            );
            assert!(a.bottom() <= area.bottom(), "{a:?} in {area:?}");
            for b in drawn.iter().skip(index + 1) {
                assert!(!overlap(*a, *b), "{a:?} and {b:?} overlap");
            }
        }
    }

    #[test]
    fn the_strip_holds_whole_facts_only_and_the_hint_when_it_fits() {
        let facts = || {
            vec![
                ("hub".to_owned(), Tone::Plain),
                ("192.0.2.1".to_owned(), Tone::Accent),
                ("3 peer(s) and device(s) below".to_owned(), Tone::Dim),
            ]
        };
        let text = |line: &Line<'_>| {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect::<String>()
        };
        let wide = strip_line(facts(), 120);
        assert!(
            text(&wide).ends_with("below   enter: details and actions"),
            "{}",
            text(&wide)
        );
        // 40 columns: the third fact is cut where the strip ends, and the hint is left out.
        let narrow = strip_line(facts(), 40);
        assert_eq!(text(&narrow), " ▌ hub · 192.0.2.1 · 3 peer(s) and devi…");
        assert_eq!(narrow.width(), 40);
        // 25 columns leave too little of it to be worth showing.
        assert_eq!(text(&strip_line(facts(), 25)), " ▌ hub · 192.0.2.1");
        assert_eq!(text(&strip_line(Vec::new(), 40)), "");
    }

    #[test]
    fn a_small_mesh_fits_with_this_computer_over_the_middle() {
        let graph = Graph::build(&Snapshot::read(&wider_hub()), None);
        let area = Rect::new(2, 5, 76, 14);
        let scene = Scene::new(&graph, 0, area, false);
        assert_sound(&scene, area);
        assert!(scene.boxes.iter().all(Option::is_some), "{:?}", scene.boxes);
        assert_eq!(
            scene.box_height, 4,
            "three layers of four rows and two gaps of one fill 14 rows"
        );
        let root = scene.boxes[0].unwrap();
        assert_eq!(root.x + root.width / 2, area.x + area.width / 2, "centred");
        assert!(scene.bands.iter().all(|band| band.left == 0 && band.right == 0));
        // Each device sits under its own hub.
        let watch = scene.boxes[5].unwrap();
        let box2 = scene.boxes[1].unwrap();
        assert!(watch.y > box2.y && watch.x <= box2.right() && box2.x <= watch.right());
    }

    #[test]
    fn a_wide_layer_scrolls_around_the_selection_and_counts_what_is_out_of_sight() {
        let graph = hub_with(30);
        let area = Rect::new(0, 0, 76, 14);
        let layer: usize = graph.nodes.iter().filter(|node| node.layer == 1).count();
        assert_eq!(layer, 31, "box2 and thirty devices");
        for selected in [0, 1, 16, 31] {
            let scene = Scene::new(&graph, selected, area, false);
            assert_sound(&scene, area);
            assert!(
                scene.boxes[selected].is_some(),
                "the selection {selected} is in sight"
            );
            let band = scene.bands[1];
            let shown = scene.boxes.iter().skip(1).flatten().count();
            assert_eq!(band.left + shown + band.right, layer, "{selected}: {band:?}");
            assert!(shown >= 3, "{selected}: {shown}");
            for drawn in scene.boxes.iter().skip(1).flatten() {
                assert!(
                    drawn.x >= 4 && drawn.right() <= 72,
                    "the marks keep their columns: {drawn:?}"
                );
            }
        }
        let first = Scene::new(&graph, 0, area, false);
        assert_eq!(
            (first.bands[1].left, first.boxes[1].is_some()),
            (0, true),
            "this computer: the start"
        );
        let last = Scene::new(&graph, 31, area, false);
        assert_eq!(last.bands[1].right, 0, "the last device: the end");
        let middle = Scene::new(&graph, 16, area, false).bands[1];
        assert!(middle.left > 0 && middle.right > 0, "{middle:?}");
    }

    #[test]
    fn a_member_sees_a_crowded_hub_in_sight_from_the_start() {
        let mut status = hub();
        status["node"]["node_id"] = json!(2);
        status["node"]["name"] = json!("box2");
        status["netmap"]["peers"] = json!([
            { "device": "hpk0", "key": "aHViIGtleQ==", "node_id": 1, "name": "hub", "kind": "member" }
        ]);
        status["spokes"] = (0..30)
            .map(|n| {
                json!({ "node_id": 100 + n, "name": format!("dev{n}"), "gateway": 1,
                        "days_left": 30 })
            })
            .collect();
        let graph = Graph::build(&Snapshot::read(&status), None);
        assert_eq!(
            (graph.nodes[1].label(), graph.nodes[1].layer),
            ("hub".to_owned(), 1)
        );
        let area = Rect::new(0, 0, 76, 14);
        for (selected, shown) in [(0, 1), (1, 1), (2, 2), (31, 31)] {
            let scene = Scene::new(&graph, selected, area, false);
            assert_sound(&scene, area);
            assert!(scene.boxes[shown].is_some(), "{selected}: {:?}", scene.boxes);
        }
        let hub_first = Scene::new(&graph, 0, area, false);
        let (root, hub) = (hub_first.boxes[0].unwrap(), hub_first.boxes[1].unwrap());
        assert_eq!(
            root.x + root.width / 2,
            hub.x + hub.width / 2,
            "a lone peer hangs straight below"
        );
        assert!(
            hub_first.bands[2].left > 0 && hub_first.bands[2].right > 0,
            "{:?}",
            hub_first.bands
        );
    }

    #[test]
    fn each_edge_is_drawn_in_the_colour_of_how_it_reads() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        // hub; box2 (fresh), phone (stale), tablet (never), node 5 (no edge); watch and laptop (roster).
        let graph = Graph::build(&Snapshot::read(&wider_hub()), None);
        let area = Rect::new(0, 0, 100, 30);
        let scene = Scene::new(&graph, 0, area, false);
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|frame| scene.draw(frame, &graph, 0, area)).unwrap();
        let buffer = terminal.backend().buffer();
        let edge = |index: usize| {
            let child = scene.boxes[index].unwrap();
            let x = child.x + child.width / 2;
            let (top, above) = (&buffer[(x, child.y)], &buffer[(x, child.y - 1)]);
            (top.symbol(), top.fg, above.symbol(), above.fg)
        };
        assert_eq!(edge(1), ("┴", theme::GREEN, "│", theme::GREEN), "box2: fresh");
        assert_eq!(edge(2), ("┴", theme::YELLOW, "│", theme::YELLOW), "phone: stale");
        assert_eq!(edge(3), ("┴", theme::RED, "│", theme::RED), "tablet: never");
        assert_eq!(
            edge(5),
            ("┴", theme::DIM, "┆", theme::DIM),
            "watch: the roster only, dotted"
        );
        let unseen = scene.boxes[4].unwrap();
        let top = &buffer[(unseen.x + unseen.width / 2, unseen.y)];
        assert_eq!(top.symbol(), "─", "no edge is made up to a hub that is no peer");
        let root = scene.boxes[0].unwrap();
        let stem = &buffer[(root.x + root.width / 2, root.bottom() - 1)];
        assert_eq!(
            (stem.symbol(), stem.fg),
            ("┬", theme::GREEN),
            "the stem takes its liveliest edge"
        );
    }

    /// The hub of `wider_hub` with a rate over the last interval: the phone moved bytes, box2 none.
    fn moving() -> Graph {
        let mut rates = crate::dash::graph::Rates::new();
        rates.insert("Ym94MiBtZXNoIGtleSAgICAgICAgICAgICAgICAgIA==".to_owned(), (0, 0));
        rates.insert(
            "cGhvbmUga2V5ICAgICAgICAgICAgICAgICAgICAgIA==".to_owned(),
            (3072, 1024),
        );
        Graph::build(&Snapshot::read(&wider_hub()), Some(&rates))
    }

    fn drawn(graph: &Graph, selected: usize, area: Rect, detailed: bool) -> (Scene, Buffer) {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let scene = Scene::new(graph, selected, area, detailed);
        let mut terminal = Terminal::new(TestBackend::new(area.right(), area.bottom())).unwrap();
        terminal
            .draw(|frame| scene.draw(frame, graph, selected, area))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        (scene, buffer)
    }

    fn row_text(buffer: &Buffer, rect: Rect, row: u16) -> String {
        (rect.x..rect.right())
            .map(|x| buffer[(x, rect.y + row)].symbol())
            .collect()
    }

    #[test]
    fn a_detailed_box_holds_the_address_and_the_traffic_in_all_and_now() {
        let graph = moving();
        let (scene, buffer) = drawn(&graph, 0, Rect::new(0, 0, 150, 30), true);
        assert_eq!(scene.box_height, 6);
        let phone = scene.boxes[2].unwrap();
        let text: Vec<String> = (1..5).map(|row| row_text(&buffer, phone, row)).collect();
        assert!(text[0].contains("◐ phone"), "{text:?}");
        assert!(text[1].contains("device · 100.64.0.10"), "{text:?}");
        assert!(text[2].contains("↑ 68.3 KiB ↓ 4.7 MiB"), "TX, then RX: {text:?}");
        assert!(text[3].contains("↑ 1.0 KiB/s ↓ 3.0 KiB/s"), "{text:?}");
        let watch = scene.boxes[5].unwrap();
        assert!(
            row_text(&buffer, watch, 3).contains("no traffic seen here"),
            "not zeros"
        );
        let root = scene.boxes[0].unwrap();
        assert!(row_text(&buffer, root, 2).contains("this computer · hub · 100.64.0.1"));
        assert!(
            row_text(&buffer, root, 4).contains("↑ 1.0 KiB/s ↓ 3.0 KiB/s"),
            "summed"
        );
        // The phone's edge carries traffic: heavy; box2's carries none: light.
        let drop = |index: usize| {
            let child = scene.boxes[index].unwrap();
            buffer[(child.x + child.width / 2, child.y - 1)]
                .symbol()
                .to_owned()
        };
        assert_eq!((drop(2).as_str(), drop(1).as_str()), ("┃", "│"));
        let (compact, _) = drawn(&graph, 0, Rect::new(0, 0, 150, 30), false);
        assert_eq!(compact.box_height, 4);
    }

    #[test]
    fn detailed_boxes_are_chosen_only_where_they_fit() {
        let graph = moving();
        assert!(fits_detailed(&graph, Rect::new(0, 0, 156, 38)));
        assert!(
            !fits_detailed(&graph, Rect::new(0, 0, 76, 14)),
            "80x24: three layers do not fit"
        );
        assert!(
            !fits_detailed(&graph, Rect::new(0, 0, 60, 38)),
            "too narrow for three boxes"
        );
        // Forced where they do not fit, the layers around the selection are shown.
        let area = Rect::new(0, 0, 76, 14);
        let top = Scene::new(&graph, 0, area, true);
        assert!(
            top.boxes[0].is_some() && top.boxes[5].is_none(),
            "{:?}",
            top.boxes
        );
        let bottom = Scene::new(&graph, 5, area, true);
        assert!(
            bottom.boxes[0].is_none() && bottom.boxes[5].is_some(),
            "{:?}",
            bottom.boxes
        );
        assert_sound(&bottom, area);
        let (_, buffer) = drawn(&graph, 5, area, true);
        assert_eq!(buffer[(0, 0)].symbol(), "▲", "a layer above is out of sight");
    }

    #[test]
    fn rows_are_as_roomy_as_the_height_allows_and_a_window_follows_the_selection() {
        let all = |box_height, gap, top, count| Rows {
            box_height,
            gap,
            top,
            first: 0,
            count,
        };
        assert_eq!(rows(3, 40, false, 0), all(4, 3, 3, 3));
        assert_eq!(rows(3, 14, false, 2), all(4, 1, 0, 3));
        assert_eq!(rows(2, 10, false, 0), all(4, 2, 0, 2));
        assert_eq!(rows(3, 11, false, 0), all(3, 1, 0, 3));
        assert_eq!(rows(1, 4, false, 0), all(4, 3, 0, 1));
        assert_eq!(rows(0, 0, false, 0), all(4, 3, 0, 0));
        assert_eq!(rows(3, 40, true, 0), all(6, 3, 3, 3));
        assert_eq!(rows(3, 20, true, 0), all(6, 1, 0, 3));
        // Detailed boxes in 14 rows: two layers of three, around the selection, the layer above it first.
        let window = |first| Rows {
            box_height: 6,
            gap: 1,
            top: 0,
            first,
            count: 2,
        };
        assert_eq!(rows(3, 14, true, 0), window(0));
        assert_eq!(rows(3, 14, true, 1), window(0));
        assert_eq!(rows(3, 14, true, 2), window(1));
        let tiny = rows(3, 2, false, 2);
        assert_eq!((tiny.first, tiny.count), (2, 1), "at least the selected layer");
    }

    #[test]
    fn tiny_areas_and_long_names_lay_out_without_a_fault() {
        let graph = hub_with(30);
        for (width, height) in [(0, 0), (1, 1), (8, 3), (20, 5), (30, 8)] {
            let area = Rect::new(1, 1, width, height);
            let scene = Scene::new(&graph, 5, area, false);
            assert_sound(&scene, area);
        }
        assert_eq!(fit("tablet", 6), "tablet");
        assert_eq!(fit("a-very-long-device-name", 8), "a-very-…");
        assert_eq!(fit("名前の長い端末", 5), "名前…");
        assert_eq!(joint(UP | DOWN | LEFT | RIGHT, false, false), "┼");
        assert_eq!(joint(LEFT | RIGHT, true, false), "┄");
        assert_eq!(joint(LEFT | RIGHT, false, true), "━");
        assert_eq!(joint(UP | DOWN, false, true), "┃");
        assert_eq!(
            joint(UP | DOWN, true, true),
            "┆",
            "a roster-only line carries nothing seen here"
        );
        assert_eq!(joint(DOWN | RIGHT, false, false), "╭");
        assert_eq!(
            joint(UP | LEFT | RIGHT, true, true),
            "┴",
            "a junction is neither dotted nor heavy"
        );
    }
}
