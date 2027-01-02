//! Places the text in the picture so that nothing covers anything else, as
//! on a map: every label has several places to go, the important ones choose
//! first, and what finds no room is left out.

use eframe::egui::{pos2, vec2, Color32, FontId, Galley, Painter, Pos2, Rect, Stroke, Vec2};
use std::sync::Arc;

/// Room around every text.
const GAP: Vec2 = vec2(3.0, 1.0);

pub struct Line {
    galley: Arc<Galley>,
    /// Filled behind the text; None: the colour of the canvas.
    fill: Option<Color32>,
}

/// What is known about a device, in the order of importance.
pub struct Block {
    pub centre: Pos2,
    pub lines: Vec<Line>,
}

pub struct Labels<'a> {
    painter: &'a Painter,
    /// Text must stay in here.
    area: Rect,
    taken: Vec<Rect>,
    placed: Vec<(Rect, Line)>,
    leaders: Vec<[Pos2; 2]>,
}

fn size(lines: &[Line]) -> Vec2 {
    lines.iter().fold(Vec2::ZERO, |s, l| {
        let g = l.galley.size() + 2.0 * GAP;
        vec2(s.x.max(g.x), s.y + g.y)
    })
}

impl<'a> Labels<'a> {
    pub fn new(painter: &'a Painter, area: Rect) -> Self {
        Labels { painter, area, taken: vec![], placed: vec![], leaders: vec![] }
    }

    pub fn line(&self, text: impl Into<String>, font: FontId, color: Color32, fill: Option<Color32>) -> Line {
        Line { galley: self.painter.layout_no_wrap(text.into(), font, color), fill }
    }

    /// Something that no text may cover.
    pub fn block(&mut self, r: Rect) {
        self.taken.push(r);
    }

    fn free(&self, r: Rect) -> bool {
        self.area.contains_rect(r) && !self.taken.iter().any(|t| t.intersects(r))
    }

    /// Put lines below each other into a free place, centred.
    fn put(&mut self, r: Rect, lines: Vec<Line>) {
        self.taken.push(r);
        let mut y = r.top();
        for l in lines {
            let s = l.galley.size() + 2.0 * GAP;
            self.placed.push((Rect::from_min_size(pos2(r.center().x - s.x / 2.0, y), s), l));
            y += s.y;
        }
    }

    /// One text, centred at the first of these points that has room.
    pub fn at(&mut self, points: impl IntoIterator<Item = Pos2>, line: Line) {
        let s = size(std::slice::from_ref(&line));
        if let Some(r) = points.into_iter().map(|p| Rect::from_center_size(p, s)).find(|r| self.free(*r)) {
            self.put(r, vec![line]);
        }
    }

    /// Names and addresses next to their devices (`r`: size of the icons).
    /// A device that has no room for its name makes all show less.
    pub fn names(&mut self, r: f32, blocks: Vec<Block>) {
        let most = blocks.iter().map(|b| b.lines.len()).max().unwrap_or(0);
        // (place, lines, distance) for every block
        let mut best: Option<(usize, Vec<Option<(Rect, usize, bool)>>)> = None;
        for limit in (1..=most).rev() {
            let before = self.taken.len();
            let plan: Vec<_> = blocks.iter().map(|b| {
                let found = self.find(r, b, limit);
                self.taken.extend(found.map(|f| f.0));
                found
            }).collect();
            self.taken.truncate(before);
            let missing = plan.iter().filter(|p| p.is_none()).count();
            if best.as_ref().is_none_or(|b| missing < b.0) {
                best = Some((missing, plan));
            }
            if missing == 0 {
                break;
            }
        }
        for (b, place) in blocks.into_iter().zip(best.map(|b| b.1).unwrap_or_default()) {
            let Some((rect, n, far)) = place else { continue };
            if far {
                let edge = rect.clamp(b.centre);
                self.leaders.push([b.centre + (edge - b.centre).normalized() * r, edge]);
            }
            self.put(rect, b.lines.into_iter().take(n).collect());
        }
    }

    fn find(&self, r: f32, b: &Block, limit: usize) -> Option<(Rect, usize, bool)> {
        let c = b.centre;
        (1..=b.lines.len().min(limit)).rev().find_map(|n| {
            let s = size(&b.lines[..n]);
            [0.0, 18.0, 40.0].into_iter().find_map(|more| {
                let (dx, dy) = (r + 4.0 + more, r + 3.0 + more);
                let (mid, right, left) = (-s.x / 2.0, dx, -dx - s.x);
                let (below, above) = (dy, -dy - s.y);
                [
                    (mid, below), (right, -s.y / 2.0), (left, -s.y / 2.0), (mid, above),
                    (0.0, below), (-s.x, below), (0.0, above), (-s.x, above),
                ].into_iter().map(|(x, y)| Rect::from_min_size(c + vec2(x, y), s)).find(|q| self.free(*q)).map(|q| (q, n, more > 0.0))
            })
        })
    }

    /// Badges at the upper corner of a device (on top of its icon's edge).
    pub fn badges(&mut self, c: Pos2, r: f32, mut lines: Vec<Line>) {
        // the corner itself belongs to them
        let own = Rect::from_center_size(c, Vec2::splat(2.0 * r));
        while !lines.is_empty() {
            let s = size(&lines);
            let places = [
                c + vec2(r, -r), c + vec2(-r - s.x, -r), c + vec2(r, -s.y / 2.0), c + vec2(-r - s.x, -s.y / 2.0),
                c + vec2(-s.x / 2.0, -r - s.y), c + vec2(0.0, -r - s.y), c + vec2(-s.x, -r - s.y), c + vec2(r, r - s.y), c + vec2(r, 0.0),
            ];
            let free = |q: &Rect| self.area.contains_rect(*q) && !self.taken.iter().any(|t| t.intersects(*q) && *t != own);
            if let Some(q) = places.into_iter().map(|p| Rect::from_min_size(p, s)).find(free) {
                return self.put(q, lines);
            }
            lines.pop();
        }
    }

    pub fn paint(self) {
        for l in self.leaders {
            self.painter.line_segment(l, Stroke::new(1.0, Color32::from_gray(150)));
        }
        for (r, l) in self.placed {
            // cables pass behind the text
            let fill = l.fill.unwrap_or(Color32::from_rgba_unmultiplied(248, 249, 252, 215));
            self.painter.rect_filled(r, 3.0, fill);
            self.painter.galley(r.min + GAP, l.galley, Color32::BLACK);
        }
    }
}
