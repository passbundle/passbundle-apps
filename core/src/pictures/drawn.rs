//! How much an SVG is once it's drawn, worked out before usvg reads it
//! (pictures.rs). A small file can name one element from many others, and
//! that one from many more, so what's drawn can be a billion times what's
//! written. This counts every way usvg follows such a name, as usvg does:
//!
//! - `<use>`, by `href`, or `xlink:href` where there's no `href`, whichever
//!   is written first;
//! - `clip-path`, `mask`, and `filter`, on any element;
//! - `fill`, `stroke`, and the markers, on every shape that has them or
//!   inherits them (a marker in the middle of a line is drawn once for each
//!   of its points);
//! - `href` on `feImage` and `tref` (whose target's text is copied, though
//!   text isn't drawn), and on a pattern, a gradient, or a filter that
//!   takes another's content.
//!
//! An element's own text counts too, a sixteenth of a shape for each byte:
//! usvg keeps a copy of it each time it's repeated, so at most 320 KB of
//! copies in all.
//!
//! Each may come from an attribute, a `style`, or a `<style>` sheet. A name
//! two elements have counts as both.

use std::collections::HashMap;
use std::rc::Rc;

use resvg::usvg::roxmltree::{Document, Node, NodeId};

use super::{PictureError, MOST_DEPTH, MOST_DRAWN};

const XLINK: &str = "http://www.w3.org/1999/xlink";
/// Whose attributes usvg reads, besides those with no namespace.
const READ: [&str; 3] = [
    XLINK,
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/XML/1998/namespace",
];
/// Rules in the style sheets, times elements: usvg tries each on each.
const MOST_MATCHES: usize = 5_000_000;

/// What an element counts for, in sixteenths of a shape. A picture is
/// decoded each time it's drawn, and a filter's step works on every pixel;
/// a gradient's stop is only a color.
fn cost(name: &str) -> u64 {
    match name {
        "image" | "feImage" => 4096,
        "stop" => 1,
        name if name.starts_with("fe") => 256,
        _ => 16,
    }
}
const MOST: u64 = MOST_DRAWN * 16;

/// The properties usvg follows to another element. Children inherit the
/// ones from `INHERITED` on.
const PROPERTIES: [&str; 8] = [
    "clip-path",
    "mask",
    "filter",
    "fill",
    "stroke",
    "marker-start",
    "marker-end",
    "marker-mid",
];
const INHERITED: usize = 3;
const MARKERS: usize = 5;
const MID: usize = 7;

/// The elements each property names.
type Named = [Rc<Vec<NodeId>>; PROPERTIES.len()];

/// An element, and what it draws besides its children.
struct Element {
    cost: u64,
    /// How many points a shape has, at most; 0 if it isn't one.
    points: u64,
    children: Vec<NodeId>,
    /// What a `<use>` repeats.
    repeats: Vec<NodeId>,
    /// What's drawn once for it: its clip path, mask, filters, and what its
    /// `href` names.
    once: Vec<NodeId>,
    named: Named,
}

/// What an element is once drawn, with everything it names.
#[derive(Clone, Copy, Default)]
struct Size {
    drawn: u64,
    points: u64,
    /// How deep it nests, through its children and what they name: usvg
    /// follows both by calling itself.
    depth: u32,
}

/// Refuses an SVG that would draw more than `MOST_DRAWN` shapes, nest
/// deeper than `MOST_DEPTH`, or never end. Worked out without recursion, so
/// a long chain can't run out of stack here.
pub(super) fn check(root: Node) -> Result<(), PictureError> {
    let elements = elements(root)?;
    let mut sizes: HashMap<NodeId, Size> = HashMap::new();
    // The elements being worked out, each because of the one before it.
    let mut open: HashMap<NodeId, ()> = HashMap::new();
    let mut stack = vec![(root.id(), false)];
    while let Some((id, ready)) = stack.pop() {
        if sizes.contains_key(&id) {
            continue;
        }
        let element = &elements[&id];
        if ready {
            let size = element.size(&sizes);
            if size.drawn > MOST || size.depth > MOST_DEPTH {
                return Err(PictureError::TooLarge);
            }
            sizes.insert(id, size);
            open.remove(&id);
            continue;
        }
        open.insert(id, ());
        stack.push((id, true));
        for next in element.all() {
            // It holds or names itself, by way of others.
            if open.contains_key(next) {
                return Err(PictureError::TooLarge);
            }
            if !sizes.contains_key(next) {
                stack.push((*next, false));
            }
        }
    }
    Ok(())
}

impl Element {
    /// Whether what it's painted with is drawn: on a shape, or on what a
    /// `<use>` repeats, which inherits it.
    fn paints(&self) -> bool {
        self.points > 0 || !self.repeats.is_empty()
    }

    fn all(&self) -> impl Iterator<Item = &NodeId> {
        let named = self.named[INHERITED..].iter().flat_map(|ids| ids.iter());
        self.children
            .iter()
            .chain(&self.repeats)
            .chain(&self.once)
            .chain(named.filter(|_| self.paints()))
    }

    /// Its size, from the sizes of `all` of what it needs.
    fn size(&self, sizes: &HashMap<NodeId, Size>) -> Size {
        let of = |id: &NodeId| sizes.get(id).copied().unwrap_or_default();
        let sum = |ids: &[NodeId]| {
            ids.iter().map(of).fold(Size::default(), |a, b| Size {
                drawn: a.drawn.saturating_add(b.drawn),
                points: a.points.saturating_add(b.points),
                depth: a.depth.max(b.depth),
            })
        };
        let (children, repeated, once) = (sum(&self.children), sum(&self.repeats), sum(&self.once));
        let shapes = u64::from(self.points > 0).saturating_add(repeated.drawn / 16);
        let points = self.points.saturating_add(repeated.points);
        let mut drawn = self
            .cost
            .saturating_add(children.drawn)
            .saturating_add(repeated.drawn)
            .saturating_add(once.drawn);
        if self.paints() {
            for (property, ids) in self.named.iter().enumerate().skip(INHERITED) {
                let times = if property == MID { points } else { shapes };
                drawn = drawn.saturating_add(sum(ids).drawn.saturating_mul(times));
            }
        }
        Size {
            drawn,
            points: points.saturating_add(children.points),
            depth: 1 + self.all().map(|id| of(id).depth).max().unwrap_or(0),
        }
    }
}

/// Every element of the SVG, with what each names.
fn elements(root: Node) -> Result<HashMap<NodeId, Element>, PictureError> {
    let nodes: Vec<Node> = root.descendants().filter(Node::is_element).collect();
    let mut by_id: HashMap<&str, Vec<NodeId>> = HashMap::new();
    for node in &nodes {
        for id in node.attributes().filter(|a| a.name() == "id") {
            by_id.entry(id.value()).or_default().push(node.id());
        }
    }
    let find = |id: &str| by_id.get(id).cloned().unwrap_or_default();

    let texts = style_sheets(root.document());
    let mut sheet = simplecss::StyleSheet::new();
    texts.iter().for_each(|text| sheet.parse_more(text));
    if sheet.rules.len().saturating_mul(nodes.len()) > MOST_MATCHES {
        return Err(PictureError::TooLarge);
    }
    let named_here = |name| name == "marker" || PROPERTIES.contains(&name);
    sheet
        .rules
        .retain(|rule| rule.declarations.iter().any(|d| named_here(d.name)));

    let is_paint =
        |n: &&Node| ["pattern", "linearGradient", "radialGradient"].contains(&n.tag_name().name());
    let paints: Vec<NodeId> = nodes.iter().filter(is_paint).map(Node::id).collect();
    let mut elements: HashMap<NodeId, Element> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        // Its parent came before it.
        let mut named = match node.parent().and_then(|p| elements.get(&p.id())) {
            Some(parent) => parent.named.clone(),
            None => Named::default(),
        };
        named[..INHERITED].fill_with(Rc::default);
        for (property, values) in values(node, &sheet).into_iter().enumerate() {
            if values.is_empty() {
                continue;
            }
            // Its parent's mask, say, by its own word: in a `<use>` its
            // parent is another, so it can't be counted, and nothing real
            // does it.
            if property < INHERITED && values.contains(&"inherit") {
                return Err(PictureError::TooLarge);
            }
            // "inherit" keeps what its parent names, whatever else it says:
            // which one wins depends on where each is said.
            let mut ids: Vec<NodeId> = if values.contains(&"inherit") {
                named[property].to_vec()
            } else {
                Vec::new()
            };
            ids.extend(values.iter().flat_map(|v| urls(v)).flat_map(find));
            // The paint of the shape its marker is on: any there is.
            if values.iter().any(|v| v.starts_with("context-")) {
                ids.extend(&paints);
            }
            named[property] = Rc::new(ids);
        }
        let name = node.tag_name().name();
        let mut linked = href(node).map(find).unwrap_or_default();
        let (repeats, mut once) = match name {
            // One of what holds it draws nothing: usvg leaves it out.
            "use" => {
                linked.retain(|id| node.ancestors().all(|a| a.id() != *id));
                (linked, Vec::new())
            }
            "feImage" | "tref" | "pattern" | "filter" | "linearGradient" | "radialGradient" => {
                (Vec::new(), linked)
            }
            _ => (Vec::new(), Vec::new()),
        };
        once.extend(
            named[..INHERITED]
                .iter()
                .flat_map(|ids| ids.iter().copied()),
        );
        let text: usize = node
            .children()
            .filter(|c| c.is_text())
            .filter_map(|c| c.text())
            .map(str::len)
            .sum();
        let element = Element {
            cost: cost(name).saturating_add(text as u64),
            points: points(node),
            children: node
                .children()
                .filter(Node::is_element)
                .map(|c| c.id())
                .collect(),
            repeats,
            once,
            named,
        };
        elements.insert(node.id(), element);
    }
    Ok(elements)
}

/// What an element says of each of `PROPERTIES`, wherever it says it.
fn values<'a>(
    node: Node<'a, '_>,
    sheet: &'a simplecss::StyleSheet,
) -> [Vec<&'a str>; PROPERTIES.len()] {
    let mut found: [Vec<&str>; PROPERTIES.len()] = Default::default();
    let mut add = |name: &str, value: &'a str| {
        let value = value.trim();
        if name == "marker" {
            found[MARKERS..].iter_mut().for_each(|f| f.push(value));
        } else if let Some(property) = PROPERTIES.iter().position(|p| *p == name) {
            found[property].push(value);
        }
    };
    for attribute in node.attributes() {
        // `marker` for all three is only for style sheets.
        let read = attribute.namespace().is_none_or(|n| READ.contains(&n));
        if read && attribute.name() != "marker" {
            add(attribute.name(), attribute.value());
        }
    }
    for rule in &sheet.rules {
        if rule.selector.matches(&Styled(node)) {
            rule.declarations.iter().for_each(|d| add(d.name, d.value));
        }
    }
    if let Some(style) = node.attribute("style") {
        simplecss::DeclarationTokenizer::from(style).for_each(|d| add(d.name, d.value));
    }
    found
}

/// The ids in a value's `url(#id)`s: a filter may have several.
fn urls(value: &str) -> impl Iterator<Item = &str> {
    value.split("url").skip(1).filter_map(|rest| {
        let rest = rest.trim_start().strip_prefix('(')?.trim_start();
        let (rest, quote) = match rest.chars().next()? {
            quote @ ('"' | '\'') => (rest[1..].trim_start(), Some(quote)),
            _ => (rest, None),
        };
        let id = rest.strip_prefix('#')?;
        match quote {
            Some(quote) => id.split(quote).next().map(str::trim_end),
            None => id.split([' ', ')']).next(),
        }
    })
}

/// The id an element's `href` names: `href` itself where it has one,
/// whatever comes first, else `xlink:href`.
fn href<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    let of = |namespace: Option<&str>| {
        node.attributes()
            .find(|a| a.name() == "href" && a.namespace() == namespace)
    };
    let value = of(None).or_else(|| of(Some(XLINK)))?.value();
    value.trim_start().strip_prefix('#')?.split(' ').next()
}

/// At most how many points a shape has: each takes two characters of a
/// path, or more. The other shapes have a fixed few.
fn points(node: Node) -> u64 {
    let written = |name| node.attribute(name).map_or(0, str::len) as u64 / 2;
    match node.tag_name().name() {
        "path" => 16 + written("d"),
        "polyline" | "polygon" => 16 + written("points"),
        "rect" | "circle" | "ellipse" | "line" | "text" | "image" => 16,
        _ => 0,
    }
}

/// The text of each `<style>` usvg reads: one with no type, or CSS's.
fn style_sheets(document: &Document) -> Vec<String> {
    let is_css = |n: &Node| {
        n.attribute("type")
            .is_none_or(|t| t.is_empty() || t.eq_ignore_ascii_case("text/css"))
    };
    document
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "style" && is_css(n))
        .map(|n| n.children().filter_map(|c| c.text()).collect())
        .collect()
}

/// An element, as simplecss asks about it to match a selector: as usvg
/// answers it.
struct Styled<'a, 'input>(Node<'a, 'input>);

impl simplecss::Element for Styled<'_, '_> {
    fn parent_element(&self) -> Option<Self> {
        self.0.parent_element().map(Styled)
    }

    fn prev_sibling_element(&self) -> Option<Self> {
        self.0.prev_sibling_element().map(Styled)
    }

    fn has_local_name(&self, name: &str) -> bool {
        self.0.tag_name().name() == name
    }

    fn attribute_matches(&self, name: &str, operator: simplecss::AttributeOperator) -> bool {
        self.0.attribute(name).is_some_and(|v| operator.matches(v))
    }

    fn pseudo_class_matches(&self, class: simplecss::PseudoClass) -> bool {
        class == simplecss::PseudoClass::FirstChild && self.prev_sibling_element().is_none()
    }
}
