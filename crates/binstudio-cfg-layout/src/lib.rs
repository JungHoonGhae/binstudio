//! Deterministic orthogonal control-flow graph (CFG) layout engine.
//!
//! This crate is 100% pure Rust and headless: it has zero dependencies on GPU,
//! windowing, or UI crates so layouts can be precomputed off-thread, queried by
//! MCP tools, or benchmarked independently.

mod router;
mod sugiyama;

use std::collections::HashMap;
use std::time::Instant;

use thiserror::Error;

/// A 2D point in layout coordinate space.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Point2 {
    pub x: f32,
    pub y: f32,
}

impl Point2 {
    /// Construct a point from `(x, y)` coordinates.
    #[inline]
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }
}

/// A 2D extent `(width, height)` in layout coordinate space.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Size2 {
    pub width: f32,
    pub height: f32,
}

impl Size2 {
    /// Construct a size from `(width, height)`.
    #[inline]
    pub const fn new(width: f32, height: f32) -> Self {
        Self { width, height }
    }
}

/// An axis-aligned bounding rectangle in layout coordinate space.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Rect2 {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Rect2 {
    /// Sentinel empty rectangle updated via [`Self::union_point`] / [`Self::union_rect`].
    pub const EMPTY: Self = Self {
        x: f32::INFINITY,
        y: f32::INFINITY,
        width: 0.0,
        height: 0.0,
    };

    /// Construct a rectangle from origin `(x, y)` and `(width, height)`.
    #[inline]
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Construct a rectangle from `(min, max)` corner coordinates.
    #[inline]
    pub fn from_min_max(min: Point2, max: Point2) -> Self {
        Self {
            x: min.x,
            y: min.y,
            width: (max.x - min.x).max(0.0),
            height: (max.y - min.y).max(0.0),
        }
    }

    /// Construct a rectangle from origin `min` and `size`.
    #[inline]
    pub fn from_min_size(min: Point2, size: Size2) -> Self {
        Self {
            x: min.x,
            y: min.y,
            width: size.width.max(0.0),
            height: size.height.max(0.0),
        }
    }

    /// Rightmost X coordinate (`x + width`).
    #[inline]
    pub fn right(&self) -> f32 {
        self.x + self.width
    }

    /// Bottommost Y coordinate (`y + height`).
    #[inline]
    pub fn bottom(&self) -> f32 {
        self.y + self.height
    }

    /// Horizontal midpoint.
    #[inline]
    pub fn center_x(&self) -> f32 {
        self.x + self.width * 0.5
    }

    /// Vertical midpoint.
    #[inline]
    pub fn center_y(&self) -> f32 {
        self.y + self.height * 0.5
    }

    /// Returns a rectangle expanded symmetrically by `margin` on all four sides.
    #[inline]
    pub fn expand(&self, margin: f32) -> Self {
        if !self.x.is_finite() || !self.y.is_finite() {
            return *self;
        }
        Self {
            x: self.x - margin,
            y: self.y - margin,
            width: (self.width + 2.0 * margin).max(0.0),
            height: (self.height + 2.0 * margin).max(0.0),
        }
    }

    /// Expands this rectangle in place to include point `p`.
    #[inline]
    pub fn union_point(&mut self, p: Point2) {
        if !self.x.is_finite() || !self.y.is_finite() {
            self.x = p.x;
            self.y = p.y;
            self.width = 0.0;
            self.height = 0.0;
            return;
        }
        let min_x = self.x.min(p.x);
        let min_y = self.y.min(p.y);
        let max_x = self.right().max(p.x);
        let max_y = self.bottom().max(p.y);
        self.x = min_x;
        self.y = min_y;
        self.width = (max_x - min_x).max(0.0);
        self.height = (max_y - min_y).max(0.0);
    }

    /// Expands this rectangle in place to include non-empty rectangle `other`.
    #[inline]
    pub fn union_rect(&mut self, other: &Self) {
        if !other.x.is_finite() || !other.y.is_finite() {
            return;
        }
        if !self.x.is_finite() || !self.y.is_finite() {
            *self = *other;
            return;
        }
        let min_x = self.x.min(other.x);
        let min_y = self.y.min(other.y);
        let max_x = self.right().max(other.right());
        let max_y = self.bottom().max(other.bottom());
        self.x = min_x;
        self.y = min_y;
        self.width = (max_x - min_x).max(0.0);
        self.height = (max_y - min_y).max(0.0);
    }

    /// Returns `true` if `p` lies inside or on the boundary of `self`.
    #[inline]
    pub fn contains_point(&self, p: Point2) -> bool {
        self.x.is_finite()
            && p.x >= self.x
            && p.x <= self.right()
            && p.y >= self.y
            && p.y <= self.bottom()
    }

    /// Returns `true` if `self` and `other` have strictly overlapping interiors.
    #[inline]
    pub fn intersects(&self, other: &Rect2) -> bool {
        self.x.is_finite()
            && other.x.is_finite()
            && self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }

    /// Returns `true` if `self` and `other` overlap or touch (including degenerate 0-width edge bboxes).
    #[inline]
    pub fn intersects_inclusive(&self, other: &Rect2) -> bool {
        self.x.is_finite()
            && other.x.is_finite()
            && self.x <= other.right()
            && other.x <= self.right()
            && self.y <= other.bottom()
            && other.y <= self.bottom()
    }
}

/// Semantic kind of a control-flow edge between basic blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeKind {
    Unconditional,
    ConditionalTrue,
    ConditionalFalse,
    Fallthrough,
    BackEdge,
}

/// Input basic block descriptor for CFG layout.
#[derive(Debug, Clone, PartialEq)]
pub struct CfgBlockInput {
    pub id: u32,
    pub label: String,
    pub size: Size2,
}

/// Input directed edge descriptor between two basic blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CfgEdgeInput {
    pub from: u32,
    pub to: u32,
    pub kind: EdgeKind,
}

/// Input control-flow graph passed to [`layout_cfg`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CfgGraph {
    pub entry: u32,
    pub blocks: Vec<CfgBlockInput>,
    pub edges: Vec<CfgEdgeInput>,
}

/// Level-of-detail rendering tier chosen from canvas zoom factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LodTier {
    /// `zoom < 0.25`: block rectangles + borders + edges only (zero text shaping).
    Overview,
    /// `0.25 <= zoom < 0.55`: block header label + skeleton instruction bars.
    CompactHeaders,
    /// `zoom >= 0.55`: full syntax-highlighted instruction lines and comments.
    FullText,
}

impl LodTier {
    /// Select a level-of-detail tier using the default zoom thresholds.
    #[inline]
    pub fn from_zoom(zoom: f32) -> Self {
        Self::from_zoom_with_config(zoom, &LayoutConfig::default())
    }

    /// Select a level-of-detail tier using thresholds from `config`.
    #[inline]
    pub fn from_zoom_with_config(zoom: f32, config: &LayoutConfig) -> Self {
        if zoom < config.overview_zoom_threshold {
            Self::Overview
        } else if zoom < config.compact_zoom_threshold {
            Self::CompactHeaders
        } else {
            Self::FullText
        }
    }
}

/// Tunable layout geometry and safety limits for [`layout_cfg`].
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutConfig {
    pub max_blocks: usize,
    pub max_edges: usize,
    pub layer_gap: f32,
    pub node_gap: f32,
    pub padding: f32,
    pub edge_track_spacing: f32,
    pub outer_gutter_spacing: f32,
    pub outer_gutter_margin: f32,
    pub crossing_sweeps: usize,
    pub overview_zoom_threshold: f32,
    pub compact_zoom_threshold: f32,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            max_blocks: 5_000,
            max_edges: 15_000,
            layer_gap: 28.0,
            node_gap: 28.0,
            padding: 24.0,
            edge_track_spacing: 10.0,
            outer_gutter_spacing: 12.0,
            outer_gutter_margin: 26.0,
            crossing_sweeps: 4,
            overview_zoom_threshold: 0.25,
            compact_zoom_threshold: 0.55,
        }
    }
}

/// Errors produced while validating or laying out a [`CfgGraph`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LayoutError {
    #[error("cannot lay out an empty CFG")]
    EmptyGraph,
    #[error("unknown basic block id {block_id}")]
    UnknownBlock { block_id: u32 },
    #[error("duplicate basic block id {block_id}")]
    DuplicateBlock { block_id: u32 },
    #[error(
        "CFG complexity guard exceeded: {blocks} blocks (max {max_blocks}), {edges} edges (max {max_edges})"
    )]
    ComplexityGuardExceeded {
        blocks: usize,
        edges: usize,
        max_blocks: usize,
        max_edges: usize,
    },
}

/// Positioned basic block in a computed [`CfgLayout`].
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutBlock {
    pub id: u32,
    pub layer: usize,
    pub order_in_layer: usize,
    pub rect: Rect2,
}

/// Orthogonally routed edge polyline in a computed [`CfgLayout`].
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutEdge {
    pub from: u32,
    pub to: u32,
    pub kind: EdgeKind,
    pub points: Vec<Point2>,
    pub is_back_edge: bool,
    pub bbox: Rect2,
}

/// Wall-clock stage timings recorded during [`layout_cfg`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LayoutStageTimings {
    pub total_ms: f64,
    pub cycle_removal_ms: f64,
    pub layer_assign_ms: f64,
    pub crossing_min_ms: f64,
    pub coord_assign_ms: f64,
    pub edge_route_ms: f64,
}

/// Output geometry and timing telemetry for a laid-out control-flow graph.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CfgLayout {
    pub bounds: Size2,
    pub content_bounds: Rect2,
    pub layer_count: usize,
    pub dummy_count: usize,
    pub block_index_by_id: HashMap<u32, usize>,
    pub blocks: Vec<LayoutBlock>,
    pub edges: Vec<LayoutEdge>,
    pub timings: LayoutStageTimings,
}

impl CfgLayout {
    /// Look up a positioned block by its block identifier in O(1) time.
    #[inline]
    pub fn block(&self, id: u32) -> Option<&LayoutBlock> {
        self.block_index_by_id
            .get(&id)
            .and_then(|&idx| self.blocks.get(idx))
    }

    /// Iterates indices of blocks intersecting `viewport`.
    #[inline]
    pub fn visible_block_indices(&self, viewport: Rect2) -> impl Iterator<Item = usize> + '_ {
        self.blocks
            .iter()
            .enumerate()
            .filter(move |(_, b)| b.rect.intersects_inclusive(&viewport))
            .map(|(idx, _)| idx)
    }

    /// Iterates indices of edges whose AABB intersects `viewport`.
    #[inline]
    pub fn visible_edge_indices(&self, viewport: Rect2) -> impl Iterator<Item = usize> + '_ {
        self.edges
            .iter()
            .enumerate()
            .filter(move |(_, e)| e.bbox.intersects_inclusive(&viewport))
            .map(|(idx, _)| idx)
    }
}

/// Compute a 5-stage orthogonal Sugiyama layout for `graph` under `config`.
pub fn layout_cfg(graph: &CfgGraph, config: &LayoutConfig) -> Result<CfgLayout, LayoutError> {
    let t_total = Instant::now();

    if graph.blocks.is_empty() {
        return Err(LayoutError::EmptyGraph);
    }
    if graph.blocks.len() > config.max_blocks || graph.edges.len() > config.max_edges {
        return Err(LayoutError::ComplexityGuardExceeded {
            blocks: graph.blocks.len(),
            edges: graph.edges.len(),
            max_blocks: config.max_blocks,
            max_edges: config.max_edges,
        });
    }

    let mut id_to_idx = HashMap::with_capacity(graph.blocks.len());
    let mut block_sizes = Vec::with_capacity(graph.blocks.len());
    for (idx, block) in graph.blocks.iter().enumerate() {
        if id_to_idx.insert(block.id, idx).is_some() {
            return Err(LayoutError::DuplicateBlock { block_id: block.id });
        }
        block_sizes.push((block.size.width, block.size.height));
    }

    let entry_idx = *id_to_idx
        .get(&graph.entry)
        .ok_or(LayoutError::UnknownBlock {
            block_id: graph.entry,
        })?;

    let mut raw_edges = Vec::with_capacity(graph.edges.len());
    for edge in &graph.edges {
        let &u = id_to_idx.get(&edge.from).ok_or(LayoutError::UnknownBlock {
            block_id: edge.from,
        })?;
        let &v = id_to_idx
            .get(&edge.to)
            .ok_or(LayoutError::UnknownBlock { block_id: edge.to })?;
        raw_edges.push((u, v, edge.kind));
    }

    let placement =
        sugiyama::compute_sugiyama_placement(&block_sizes, entry_idx, raw_edges, config);
    Ok(router::route_orthogonal_edges(
        placement,
        &graph.blocks,
        config,
        t_total,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(id: u32, width: f32, height: f32) -> CfgBlockInput {
        CfgBlockInput {
            id,
            label: format!("bb_{id}"),
            size: Size2::new(width, height),
        }
    }

    #[test]
    fn test_complexity_guard_and_unknown_block_errors() {
        let too_many_blocks = CfgGraph {
            entry: 0,
            blocks: vec![block(0, 100.0, 40.0), block(1, 100.0, 40.0)],
            edges: vec![],
        };
        let cfg = LayoutConfig {
            max_blocks: 1,
            ..LayoutConfig::default()
        };
        assert_eq!(
            layout_cfg(&too_many_blocks, &cfg),
            Err(LayoutError::ComplexityGuardExceeded {
                blocks: 2,
                edges: 0,
                max_blocks: 1,
                max_edges: 15_000,
            })
        );

        let unknown_edge = CfgGraph {
            entry: 0,
            blocks: vec![block(0, 100.0, 40.0)],
            edges: vec![CfgEdgeInput {
                from: 0,
                to: 99,
                kind: EdgeKind::Unconditional,
            }],
        };
        assert_eq!(
            layout_cfg(&unknown_edge, &LayoutConfig::default()),
            Err(LayoutError::UnknownBlock { block_id: 99 })
        );
    }
}
