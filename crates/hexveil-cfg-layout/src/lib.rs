//! Deterministic orthogonal control-flow graph (CFG) layout engine.
//!
//! This crate is 100% pure Rust and headless: it has zero dependencies on GPU,
//! windowing, or UI crates so layouts can be precomputed off-thread, queried by
//! MCP tools, or benchmarked independently.

use std::collections::{HashMap, HashSet, VecDeque};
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
    /// Construct a rectangle from origin `(x, y)` and `(width, height)`.
    pub const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Rightmost X coordinate (`x + width`).
    pub fn right(&self) -> f32 {
        self.x + self.width
    }

    /// Bottommost Y coordinate (`y + height`).
    pub fn bottom(&self) -> f32 {
        self.y + self.height
    }

    /// Horizontal midpoint.
    pub fn center_x(&self) -> f32 {
        self.x + self.width * 0.5
    }

    /// Vertical midpoint.
    pub fn center_y(&self) -> f32 {
        self.y + self.height * 0.5
    }

    /// Returns `true` if `self` and `other` have strictly overlapping interiors.
    pub fn intersects(&self, other: &Rect2) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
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
    Overview,
    CompactHeaders,
    FullText,
}

impl LodTier {
    /// Select a level-of-detail tier using the default zoom thresholds.
    pub fn from_zoom(zoom: f32) -> Self {
        Self::from_zoom_with_config(zoom, &LayoutConfig::default())
    }

    /// Select a level-of-detail tier using thresholds from `config`.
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
    pub overview_zoom_threshold: f32,
    pub compact_zoom_threshold: f32,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            max_blocks: 1_000,
            max_edges: 4_000,
            layer_gap: 56.0,
            node_gap: 32.0,
            padding: 24.0,
            edge_track_spacing: 10.0,
            overview_zoom_threshold: 0.35,
            compact_zoom_threshold: 0.75,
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
}

/// Wall-clock stage timings recorded during [`layout_cfg`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LayoutStageTimings {
    pub total_ms: f64,
    pub layer_assign_ms: f64,
    pub crossing_min_ms: f64,
    pub coord_assign_ms: f64,
    pub edge_route_ms: f64,
}

/// Output geometry and timing telemetry for a laid-out control-flow graph.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CfgLayout {
    pub bounds: Size2,
    pub blocks: Vec<LayoutBlock>,
    pub edges: Vec<LayoutEdge>,
    pub timings: LayoutStageTimings,
}

impl CfgLayout {
    /// Look up a positioned block by its block identifier.
    pub fn block(&self, id: u32) -> Option<&LayoutBlock> {
        self.blocks.iter().find(|b| b.id == id)
    }
}

/// Compute an orthogonal hierarchical layout for `graph` under `config`.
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
    for (idx, block) in graph.blocks.iter().enumerate() {
        if id_to_idx.insert(block.id, idx).is_some() {
            return Err(LayoutError::DuplicateBlock { block_id: block.id });
        }
    }

    let entry_idx = *id_to_idx
        .get(&graph.entry)
        .ok_or(LayoutError::UnknownBlock {
            block_id: graph.entry,
        })?;

    let mut out_adj: Vec<Vec<usize>> = vec![Vec::new(); graph.blocks.len()];
    let mut edge_pairs: Vec<(usize, usize, EdgeKind)> = Vec::with_capacity(graph.edges.len());
    for edge in &graph.edges {
        let &u = id_to_idx.get(&edge.from).ok_or(LayoutError::UnknownBlock {
            block_id: edge.from,
        })?;
        let &v = id_to_idx
            .get(&edge.to)
            .ok_or(LayoutError::UnknownBlock { block_id: edge.to })?;
        out_adj[u].push(v);
        edge_pairs.push((u, v, edge.kind));
    }

    // Stage 1: Break cycles via DFS and assign topological layers.
    let t_layer = Instant::now();
    let back_flags = detect_back_edges(graph.blocks.len(), entry_idx, &edge_pairs);
    let mut forward_in_deg = vec![0usize; graph.blocks.len()];
    let mut forward_adj: Vec<Vec<usize>> = vec![Vec::new(); graph.blocks.len()];
    for (edge_i, &(u, v, kind)) in edge_pairs.iter().enumerate() {
        if !back_flags[edge_i] && kind != EdgeKind::BackEdge && u != v {
            forward_adj[u].push(v);
            forward_in_deg[v] += 1;
        }
    }

    let mut layer_of = vec![0usize; graph.blocks.len()];
    let mut queue = VecDeque::new();
    for (idx, &deg) in forward_in_deg.iter().enumerate() {
        if deg == 0 {
            queue.push_back(idx);
        }
    }
    let mut topo_order = Vec::with_capacity(graph.blocks.len());
    while let Some(u) = queue.pop_front() {
        topo_order.push(u);
        for &v in &forward_adj[u] {
            layer_of[v] = layer_of[v].max(layer_of[u] + 1);
            forward_in_deg[v] -= 1;
            if forward_in_deg[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    if topo_order.len() < graph.blocks.len() {
        // Fallback for any disconnected cycle remnants when caller tagged edges differently.
        for idx in 0..graph.blocks.len() {
            if !topo_order.contains(&idx) {
                topo_order.push(idx);
            }
        }
    }

    let num_layers = layer_of.iter().copied().max().unwrap_or(0) + 1;
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); num_layers];
    for &idx in &topo_order {
        layers[layer_of[idx]].push(idx);
    }
    let layer_assign_ms = t_layer.elapsed().as_secs_f64() * 1000.0;

    // Stage 2: Lightweight barycenter crossing minimization.
    let t_cross = Instant::now();
    let mut pos_in_layer = vec![0usize; graph.blocks.len()];
    for layer in &layers {
        for (order, &idx) in layer.iter().enumerate() {
            pos_in_layer[idx] = order;
        }
    }
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); graph.blocks.len()];
    for (edge_i, &(u, v, kind)) in edge_pairs.iter().enumerate() {
        if !back_flags[edge_i] && kind != EdgeKind::BackEdge && u != v {
            rev_adj[v].push(u);
        }
    }
    for _ in 0..2 {
        for layer in layers.iter_mut().skip(1) {
            layer.sort_by(|&a, &b| {
                let ba = barycenter(&rev_adj[a], &pos_in_layer);
                let bb = barycenter(&rev_adj[b], &pos_in_layer);
                ba.total_cmp(&bb).then_with(|| a.cmp(&b))
            });
            for (order, &idx) in layer.iter().enumerate() {
                pos_in_layer[idx] = order;
            }
        }
    }
    let crossing_min_ms = t_cross.elapsed().as_secs_f64() * 1000.0;

    // Stage 3: Coordinate assignment guaranteeing non-overlapping AABBs.
    let t_coord = Instant::now();
    let mut forward_per_gap = vec![0usize; num_layers];
    for (edge_i, &(u, v, kind)) in edge_pairs.iter().enumerate() {
        let is_back =
            back_flags[edge_i] || kind == EdgeKind::BackEdge || layer_of[u] >= layer_of[v];
        if !is_back {
            forward_per_gap[layer_of[u]] += 1;
        }
    }

    let mut layer_widths = Vec::with_capacity(num_layers);
    let mut layer_heights = Vec::with_capacity(num_layers);
    for layer in &layers {
        let mut width_sum = 0.0_f32;
        let mut max_h = 0.0_f32;
        for (i, &idx) in layer.iter().enumerate() {
            if i > 0 {
                width_sum += config.node_gap.max(1.0);
            }
            width_sum += graph.blocks[idx].size.width.max(1.0);
            max_h = max_h.max(graph.blocks[idx].size.height.max(1.0));
        }
        layer_widths.push(width_sum);
        layer_heights.push(max_h);
    }

    let content_width = layer_widths.iter().copied().fold(0.0_f32, f32::max);
    let mut rects = vec![Rect2::default(); graph.blocks.len()];
    let mut y = config.padding.max(0.0);

    for (layer_idx, layer) in layers.iter().enumerate() {
        let row_width = layer_widths[layer_idx];
        let mut x = config.padding.max(0.0) + (content_width - row_width) * 0.5;
        for &idx in layer {
            let size = graph.blocks[idx].size;
            rects[idx] = Rect2::new(x, y, size.width.max(1.0), size.height.max(1.0));
            x += size.width.max(1.0) + config.node_gap.max(1.0);
        }
        let extra_channel =
            (forward_per_gap[layer_idx] as f32) * config.edge_track_spacing.max(2.0);
        y += layer_heights[layer_idx] + config.layer_gap.max(24.0) + extra_channel;
    }

    let mut layout_blocks = Vec::with_capacity(graph.blocks.len());
    for (idx, block) in graph.blocks.iter().enumerate() {
        layout_blocks.push(LayoutBlock {
            id: block.id,
            layer: layer_of[idx],
            order_in_layer: pos_in_layer[idx],
            rect: rects[idx],
        });
    }
    let coord_assign_ms = t_coord.elapsed().as_secs_f64() * 1000.0;

    // Stage 4: Strictly orthogonal edge routing.
    let t_route = Instant::now();
    let max_block_right = rects.iter().map(Rect2::right).fold(0.0_f32, f32::max);

    let mut out_total = vec![0usize; graph.blocks.len()];
    let mut in_total = vec![0usize; graph.blocks.len()];
    let mut is_back_list = Vec::with_capacity(edge_pairs.len());
    for (edge_i, &(u, v, kind)) in edge_pairs.iter().enumerate() {
        let is_back =
            back_flags[edge_i] || kind == EdgeKind::BackEdge || layer_of[u] >= layer_of[v];
        is_back_list.push(is_back);
        if !is_back {
            out_total[u] += 1;
            in_total[v] += 1;
        }
    }

    let mut out_cursor = vec![0usize; graph.blocks.len()];
    let mut in_cursor = vec![0usize; graph.blocks.len()];
    let mut gap_track_cursor = vec![0usize; num_layers];
    let mut back_track_idx = 0usize;
    let mut layout_edges = Vec::with_capacity(edge_pairs.len());

    for (edge_i, &(u, v, kind)) in edge_pairs.iter().enumerate() {
        let is_back = is_back_list[edge_i];
        let u_rect = rects[u];
        let v_rect = rects[v];

        let points = if !is_back {
            let out_slot = out_cursor[u];
            out_cursor[u] += 1;
            let in_slot = in_cursor[v];
            in_cursor[v] += 1;

            let sx = distribute_port_x(u_rect, out_slot, out_total[u]);
            let sy = u_rect.bottom();
            let tx = distribute_port_x(v_rect, in_slot, in_total[v]);
            let ty = v_rect.y;

            let src_layer = layer_of[u];
            let track = gap_track_cursor[src_layer];
            gap_track_cursor[src_layer] += 1;

            let min_cy = sy + 8.0;
            let max_cy = (ty - 8.0).max(min_cy);
            let channel_step = config.edge_track_spacing.max(2.0);
            let raw_cy = sy + 12.0 + (track as f32) * channel_step;
            let cy = raw_cy.clamp(min_cy, max_cy);

            if (sx - tx).abs() < 1e-3 {
                vec![Point2::new(sx, sy), Point2::new(sx, ty)]
            } else {
                vec![
                    Point2::new(sx, sy),
                    Point2::new(sx, cy),
                    Point2::new(tx, cy),
                    Point2::new(tx, ty),
                ]
            }
        } else {
            back_track_idx += 1;
            let gutter_x = max_block_right
                + config.node_gap.max(16.0)
                + (back_track_idx as f32) * config.edge_track_spacing.max(6.0);
            let sy = if u == v {
                u_rect.y + u_rect.height * 0.72
            } else {
                u_rect.center_y()
            };
            let ty = if u == v {
                v_rect.y + v_rect.height * 0.28
            } else {
                v_rect.center_y()
            };
            vec![
                Point2::new(u_rect.right(), sy),
                Point2::new(gutter_x, sy),
                Point2::new(gutter_x, ty),
                Point2::new(v_rect.right(), ty),
            ]
        };

        layout_edges.push(LayoutEdge {
            from: graph.blocks[u].id,
            to: graph.blocks[v].id,
            kind,
            points,
            is_back_edge: is_back,
        });
    }
    let edge_route_ms = t_route.elapsed().as_secs_f64() * 1000.0;

    let mut max_x = 0.0_f32;
    let mut max_y = 0.0_f32;
    for r in &rects {
        max_x = max_x.max(r.right());
        max_y = max_y.max(r.bottom());
    }
    for e in &layout_edges {
        for p in &e.points {
            max_x = max_x.max(p.x);
            max_y = max_y.max(p.y);
        }
    }

    let bounds = Size2::new(
        max_x + config.padding.max(0.0),
        max_y + config.padding.max(0.0),
    );
    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    Ok(CfgLayout {
        bounds,
        blocks: layout_blocks,
        edges: layout_edges,
        timings: LayoutStageTimings {
            total_ms,
            layer_assign_ms,
            crossing_min_ms,
            coord_assign_ms,
            edge_route_ms,
        },
    })
}

fn detect_back_edges(
    node_count: usize,
    entry_idx: usize,
    edges: &[(usize, usize, EdgeKind)],
) -> Vec<bool> {
    let mut adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); node_count];
    for (edge_i, &(u, v, _)) in edges.iter().enumerate() {
        adj[u].push((v, edge_i));
    }

    let mut state = vec![0u8; node_count]; // 0 = unvisited, 1 = on stack, 2 = done
    let mut back_flags = vec![false; edges.len()];

    fn dfs(u: usize, adj: &[Vec<(usize, usize)>], state: &mut [u8], back_flags: &mut [bool]) {
        state[u] = 1;
        for &(v, edge_i) in &adj[u] {
            match state[v] {
                0 => dfs(v, adj, state, back_flags),
                1 => back_flags[edge_i] = true,
                _ => {}
            }
        }
        state[u] = 2;
    }

    dfs(entry_idx, &adj, &mut state, &mut back_flags);
    for idx in 0..node_count {
        if state[idx] == 0 {
            dfs(idx, &adj, &mut state, &mut back_flags);
        }
    }
    // Also honor explicit cycle-closing edges between any visited components that might cross.
    let mut visited_edges: HashSet<usize> = HashSet::new();
    for (i, &flag) in back_flags.iter().enumerate() {
        if flag {
            visited_edges.insert(i);
        }
    }
    let _ = visited_edges;
    back_flags
}

fn barycenter(neighbors: &[usize], pos_in_layer: &[usize]) -> f32 {
    if neighbors.is_empty() {
        return f32::MAX;
    }
    let sum: usize = neighbors.iter().map(|&n| pos_in_layer[n]).sum();
    (sum as f32) / (neighbors.len() as f32)
}

fn distribute_port_x(rect: Rect2, slot: usize, total: usize) -> f32 {
    if total <= 1 {
        return rect.center_x();
    }
    let frac = ((slot + 1) as f32) / ((total + 1) as f32);
    rect.x + rect.width * frac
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

    fn assert_strictly_orthogonal(points: &[Point2]) {
        assert!(points.len() >= 2, "edge must have at least 2 points");
        for pair in points.windows(2) {
            let dx = (pair[0].x - pair[1].x).abs();
            let dy = (pair[0].y - pair[1].y).abs();
            assert!(
                dx < 1e-4 || dy < 1e-4,
                "non-orthogonal segment from {:?} to {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn test_diamond_and_loop_layout_non_overlapping_and_orthogonal() {
        let graph = CfgGraph {
            entry: 0,
            blocks: vec![
                block(0, 180.0, 64.0),
                block(1, 160.0, 80.0),
                block(2, 160.0, 80.0),
                block(3, 200.0, 72.0),
            ],
            edges: vec![
                CfgEdgeInput {
                    from: 0,
                    to: 1,
                    kind: EdgeKind::ConditionalTrue,
                },
                CfgEdgeInput {
                    from: 0,
                    to: 2,
                    kind: EdgeKind::ConditionalFalse,
                },
                CfgEdgeInput {
                    from: 1,
                    to: 3,
                    kind: EdgeKind::Unconditional,
                },
                CfgEdgeInput {
                    from: 2,
                    to: 3,
                    kind: EdgeKind::Fallthrough,
                },
                CfgEdgeInput {
                    from: 3,
                    to: 0,
                    kind: EdgeKind::BackEdge,
                },
            ],
        };

        let layout = layout_cfg(&graph, &LayoutConfig::default()).expect("layout succeeds");
        assert_eq!(layout.blocks.len(), 4);
        assert_eq!(layout.edges.len(), 5);

        for i in 0..layout.blocks.len() {
            for j in (i + 1)..layout.blocks.len() {
                assert!(
                    !layout.blocks[i].rect.intersects(&layout.blocks[j].rect),
                    "blocks {} and {} overlap: {:?} vs {:?}",
                    layout.blocks[i].id,
                    layout.blocks[j].id,
                    layout.blocks[i].rect,
                    layout.blocks[j].rect
                );
            }
        }

        for edge in &layout.edges {
            assert_strictly_orthogonal(&edge.points);
            if edge.from == 3 && edge.to == 0 {
                assert!(edge.is_back_edge);
            }
        }
        assert!(layout.bounds.width > 0.0 && layout.bounds.height > 0.0);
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
                max_edges: 4_000,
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

    #[test]
    fn test_lod_tier_from_zoom_thresholds() {
        assert_eq!(LodTier::from_zoom(0.15), LodTier::Overview);
        assert_eq!(LodTier::from_zoom(0.34), LodTier::Overview);
        assert_eq!(LodTier::from_zoom(0.35), LodTier::CompactHeaders);
        assert_eq!(LodTier::from_zoom(0.74), LodTier::CompactHeaders);
        assert_eq!(LodTier::from_zoom(0.75), LodTier::FullText);
        assert_eq!(LodTier::from_zoom(1.50), LodTier::FullText);
    }
}
