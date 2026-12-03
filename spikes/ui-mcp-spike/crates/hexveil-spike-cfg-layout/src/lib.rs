//! Pure-Rust 5-stage orthogonal Sugiyama CFG layout and Left-Edge channel router.
//!
//! Zero GUI or GPU dependencies. Produces strictly orthogonal polylines, locked
//! true/false branch exit ports, outer-gutter loop back-edges, and frustum/LOD helpers.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use thiserror::Error;

/// 2D point in world space (pixels at zoom 1.0).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Point2 {
    pub x: f32,
    pub y: f32,
}

impl Point2 {
    #[inline]
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }
}

/// 2D size in world space.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Size2 {
    pub w: f32,
    pub h: f32,
}

impl Size2 {
    #[inline]
    pub const fn new(w: f32, h: f32) -> Self {
        Self { w, h }
    }
}

/// Axis-aligned bounding box in world space.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect2 {
    pub min: Point2,
    pub max: Point2,
}

impl Rect2 {
    pub const EMPTY: Self = Self {
        min: Point2::new(f32::INFINITY, f32::INFINITY),
        max: Point2::new(f32::NEG_INFINITY, f32::NEG_INFINITY),
    };

    #[inline]
    pub const fn from_min_max(min: Point2, max: Point2) -> Self {
        Self { min, max }
    }

    #[inline]
    pub fn from_min_size(min: Point2, size: Size2) -> Self {
        Self {
            min,
            max: Point2::new(min.x + size.w, min.y + size.h),
        }
    }

    #[inline]
    pub fn width(&self) -> f32 {
        (self.max.x - self.min.x).max(0.0)
    }

    #[inline]
    pub fn height(&self) -> f32 {
        (self.max.y - self.min.y).max(0.0)
    }

    #[inline]
    pub fn center(&self) -> Point2 {
        Point2::new(
            0.5 * (self.min.x + self.max.x),
            0.5 * (self.min.y + self.max.y),
        )
    }

    #[inline]
    pub fn intersects(&self, other: &Self) -> bool {
        self.min.x <= other.max.x
            && self.max.x >= other.min.x
            && self.min.y <= other.max.y
            && self.max.y >= other.min.y
    }

    #[inline]
    pub fn expand(&self, margin: f32) -> Self {
        Self {
            min: Point2::new(self.min.x - margin, self.min.y - margin),
            max: Point2::new(self.max.x + margin, self.max.y + margin),
        }
    }

    #[inline]
    pub fn union_point(&mut self, p: Point2) {
        self.min.x = self.min.x.min(p.x);
        self.min.y = self.min.y.min(p.y);
        self.max.x = self.max.x.max(p.x);
        self.max.y = self.max.y.max(p.y);
    }

    #[inline]
    pub fn union_rect(&mut self, r: &Self) {
        if r.min.x <= r.max.x && r.min.y <= r.max.y {
            self.min.x = self.min.x.min(r.min.x);
            self.min.y = self.min.y.min(r.min.y);
            self.max.x = self.max.x.max(r.max.x);
            self.max.y = self.max.y.max(r.max.y);
        }
    }
}

/// Branch classification governing exit port X lock and edge color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeKind {
    Unconditional,
    TrueBranch,
    FalseBranch,
}

/// Input basic block descriptor for layout.
#[derive(Clone, Copy, Debug)]
pub struct LayoutBlockInput {
    pub id: u32,
    pub size: Size2,
}

/// Input directed control-flow edge for layout.
#[derive(Clone, Copy, Debug)]
pub struct LayoutEdgeInput {
    pub from: u32,
    pub to: u32,
    pub kind: EdgeKind,
}

/// Complete CFG graph input passed into `layout_cfg`.
#[derive(Clone, Debug)]
pub struct CfgGraphInput {
    pub entry_block: u32,
    pub blocks: Vec<LayoutBlockInput>,
    pub edges: Vec<LayoutEdgeInput>,
}

/// Layout configuration and complexity guardrails.
#[derive(Clone, Copy, Debug)]
pub struct LayoutConfig {
    pub node_gap_x: f32,
    pub min_channel_height: f32,
    pub track_spacing_y: f32,
    pub outer_gutter_spacing: f32,
    pub outer_gutter_margin: f32,
    pub crossing_sweeps: usize,
    pub max_blocks_guard: usize,
    pub max_edges_guard: usize,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            node_gap_x: 28.0,
            min_channel_height: 28.0,
            track_spacing_y: 10.0,
            outer_gutter_spacing: 12.0,
            outer_gutter_margin: 26.0,
            crossing_sweeps: 4,
            max_blocks_guard: 5_000,
            max_edges_guard: 15_000,
        }
    }
}

/// Errors emitted when CFG complexity exceeds guardrails or input is invalid.
#[derive(Debug, Error)]
pub enum LayoutError {
    #[error("CFG has {blocks} blocks and {edges} edges, exceeding guard ({max_blocks}/{max_edges})")]
    ComplexityGuardExceeded {
        blocks: usize,
        edges: usize,
        max_blocks: usize,
        max_edges: usize,
    },

    #[error("edge references unknown block id {0}")]
    UnknownBlock(u32),
}

/// Zoom-driven 3-tier rendering LOD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LodTier {
    /// `zoom < 0.25`: block rectangles + borders + edges only (zero text).
    Overview,
    /// `0.25 <= zoom < 0.55`: block header label + skeleton instruction bars.
    HeadersOnly,
    /// `zoom >= 0.55`: full syntax-highlighted instruction lines and comments.
    FullText,
}

impl LodTier {
    #[inline]
    pub fn from_zoom(zoom: f32) -> Self {
        if zoom < 0.25 {
            Self::Overview
        } else if zoom < 0.55 {
            Self::HeadersOnly
        } else {
            Self::FullText
        }
    }
}

/// Positioned real basic block produced by `layout_cfg`.
#[derive(Clone, Copy, Debug)]
pub struct LayoutBlock {
    pub id: u32,
    pub layer: usize,
    pub order_in_layer: usize,
    pub rect: Rect2,
}

/// Routed orthogonal edge produced by `layout_cfg`.
#[derive(Clone, Debug)]
pub struct LayoutEdge {
    pub from: u32,
    pub to: u32,
    pub kind: EdgeKind,
    pub is_back_edge: bool,
    pub points: Vec<Point2>,
    pub bbox: Rect2,
}

/// Microsecond breakdown of each layout pipeline stage.
#[derive(Clone, Copy, Debug, Default)]
pub struct LayoutStageTimings {
    pub cycle_removal_us: u64,
    pub layering_us: u64,
    pub crossing_us: u64,
    pub placement_us: u64,
    pub routing_us: u64,
    pub total_us: u64,
}

/// Complete CFG layout result ready for GPU tessellation and frustum culling.
#[derive(Clone, Debug)]
pub struct CfgLayoutResult {
    pub blocks: Vec<LayoutBlock>,
    pub block_index_by_id: HashMap<u32, usize>,
    pub edges: Vec<LayoutEdge>,
    pub bounds: Rect2,
    pub layer_count: usize,
    pub dummy_count: usize,
    pub stage_timings_us: LayoutStageTimings,
}

impl CfgLayoutResult {
    /// Iterates indices of blocks intersecting `viewport`.
    pub fn visible_block_indices(&self, viewport: Rect2) -> impl Iterator<Item = usize> + '_ {
        self.blocks
            .iter()
            .enumerate()
            .filter(move |(_, b)| b.rect.intersects(&viewport))
            .map(|(idx, _)| idx)
    }

    /// Iterates indices of edges whose AABB intersects `viewport`.
    pub fn visible_edge_indices(&self, viewport: Rect2) -> impl Iterator<Item = usize> + '_ {
        self.edges
            .iter()
            .enumerate()
            .filter(move |(_, e)| e.bbox.intersects(&viewport))
            .map(|(idx, _)| idx)
    }
}

#[derive(Clone, Copy, Debug)]
struct NodeData {
    width: f32,
    height: f32,
    is_dummy: bool,
}

#[derive(Clone, Copy, Debug)]
struct SegEdge {
    from: usize,
    to: usize,
    orig_edge: usize,
    kind: EdgeKind,
}

#[derive(Clone, Debug)]
struct ForwardChain {
    orig_edge: usize,
    from_real: usize,
    to_real: usize,
    kind: EdgeKind,
    nodes: Vec<usize>,
}

/// Computes a 5-stage orthogonal Sugiyama CFG layout in pure Rust.
pub fn layout_cfg(
    input: &CfgGraphInput,
    config: &LayoutConfig,
) -> Result<CfgLayoutResult, LayoutError> {
    let t_total = Instant::now();
    if input.blocks.len() > config.max_blocks_guard || input.edges.len() > config.max_edges_guard {
        return Err(LayoutError::ComplexityGuardExceeded {
            blocks: input.blocks.len(),
            edges: input.edges.len(),
            max_blocks: config.max_blocks_guard,
            max_edges: config.max_edges_guard,
        });
    }

    if input.blocks.is_empty() {
        return Ok(CfgLayoutResult {
            blocks: Vec::new(),
            block_index_by_id: HashMap::new(),
            edges: Vec::new(),
            bounds: Rect2::from_min_size(Point2::new(0.0, 0.0), Size2::new(0.0, 0.0)),
            layer_count: 0,
            dummy_count: 0,
            stage_timings_us: LayoutStageTimings::default(),
        });
    }

    let n_real = input.blocks.len();
    let mut id_to_idx = HashMap::with_capacity(n_real);
    for (idx, b) in input.blocks.iter().enumerate() {
        id_to_idx.insert(b.id, idx);
    }

    let entry_idx = id_to_idx.get(&input.entry_block).copied().unwrap_or(0);

    let mut raw_edges = Vec::with_capacity(input.edges.len());
    for e in &input.edges {
        let u = *id_to_idx
            .get(&e.from)
            .ok_or(LayoutError::UnknownBlock(e.from))?;
        let v = *id_to_idx
            .get(&e.to)
            .ok_or(LayoutError::UnknownBlock(e.to))?;
        raw_edges.push((u, v, e.kind));
    }

    // -----------------------------------------------------------------------
    // Stage 1: Entry-rooted iterative DFS cycle removal (mark back-edges)
    // -----------------------------------------------------------------------
    let t1 = Instant::now();
    let mut out_adj = vec![Vec::<usize>::new(); n_real];
    for (e_idx, &(u, _v, _)) in raw_edges.iter().enumerate() {
        out_adj[u].push(e_idx);
    }

    let mut state = vec![0u8; n_real]; // 0 = unvisited, 1 = on stack, 2 = done
    let mut is_back_edge = vec![false; raw_edges.len()];
    let mut dfs_order = Vec::with_capacity(n_real);
    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(n_real);

    let roots = std::iter::once(entry_idx).chain(0..n_real);
    for root in roots {
        if state[root] != 0 {
            continue;
        }
        state[root] = 1;
        dfs_order.push(root);
        stack.push((root, 0));
        while let Some((u, next_pos)) = stack.last_mut() {
            let u_idx = *u;
            if *next_pos < out_adj[u_idx].len() {
                let e_idx = out_adj[u_idx][*next_pos];
                *next_pos += 1;
                let v = raw_edges[e_idx].1;
                if state[v] == 1 {
                    is_back_edge[e_idx] = true;
                } else if state[v] == 0 {
                    state[v] = 1;
                    dfs_order.push(v);
                    stack.push((v, 0));
                }
            } else {
                state[u_idx] = 2;
                stack.pop();
            }
        }
    }

    // Build layout DAG: forward edges stay u -> v; non-self back-edges reverse v -> u
    // purely for rank constraint enforcement, while actual back-edge routing happens in Stage 5.
    let mut dag_out = vec![Vec::<usize>::new(); n_real];
    let mut dag_in_count = vec![0usize; n_real];
    for (e_idx, &(u, v, _)) in raw_edges.iter().enumerate() {
        if u == v {
            continue;
        }
        let (du, dv) = if is_back_edge[e_idx] { (v, u) } else { (u, v) };
        dag_out[du].push(dv);
        dag_in_count[dv] += 1;
    }
    let cycle_removal_us = t1.elapsed().as_micros() as u64;

    // -----------------------------------------------------------------------
    // Stage 2: Longest-path + compaction layering + dummy nodes
    // -----------------------------------------------------------------------
    let t2 = Instant::now();
    let mut indeg = dag_in_count;
    let mut queue = VecDeque::with_capacity(n_real);
    for (u, &deg) in indeg.iter().enumerate() {
        if deg == 0 {
            queue.push_back(u);
        }
    }
    let mut topo = Vec::with_capacity(n_real);
    while let Some(u) = queue.pop_front() {
        topo.push(u);
        for &v in &dag_out[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                queue.push_back(v);
            }
        }
    }

    let mut rank = vec![0usize; n_real];
    for &u in &topo {
        let next_rank = rank[u] + 1;
        for &v in &dag_out[u] {
            if rank[v] < next_rank {
                rank[v] = next_rank;
            }
        }
    }

    // Single reverse compaction pass: pull nodes with slack closer to their immediate consumers.
    for &u in topo.iter().rev() {
        if u == entry_idx || dag_out[u].is_empty() {
            continue;
        }
        let min_child = dag_out[u].iter().map(|&v| rank[v]).min().unwrap_or(rank[u]);
        if min_child > rank[u] + 1 {
            rank[u] = min_child - 1;
        }
    }

    let layer_count = rank.iter().copied().max().unwrap_or(0) + 1;

    // Expand multi-layer forward edges with DummyNodes.
    let mut nodes: Vec<NodeData> = input
        .blocks
        .iter()
        .map(|b| NodeData {
            width: b.size.w.max(60.0),
            height: b.size.h.max(24.0),
            is_dummy: false,
        })
        .collect();
    let mut node_layer = rank;
    let mut seg_edges: Vec<SegEdge> = Vec::with_capacity(raw_edges.len() * 2);
    let mut chains: Vec<ForwardChain> = Vec::with_capacity(raw_edges.len());

    for (e_idx, &(u, v, kind)) in raw_edges.iter().enumerate() {
        if is_back_edge[e_idx] {
            continue;
        }
        let lu = node_layer[u];
        let lv = node_layer[v];
        if lv <= lu {
            continue;
        }
        let mut chain_nodes = Vec::with_capacity(lv - lu + 1);
        chain_nodes.push(u);
        let mut prev = u;
        for l in (lu + 1)..lv {
            let dummy_id = nodes.len();
            nodes.push(NodeData {
                width: 14.0,
                height: 0.0,
                is_dummy: true,
            });
            node_layer.push(l);
            seg_edges.push(SegEdge {
                from: prev,
                to: dummy_id,
                orig_edge: e_idx,
                kind: if prev == u {
                    kind
                } else {
                    EdgeKind::Unconditional
                },
            });
            chain_nodes.push(dummy_id);
            prev = dummy_id;
        }
        seg_edges.push(SegEdge {
            from: prev,
            to: v,
            orig_edge: e_idx,
            kind: if prev == u {
                kind
            } else {
                EdgeKind::Unconditional
            },
        });
        chain_nodes.push(v);
        chains.push(ForwardChain {
            orig_edge: e_idx,
            from_real: u,
            to_real: v,
            kind,
            nodes: chain_nodes,
        });
    }

    let n_all = nodes.len();
    let dummy_count = n_all - n_real;
    let layering_us = t2.elapsed().as_micros() as u64;

    // -----------------------------------------------------------------------
    // Stage 3: Crossing reduction with locked branch exit ports
    // -----------------------------------------------------------------------
    let t3 = Instant::now();
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); layer_count];
    // Seed real nodes in DFS discovery order so branches cluster naturally before sweeps.
    for &u in &dfs_order {
        layers[node_layer[u]].push(u);
    }
    for d in n_real..n_all {
        layers[node_layer[d]].push(d);
    }

    let mut pos_in_layer = vec![0usize; n_all];
    for layer in &layers {
        for (pos, &node) in layer.iter().enumerate() {
            pos_in_layer[node] = pos;
        }
    }

    let mut adj_up: Vec<Vec<(usize, f32)>> = vec![Vec::new(); n_all];
    let mut adj_down: Vec<Vec<(usize, f32)>> = vec![Vec::new(); n_all];
    for seg in &seg_edges {
        let bias = if nodes[seg.from].is_dummy {
            0.0
        } else {
            match seg.kind {
                EdgeKind::TrueBranch => -0.25,
                EdgeKind::FalseBranch => 0.25,
                EdgeKind::Unconditional => 0.0,
            }
        };
        adj_up[seg.to].push((seg.from, bias));
        adj_down[seg.from].push((seg.to, bias));
    }

    let mut bary_buf: Vec<(f32, usize, usize)> = Vec::new();
    for _ in 0..config.crossing_sweeps {
        // Top-down sweep
        for layer in layers.iter_mut().take(layer_count).skip(1) {
            bary_buf.clear();
            for (old_pos, &node) in layer.iter().enumerate() {
                let ups = &adj_up[node];
                let score = if ups.is_empty() {
                    old_pos as f32
                } else {
                    let sum: f32 = ups
                        .iter()
                        .map(|&(p, bias)| pos_in_layer[p] as f32 + bias)
                        .sum();
                    sum / (ups.len() as f32)
                };
                bary_buf.push((score, old_pos, node));
            }
            bary_buf.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            layer.clear();
            for (pos, &(_, _, node)) in bary_buf.iter().enumerate() {
                layer.push(node);
                pos_in_layer[node] = pos;
            }
        }

        // Bottom-up sweep
        for l in (0..layer_count.saturating_sub(1)).rev() {
            bary_buf.clear();
            for (old_pos, &node) in layers[l].iter().enumerate() {
                let downs = &adj_down[node];
                let score = if downs.is_empty() {
                    old_pos as f32
                } else {
                    let sum: f32 = downs
                        .iter()
                        .map(|&(c, bias)| pos_in_layer[c] as f32 - bias)
                        .sum();
                    sum / (downs.len() as f32)
                };
                bary_buf.push((score, old_pos, node));
            }
            bary_buf.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            layers[l].clear();
            for (pos, &(_, _, node)) in bary_buf.iter().enumerate() {
                layers[l].push(node);
                pos_in_layer[node] = pos;
            }
        }
    }

    // Enforce locked true-left / false-right ordering for direct single-parent sibling targets.
    for chain in &chains {
        if chain.kind != EdgeKind::TrueBranch {
            continue;
        }
        let u = chain.from_real;
        if let Some(false_chain) = chains
            .iter()
            .find(|c| c.from_real == u && c.kind == EdgeKind::FalseBranch)
        {
            let t_child = chain.nodes[1];
            let f_child = false_chain.nodes[1];
            if node_layer[t_child] == node_layer[f_child]
                && adj_up[t_child].len() == 1
                && adj_up[f_child].len() == 1
            {
                let lt = node_layer[t_child];
                let pt = pos_in_layer[t_child];
                let pf = pos_in_layer[f_child];
                if pt > pf {
                    layers[lt].swap(pt, pf);
                    pos_in_layer[t_child] = pf;
                    pos_in_layer[f_child] = pt;
                }
            }
        }
    }
    let crossing_us = t3.elapsed().as_micros() as u64;

    // -----------------------------------------------------------------------
    // Stage 4: Variable-size Brandes-Köpf node placement (4 alignments)
    // -----------------------------------------------------------------------
    let t4 = Instant::now();
    // Sort neighbor lists by current layer position for median alignment.
    for list in &mut adj_up {
        list.sort_by_key(|&(p, _)| pos_in_layer[p]);
    }
    for list in &mut adj_down {
        list.sort_by_key(|&(c, _)| pos_in_layer[c]);
    }

    let type1_conflicts = mark_type1_conflicts(&layers, &nodes, &adj_up, &pos_in_layer);

    let xs_ul = brandes_kopf_pass(
        &layers,
        &node_layer,
        &nodes,
        &adj_up,
        &pos_in_layer,
        &type1_conflicts,
        true,
        true,
        config.node_gap_x,
    );
    let xs_ur = brandes_kopf_pass(
        &layers,
        &node_layer,
        &nodes,
        &adj_up,
        &pos_in_layer,
        &type1_conflicts,
        true,
        false,
        config.node_gap_x,
    );
    let xs_dl = brandes_kopf_pass(
        &layers,
        &node_layer,
        &nodes,
        &adj_down,
        &pos_in_layer,
        &type1_conflicts,
        false,
        true,
        config.node_gap_x,
    );
    let xs_dr = brandes_kopf_pass(
        &layers,
        &node_layer,
        &nodes,
        &adj_down,
        &pos_in_layer,
        &type1_conflicts,
        false,
        false,
        config.node_gap_x,
    );

    let mut layouts = [xs_ul, xs_ur, xs_dl, xs_dr];
    align_layouts_to_tightest(&mut layouts, &nodes);

    let mut center_x = vec![0.0f32; n_all];
    for v in 0..n_all {
        let mut vals = [layouts[0][v], layouts[1][v], layouts[2][v], layouts[3][v]];
        vals.sort_by(f32::total_cmp);
        center_x[v] = 0.5 * (vals[1] + vals[2]);
    }

    // Guarantee strict per-layer horizontal non-overlap after median balancing.
    for layer in &layers {
        for i in 1..layer.len() {
            let prev = layer[i - 1];
            let curr = layer[i];
            let min_center =
                center_x[prev] + 0.5 * nodes[prev].width + config.node_gap_x + 0.5 * nodes[curr].width;
            if center_x[curr] < min_center {
                center_x[curr] = min_center;
            }
        }
    }

    // Shift graph horizontally so leftmost node left edge starts at x = 0.0.
    let min_left_x = (0..n_all)
        .map(|v| center_x[v] - 0.5 * nodes[v].width)
        .fold(f32::INFINITY, f32::min);
    if min_left_x.is_finite() {
        for x in &mut center_x {
            *x -= min_left_x;
        }
    }

    let mut layer_heights = vec![0.0f32; layer_count];
    for (l, layer) in layers.iter().enumerate() {
        let mut max_h = 0.0f32;
        for &node in layer {
            if !nodes[node].is_dummy {
                max_h = max_h.max(nodes[node].height);
            }
        }
        layer_heights[l] = max_h;
    }
    let placement_us = t4.elapsed().as_micros() as u64;

    // -----------------------------------------------------------------------
    // Stage 5: Orthogonal Left-Edge interval channel routing + back-edge gutters
    // -----------------------------------------------------------------------
    let t5 = Instant::now();

    // Compute per-segment exit/entry X coordinates and group into channels `0..layer_count-1`.
    let seg_exit_x: Vec<f32> = compute_segment_exit_x(&seg_edges, &nodes, &center_x);
    let seg_entry_x: Vec<f32> = compute_segment_entry_x(&seg_edges, &nodes, &center_x, &seg_exit_x);

    let channel_count = layer_count.saturating_sub(1);
    let mut channel_segs: Vec<Vec<usize>> = vec![Vec::new(); channel_count];
    for (s_idx, seg) in seg_edges.iter().enumerate() {
        let l = node_layer[seg.from];
        if l < channel_count {
            channel_segs[l].push(s_idx);
        }
    }

    let mut seg_track = vec![0usize; seg_edges.len()];
    let mut channel_heights = vec![config.min_channel_height; channel_count];

    for (l, seg_indices) in channel_segs.iter().enumerate() {
        let mut intervals: Vec<(f32, f32, usize)> = Vec::with_capacity(seg_indices.len());
        for &s_idx in seg_indices {
            let x0 = seg_exit_x[s_idx];
            let x1 = seg_entry_x[s_idx];
            if (x0 - x1).abs() > 0.5 {
                intervals.push((x0.min(x1), x0.max(x1), s_idx));
            }
        }
        intervals.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));

        let mut track_ends: Vec<f32> = Vec::new();
        for (left, right, s_idx) in intervals {
            let mut chosen = None;
            for (t_idx, end_x) in track_ends.iter_mut().enumerate() {
                if *end_x + 6.0 <= left {
                    *end_x = right;
                    chosen = Some(t_idx);
                    break;
                }
            }
            let t_idx = match chosen {
                Some(t) => t,
                None => {
                    let t = track_ends.len();
                    track_ends.push(right);
                    t
                }
            };
            seg_track[s_idx] = t_idx;
        }
        let tracks = track_ends.len().max(1);
        channel_heights[l] = config
            .min_channel_height
            .max((tracks as f32 + 1.0) * config.track_spacing_y + 10.0);
    }

    // Assign vertical layer Y coordinates from accumulated heights & channel heights.
    let mut layer_y_top = vec![0.0f32; layer_count];
    for l in 1..layer_count {
        layer_y_top[l] = layer_y_top[l - 1] + layer_heights[l - 1] + channel_heights[l - 1];
    }

    // Build LayoutBlocks for real nodes.
    let mut blocks = Vec::with_capacity(n_real);
    let mut block_index_by_id = HashMap::with_capacity(n_real);
    let mut block_rects = vec![Rect2::EMPTY; n_real];
    let mut bounds = Rect2::EMPTY;

    for (idx, b_in) in input.blocks.iter().enumerate() {
        let l = node_layer[idx];
        let pos = pos_in_layer[idx];
        let w = nodes[idx].width;
        let h = nodes[idx].height;
        let min = Point2::new(center_x[idx] - 0.5 * w, layer_y_top[l]);
        let rect = Rect2::from_min_size(min, Size2::new(w, h));
        block_rects[idx] = rect;
        bounds.union_rect(&rect);
        block_index_by_id.insert(b_in.id, blocks.len());
        blocks.push(LayoutBlock {
            id: b_in.id,
            layer: l,
            order_in_layer: pos,
            rect,
        });
    }

    // Precompute per-layer horizontal bounds for outer loop gutter placement.
    let mut layer_min_x = vec![f32::INFINITY; layer_count];
    let mut layer_max_x = vec![f32::NEG_INFINITY; layer_count];
    for (idx, rect) in block_rects.iter().enumerate() {
        let l = node_layer[idx];
        layer_min_x[l] = layer_min_x[l].min(rect.min.x);
        layer_max_x[l] = layer_max_x[l].max(rect.max.x);
    }

    // Map (from, to, orig_edge) -> seg_idx for fast chain stitching.
    let mut seg_lookup: HashMap<(usize, usize, usize), usize> =
        HashMap::with_capacity(seg_edges.len());
    for (s_idx, seg) in seg_edges.iter().enumerate() {
        seg_lookup.insert((seg.from, seg.to, seg.orig_edge), s_idx);
    }

    let mut routed_edges: Vec<Option<LayoutEdge>> = vec![None; raw_edges.len()];

    for chain in &chains {
        let mut pts = Vec::with_capacity(chain.nodes.len() * 3);
        let first_seg = seg_lookup[&(chain.nodes[0], chain.nodes[1], chain.orig_edge)];
        let start_x = seg_exit_x[first_seg];
        let start_y = block_rects[chain.from_real].max.y;
        push_ortho_point(&mut pts, Point2::new(start_x, start_y));

        for win in chain.nodes.windows(2) {
            let u = win[0];
            let v = win[1];
            let s_idx = seg_lookup[&(u, v, chain.orig_edge)];
            let l = node_layer[u];
            let ch_top = layer_y_top[l] + layer_heights[l];
            let ch_tracks = (channel_heights[l] - 10.0) / config.track_spacing_y;
            let _ = ch_tracks;
            let track_y = ch_top + 10.0 + (seg_track[s_idx] as f32) * config.track_spacing_y;
            let x0 = seg_exit_x[s_idx];
            let x1 = seg_entry_x[s_idx];

            if (x0 - x1).abs() > 0.5 {
                push_ortho_point(&mut pts, Point2::new(x0, track_y));
                push_ortho_point(&mut pts, Point2::new(x1, track_y));
            }
            if !nodes[v].is_dummy {
                let end_y = block_rects[v].min.y;
                push_ortho_point(&mut pts, Point2::new(x1, end_y));
            }
        }

        let mut bbox = Rect2::EMPTY;
        for &p in &pts {
            bbox.union_point(p);
            bounds.union_point(p);
        }
        routed_edges[chain.orig_edge] = Some(LayoutEdge {
            from: input.blocks[chain.from_real].id,
            to: input.blocks[chain.to_real].id,
            kind: chain.kind,
            is_back_edge: false,
            points: pts,
            bbox,
        });
    }

    // Route back-edges via outer left/right loop gutters using Left-Edge interval coloring.
    let mut left_back_edges = Vec::new();
    let mut right_back_edges = Vec::new();
    for (e_idx, &(u, v, kind)) in raw_edges.iter().enumerate() {
        if !is_back_edge[e_idx] {
            continue;
        }
        let lu = node_layer[u];
        let lv = node_layer[v];
        let lo_l = lu.min(lv);
        let hi_l = lu.max(lv);
        let span_min_x = (lo_l..=hi_l)
            .map(|l| layer_min_x[l])
            .fold(f32::INFINITY, f32::min);
        let span_max_x = (lo_l..=hi_l)
            .map(|l| layer_max_x[l])
            .fold(f32::NEG_INFINITY, f32::max);
        let mid_x = 0.5 * (block_rects[u].center().x + block_rects[v].center().x);
        let go_left = (mid_x - span_min_x) <= (span_max_x - mid_x);

        let y_top = block_rects[v].min.y - 10.0;
        let y_bot = block_rects[u].max.y + 10.0;
        let item = GutterEdgeItem {
            y_min: y_top.min(y_bot),
            y_max: y_top.max(y_bot),
            e_idx,
            u,
            v,
            kind,
            span_min_x,
            span_max_x,
        };
        if go_left {
            left_back_edges.push(item);
        } else {
            right_back_edges.push(item);
        }
    }

    route_outer_gutter_edges(
        &mut left_back_edges,
        true,
        &block_rects,
        &input.blocks,
        config,
        &mut routed_edges,
        &mut bounds,
    );
    route_outer_gutter_edges(
        &mut right_back_edges,
        false,
        &block_rects,
        &input.blocks,
        config,
        &mut routed_edges,
        &mut bounds,
    );

    let edges: Vec<LayoutEdge> = routed_edges.into_iter().flatten().collect();
    let routing_us = t5.elapsed().as_micros() as u64;
    let total_us = t_total.elapsed().as_micros() as u64;

    Ok(CfgLayoutResult {
        blocks,
        block_index_by_id,
        edges,
        bounds: bounds.expand(24.0),
        layer_count,
        dummy_count,
        stage_timings_us: LayoutStageTimings {
            cycle_removal_us,
            layering_us,
            crossing_us,
            placement_us,
            routing_us,
            total_us,
        },
    })
}

#[derive(Clone, Copy)]
struct GutterEdgeItem {
    y_min: f32,
    y_max: f32,
    e_idx: usize,
    u: usize,
    v: usize,
    kind: EdgeKind,
    span_min_x: f32,
    span_max_x: f32,
}

fn route_outer_gutter_edges(
    items: &mut [GutterEdgeItem],
    is_left: bool,
    block_rects: &[Rect2],
    input_blocks: &[LayoutBlockInput],
    config: &LayoutConfig,
    routed_edges: &mut [Option<LayoutEdge>],
    bounds: &mut Rect2,
) {
    items.sort_by(|a, b| a.y_min.total_cmp(&b.y_min).then(a.y_max.total_cmp(&b.y_max)));
    let mut track_ends: Vec<f32> = Vec::new();
    for item in items.iter() {
        let GutterEdgeItem {
            y_min,
            y_max,
            e_idx,
            u,
            v,
            kind,
            span_min_x,
            span_max_x,
        } = *item;
        let mut chosen = None;
        for (t_idx, end_y) in track_ends.iter_mut().enumerate() {
            if *end_y + 6.0 <= y_min {
                *end_y = y_max;
                chosen = Some(t_idx);
                break;
            }
        }
        let track = match chosen {
            Some(t) => t,
            None => {
                let t = track_ends.len();
                track_ends.push(y_max);
                t
            }
        };

        let offset = config.outer_gutter_margin + (track as f32) * config.outer_gutter_spacing;
        let gutter_x = if is_left {
            span_min_x - offset
        } else {
            span_max_x + offset
        };

        let u_rect = block_rects[u];
        let v_rect = block_rects[v];
        let exit_x = match kind {
            EdgeKind::TrueBranch => u_rect.min.x + 0.30 * u_rect.width(),
            EdgeKind::FalseBranch => u_rect.min.x + 0.70 * u_rect.width(),
            EdgeKind::Unconditional => u_rect.center().x,
        };
        let entry_x = v_rect.center().x + if is_left { -10.0 } else { 10.0 };
        let exit_y = u_rect.max.y;
        let entry_y = v_rect.min.y;
        let stagger = ((track % 3) as f32) * 4.0;
        let y_bot = exit_y + 10.0 + stagger;
        let y_top = entry_y - 10.0 - stagger;

        let mut pts = Vec::with_capacity(6);
        push_ortho_point(&mut pts, Point2::new(exit_x, exit_y));
        push_ortho_point(&mut pts, Point2::new(exit_x, y_bot));
        push_ortho_point(&mut pts, Point2::new(gutter_x, y_bot));
        push_ortho_point(&mut pts, Point2::new(gutter_x, y_top));
        push_ortho_point(&mut pts, Point2::new(entry_x, y_top));
        push_ortho_point(&mut pts, Point2::new(entry_x, entry_y));

        let mut bbox = Rect2::EMPTY;
        for &p in &pts {
            bbox.union_point(p);
            bounds.union_point(p);
        }

        routed_edges[e_idx] = Some(LayoutEdge {
            from: input_blocks[u].id,
            to: input_blocks[v].id,
            kind,
            is_back_edge: true,
            points: pts,
            bbox,
        });
    }
}

fn push_ortho_point(pts: &mut Vec<Point2>, p: Point2) {
    if let Some(&last) = pts.last()
        && (last.x - p.x).abs() < 1e-3
        && (last.y - p.y).abs() < 1e-3
    {
        return;
    }
    if pts.len() >= 2 {
        let a = pts[pts.len() - 2];
        let b = pts[pts.len() - 1];
        let collinear_x = (a.x - b.x).abs() < 1e-3 && (b.x - p.x).abs() < 1e-3;
        let collinear_y = (a.y - b.y).abs() < 1e-3 && (b.y - p.y).abs() < 1e-3;
        if collinear_x || collinear_y {
            if let Some(last) = pts.last_mut() {
                *last = p;
            }
            return;
        }
    }
    pts.push(p);
}

fn compute_segment_exit_x(seg_edges: &[SegEdge], nodes: &[NodeData], center_x: &[f32]) -> Vec<f32> {
    let mut out_groups: HashMap<(usize, u8), Vec<usize>> = HashMap::new();
    let mut exit_x = vec![0.0f32; seg_edges.len()];

    for (s_idx, seg) in seg_edges.iter().enumerate() {
        if nodes[seg.from].is_dummy {
            exit_x[s_idx] = center_x[seg.from];
        } else {
            let bucket = match seg.kind {
                EdgeKind::TrueBranch => 0,
                EdgeKind::Unconditional => 1,
                EdgeKind::FalseBranch => 2,
            };
            out_groups.entry((seg.from, bucket)).or_default().push(s_idx);
        }
    }

    for ((u, bucket), mut group) in out_groups {
        let w = nodes[u].width;
        let base_x = match bucket {
            0 => center_x[u] - 0.20 * w, // 30% from left
            2 => center_x[u] + 0.20 * w, // 70% from left
            _ => center_x[u],            // 50% center
        };
        if group.len() == 1 {
            exit_x[group[0]] = base_x;
        } else {
            group.sort_by(|&a, &b| center_x[seg_edges[a].to].total_cmp(&center_x[seg_edges[b].to]));
            let spread = 6.0f32;
            let total = (group.len() - 1) as f32 * spread;
            for (i, s_idx) in group.into_iter().enumerate() {
                exit_x[s_idx] = base_x - 0.5 * total + (i as f32) * spread;
            }
        }
    }
    exit_x
}

fn compute_segment_entry_x(
    seg_edges: &[SegEdge],
    nodes: &[NodeData],
    center_x: &[f32],
    exit_x: &[f32],
) -> Vec<f32> {
    let mut in_groups: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut entry_x = vec![0.0f32; seg_edges.len()];

    for (s_idx, seg) in seg_edges.iter().enumerate() {
        if nodes[seg.to].is_dummy {
            entry_x[s_idx] = center_x[seg.to];
        } else {
            in_groups.entry(seg.to).or_default().push(s_idx);
        }
    }

    for (v, mut group) in in_groups {
        if group.len() == 1 {
            entry_x[group[0]] = center_x[v];
        } else {
            group.sort_by(|&a, &b| exit_x[a].total_cmp(&exit_x[b]));
            let usable = (nodes[v].width * 0.60).max(12.0);
            let step = (usable / (group.len() as f32)).min(10.0);
            let total = (group.len() - 1) as f32 * step;
            for (i, s_idx) in group.into_iter().enumerate() {
                entry_x[s_idx] = center_x[v] - 0.5 * total + (i as f32) * step;
            }
        }
    }
    entry_x
}

fn mark_type1_conflicts(
    layers: &[Vec<usize>],
    nodes: &[NodeData],
    adj_up: &[Vec<(usize, f32)>],
    pos_in_layer: &[usize],
) -> HashMap<(usize, usize), bool> {
    let mut conflicts = HashMap::new();
    for l in 1..layers.len().saturating_sub(1) {
        let mut k0 = 0usize;
        let mut l_pos = 0usize;
        for (l1_pos, &v) in layers[l].iter().enumerate() {
            let mut k1 = None;
            if nodes[v].is_dummy && let Some(&(u, _)) = adj_up[v].first() && nodes[u].is_dummy {
                k1 = Some(pos_in_layer[u]);
            }
            if l1_pos + 1 == layers[l].len() || k1.is_some() {
                let k1_val = k1.unwrap_or(layers[l - 1].len().saturating_sub(1));
                while l_pos <= l1_pos {
                    let w = layers[l][l_pos];
                    for &(u, _) in &adj_up[w] {
                        let ku = pos_in_layer[u];
                        if ku < k0 || ku > k1_val {
                            conflicts.insert((u, w), true);
                        }
                    }
                    l_pos += 1;
                }
                k0 = k1_val;
            }
        }
    }
    conflicts
}

#[expect(clippy::too_many_arguments)]
fn brandes_kopf_pass(
    layers: &[Vec<usize>],
    node_layer: &[usize],
    nodes: &[NodeData],
    adj: &[Vec<(usize, f32)>],
    pos_in_layer: &[usize],
    type1_conflicts: &HashMap<(usize, usize), bool>,
    top_down: bool,
    left_to_right: bool,
    node_gap_x: f32,
) -> Vec<f32> {
    let n = nodes.len();
    let mut root: Vec<usize> = (0..n).collect();
    let mut align: Vec<usize> = (0..n).collect();

    let layer_iter: Vec<usize> = if top_down {
        (0..layers.len()).collect()
    } else {
        (0..layers.len()).rev().collect()
    };

    // Vertical alignment
    for &l in &layer_iter {
        let mut r: isize = if left_to_right { -1 } else { isize::MAX };
        let order: Vec<usize> = if left_to_right {
            layers[l].clone()
        } else {
            layers[l].iter().rev().copied().collect()
        };

        for v in order {
            let nbrs = &adj[v];
            if nbrs.is_empty() {
                continue;
            }
            let d = nbrs.len();
            let medians = if d % 2 == 1 {
                [d / 2, d / 2]
            } else if left_to_right {
                [d / 2 - 1, d / 2]
            } else {
                [d / 2, d / 2 - 1]
            };

            for &m in &medians {
                if align[v] != v {
                    break;
                }
                let u = nbrs[m].0;
                let conflict = type1_conflicts.contains_key(&(u, v))
                    || type1_conflicts.contains_key(&(v, u));
                let pos_u = pos_in_layer[u] as isize;
                let ok_side = if left_to_right { pos_u > r } else { pos_u < r };
                if !conflict && ok_side {
                    align[u] = v;
                    root[v] = root[u];
                    align[v] = root[v];
                    r = pos_u;
                }
                if medians[0] == medians[1] {
                    break;
                }
            }
        }
    }

    // Horizontal compaction (adapted for variable node widths)
    let mut sink: Vec<usize> = (0..n).collect();
    let mut shift = vec![if left_to_right { f32::INFINITY } else { f32::NEG_INFINITY }; n];
    let mut x = vec![f32::NAN; n];

    for layer in layers {
        let ordered: Vec<usize> = if left_to_right {
            layer.clone()
        } else {
            layer.iter().rev().copied().collect()
        };
        for v in ordered {
            if root[v] == v && x[v].is_nan() {
                place_block(
                    v,
                    layers,
                    node_layer,
                    nodes,
                    pos_in_layer,
                    &root,
                    &align,
                    &mut sink,
                    &mut shift,
                    &mut x,
                    left_to_right,
                    node_gap_x,
                );
            }
        }
    }

    for v in 0..n {
        let rv = root[v];
        x[v] = x[rv];
        let s = shift[sink[rv]];
        if s.is_finite() {
            x[v] += s;
        }
    }

    x
}

#[expect(clippy::too_many_arguments)]
fn place_block(
    v: usize,
    layers: &[Vec<usize>],
    node_layer: &[usize],
    nodes: &[NodeData],
    pos_in_layer: &[usize],
    root: &[usize],
    align: &[usize],
    sink: &mut [usize],
    shift: &mut [f32],
    x: &mut [f32],
    left_to_right: bool,
    node_gap_x: f32,
) {
    if !x[v].is_nan() {
        return;
    }
    x[v] = 0.0;
    let mut w = v;

    loop {
        let l = node_layer[w];
        let pos = pos_in_layer[w];
        let pred_opt = if left_to_right {
            pos.checked_sub(1).map(|p| layers[l][p])
        } else if pos + 1 < layers[l].len() {
            Some(layers[l][pos + 1])
        } else {
            None
        };

        if let Some(pred_node) = pred_opt {
            let u = root[pred_node];
            place_block(
                u,
                layers,
                node_layer,
                nodes,
                pos_in_layer,
                root,
                align,
                sink,
                shift,
                x,
                left_to_right,
                node_gap_x,
            );
            if sink[v] == v {
                sink[v] = sink[u];
            }
            let sep = 0.5 * nodes[pred_node].width + node_gap_x + 0.5 * nodes[w].width;
            if sink[v] != sink[u] {
                if left_to_right {
                    let cand = x[v] - x[u] - sep;
                    shift[sink[u]] = shift[sink[u]].min(cand);
                } else {
                    let cand = x[v] - x[u] + sep;
                    shift[sink[u]] = shift[sink[u]].max(cand);
                }
            } else if left_to_right {
                x[v] = x[v].max(x[u] + sep);
            } else {
                x[v] = x[v].min(x[u] - sep);
            }
        }

        w = align[w];
        if w == v {
            break;
        }
    }
}

fn align_layouts_to_tightest(layouts: &mut [Vec<f32>; 4], nodes: &[NodeData]) {
    let mut bounds = [(0.0f32, 0.0f32); 4];
    let mut tightest_idx = 0usize;
    let mut tightest_width = f32::INFINITY;

    for (idx, xs) in layouts.iter().enumerate() {
        let mut min_x = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        for (v, &cx) in xs.iter().enumerate() {
            min_x = min_x.min(cx - 0.5 * nodes[v].width);
            max_x = max_x.max(cx + 0.5 * nodes[v].width);
        }
        bounds[idx] = (min_x, max_x);
        let width = max_x - min_x;
        if width < tightest_width {
            tightest_width = width;
            tightest_idx = idx;
        }
    }

    let (target_min, target_max) = bounds[tightest_idx];
    for (idx, xs) in layouts.iter_mut().enumerate() {
        let delta = if idx % 2 == 0 {
            target_min - bounds[idx].0
        } else {
            target_max - bounds[idx].1
        };
        for cx in xs.iter_mut() {
            *cx += delta;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_strictly_orthogonal(edges: &[LayoutEdge]) {
        for e in edges {
            assert!(
                e.points.len() >= 2,
                "edge {}->{} has <2 points",
                e.from,
                e.to
            );
            for w in e.points.windows(2) {
                let dx = (w[0].x - w[1].x).abs();
                let dy = (w[0].y - w[1].y).abs();
                assert!(
                    dx < 1e-2 || dy < 1e-2,
                    "diagonal segment in edge {}->{}: {:?} -> {:?}",
                    e.from,
                    e.to,
                    w[0],
                    w[1]
                );
            }
        }
    }

    fn assert_zero_block_overlaps(blocks: &[LayoutBlock]) {
        for i in 0..blocks.len() {
            for j in (i + 1)..blocks.len() {
                let a = blocks[i].rect;
                let b = blocks[j].rect;
                let overlap_x = a.min.x < b.max.x - 0.1 && a.max.x > b.min.x + 0.1;
                let overlap_y = a.min.y < b.max.y - 0.1 && a.max.y > b.min.y + 0.1;
                assert!(
                    !(overlap_x && overlap_y),
                    "blocks {} and {} overlap: {:?} vs {:?}",
                    blocks[i].id,
                    blocks[j].id,
                    a,
                    b
                );
            }
        }
    }

    #[test]
    fn test_back_edge_reversal_branch_ports_and_orthogonality() {
        let graph = CfgGraphInput {
            entry_block: 0,
            blocks: vec![
                LayoutBlockInput {
                    id: 0,
                    size: Size2::new(240.0, 90.0),
                },
                LayoutBlockInput {
                    id: 1,
                    size: Size2::new(220.0, 80.0),
                },
                LayoutBlockInput {
                    id: 2,
                    size: Size2::new(260.0, 110.0),
                },
                LayoutBlockInput {
                    id: 3,
                    size: Size2::new(200.0, 70.0),
                },
                LayoutBlockInput {
                    id: 4,
                    size: Size2::new(220.0, 80.0),
                },
            ],
            edges: vec![
                LayoutEdgeInput {
                    from: 0,
                    to: 2,
                    kind: EdgeKind::TrueBranch,
                },
                LayoutEdgeInput {
                    from: 0,
                    to: 1,
                    kind: EdgeKind::FalseBranch,
                },
                LayoutEdgeInput {
                    from: 1,
                    to: 4,
                    kind: EdgeKind::Unconditional,
                },
                LayoutEdgeInput {
                    from: 2,
                    to: 2,
                    kind: EdgeKind::TrueBranch,
                },
                LayoutEdgeInput {
                    from: 2,
                    to: 3,
                    kind: EdgeKind::FalseBranch,
                },
                LayoutEdgeInput {
                    from: 3,
                    to: 0,
                    kind: EdgeKind::TrueBranch,
                },
                LayoutEdgeInput {
                    from: 3,
                    to: 4,
                    kind: EdgeKind::FalseBranch,
                },
            ],
        };

        let res = layout_cfg(&graph, &LayoutConfig::default()).unwrap();
        assert_zero_block_overlaps(&res.blocks);
        assert_strictly_orthogonal(&res.edges);

        // Entry block sits at layer 0 above loop bodies.
        let b0 = res.blocks[res.block_index_by_id[&0]];
        let b3 = res.blocks[res.block_index_by_id[&3]];
        assert_eq!(b0.layer, 0);
        assert!(b3.layer > b0.layer);

        // Self-loop and back-edge preserve `is_back_edge = true`.
        let back_count = res.edges.iter().filter(|e| e.is_back_edge).count();
        assert_eq!(back_count, 2);

        // True branch exit port sits strictly left of False branch exit port on block 0.
        let t_edge = res
            .edges
            .iter()
            .find(|e| e.from == 0 && e.kind == EdgeKind::TrueBranch)
            .unwrap();
        let f_edge = res
            .edges
            .iter()
            .find(|e| e.from == 0 && e.kind == EdgeKind::FalseBranch)
            .unwrap();
        assert!(t_edge.points[0].x < f_edge.points[0].x);
    }

    #[test]
    fn test_500_and_1000_block_cfg_invariants_and_guard() {
        for n in [500usize, 1_000usize] {
            let mut blocks = Vec::with_capacity(n);
            let mut edges = Vec::with_capacity(n * 2);
            for id in 0..n {
                blocks.push(LayoutBlockInput {
                    id: id as u32,
                    size: Size2::new(240.0 + ((id % 4) as f32) * 20.0, 76.0 + ((id % 3) as f32) * 14.0),
                });
            }
            for id in 0..n - 1 {
                let u = id as u32;
                if id % 2 == 0 {
                    edges.push(LayoutEdgeInput {
                        from: u,
                        to: (id + 1) as u32,
                        kind: EdgeKind::TrueBranch,
                    });
                    if id + 2 < n {
                        edges.push(LayoutEdgeInput {
                            from: u,
                            to: (id + 2) as u32,
                            kind: EdgeKind::FalseBranch,
                        });
                    }
                } else {
                    edges.push(LayoutEdgeInput {
                        from: u,
                        to: (id + 1) as u32,
                        kind: EdgeKind::Unconditional,
                    });
                    if id >= 5 && id % 7 == 1 {
                        edges.push(LayoutEdgeInput {
                            from: u,
                            to: (id - 4) as u32,
                            kind: EdgeKind::TrueBranch,
                        });
                    }
                }
            }

            let res = layout_cfg(
                &CfgGraphInput {
                    entry_block: 0,
                    blocks,
                    edges,
                },
                &LayoutConfig::default(),
            )
            .unwrap();
            assert_eq!(res.blocks.len(), n);
            assert_zero_block_overlaps(&res.blocks);
            assert_strictly_orthogonal(&res.edges);
        }

        // Complexity guard test (> 5,000 blocks).
        let huge = CfgGraphInput {
            entry_block: 0,
            blocks: (0..5_001)
                .map(|id| LayoutBlockInput {
                    id,
                    size: Size2::new(100.0, 40.0),
                })
                .collect(),
            edges: Vec::new(),
        };
        let err = layout_cfg(&huge, &LayoutConfig::default()).unwrap_err();
        assert!(matches!(err, LayoutError::ComplexityGuardExceeded { .. }));
    }
}
