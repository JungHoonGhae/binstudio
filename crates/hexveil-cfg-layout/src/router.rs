//! Stage 5 orthogonal edge router: Left-Edge interval track allocation
//! for inter-layer channels and outer-gutter loop back-edge routing.

use std::collections::HashMap;
use std::time::Instant;

use crate::sugiyama::{NodeData, SegEdge, SugiyamaPlacement};
use crate::{
    CfgBlockInput, CfgLayout, EdgeKind, LayoutBlock, LayoutConfig, LayoutEdge, LayoutStageTimings,
    Point2, Rect2, Size2,
};

pub(crate) fn route_orthogonal_edges(
    placement: SugiyamaPlacement,
    input_blocks: &[CfgBlockInput],
    config: &LayoutConfig,
    t_total: Instant,
) -> CfgLayout {
    let t5 = Instant::now();
    let SugiyamaPlacement {
        n_real,
        nodes,
        node_layer,
        pos_in_layer,
        center_x,
        layer_heights,
        seg_edges,
        chains,
        is_back_edge,
        raw_edges,
        cycle_removal_ms,
        layer_assign_ms,
        crossing_min_ms,
        coord_assign_ms,
    } = placement;

    let layer_count = layer_heights.len();
    let dummy_count = nodes.len().saturating_sub(n_real);
    let track_spacing = config.edge_track_spacing.max(2.0);
    let min_channel_h = config.layer_gap.max(24.0);

    // 1. Exit / entry X ports and Left-Edge interval coloring per layer channel.
    let seg_exit_x = compute_segment_exit_x(&seg_edges, &nodes, &center_x, n_real);
    let seg_entry_x = compute_segment_entry_x(&seg_edges, &nodes, &center_x, &seg_exit_x, n_real);

    let channel_count = layer_count.saturating_sub(1);
    let mut channel_segs: Vec<Vec<usize>> = vec![Vec::new(); channel_count];
    for (s_idx, seg) in seg_edges.iter().enumerate() {
        let l = node_layer[seg.from];
        if l < channel_count {
            channel_segs[l].push(s_idx);
        }
    }

    let mut seg_track = vec![0usize; seg_edges.len()];
    let mut channel_heights = vec![min_channel_h; channel_count];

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
        channel_heights[l] = min_channel_h.max((tracks as f32 + 1.0) * track_spacing + 10.0);
    }

    // 2. Vertical layer Y coordinates.
    let mut layer_y_top = vec![0.0f32; layer_count];
    for l in 1..layer_count {
        layer_y_top[l] = layer_y_top[l - 1] + layer_heights[l - 1] + channel_heights[l - 1];
    }

    // 3. Real block AABBs.
    let mut blocks = Vec::with_capacity(n_real);
    let mut block_index_by_id = HashMap::with_capacity(n_real);
    let mut block_rects = vec![Rect2::EMPTY; n_real];

    for (idx, b_in) in input_blocks.iter().enumerate() {
        let l = node_layer[idx];
        let pos = pos_in_layer[idx];
        let w = nodes[idx].width;
        let h = nodes[idx].height;
        let rect = Rect2::new(center_x[idx] - 0.5 * w, layer_y_top[l], w, h);
        block_rects[idx] = rect;
        block_index_by_id.insert(b_in.id, blocks.len());
        blocks.push(LayoutBlock {
            id: b_in.id,
            layer: l,
            order_in_layer: pos,
            rect,
        });
    }

    // 4. Per-layer horizontal extents for outer-gutter placement.
    let mut layer_min_x = vec![f32::INFINITY; layer_count];
    let mut layer_max_x = vec![f32::NEG_INFINITY; layer_count];
    for (idx, rect) in block_rects.iter().enumerate() {
        let l = node_layer[idx];
        layer_min_x[l] = layer_min_x[l].min(rect.x);
        layer_max_x[l] = layer_max_x[l].max(rect.right());
    }

    let mut seg_lookup: HashMap<(usize, usize, usize), usize> =
        HashMap::with_capacity(seg_edges.len());
    for (s_idx, seg) in seg_edges.iter().enumerate() {
        seg_lookup.insert((seg.from, seg.to, seg.orig_edge), s_idx);
    }

    let mut routed_edges: Vec<Option<LayoutEdge>> = vec![None; raw_edges.len()];

    // 5. Stitch forward chains through dummy waypoints and channel tracks.
    for chain in &chains {
        let mut pts = Vec::with_capacity(chain.nodes.len() * 3);
        let first_seg = seg_lookup[&(chain.nodes[0], chain.nodes[1], chain.orig_edge)];
        let start_x = seg_exit_x[first_seg];
        let start_y = block_rects[chain.from_real].bottom();
        push_ortho_point(&mut pts, Point2::new(start_x, start_y));

        for win in chain.nodes.windows(2) {
            let u = win[0];
            let v = win[1];
            let s_idx = seg_lookup[&(u, v, chain.orig_edge)];
            let l = node_layer[u];
            let ch_top = layer_y_top[l] + layer_heights[l];
            let track_y = ch_top + 10.0 + (seg_track[s_idx] as f32) * track_spacing;
            let x0 = seg_exit_x[s_idx];
            let x1 = seg_entry_x[s_idx];

            if (x0 - x1).abs() > 0.5 {
                push_ortho_point(&mut pts, Point2::new(x0, track_y));
                push_ortho_point(&mut pts, Point2::new(x1, track_y));
            }
            if !nodes[v].is_dummy {
                let end_y = block_rects[v].y;
                push_ortho_point(&mut pts, Point2::new(x1, end_y));
            }
        }

        let bbox = polyline_bbox(&pts);
        routed_edges[chain.orig_edge] = Some(LayoutEdge {
            from: input_blocks[chain.from_real].id,
            to: input_blocks[chain.to_real].id,
            kind: chain.kind,
            points: pts,
            is_back_edge: false,
            bbox,
        });
    }

    // 6. Route back-edges via outer left/right gutters using Left-Edge interval coloring.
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
        let mid_x = 0.5 * (block_rects[u].center_x() + block_rects[v].center_x());
        let go_left = (mid_x - span_min_x) <= (span_max_x - mid_x);

        let y_top = block_rects[v].y - 10.0;
        let y_bot = block_rects[u].bottom() + 10.0;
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
        input_blocks,
        config,
        &mut routed_edges,
    );
    route_outer_gutter_edges(
        &mut right_back_edges,
        false,
        &block_rects,
        input_blocks,
        config,
        &mut routed_edges,
    );

    let mut edges: Vec<LayoutEdge> = routed_edges.into_iter().flatten().collect();

    // 7. Shift all blocks and edges so the padded canvas starts at (0, 0).
    let mut raw_bounds = Rect2::EMPTY;
    for b in &blocks {
        raw_bounds.union_rect(&b.rect);
    }
    for e in &edges {
        raw_bounds.union_rect(&e.bbox);
    }

    let pad = config.padding.max(0.0);
    if raw_bounds.x.is_finite() && raw_bounds.y.is_finite() {
        let shift_x = pad - raw_bounds.x;
        let shift_y = pad - raw_bounds.y;
        if shift_x.abs() > 1e-4 || shift_y.abs() > 1e-4 {
            for b in &mut blocks {
                b.rect.x += shift_x;
                b.rect.y += shift_y;
            }
            for e in &mut edges {
                for p in &mut e.points {
                    p.x += shift_x;
                    p.y += shift_y;
                }
                e.bbox.x += shift_x;
                e.bbox.y += shift_y;
            }
        }
    }

    let total_w = if raw_bounds.x.is_finite() {
        raw_bounds.width + pad * 2.0
    } else {
        pad * 2.0
    };
    let total_h = if raw_bounds.y.is_finite() {
        raw_bounds.height + pad * 2.0
    } else {
        pad * 2.0
    };
    let content_bounds = Rect2::new(0.0, 0.0, total_w, total_h);
    let bounds = Size2::new(total_w, total_h);

    let edge_route_ms = t5.elapsed().as_secs_f64() * 1000.0;
    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;

    CfgLayout {
        bounds,
        content_bounds,
        layer_count,
        dummy_count,
        block_index_by_id,
        blocks,
        edges,
        timings: LayoutStageTimings {
            total_ms,
            cycle_removal_ms,
            layer_assign_ms,
            crossing_min_ms,
            coord_assign_ms,
            edge_route_ms,
        },
    }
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
    input_blocks: &[CfgBlockInput],
    config: &LayoutConfig,
    routed_edges: &mut [Option<LayoutEdge>],
) {
    items.sort_by(|a, b| {
        a.y_min
            .total_cmp(&b.y_min)
            .then(a.y_max.total_cmp(&b.y_max))
    });
    let mut track_ends: Vec<f32> = Vec::new();
    let gutter_margin = config.outer_gutter_margin.max(12.0);
    let gutter_step = config.outer_gutter_spacing.max(6.0);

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

        let offset = gutter_margin + (track as f32) * gutter_step;
        let gutter_x = if is_left {
            span_min_x - offset
        } else {
            span_max_x + offset
        };

        let u_rect = block_rects[u];
        let v_rect = block_rects[v];
        let exit_x = match kind {
            EdgeKind::ConditionalTrue => u_rect.x + 0.30 * u_rect.width,
            EdgeKind::ConditionalFalse | EdgeKind::Fallthrough => u_rect.x + 0.70 * u_rect.width,
            EdgeKind::Unconditional | EdgeKind::BackEdge => u_rect.center_x(),
        };
        let entry_x = v_rect.center_x() + if is_left { -10.0 } else { 10.0 };
        let exit_y = u_rect.bottom();
        let entry_y = v_rect.y;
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

        let bbox = polyline_bbox(&pts);
        routed_edges[e_idx] = Some(LayoutEdge {
            from: input_blocks[u].id,
            to: input_blocks[v].id,
            kind,
            points: pts,
            is_back_edge: true,
            bbox,
        });
    }
}

fn polyline_bbox(pts: &[Point2]) -> Rect2 {
    let mut bbox = Rect2::EMPTY;
    for &p in pts {
        bbox.union_point(p);
    }
    bbox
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

fn compute_segment_exit_x(
    seg_edges: &[SegEdge],
    nodes: &[NodeData],
    center_x: &[f32],
    n_real: usize,
) -> Vec<f32> {
    let mut exit_x = vec![0.0f32; seg_edges.len()];
    let mut buckets: Vec<[Vec<usize>; 3]> = vec![[Vec::new(), Vec::new(), Vec::new()]; n_real];

    for (s_idx, seg) in seg_edges.iter().enumerate() {
        if nodes[seg.from].is_dummy {
            exit_x[s_idx] = center_x[seg.from];
        } else {
            let bucket = match seg.kind {
                EdgeKind::ConditionalTrue => 0,
                EdgeKind::Unconditional | EdgeKind::BackEdge => 1,
                EdgeKind::ConditionalFalse | EdgeKind::Fallthrough => 2,
            };
            buckets[seg.from][bucket].push(s_idx);
        }
    }

    for (u, u_buckets) in buckets.into_iter().enumerate() {
        let w = nodes[u].width;
        for (bucket, mut group) in u_buckets.into_iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let base_x = match bucket {
                0 => center_x[u] - 0.20 * w, // 30% from left
                2 => center_x[u] + 0.20 * w, // 70% from left
                _ => center_x[u],            // 50% center
            };
            if group.len() == 1 {
                exit_x[group[0]] = base_x;
            } else {
                group.sort_by(|&a, &b| {
                    center_x[seg_edges[a].to].total_cmp(&center_x[seg_edges[b].to])
                });
                let spread = 6.0f32;
                let total = (group.len() - 1) as f32 * spread;
                for (i, s_idx) in group.into_iter().enumerate() {
                    exit_x[s_idx] = base_x - 0.5 * total + (i as f32) * spread;
                }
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
    n_real: usize,
) -> Vec<f32> {
    let mut entry_x = vec![0.0f32; seg_edges.len()];
    let mut in_groups: Vec<Vec<usize>> = vec![Vec::new(); n_real];

    for (s_idx, seg) in seg_edges.iter().enumerate() {
        if nodes[seg.to].is_dummy {
            entry_x[s_idx] = center_x[seg.to];
        } else {
            in_groups[seg.to].push(s_idx);
        }
    }

    for (v, mut group) in in_groups.into_iter().enumerate() {
        if group.is_empty() {
            continue;
        }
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
