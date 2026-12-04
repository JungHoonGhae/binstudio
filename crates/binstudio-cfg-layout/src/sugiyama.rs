//! Pure-Rust 4-stage Sugiyama pipeline: cycle removal, longest-path layering
//! with compaction & dummy nodes, crossing reduction with locked branch ports,
//! and variable-size Brandes-Köpf horizontal placement.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::{EdgeKind, LayoutConfig};

#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeData {
    pub width: f32,
    pub height: f32,
    pub is_dummy: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SegEdge {
    pub from: usize,
    pub to: usize,
    pub orig_edge: usize,
    pub kind: EdgeKind,
}

#[derive(Clone, Debug)]
pub(crate) struct ForwardChain {
    pub orig_edge: usize,
    pub from_real: usize,
    pub to_real: usize,
    pub kind: EdgeKind,
    pub nodes: Vec<usize>,
}

pub(crate) struct SugiyamaPlacement {
    pub n_real: usize,
    pub nodes: Vec<NodeData>,
    pub node_layer: Vec<usize>,
    pub pos_in_layer: Vec<usize>,
    pub center_x: Vec<f32>,
    pub layer_heights: Vec<f32>,
    pub seg_edges: Vec<SegEdge>,
    pub chains: Vec<ForwardChain>,
    pub is_back_edge: Vec<bool>,
    pub raw_edges: Vec<(usize, usize, EdgeKind)>,
    pub cycle_removal_ms: f64,
    pub layer_assign_ms: f64,
    pub crossing_min_ms: f64,
    pub coord_assign_ms: f64,
}

pub(crate) fn compute_sugiyama_placement(
    block_sizes: &[(f32, f32)],
    entry_idx: usize,
    raw_edges: Vec<(usize, usize, EdgeKind)>,
    config: &LayoutConfig,
) -> SugiyamaPlacement {
    let n_real = block_sizes.len();

    // -----------------------------------------------------------------------
    // Stage 1: Entry-rooted iterative DFS cycle removal (mark back-edges)
    // -----------------------------------------------------------------------
    let t1 = Instant::now();
    let mut out_adj = vec![Vec::<usize>::new(); n_real];
    let mut explicit_back = vec![false; raw_edges.len()];
    for (e_idx, &(u, v, kind)) in raw_edges.iter().enumerate() {
        if u == v || kind == EdgeKind::BackEdge {
            explicit_back[e_idx] = true;
        } else {
            out_adj[u].push(e_idx);
        }
    }

    let mut state = vec![0u8; n_real]; // 0 = unvisited, 1 = on stack, 2 = done
    let mut dfs_back = vec![false; raw_edges.len()];
    let mut dfs_order = Vec::with_capacity(n_real);
    let mut dfs_stack: Vec<(usize, usize)> = Vec::with_capacity(n_real);

    let roots = std::iter::once(entry_idx).chain(0..n_real);
    for root in roots {
        if state[root] != 0 {
            continue;
        }
        state[root] = 1;
        dfs_order.push(root);
        dfs_stack.push((root, 0));
        while let Some((u, next_pos)) = dfs_stack.last_mut() {
            let u_idx = *u;
            if *next_pos < out_adj[u_idx].len() {
                let e_idx = out_adj[u_idx][*next_pos];
                *next_pos += 1;
                let v = raw_edges[e_idx].1;
                if state[v] == 1 {
                    dfs_back[e_idx] = true;
                } else if state[v] == 0 {
                    state[v] = 1;
                    dfs_order.push(v);
                    dfs_stack.push((v, 0));
                }
            } else {
                state[u_idx] = 2;
                dfs_stack.pop();
            }
        }
    }

    // Build layout DAG: forward edges stay u -> v; DFS back-edges reverse v -> u
    // to enforce loop header ordering (`header` layer < `latch` layer). Explicit
    // `EdgeKind::BackEdge` edges that were not already DFS back-edges are kept out
    // of the DAG to preserve guaranteed acyclicity while still routing in Stage 5.
    let mut dag_out = vec![Vec::<usize>::new(); n_real];
    let mut dag_in_count = vec![0usize; n_real];
    for (e_idx, &(u, v, _)) in raw_edges.iter().enumerate() {
        if u == v || (explicit_back[e_idx] && !dfs_back[e_idx]) {
            continue;
        }
        let (du, dv) = if dfs_back[e_idx] { (v, u) } else { (u, v) };
        dag_out[du].push(dv);
        dag_in_count[dv] += 1;
    }
    let cycle_removal_ms = t1.elapsed().as_secs_f64() * 1000.0;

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
    if topo.len() < n_real {
        let mut seen = vec![false; n_real];
        for &u in &topo {
            seen[u] = true;
        }
        for (u, was_seen) in seen.iter().enumerate() {
            if !was_seen {
                topo.push(u);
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

    // Reverse compaction pass: pull nodes with slack closer to immediate consumers.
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

    // Mark final back-edges (DFS back-edges, explicit BackEdge, self-loops, or non-downward edges).
    let mut is_back_edge = vec![false; raw_edges.len()];
    for (e_idx, &(u, v, _)) in raw_edges.iter().enumerate() {
        is_back_edge[e_idx] =
            dfs_back[e_idx] || explicit_back[e_idx] || u == v || rank[u] >= rank[v];
    }

    let mut nodes: Vec<NodeData> = block_sizes
        .iter()
        .map(|&(w, h)| NodeData {
            width: w.max(60.0),
            height: h.max(24.0),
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
    let layer_assign_ms = t2.elapsed().as_secs_f64() * 1000.0;

    // -----------------------------------------------------------------------
    // Stage 3: Crossing reduction with locked branch exit ports
    // -----------------------------------------------------------------------
    let t3 = Instant::now();
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); layer_count];
    for &u in &dfs_order {
        layers[node_layer[u]].push(u);
    }
    for (d, &l) in node_layer.iter().enumerate().skip(n_real) {
        layers[l].push(d);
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
                EdgeKind::ConditionalTrue => -0.25,
                EdgeKind::ConditionalFalse | EdgeKind::Fallthrough => 0.25,
                EdgeKind::Unconditional | EdgeKind::BackEdge => 0.0,
            }
        };
        adj_up[seg.to].push((seg.from, bias));
        adj_down[seg.from].push((seg.to, bias));
    }

    let mut bary_buf: Vec<(f32, usize, usize)> = Vec::new();
    for _ in 0..config.crossing_sweeps {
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

    // O(N) lookup table to enforce locked true-left / false-right ordering for direct single-parent sibling targets.
    let mut false_chain_by_from: Vec<Option<usize>> = vec![None; n_real];
    for (c_idx, chain) in chains.iter().enumerate() {
        if matches!(
            chain.kind,
            EdgeKind::ConditionalFalse | EdgeKind::Fallthrough
        ) && false_chain_by_from[chain.from_real].is_none()
        {
            false_chain_by_from[chain.from_real] = Some(c_idx);
        }
    }
    for chain in &chains {
        if chain.kind != EdgeKind::ConditionalTrue {
            continue;
        }
        if let Some(f_idx) = false_chain_by_from[chain.from_real] {
            let false_chain = &chains[f_idx];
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
    let crossing_min_ms = t3.elapsed().as_secs_f64() * 1000.0;

    // -----------------------------------------------------------------------
    // Stage 4: Variable-size Brandes-Köpf node placement (4 alignments)
    // -----------------------------------------------------------------------
    let t4 = Instant::now();
    for list in &mut adj_up {
        list.sort_by_key(|&(p, _)| pos_in_layer[p]);
    }
    for list in &mut adj_down {
        list.sort_by_key(|&(c, _)| pos_in_layer[c]);
    }

    let type1_conflicts = mark_type1_conflicts(&layers, &nodes, &adj_up, &pos_in_layer);
    let node_gap_x = config.node_gap.max(1.0);

    let xs_ul = brandes_kopf_pass(
        &layers,
        &node_layer,
        &nodes,
        &adj_up,
        &pos_in_layer,
        &type1_conflicts,
        true,
        true,
        node_gap_x,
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
        node_gap_x,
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
        node_gap_x,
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
        node_gap_x,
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
                center_x[prev] + 0.5 * nodes[prev].width + node_gap_x + 0.5 * nodes[curr].width;
            if center_x[curr] < min_center {
                center_x[curr] = min_center;
            }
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
    let coord_assign_ms = t4.elapsed().as_secs_f64() * 1000.0;

    SugiyamaPlacement {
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
    }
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
            if nodes[v].is_dummy
                && let Some(&(u, _)) = adj_up[v].first()
                && nodes[u].is_dummy
            {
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

    // Vertical alignment without per-layer heap clones.
    let layer_count = layers.len();
    for step in 0..layer_count {
        let l = if top_down {
            step
        } else {
            layer_count - 1 - step
        };
        let mut r: isize = if left_to_right { -1 } else { isize::MAX };
        let layer_len = layers[l].len();

        for i in 0..layer_len {
            let v = if left_to_right {
                layers[l][i]
            } else {
                layers[l][layer_len - 1 - i]
            };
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
                let conflict =
                    type1_conflicts.contains_key(&(u, v)) || type1_conflicts.contains_key(&(v, u));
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

    // Horizontal compaction (iterative to prevent stack overflow on 1,000-5,000 block CFGs).
    let mut sink: Vec<usize> = (0..n).collect();
    let mut shift = vec![
        if left_to_right {
            f32::INFINITY
        } else {
            f32::NEG_INFINITY
        };
        n
    ];
    let mut x = vec![f32::NAN; n];
    let mut work_stack: Vec<(usize, usize)> = Vec::with_capacity(64);

    for layer in layers {
        let len = layer.len();
        for i in 0..len {
            let v = if left_to_right {
                layer[i]
            } else {
                layer[len - 1 - i]
            };
            if root[v] == v && x[v].is_nan() {
                place_block_iterative(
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
                    &mut work_stack,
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
fn place_block_iterative(
    start_v: usize,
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
    stack: &mut Vec<(usize, usize)>,
) {
    if !x[start_v].is_nan() {
        return;
    }
    x[start_v] = 0.0;
    stack.clear();
    stack.push((start_v, start_v));

    while let Some(&(v, w)) = stack.last() {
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
            if x[u].is_nan() {
                x[u] = 0.0;
                stack.push((u, u));
                continue;
            }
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

        let next_w = align[w];
        if next_w == v {
            stack.pop();
        } else if let Some(top) = stack.last_mut() {
            top.1 = next_w;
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
