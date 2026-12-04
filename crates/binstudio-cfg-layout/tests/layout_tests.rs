use binstudio_cfg_layout::{
    CfgBlockInput, CfgEdgeInput, CfgGraph, CfgLayout, EdgeKind, LayoutConfig, LayoutEdge,
    LayoutError, LodTier, Point2, Rect2, Size2, layout_cfg,
};

fn block(id: u32, width: f32, height: f32) -> CfgBlockInput {
    CfgBlockInput {
        id,
        label: format!("bb_{id}"),
        size: Size2::new(width, height),
    }
}

fn assert_strictly_orthogonal(edges: &[LayoutEdge]) {
    for edge in edges {
        assert!(
            edge.points.len() >= 2,
            "edge {}->{} must have at least 2 points",
            edge.from,
            edge.to
        );
        for seg in edge.points.windows(2) {
            let dx = (seg[0].x - seg[1].x).abs();
            let dy = (seg[0].y - seg[1].y).abs();
            assert!(
                dx < 1e-2 || dy < 1e-2,
                "non-orthogonal segment on edge {}->{}: {:?} -> {:?}",
                edge.from,
                edge.to,
                seg[0],
                seg[1]
            );
        }
    }
}

fn assert_zero_block_overlaps(layout: &CfgLayout) {
    for i in 0..layout.blocks.len() {
        for j in (i + 1)..layout.blocks.len() {
            let a = layout.blocks[i].rect;
            let b = layout.blocks[j].rect;
            let overlap_x = a.x < b.right() - 0.1 && a.right() > b.x + 0.1;
            let overlap_y = a.y < b.bottom() - 0.1 && a.bottom() > b.y + 0.1;
            assert!(
                !(overlap_x && overlap_y),
                "blocks {} and {} overlap: {:?} vs {:?}",
                layout.blocks[i].id,
                layout.blocks[j].id,
                a,
                b
            );
        }
    }
}

fn build_tall_cfg(n: usize) -> CfgGraph {
    let mut blocks = Vec::with_capacity(n);
    let mut edges = Vec::with_capacity(n * 2);
    for id in 0..n {
        blocks.push(block(
            id as u32,
            220.0 + ((id % 4) as f32) * 20.0,
            72.0 + ((id % 3) as f32) * 14.0,
        ));
    }
    for id in 0..n.saturating_sub(1) {
        let u = id as u32;
        if id % 2 == 0 {
            edges.push(CfgEdgeInput {
                from: u,
                to: (id + 1) as u32,
                kind: EdgeKind::ConditionalTrue,
            });
            if id + 2 < n {
                edges.push(CfgEdgeInput {
                    from: u,
                    to: (id + 2) as u32,
                    kind: EdgeKind::ConditionalFalse,
                });
            }
        } else {
            edges.push(CfgEdgeInput {
                from: u,
                to: (id + 1) as u32,
                kind: EdgeKind::Unconditional,
            });
            if id >= 5 && id % 7 == 1 {
                edges.push(CfgEdgeInput {
                    from: u,
                    to: (id - 4) as u32,
                    kind: EdgeKind::ConditionalTrue,
                });
            }
        }
    }
    CfgGraph {
        entry: 0,
        blocks,
        edges,
    }
}

fn build_wide_cfg(n: usize) -> CfgGraph {
    let mut blocks = Vec::with_capacity(n);
    let mut edges = Vec::with_capacity(n * 2);
    for id in 0..n {
        blocks.push(block(id as u32, 210.0 + ((id % 3) as f32) * 16.0, 76.0));
    }
    let cols = 16usize;
    let rows = n.saturating_sub(2) / cols;
    for r in 0..rows {
        let row_start = 1 + r * cols;
        for c in 0..cols {
            let idx = row_start + c;
            if idx >= n - 1 {
                break;
            }
            if r == 0 {
                edges.push(CfgEdgeInput {
                    from: 0,
                    to: idx as u32,
                    kind: if c % 2 == 0 {
                        EdgeKind::ConditionalTrue
                    } else {
                        EdgeKind::ConditionalFalse
                    },
                });
            }
            let next = idx + cols;
            if next < n - 1 {
                edges.push(CfgEdgeInput {
                    from: idx as u32,
                    to: next as u32,
                    kind: EdgeKind::ConditionalTrue,
                });
                if c + 1 < cols && next + 1 < n - 1 {
                    edges.push(CfgEdgeInput {
                        from: idx as u32,
                        to: (next + 1) as u32,
                        kind: EdgeKind::ConditionalFalse,
                    });
                }
            } else {
                edges.push(CfgEdgeInput {
                    from: idx as u32,
                    to: (n - 1) as u32,
                    kind: EdgeKind::Unconditional,
                });
            }
            if r > 2 && r % 6 == 0 && c % 4 == 0 {
                edges.push(CfgEdgeInput {
                    from: idx as u32,
                    to: (idx - cols * 2) as u32,
                    kind: EdgeKind::ConditionalTrue,
                });
            }
        }
    }
    for id in (1 + rows * cols)..(n - 1) {
        edges.push(CfgEdgeInput {
            from: 0,
            to: id as u32,
            kind: EdgeKind::Unconditional,
        });
        edges.push(CfgEdgeInput {
            from: id as u32,
            to: (n - 1) as u32,
            kind: EdgeKind::Unconditional,
        });
    }
    CfgGraph {
        entry: 0,
        blocks,
        edges,
    }
}

#[test]
fn test_back_edge_reversal_self_loop_branch_ports_and_orthogonality() {
    let graph = CfgGraph {
        entry: 0,
        blocks: vec![
            block(0, 240.0, 90.0),
            block(1, 220.0, 80.0),
            block(2, 260.0, 110.0),
            block(3, 200.0, 70.0),
            block(4, 220.0, 80.0),
        ],
        edges: vec![
            CfgEdgeInput {
                from: 0,
                to: 2,
                kind: EdgeKind::ConditionalTrue,
            },
            CfgEdgeInput {
                from: 0,
                to: 1,
                kind: EdgeKind::ConditionalFalse,
            },
            CfgEdgeInput {
                from: 1,
                to: 4,
                kind: EdgeKind::Unconditional,
            },
            CfgEdgeInput {
                from: 2,
                to: 2,
                kind: EdgeKind::ConditionalTrue,
            },
            CfgEdgeInput {
                from: 2,
                to: 3,
                kind: EdgeKind::ConditionalFalse,
            },
            CfgEdgeInput {
                from: 3,
                to: 0,
                kind: EdgeKind::ConditionalTrue,
            },
            CfgEdgeInput {
                from: 3,
                to: 4,
                kind: EdgeKind::ConditionalFalse,
            },
        ],
    };

    let layout = layout_cfg(&graph, &LayoutConfig::default()).expect("layout succeeds");
    assert_eq!(layout.blocks.len(), 5);
    assert_eq!(layout.edges.len(), 7);
    assert_zero_block_overlaps(&layout);
    assert_strictly_orthogonal(&layout.edges);

    let b0 = layout.block(0).expect("block 0");
    let b3 = layout.block(3).expect("block 3");
    assert_eq!(b0.layer, 0);
    assert!(b3.layer > b0.layer);

    let back_count = layout.edges.iter().filter(|e| e.is_back_edge).count();
    assert_eq!(back_count, 2, "self-loop and 3->0 must be back edges");

    let t_edge = layout
        .edges
        .iter()
        .find(|e| e.from == 0 && e.kind == EdgeKind::ConditionalTrue)
        .unwrap();
    let f_edge = layout
        .edges
        .iter()
        .find(|e| e.from == 0 && e.kind == EdgeKind::ConditionalFalse)
        .unwrap();
    assert!(
        t_edge.points[0].x < f_edge.points[0].x,
        "true branch exit ({}) must sit left of false branch exit ({})",
        t_edge.points[0].x,
        f_edge.points[0].x
    );
}

#[test]
fn test_multi_layer_dummy_nodes_and_left_edge_channel_packing() {
    // 0 -> 1 -> 2 -> 3 plus a long jump 0 -> 3 requiring dummy nodes on layers 1 and 2.
    let graph = CfgGraph {
        entry: 0,
        blocks: vec![
            block(0, 200.0, 60.0),
            block(1, 200.0, 60.0),
            block(2, 200.0, 60.0),
            block(3, 200.0, 60.0),
        ],
        edges: vec![
            CfgEdgeInput {
                from: 0,
                to: 1,
                kind: EdgeKind::ConditionalTrue,
            },
            CfgEdgeInput {
                from: 0,
                to: 3,
                kind: EdgeKind::ConditionalFalse,
            },
            CfgEdgeInput {
                from: 1,
                to: 2,
                kind: EdgeKind::Unconditional,
            },
            CfgEdgeInput {
                from: 2,
                to: 3,
                kind: EdgeKind::Unconditional,
            },
        ],
    };

    let layout = layout_cfg(&graph, &LayoutConfig::default()).expect("layout succeeds");
    assert!(
        layout.dummy_count >= 2,
        "expected dummy nodes for 3-layer jump, got {}",
        layout.dummy_count
    );
    assert!(layout.layer_count >= 4);
    assert_zero_block_overlaps(&layout);
    assert_strictly_orthogonal(&layout.edges);

    // The long edge 0 -> 3 must not cross the interior of blocks 1 or 2.
    let long_edge = layout
        .edges
        .iter()
        .find(|e| e.from == 0 && e.to == 3)
        .unwrap();
    for mid_id in [1u32, 2u32] {
        let mid_rect = layout.block(mid_id).unwrap().rect;
        for seg in long_edge.points.windows(2) {
            let seg_rect = Rect2::from_min_max(
                Point2::new(seg[0].x.min(seg[1].x), seg[0].y.min(seg[1].y)),
                Point2::new(seg[0].x.max(seg[1].x), seg[0].y.max(seg[1].y)),
            );
            let inner = Rect2::new(
                mid_rect.x + 1.0,
                mid_rect.y + 1.0,
                (mid_rect.width - 2.0).max(0.0),
                (mid_rect.height - 2.0).max(0.0),
            );
            assert!(
                !seg_rect.intersects(&inner),
                "long edge segment {:?}->{:?} intersected block {} {:?}",
                seg[0],
                seg[1],
                mid_id,
                mid_rect
            );
        }
    }
}

#[test]
fn test_500_and_1000_block_tall_and_wide_invariants_and_latency() {
    let config = LayoutConfig::default();
    for (label, graph, max_ms) in [
        ("500-tall", build_tall_cfg(500), 15.0_f64),
        ("500-wide", build_wide_cfg(500), 15.0_f64),
        ("1000-tall", build_tall_cfg(1_000), 50.0_f64),
        ("1000-wide", build_wide_cfg(1_000), 50.0_f64),
    ] {
        let layout = layout_cfg(&graph, &config).expect("stress CFG layout succeeds");
        assert_eq!(layout.blocks.len(), graph.blocks.len());
        assert_eq!(layout.edges.len(), graph.edges.len());
        assert_zero_block_overlaps(&layout);
        assert_strictly_orthogonal(&layout.edges);
        eprintln!(
            "[cfg-layout] {label}: {} blocks / {} edges, layers={}, dummies={}, total={:.3} ms (cycle={:.3}, layer={:.3}, cross={:.3}, coord={:.3}, route={:.3})",
            layout.blocks.len(),
            layout.edges.len(),
            layout.layer_count,
            layout.dummy_count,
            layout.timings.total_ms,
            layout.timings.cycle_removal_ms,
            layout.timings.layer_assign_ms,
            layout.timings.crossing_min_ms,
            layout.timings.coord_assign_ms,
            layout.timings.edge_route_ms,
        );
        // Debug builds on CI can be slower than release, so enforce tight budget in release
        // and safe ceiling in debug while verifying release meets <15ms / <50ms.
        let budget = if cfg!(debug_assertions) {
            max_ms * 4.0
        } else {
            max_ms
        };
        assert!(
            layout.timings.total_ms < budget,
            "{label} took {:.3} ms (budget < {budget:.1} ms)",
            layout.timings.total_ms
        );
    }
}

#[test]
fn test_complexity_guard_and_validation_errors() {
    let empty = CfgGraph::default();
    assert_eq!(
        layout_cfg(&empty, &LayoutConfig::default()),
        Err(LayoutError::EmptyGraph)
    );

    let dup = CfgGraph {
        entry: 0,
        blocks: vec![block(0, 100.0, 40.0), block(0, 100.0, 40.0)],
        edges: vec![],
    };
    assert_eq!(
        layout_cfg(&dup, &LayoutConfig::default()),
        Err(LayoutError::DuplicateBlock { block_id: 0 })
    );

    let too_large = CfgGraph {
        entry: 0,
        blocks: (0..5_001).map(|i| block(i, 100.0, 40.0)).collect(),
        edges: vec![],
    };
    assert!(matches!(
        layout_cfg(&too_large, &LayoutConfig::default()),
        Err(LayoutError::ComplexityGuardExceeded {
            blocks: 5_001,
            edges: 0,
            max_blocks: 5_000,
            max_edges: 15_000,
        })
    ));
}

#[test]
fn test_lod_tier_thresholds_and_frustum_culling() {
    assert_eq!(LodTier::from_zoom(0.18), LodTier::Overview);
    assert_eq!(LodTier::from_zoom(0.249), LodTier::Overview);
    assert_eq!(LodTier::from_zoom(0.25), LodTier::CompactHeaders);
    assert_eq!(LodTier::from_zoom(0.549), LodTier::CompactHeaders);
    assert_eq!(LodTier::from_zoom(0.55), LodTier::FullText);
    assert_eq!(LodTier::from_zoom(1.25), LodTier::FullText);

    let graph = build_tall_cfg(40);
    let layout = layout_cfg(&graph, &LayoutConfig::default()).unwrap();
    let top_b = layout.block(0).unwrap().rect;
    let small_view = Rect2::new(
        top_b.x - 10.0,
        top_b.y - 10.0,
        top_b.width + 20.0,
        top_b.height + 20.0,
    );
    let vis_blocks: Vec<usize> = layout.visible_block_indices(small_view).collect();
    let vis_edges: Vec<usize> = layout.visible_edge_indices(small_view).collect();
    assert!(!vis_blocks.is_empty());
    assert!(vis_blocks.len() < layout.blocks.len());
    assert!(!vis_edges.is_empty());
}
