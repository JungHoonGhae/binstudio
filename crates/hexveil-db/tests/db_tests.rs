use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hexveil_db::{CommentKind, CommitAuthor, DbError, HexDb, MAX_BATCH_OPS, OverlayOp};
use hexveil_loader::{BinaryIndex, FuncId, LoadOptions};

const SAMPLE_C: &str = r#"
#include <stdint.h>

__attribute__((noinline))
int32_t helper_mul(int32_t x, int32_t y) {
    return x * y + 7;
}

__attribute__((noinline))
int32_t caller_fn(int32_t a) {
    return helper_mul(a, 3) + 1;
}

int main(void) {
    return caller_fn(5);
}
"#;

fn compile_fixture_index() -> Arc<BinaryIndex> {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("db_fixture.c");
    let bin = dir.path().join("db_fixture");
    std::fs::write(&src, SAMPLE_C).unwrap();
    let st = Command::new("clang")
        .args(["-target", "arm64-apple-darwin", "-O2", "-g"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("run clang");
    assert!(st.success(), "clang failed");
    Arc::new(BinaryIndex::open(&bin, &LoadOptions::default()).unwrap())
}

fn find_func(base: &BinaryIndex, needle: &str) -> FuncId {
    (0..base.functions.len() as u32)
        .find(|&id| {
            let n = base.raw_function_name(id);
            n.strip_prefix('_').unwrap_or(n) == needle
        })
        .unwrap_or_else(|| panic!("missing function {needle}"))
}

#[test]
fn test_atomic_batch_rollback_caller_invalidation_and_cache_eviction() {
    let base = compile_fixture_index();
    let db = HexDb::new(base.clone());
    let mut rx = db.subscribe();
    let repaints = Arc::new(AtomicUsize::new(0));
    let repaints_clone = repaints.clone();
    db.set_repaint_hook(Arc::new(move || {
        repaints_clone.fetch_add(1, Ordering::SeqCst);
    }));

    let callee_id = find_func(&base, "helper_mul");
    let caller_id = find_func(&base, "caller_fn");
    let callee_rva = base.functions[callee_id as usize].start_va;

    // Prime decompile cache on caller before renaming callee.
    let before = db.decompile_function(caller_id).unwrap();
    assert!(before.c_code.contains("helper_mul("));
    assert_eq!(db.decompile_cache_len(), 1);

    // Oversized batch must be rejected.
    let too_many: Vec<_> = (0..=MAX_BATCH_OPS)
        .map(|i| OverlayOp::SetComment {
            rva: callee_rva,
            text: Some(format!("c{i}")),
            kind: CommentKind::Line,
        })
        .collect();
    assert!(matches!(
        db.commit_batch(CommitAuthor::McpAgent("test".into()), too_many),
        Err(DbError::BatchTooLarge(_))
    ));

    // Invalid second operation rolls back the entire batch atomically.
    let err = db
        .commit_batch(
            CommitAuthor::McpAgent("test".into()),
            vec![
                OverlayOp::RenameFunction {
                    rva: callee_rva,
                    name: "should_not_commit".into(),
                },
                OverlayOp::RenameFunction {
                    rva: 0xdead_beef,
                    name: "missing_fn".into(),
                },
            ],
        )
        .unwrap_err();
    assert!(matches!(err, DbError::FunctionNotFound(0xdead_beef)));
    assert_eq!(db.overlay().revision, 0);
    assert_eq!(db.overlay().func_names.get(&callee_rva), None);
    assert_eq!(repaints.load(Ordering::SeqCst), 0);
    assert_eq!(db.decompile_cache_len(), 1);

    // Valid batch renames callee, invalidates caller cache, emits DbEvent, and fires repaint hook.
    let receipt = db
        .commit_batch(
            CommitAuthor::McpAgent("claude".into()),
            vec![
                OverlayOp::RenameFunction {
                    rva: callee_rva,
                    name: "scale_by_three_plus_seven".into(),
                },
                OverlayOp::SetComment {
                    rva: callee_rva,
                    text: Some("키 스케줄 초기화".into()),
                    kind: CommentKind::Plate,
                },
            ],
        )
        .unwrap();

    assert_eq!(receipt.new_revision, 1);
    assert_eq!(receipt.applied_count, 2);
    assert!(receipt.affected_funcs.contains(&callee_id));
    assert!(receipt.affected_funcs.contains(&caller_id));
    assert_eq!(repaints.load(Ordering::SeqCst), 1);
    // Caller cache entry was evicted when callee was renamed.
    assert_eq!(db.decompile_cache_len(), 0);

    let snap = db.overlay();
    assert_eq!(snap.func_rev(caller_id), 1);
    assert_eq!(
        snap.func_name(&base, callee_id).as_ref(),
        "scale_by_three_plus_seven"
    );

    let ev = rx.try_recv().unwrap();
    assert_eq!(ev.new_revision, 1);
    assert!(ev.affected_funcs.contains(&caller_id));

    let after = db.decompile_function(caller_id).unwrap();
    assert!(
        after.c_code.contains("scale_by_three_plus_seven("),
        "expected renamed callee in caller C output:\n{}",
        after.c_code
    );
}

#[test]
fn test_wal_roundtrip_undo_redo_compaction_and_sha256_guard() {
    let base = compile_fixture_index();
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("session.hxv");
    let callee_id = find_func(&base, "helper_mul");
    let caller_id = find_func(&base, "caller_fn");
    let callee_rva = base.functions[callee_id as usize].start_va;
    let caller_rva = base.functions[caller_id as usize].start_va;

    {
        let db = HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap();
        db.commit_batch(
            CommitAuthor::McpAgent("mcp".into()),
            vec![
                OverlayOp::RenameFunction {
                    rva: callee_rva,
                    name: "compute_affine".into(),
                },
                OverlayOp::RenameVariable {
                    func_rva: caller_rva,
                    var_id: "arg0".into(),
                    new_name: "input_val".into(),
                },
                OverlayOp::SetVariableType {
                    func_rva: caller_rva,
                    var_id: "arg0".into(),
                    c_type: "uint32_t".into(),
                },
                OverlayOp::SetComment {
                    rva: caller_rva,
                    text: Some("태그 불일치 분기 (Korean UTF-8)".into()),
                    kind: CommentKind::Line,
                },
            ],
        )
        .unwrap();

        db.commit_batch(
            CommitAuthor::User,
            vec![OverlayOp::RenameFunction {
                rva: callee_rva,
                name: "compute_affine_v2".into(),
            }],
        )
        .unwrap();
        assert_eq!(
            db.overlay().func_name(&base, callee_id).as_ref(),
            "compute_affine_v2"
        );

        // Undo reverts second rename back to compute_affine
        let r_undo = db.undo().unwrap().unwrap();
        assert_eq!(r_undo.new_revision, 3);
        assert_eq!(
            db.overlay().func_name(&base, callee_id).as_ref(),
            "compute_affine"
        );
        assert!(db.can_redo());

        // Redo restores compute_affine_v2
        let r_redo = db.redo().unwrap().unwrap();
        assert_eq!(r_redo.new_revision, 4);
        assert_eq!(
            db.overlay().func_name(&base, callee_id).as_ref(),
            "compute_affine_v2"
        );

        // Compact WAL from 5 lines down to 2 lines (header + materialized tx)
        let stats = db.compact().unwrap().unwrap();
        assert!(stats.previous_lines >= 5);
        assert_eq!(stats.compacted_lines, 2);
    }

    // Verify JSONL contains u64 timestamps and Korean UTF-8 cleanly
    let wal_text = std::fs::read_to_string(&wal_path).unwrap();
    assert!(wal_text.contains("created_at_unix_ms"));
    assert!(wal_text.contains("ts_unix_ms"));
    assert!(wal_text.contains("태그 불일치 분기 (Korean UTF-8)"));

    // Reopen with matching SHA-256 restores compacted state
    {
        let reopened = HexDb::open_with_wal(base.clone(), &wal_path, false).unwrap();
        let snap = reopened.overlay();
        assert_eq!(snap.revision, 4);
        assert_eq!(
            snap.func_name(&base, callee_id).as_ref(),
            "compute_affine_v2"
        );
        assert_eq!(
            snap.comment_at(caller_rva).map(|c| c.text.as_str()),
            Some("태그 불일치 분기 (Korean UTF-8)")
        );
        let dec = reopened.decompile_function(caller_id).unwrap();
        assert!(dec.c_code.contains("uint32_t input_val"));
    }

    // Mismatched binary SHA-256 is rejected unless force_rebase = true
    let mut different_bytes = base.slice_bytes().to_vec();
    if let Some(last) = different_bytes.last_mut() {
        *last ^= 0xff;
    }
    // Compile slightly different binary to ensure valid Mach-O with different SHA-256
    let dir2 = tempfile::tempdir().unwrap();
    let src2 = dir2.path().join("other.c");
    let bin2 = dir2.path().join("other");
    std::fs::write(&src2, "int main(void) { return 42; }\n").unwrap();
    let st = Command::new("clang")
        .args(["-target", "arm64-apple-darwin", "-O0"])
        .arg(&src2)
        .arg("-o")
        .arg(&bin2)
        .status()
        .unwrap();
    assert!(st.success());
    let other_base = Arc::new(BinaryIndex::open(&bin2, &LoadOptions::default()).unwrap());

    let err = HexDb::open_with_wal(other_base.clone(), &wal_path, false)
        .err()
        .expect("expected SHA-256 mismatch error");
    assert!(matches!(err, DbError::Sha256Mismatch { .. }));

    let rebased = HexDb::open_with_wal(other_base, &wal_path, true).unwrap();
    assert_eq!(rebased.overlay().revision, 4);
}
