//! Logical multi-row selection state and 3-panel bidirectional RVA sync.

use binstudio_db::{FuncId, Rva};

/// Shared cross-panel selection and hover cursor state across CFG, Disassembly,
/// C Pseudocode, and the Symbol Sidebar.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectionSync {
    pub active_func: Option<FuncId>,
    pub active_rva: Option<Rva>,
    pub hovered_rva: Option<Rva>,
    pub jump_requested_rva: Option<Rva>,
}

/// Logical character coordinate in a virtualized document (`row`, `char_col`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DocPos {
    pub row: usize,
    pub char_col: usize,
}

/// Logical selection independent of which `egui` widgets are currently materialized
/// inside the viewport, enabling multi-row drag selection across scrolled-off rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeSelection {
    pub anchor: Option<DocPos>,
    pub focus: Option<DocPos>,
}

impl CodeSelection {
    /// Clears any active selection.
    pub fn clear(&mut self) {
        self.anchor = None;
        self.focus = None;
    }

    /// Returns `true` if there is no non-zero-length selection.
    pub fn is_empty(&self) -> bool {
        match (self.anchor, self.focus) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    /// Returns `(start, end)` ordered so `start <= end`.
    pub fn normalized(&self) -> Option<(DocPos, DocPos)> {
        let a = self.anchor?;
        let b = self.focus?;
        if a <= b { Some((a, b)) } else { Some((b, a)) }
    }

    /// Returns the `[start_col, end_col)` character slice selected on `row`, if any.
    pub fn row_char_range(&self, row: usize, row_char_len: usize) -> Option<(usize, usize)> {
        let (start, end) = self.normalized()?;
        if start == end || row < start.row || row > end.row {
            return None;
        }
        let col_start = if row == start.row {
            start.char_col.min(row_char_len)
        } else {
            0
        };
        let col_end = if row == end.row {
            end.char_col.min(row_char_len)
        } else {
            row_char_len
        };
        (col_start <= col_end).then_some((col_start, col_end))
    }

    /// Extracts selected plain text directly from the logical backing lines (even across
    /// hundreds of thousands of scrolled-off rows).
    pub fn extract_text<F>(&self, total_rows: usize, mut get_line: F) -> Option<String>
    where
        F: FnMut(usize) -> String,
    {
        let (start, end) = self.normalized()?;
        if start == end || total_rows == 0 {
            return None;
        }
        let last_row = end.row.min(total_rows - 1);
        let first_row = start.row.min(last_row);
        let mut out = String::new();

        for row in first_row..=last_row {
            let line = get_line(row);
            let char_count = line.chars().count();
            let c0 = if row == first_row {
                start.char_col.min(char_count)
            } else {
                0
            };
            let c1 = if row == last_row {
                end.char_col.min(char_count)
            } else {
                char_count
            };
            if c0 <= c1 {
                let slice: String = line.chars().skip(c0).take(c1 - c0).collect();
                out.push_str(&slice);
            }
            if row < last_row {
                out.push('\n');
            }
        }
        (!out.is_empty()).then_some(out)
    }
}
