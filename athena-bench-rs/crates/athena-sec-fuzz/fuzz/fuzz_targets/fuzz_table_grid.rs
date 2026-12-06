#![no_main]

//! `libFuzzer` target for tolerant table grid expansion, bounded header grounding,
//! and `ATH-44` oversized table degradation (`SRC-TABLE-001`, `ATH-44`).

use std::fmt::Write as _;

use arbitrary::Arbitrary;
use athena_core::{ProjectionOptions, project_html};
use athena_core_v2::table::{Cell, Row, expand_tolerant_with_slot_limit, ground_grid_cells};
use athena_sec_fuzz::cloudflare_regressions::ground_grid_cells_bounded;
use libfuzzer_sys::fuzz_target;
use url::Url;

#[derive(Arbitrary, Debug)]
struct FuzzCell {
    text_len: u8,
    rowspan: u16,
    colspan: u16,
    is_header: bool,
}

#[derive(Arbitrary, Debug)]
struct FuzzRow {
    group: u8,
    cells: Vec<FuzzCell>,
}

#[derive(Arbitrary, Debug)]
struct TableFuzzInput {
    rows: Vec<FuzzRow>,
    max_rows: u8,
    max_cols: u8,
    max_slots: u16,
    max_ground_bytes: u16,
}

fuzz_target!(|input: TableFuzzInput| {
    let max_rows = usize::from(input.max_rows).clamp(1, 32);
    let max_cols = usize::from(input.max_cols).clamp(1, 32);
    let max_slots = usize::from(input.max_slots).clamp(1, 256);
    let max_ground_bytes = usize::from(input.max_ground_bytes).clamp(32, 8_192);

    let rows: Vec<Row> = input
        .rows
        .into_iter()
        .take(40)
        .map(|r| Row {
            group: usize::from(r.group % 4),
            cells: r
                .cells
                .into_iter()
                .take(16)
                .enumerate()
                .map(|(i, c)| Cell {
                    text: format!("c{i}_{}", "x".repeat(usize::from(c.text_len % 32))),
                    rowspan: usize::from(c.rowspan),
                    colspan: usize::from(c.colspan),
                    is_header: c.is_header,
                })
                .collect(),
        })
        .collect();

    let mut html = String::from("<html><body><table>");
    for r in &rows {
        html.push_str("<tr>");
        for c in &r.cells {
            let tag = if c.is_header { "th" } else { "td" };
            let _ = write!(
                html,
                "<{tag} rowspan=\"{}\" colspan=\"{}\">{}</{tag}>",
                c.rowspan, c.colspan, c.text
            );
        }
        html.push_str("</tr>");
    }
    html.push_str("</table></body></html>");
    let base = Url::parse("https://example.org/table-fuzz").expect("valid base url");
    let _ = project_html(&html, &base, &ProjectionOptions::default());

    if let Ok(grid) = expand_tolerant_with_slot_limit(&rows, max_rows, max_cols, max_slots) {
        assert!(grid.slots.len() <= max_rows);
        assert!(grid.width <= max_cols);
        let slots: usize = grid.slots.iter().map(Vec::len).sum();
        assert!(slots <= max_slots);

        let _baseline = ground_grid_cells(&grid);
        if let Ok(bounded) = ground_grid_cells_bounded(&grid, max_ground_bytes) {
            assert!(bounded.total_retained_bytes <= max_ground_bytes);
        }
    }
});
