---
name: atnp-tui-dev
description: >
  Use when modifying the Bubble Tea TUI in internal/ui (`scanner.go`, `scan_view.go`,
  `styles.go`, `graph.go`) or scan progress instrumentation in internal/scan/events.go.
---

# atnp-tui-dev

Architecture and constraints for the Angry Turnip Bubble Tea TUI (`ADR-011`, `ADR-012`, `ADR-014`).

## Invariants

1. **Pure View & Responsive Layout**:
   - `View()` must be a pure function of `Model` state — never mutate column widths, cursors, or viewports inside `View()`. Initialize layout in `NewModel()` and update inside `recalculateViewports()` / `Update()`.
   - Subtract internal `bubbles/table` cell padding before allocating column widths so rows never wrap onto a second line. Truncate cell text on UTF-8 rune boundaries.
   - Support 80x24 minimum terminal size and `lipgloss.AdaptiveColor` for Solarized Dark/Light and standard themes.
2. **Canonical Decisions & Per-Secret Masking**:
   - Populate TUI findings from canonical `policy.EvaluationResult` (`BLOCK > REVIEW > ACCEPTED > ALLOW`).
   - Mask secrets by default (`secrets.MaskSecret`); `[r]` toggles reveal strictly for the currently selected secret finding, never globally.
   - Local hide (`[x]`) is keyed by canonical `Finding.Key` (`ID|PURL`), never mutating group headers (`IsGroupHeader`).
3. **Non-TTY & `--output` Safety**:
   - Disable full-screen TUI automatically when `--output` is set or `stdout` is not a TTY so machine-readable streams (`json`, `sarif`, `cyclonedx`, `spdx`, `csv`, `markdown`) stay uncorrupted.
   - Run file exports asynchronously via `tea.Cmd` and call `cancelFunc` on `Ctrl+C` / `q` during active scans.

## Verification Checklist

```bash
rtk go test -race ./internal/ui/... ./internal/cli/...
```

Update `documentation/user-guide/tui.md` and `CHANGELOG.md` whenever keybindings, views, or columns change.
