# IntelCore OSINT Design System: Black and Grey (v3)

The console, the desktop app, the landing page and the exported report HTML share
one monochrome design language: near-black surfaces, hairline borders, mono
micro-labels and a single accent that is simply light. Severity is communicated by
lightness, never by hue, so the UI stays legible in greyscale and on poor displays.

This document is the token reference. Every value below is declared in
`static/css/console.css`; no component hardcodes a colour.

## Where the palette lives

| Layer | File | How it consumes the theme |
|---|---|---|
| Web console | `static/css/console.css` | Declares every token in `:root, [data-theme="dark"]` and overrides them in `[data-theme="light"]`. All 170+ component classes reference tokens only. |
| Web console JS | `static/js/console.js` | Inline SVG uses `style="fill:var(--fg)"` / `style="stroke:var(--line-2)"`. The entity graph expresses node type by `opacity` on `var(--fg)`, so it inverts with the theme. |
| Desktop app | `gui.py` | The `C` palette dict mirrors the same ramp for Tkinter, which cannot read CSS. |
| Landing page | `index.html` | A standalone page with its own copy of the tokens (it does not load the console stylesheet). |
| Report HTML | `functions/export_manager.py` | Exported entity-graph HTML embeds fixed greys; regenerate exports after a palette change. |

## Theme switching

`templates/dashboard.html` ships with `<html lang="en" data-theme="dark">`. The
header toggle calls `toggleTheme()`, which delegates to `applyTheme()` in
`static/js/console.js`: it sets the attribute on `<html>`, stores the choice in
`localStorage["intelcore_theme"]` and swaps the sun/moon icon. The saved value is
read back on load. The light block repeats colours and shadows only; radii,
spacing and fonts are inherited from `:root`.

## Surfaces

| Token | Dark | Light | Role |
|---|---|---|---|
| `--bg` | `#08080A` | `#F2F2F4` | Application canvas, inputs, code blocks |
| `--surface` | `#0B0B0E` | `#FFFFFF` | Sidebar, header, tab strip |
| `--panel` | `#101014` | `#FFFFFF` | Panels, cards, modals, command deck |
| `--panel-2` | `#14141A` | `#FAFAFB` | Panel headers, table headers, hover wash |
| `--panel-3` | `#191920` | `#F3F3F5` | Active nav item, pressed/hover states |

## Lines

| Token | Dark | Light | Role |
|---|---|---|---|
| `--line` | `rgba(255,255,255,0.07)` | `rgba(0,0,0,0.09)` | Default hairline: panel edges, table rows, dividers |
| `--line-2` | `rgba(255,255,255,0.13)` | `rgba(0,0,0,0.16)` | Input and button borders, scrollbars |
| `--line-3` | `rgba(255,255,255,0.24)` | `rgba(0,0,0,0.30)` | Focus borders, emphasis, graph edges |

## Text

| Token | Dark | Light | Role |
|---|---|---|---|
| `--fg` | `#EDEDEF` | `#0E0E11` | Primary text, values, active labels |
| `--fg-dim` | `#A2A2AA` | `#55555F` | Secondary text, table cells |
| `--fg-mute` | `#6E6E78` | `#8A8A95` | Micro-labels, placeholders, timestamps |
| `--muted-fg` | `var(--fg-dim)` | `var(--fg-dim)` | Legacy alias still emitted by some renderers |
| `--accent-text` | `var(--fg)` | `var(--fg)` | Legacy alias for emphasised text |

## Accent

| Token | Dark | Light | Role |
|---|---|---|---|
| `--accent` | `#FFFFFF` | `#0E0E11` | Primary button fill, active segment fill |
| `--accent-ink` | `#0A0A0C` | `#FFFFFF` | Text/icon on `--accent` |
| `--accent-soft` | `rgba(255,255,255,0.10)` | `rgba(0,0,0,0.06)` | Accent wash for selected rows |
| `--grad` | white → `#C9C9D2` | `#1B1B21` → `#3A3A44` | Brand mark, vertical emphasis |
| `--grad-r` | white → `#BFBFC8` | `#1B1B21` → `#4A4A55` | Horizontal emphasis |
| `--grad-text` | white → `#9A9AA4` | `#111114` → `#6A6A75` | `grad-text` wordmark treatment |

## Severity ramp

Severity is a lightness ramp in both themes: the most urgent level is the most
contrasting against its background. Badges are outlined squares with a 4 px dot,
never filled pills.

| Token | Dark | Light | Meaning |
|---|---|---|---|
| `--sev-critical` | `#F5F5F7` | `#0E0E11` | Critical / blocking |
| `--sev-high` | `#C6C6CE` | `#33333C` | High |
| `--sev-medium` | `#94949E` | `#5C5C68` | Medium |
| `--sev-low` | `#6B6B75` | `#85858F` | Low / informational |
| `--sev-safe` | `#4A4A54` | `#B0B0B8` | Safe / clean |
| `--ok` | `#D9D9E0` | `#24242B` | Health tone (status pill, pulse dot); deliberately outside the ramp |

Class mapping: `.badge-critical`, `.badge-high`, `.badge-medium`, `.badge-low`,
`.badge-safe`. The same classes drive the risk gauge, which reads its stroke from
the severity tokens.

## Themed fragments

| Token | Dark | Light | Role |
|---|---|---|---|
| `--pill-bg` / `--pill-bd` | `rgba(255,255,255,0.09 / 0.18)` | `rgba(0,0,0,0.05 / 0.14)` | Entity pill, active toggles |
| `--deck-dot` | `rgba(255,255,255,0.045)` | `rgba(0,0,0,0.05)` | Dot grid on the command deck and graph canvas |
| `--deck-glow` | `rgba(255,255,255,0.05)` | `rgba(0,0,0,0.04)` | Corner glow of the deck |

## Map (GeoIP widget)

| Token | Dark | Light |
|---|---|---|
| `--map-bg` | `#0B0B0E` | `#F7F7F9` |
| `--map-land` | `#26262D` | `#D6D6DC` |
| `--map-edge` | `rgba(255,255,255,0.12)` | `rgba(0,0,0,0.10)` |
| `--map-grid` | `rgba(255,255,255,0.08)` | `rgba(0,0,0,0.08)` |
| `--map-cross` | `rgba(255,255,255,0.20)` | `rgba(0,0,0,0.16)` |
| `--map-halo` | `rgba(255,255,255,0.14)` | `rgba(0,0,0,0.08)` |
| `--map-dot` / `--map-ring` | `#F2F2F4` / `#FFFFFF` | `#111114` / `#FFFFFF` |
| `--map-label` | `#DEDEE4` | `#33333A` |

The map SVG is emitted by `renderGeoMapSvg()` in `console.js` using `style`
attributes, because SVG presentation attributes do not accept `var()`.

## Elevation, geometry, typography

| Token | Value | Role |
|---|---|---|
| `--shadow-1` | `0 1px 2px` black @ 45% / 6% | Resting elevation for the brand mark and deck |
| `--shadow-2` | `0 18px 44px` | Toasts, popovers |
| `--shadow-3` | `0 32px 80px` | Modals, mobile drawer |
| `--focus-ring` | `0 0 0 1px var(--fg)` | Keyboard focus outline |
| `--r-xs` … `--r-lg` | `4px`, `6px`, `9px`, `12px` | Controls, panels, modals |
| `--font-sans` | Inter | UI text |
| `--font-mono` | JetBrains Mono | All data, labels, IDs |
| `--font-display` | Inter | Titles (`host-title`, brand) |

Type scale in practice: 9–10 px mono uppercase micro-labels (0.13–0.18 em
tracking), 11.5–13 px body, 20 px host title, 34 px empty-state headline.

## Rules for new components

1. Colour comes from a token. A raw `#hex` in CSS or JS is a bug unless it is a
   documented token value.
2. Severity means lightness. Never introduce a hue to distinguish levels; add a
   dot, a label or a border weight instead.
3. Depth is a 1 px border plus `--shadow-1`, not a coloured glow.
4. Data is mono; chrome is sans. Micro-labels are uppercase mono with tracking.
5. Anything interactive has hover (`--panel-2`) and focus (`--focus-ring`) states.
6. Both themes must be checked: toggle the header control and screenshot with
   `scripts/capture_screenshots.py`, which captures dark and light.

## Retheming

Change token values only:

1. Edit the two blocks at the top of `static/css/console.css`.
2. Mirror the ramp in `gui.py` (`C` dict) and `index.html` (`:root` block).
3. Re-run `python scripts/capture_screenshots.py --browser chrome` against a
   running dashboard to verify both themes.
4. Regenerate `docs/charts/*.png` (`scripts/make_charts.py`) so documentation
   charts match the palette.

Current limitation: exported report HTML (`functions/export_manager.py`) embeds
fixed grey values, so it does not follow the theme automatically.
