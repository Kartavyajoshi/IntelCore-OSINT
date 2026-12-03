# IntelCore OSINT Design System: Black and Grey

The web console and desktop GUI use a deliberately monochrome design system:
surfaces are black and near-black, text and accents are white and grey, and
severity is communicated by lightness rather than hue. This document lists the
CSS custom properties defined in `static/css/console.css`, where the same palette
is duplicated in JavaScript and Python, and the concrete steps and current
limitations of retheming by editing tokens.

## Token location and theme switching

All tokens are declared in two blocks at the top of `static/css/console.css`:

```css
:root,
[data-theme="dark"] { /* ~45 tokens */ }

[data-theme="light"] { /* colour and shadow overrides */ }
```

`dashboard.html` ships with `<html lang="en" data-theme="dark">`. The theme
toggle in the header calls `window.toggleTheme()`, which delegates to
`applyTheme()` in `static/js/console.js`: it sets the `data-theme` attribute on
`<html>`, stores the choice in `localStorage["intelcore_theme"]`, and swaps the
sun/moon icons. On load the saved value is read back. The light block does not
repeat radii or fonts, so those inherit from the `:root` declaration.

## Core tokens

`Dark` is the value in the `:root, [data-theme="dark"]` block; `Light` is the
override in `[data-theme="light"]`.

### Surfaces

| Token | Dark | Light | Role |
|---|---|---|---|
| `--bg` | `#060606` | `#F1F1F1` | Application canvas; `html`, `body`, active workspace tabs |
| `--surface` | `#0B0B0B` | `#FFFFFF` | Sidebar, top header, tab strip, form inputs, key/value label cells |
| `--card` | `#111111` | `#FFFFFF` | Panels, buttons, cards, modals, node drawer |
| `--card-alt` | `#171717` | `#F7F7F7` | Panel headers, table headers, button hover |
| `--muted` | `#1E1E1E` | `#EDEDED` | Hover wash, badges, keyboard hints, tab hover |

### Text

| Token | Dark | Light | Role |
|---|---|---|---|
| `--fg` | `#F5F5F5` | `#0B0B0B` | Primary text, table cells, form values |
| `--muted-fg` | `#9A9A9A` | `#5A5A5A` | Secondary labels, nav items, table headers, placeholders |
| `--accent-text` | `#E4E4E4` | `#111111` | Active nav item, active tab label, port numbers |

### Borders

| Token | Dark | Light | Role |
|---|---|---|---|
| `--border` | `rgba(255, 255, 255, 0.08)` | `#DEDEDE` | Default 1 px separators, panel outlines, table rules |
| `--border-hl` | `rgba(255, 255, 255, 0.20)` | `#C2C2C2` | Hover borders, scrollbar thumb, emphasis outlines |

### Accent

| Token | Dark | Light | Role |
|---|---|---|---|
| `--accent` | `#FFFFFF` | `#111111` | Primary accent; checkbox `accent-color` |
| `--accent2` | `#CFCFCF` | `#3A3A3A` | Input focus border, outline-button hover, spinner head |
| `--grad` | `linear-gradient(135deg, #FFFFFF, #A3A3A3)` | `linear-gradient(135deg, #1A1A1A, #5A5A5A)` | Brand mark background |
| `--grad-r` | `linear-gradient(to right, #FFFFFF, #A3A3A3)` | `linear-gradient(to right, #1A1A1A, #5A5A5A)` | Primary buttons, active pills, progress fill |
| `--on-accent` | `#0A0A0A` | `#FFFFFF` | Text/icon colour on accent gradients |

### Severity scale and status tone

| Token | Dark | Light | Role |
|---|---|---|---|
| `--sev-critical` | `#FFFFFF` | `#0B0B0B` | Critical badges and risk gauge |
| `--sev-high` | `#C9C9C9` | `#333333` | High badges |
| `--sev-medium` | `#969696` | `#5C5C5C` | Medium badges, toast accent |
| `--sev-low` | `#6E6E6E` | `#8A8A8A` | Low badges |
| `--sev-safe` | `#6F6F6F` | `#A8A8A8` | Safe/clean/valid/online badges, toast left border |
| `--ok` | `#CFCFCF` | `#2E2E2E` | Sidebar health pill and pulse dot |

### Shadows

| Token | Dark | Light | Role |
|---|---|---|---|
| `--shadow-sm` | `0 1px 3px rgba(0, 0, 0, 0.35)` | `0 1px 3px rgba(0, 0, 0, 0.06)` | Cards, panels, host banner |
| `--shadow-md` | `0 6px 18px rgba(0, 0, 0, 0.42)` | `0 4px 14px rgba(0, 0, 0, 0.08)` | Graph container and heavier panels |
| `--shadow-lg` | `0 16px 36px rgba(0, 0, 0, 0.55)` | `0 14px 32px rgba(0, 0, 0, 0.12)` | Search deck, modals, toasts |
| `--shadow-acc` | `0 4px 16px rgba(255, 255, 255, 0.14)` | `0 4px 16px rgba(0, 0, 0, 0.18)` | Accent elements and primary buttons |
| `--shadow-acc-lg` | `0 8px 26px rgba(255, 255, 255, 0.22)` | `0 8px 26px rgba(0, 0, 0, 0.24)` | Primary-button hover |

### Radii and fonts

These are declared once in `:root` and are not overridden by the light theme.

| Token | Value | Role |
|---|---|---|
| `--radius` | `12px` | Panels, cards, host banner, graph container |
| `--radius-sm` | `8px` | Buttons, icon buttons, small controls |
| `--font-display` | `'Calistoga', Georgia, serif` | Brand name and host title |
| `--font-sans` | `'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif` | Body copy and UI labels |
| `--font-mono` | `'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace` | Data, tables, badges, JSON, keyboard hints |

`templates/dashboard.html` loads Calistoga, Inter and JetBrains Mono from Google
Fonts with a `preconnect` and a non-blocking stylesheet; the serif/system/mono
fallback stacks above apply if those requests fail. Several components use
literal radii instead of the tokens (for example modals at `14px`, browser tabs
at `8px 8px 0 0`, pills at `999px`), so radius changes are not fully tokenised
either.

## The monochrome severity rule

The UI has no hue-coded severity. Every state is a grey, and the ordering is
lightness:

- In the dark theme, the background is `#060606`; `CRITICAL` is the lightest
  value (`#FFFFFF`) and therefore the highest contrast. Each lower severity is
  darker.
- In the light theme, the background is `#F1F1F1`; the ordering is inverted.
  `CRITICAL` is the darkest value (`#0B0B0B`) and `SAFE` is the lightest.
- `--ok` is a separate status tone, not part of the severity ramp. It is
  near-white in dark (`#CFCFCF`) and dark grey in light (`#2E2E2E`), keeping the
  health pill legible on the sidebar.

Greyscale severity ramp:

| Severity | Dark hex | Light hex | Position in the ramp |
|---|---|---|---|
| `CRITICAL` | `#FFFFFF` | `#0B0B0B` | Maximum contrast |
| `HIGH` | `#C9C9C9` | `#333333` | Second |
| `MEDIUM` | `#969696` | `#5C5C5C` | Mid |
| `LOW` | `#6E6E6E` | `#8A8A8A` | Low contrast |
| `SAFE` | `#6F6F6F` | `#A8A8A8` | Lowest contrast |

`--sev-safe` (`#6F6F6F`) is one 8-bit step lighter than `--sev-low` (`#6E6E6E`)
in the dark theme, so the two are effectively the same lightness; they are
distinguished by context (badge text and background alpha) rather than by the
value alone. In the light theme the ramp is strictly ordered.

Severity is applied through `.badge-critical` … `.badge-safe`, which combine the
severity colour with a translucent white/black wash and border, and through
`.toast`, whose left border is `--sev-safe`. The risk gauge and graph repeat the
same idea in JavaScript (see below).

## Where the palette is duplicated

CSS custom properties are the primary source, but three consumers hardcode
colours and do not read the tokens.

### `static/css/console.css`

The token blocks cover the shell, sidebar, panels, tables, buttons, badges and
modals. Many component rules still contain literal values, notably:

- the search deck (`.search-deck`, `.deck-input`, `.deck-select`, chips, pivot
  links, module toggles) uses `#0f0f0f`, `#060606`, `#1a1a1a`, `#fafafa`,
  `#e6e6e6`, `#a6a6a6`, `#6b6b6b` and alpha-white overlays;
- the live feed, JSON viewer and graph containers use `#000000`, `#060606`,
  `#cfcfcf`, `#4a4a4a`;
- module status dots use `#6b6b6b`, `#e6e6e6`, `#4a4a4a`, `#ffffff`.

Those literals are why a token-only edit changes the general chrome but not the
command deck or telemetry components.

### `static/js/console.js`

Inline SVG and graph code uses literal hex values:

| Location | Values |
|---|---|
| `riskGaugeSvg()` | `CRITICAL` `#ffffff`, `HIGH` `#c9c9c9`, `MEDIUM` `#969696`, otherwise `#e6e6e6`; track `rgba(255,255,255,0.2)` |
| `typeColors` | `domain` `#FFFFFF`, `ip` `#4a4a4a`, `asn` `#e6e6e6`, `subdomain` `#b8b8b8`, `cloud_bucket` `#8f8f8f`, `github_repo` `#787878`, `api_endpoint` `#a8a8a8`, `email` `#c4c4c4`, `prefix` `#8a8a8a` |
| Graph legend | The same pairs as `typeColors`, plus the literal legend labels |
| Graph nodes | Card fill `#151515`, label `#fafafa`, default stroke `rgba(255,255,255,0.28)`, selected stroke `#e6e6e6`, type stripe from `typeColors` |
| Geo map | Continent fill `rgba(70,70,70,0.55)`, graticule `rgba(255,255,255,0.12)`, marker `#e6e6e6`/`#fff`, label `#dedede`, empty-state text `#6b6b6b` |
| Snapshot diff | Added `#ffffff`, resolved `#4a4a4a` |

### `gui.py`

The Tkinter client defines its own dictionary `C` (lines 17-35). The names are
semantic but the values are the same black/grey ramp:

| Key | Value | Intended role |
|---|---|---|
| `bg` | `#060606` | Window background |
| `sidebar` | `#080808` | Sidebar |
| `card` | `#111111` | Card |
| `card2` | `#171717` | Alternate card |
| `border` | `#2a2a2a` | Border |
| `cyan` | `#f2f2f2` | Primary |
| `cyan_d` | `#b0b0b0` | Primary hover/pressed |
| `purple` | `#8a8a8a` | Secondary |
| `green` | `#d0d0d0` | Success |
| `amber` | `#a6a6a6` | Warning |
| `red` | `#e0e0e0` | Danger |
| `text` | `#f5f5f5` | Body text |
| `muted` | `#9a9a9a` | Secondary text |
| `dim` | `#5c5c5c` | Dim borders/minor text |
| `white` | `#ffffff` | Maximum emphasis |
| `glow` | `#f2f2f222` | Translucent glow |
| `card_hl` | `#1c1c1c` | Card hover |

The key names (`cyan`, `purple`, `green`, `amber`, `red`) are historical: none of
the values are chromatic.

### `functions/export_manager.py`

`export_graph_html()` writes a standalone HTML file with its own palette, because
the exported graph must render without the application stylesheet:

| Element | Value |
|---|---|
| Page background | `#0b0b0b` |
| Text | `#e6e6e6` |
| Header background / border | `#111111` / `#1c1c1c` |
| Badge background / text | `#1a1a1a` / `#b8b8b8` |
| Edge stroke | `#262626`, width `1.5` |
| Node type colours | `domain` `#b8b8b8`, `ip` `#4a4a4a`, `asn` `#8a8a8a`, `subdomain` `#6e6e6e`, `cloud_bucket` `#8f8f8f`, `github_repo` `#787878`, `api_endpoint` `#a8a8a8`, `email` `#c4c4c4`, fallback `#6b6b6b` |
| `CRITICAL` node fill | `#f2f2f2` |

The export's type colours are not identical to `console.js`: the export uses
`domain #b8b8b8` and `asn #8a8a8a`, while the console uses `domain #FFFFFF` and
`asn #e6e6e6`. A retheme must decide which mapping is canonical and update both.

## How to retheme

The intended workflow is to edit tokens only. Within the current code that is
sufficient for token-driven chrome, and the following procedure keeps the two
themes consistent:

1. Edit the `:root, [data-theme="dark"]` block in `static/css/console.css`.
   Change values, not names; every component references the names.
2. Mirror each changed colour in `[data-theme="light"]`. Tokens that are absent
   from that block (`--radius`, `--radius-sm`, the three font stacks) inherit, so
   leave them alone unless the change is theme-independent. The light block does
   override all six accent tokens, all six severity/status tokens, both border
   tokens, all surface/text tokens and all five shadows.
3. Keep the inversion contract: if dark `--sev-critical` is the lightest grey,
   light `--sev-critical` must be the darkest, otherwise the severity ramp loses
   its contrast on one theme.
4. Reconcile the duplicated palettes described above. A token-only change will
   not update `riskGaugeSvg()`/`typeColors` in `console.js`, the `C` dictionary in
   `gui.py`, the export HTML in `export_manager.py`, or the literal colours in the
   search deck and telemetry rules in `console.css`.
5. To make those consumers token-driven (a code change, not a token edit), read
   the computed values at runtime with
   `getComputedStyle(document.documentElement).getPropertyValue("--sev-critical")`
   and inject the same variables into the exported graph's `<style>` block. Until
   that refactor lands, treat the CSS tokens and the three duplicated palettes as
   one palette that must be changed together.

A quick verification pass after a retheme: load `/`, toggle the theme twice,
check the severity badges in a findings table, the risk gauge, the sidebar health
pill, the module status dots and an exported graph HTML file. Those cover the CSS
tokens, the inline SVG palette and the export palette respectively.
