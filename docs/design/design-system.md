# AEGIS Design System — implementation notes

This file is the bridge between `ui-plan.md` and the code in
`frontend/src/styles/`.

## Tokens

All colors, spacing, radii, shadows, type sizes, and z-index values are CSS
custom properties declared in `frontend/src/styles/tokens.css`. Components and
pages must reference tokens — no raw hex values outside `tokens.css` except
chart series which use the JS token map in `frontend/src/lib/theme.ts`.

## Layers

1. `tokens.css` — design tokens (`--bg-*`, `--text-*`, `--accent`, spacing,
   radius, shadow, font).
2. `base.css` — reset, typography, scrollbars, focus-ring, selection.
3. `components.css` — `.btn`, `.card`, `.badge`, `.field`, `.table`, `.tabs`,
   `.drawer`, `.modal`, `.toast`, `.skeleton`, `.code`, `.kbd`, etc.
4. `utilities.css` — small set of layout utilities (`flex`, `grid`, `gap-*`,
   `stack`, `cluster`, `muted`, `mono`, `truncate`).

Pages import only React components from `src/components/ui/*`; they do not
redeclare button/card/badge styles inline.

## Component contract

| Component | Variants / props | Notes |
|---|---|---|
| `Button` | `variant: primary \| secondary \| ghost \| danger`, `size: sm \| md`, `loading`, `icon` | Renders spinner + disables while loading |
| `Badge` | `tone: neutral \| accent \| success \| warning \| danger \| critical \| info` | Optional dot for live status |
| `Card` | `title`, `description`, `actions`, `padded`, `className` | Header uses section-title style |
| `StatCard` | `label`, `value`, `hint`, `tone`, `icon` | Value uses mono tabular numerals |
| `Input` / `Select` / `Textarea` | `label`, `hint`, `error`, standard input props | Auto-generates ids, aria-describedby |
| `Tabs` | `items: {id,label,count?}[]`, `value`, `onChange` | Keyboard arrow navigation |
| `DataTable` | `columns`, `rows`, `loading`, `empty`, `onRowClick` | Sticky header, skeleton rows |
| `Drawer` | `open`, `onClose`, `title`, `width` | Focus trap, Escape close, backdrop |
| `Modal` | `open`, `onClose`, `title`, `footer` | Same focus behavior |
| `Toast` | `useToast()` provider | success/error/info, auto-dismiss |
| `CodeBlock` | `code`, `language`, `maxHeight`, copy button | Mono, scrollable |
| `RiskGauge` | `score 0..100` | Semantic color by band |
| `SeverityBadge` | `severity` | Maps low/medium/high/critical |
| `ActionBadge` | `action` | Maps allow/redact/block/flag/etc. |
| `FindingList` | `findings` | Detector, label, score bar, detail, layer |
| `EmptyState` | `title`, `description`, `action` | Consistent empty states |
| `PageHeader` | `title`, `description`, `actions` | Top of every page |

## Severity → tone map

```ts
low: 'info', medium: 'warning', high: 'danger', critical: 'critical'
allow: 'success', flag: 'warning', redact: 'info', block: 'danger',
require_approval: 'warning', fallback: 'warning'
```

## Charts

- Recharts only for radar and time series; use `tokens` from `theme.ts`.
- Grid lines `rgba(148,163,184,0.10)`, axis text `--text-faint`, tooltip
  surface `--bg-raised` with `--border-strong`.
- Distribution bars are pure CSS (no chart library) for crisp rendering.

## Responsive breakpoints

- `xl` ≥ 1440, `lg` ≥ 1200, `md` ≥ 900, `sm` ≥ 640.
- Sidebar: full at ≥ 1100px, icon rail 64px at 900–1100, off-canvas sheet < 900.
- Playground split: two columns ≥ 1100px, stacked below.
