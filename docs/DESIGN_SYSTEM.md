# FiberSaver Design System

> [العربية (مصر)](ar/DESIGN_SYSTEM.md) | **English**
> Authoritative visual, interaction, and UX craft standard for every FiberSaver surface
> (Windows tray & dashboard, Android app, Linux Rust dashboard, and Apple SwiftUI app).
> Every AI agent and contributor must read this file before changing any UI element.

## 1. Visual Identity: The Fiber Prism
Derived directly from [assets/fibersaver.svg](../assets/fibersaver.svg). Clean, calm, luminous, and unmistakably FiberSaver.

- **Brand Emblem (Fiber Prism):** Rounded square housing a 45-degree rotated fiber ring with a luminous mint inner core.
  - **Never** ship placeholder monogram boxes (such as `<div class="logo">F</div>`), blank emoji headers, or unbranded default shields as the app's primary mark.
- **Core Palette Tokens:**

| Role | Light Mode | Dark Mode | Purpose |
|---|---|---|---|
| Canvas (`--bg`) | `#F4F7F7` | `#0C1414` | Cool calm backdrop (never pure harsh `#FFFFFF` or `#000000`) |
| Surface (`--surface`) | `#FFFFFF` | `#131F1F` | Elevated card layer |
| Hairline (`--line`) | `#D6E2E1` | `#233737` | Subtle 1px structural edge |
| Text (`--text`) | `#0F2121` | `#E6F1F0` | Primary readable copy (WCAG AA+) |
| Muted (`--muted`) | `#4B6362` | `#93ACAB` | Secondary labels and timestamps |
| Primary (`--accent`) | `#0F766E` | `#2DD4BF` | Active shield, primary buttons, quota fill |
| Primary Gradient | `#14B8A6` -> `#064E4A` | `#14B8A6` -> `#064E4A` | Emblem & hero brand accent |
| Mint Core | `#5EEAD4` / `#99F6E4` | `#CCFBF1` / `#5EEAD4` | Luminous inner indicator, live pulse |
| Soft Tint (`--accent-soft`) | `#E6F4F2` | `#102B2A` | Hero backdrop, active selection wash |
| Paused / Caution (`--warn`) | `#B45309` | `#FBBF24` | `Paused for Games`, soft quota warning |
| Alert (`--bad`) | `#B91C1C` | `#F87171` | `Needs Attention`, destructive actions |
| Verified / Saved (`--ok`) | `#047857` | `#34D399` | Exact saved badges, active protection |

## 2. Hierarchy & Memorable Layout Rules
1. **One unmistakable hero anchor per screen:** The live savings status (`Saving` / `Paused for Games` / `Idle`), **Saved vs Used** balance, and primary control must own the top visual weight. Never flatten a screen into equal-weight gray boxes.
2. **Tabular numerals everywhere:** Every byte counter, rate, percentage, port, and countdown MUST use `font-variant-numeric: tabular-nums` (CSS) / `fontFeatureSettings = "tnum"` (Android) / `.monospacedDigit()` (SwiftUI) so numbers never jitter while updating.
3. **Calm density & progressive disclosure:** Keep the default screen scannable by Egyptian youth and kids with 1 to 2 word labels (`Save`, `Quota`, `Pause for Games`, `Details`). Tuck all networking internals (`WFP`, `ETW`, `DoH`, `PAC`, `QUIC`, `MTU`, `NRPT`, `MITM`) inside a collapsed `Details` section.
4. **Honest visual labeling:** Distinguish **exact** values from **estimated** values cleanly (never disguise slow-down counters like `Updates Slowed` as saved bytes).

## 3. Tactile Interaction & Motion Floor
- **Press feedback:** Every tappable button/pill must respond immediately (hover border tint on desktop, subtle press compression `scale(0.985)` / `translateY(1px)` on active).
- **Live state signifier:** Reflect live shield state with a restrained status dot (calm breathing pulse when actively saving, steady dot when idle, warm amber when `Paused for Games`, red when `Needs Attention`).
- **Reduced motion:** Wrap all animations and transitions in `@media (prefers-reduced-motion: reduce)` (CSS) or platform reduced-motion equivalents.
- **Real states only:** Every card and action must handle `empty`, `loading`/`warming`, `active`, `paused`, `error`, and `bad input` states gracefully with plain, reassuring recovery actions.

## 4. Bilingual Voice & RTL Craft
- **English:** Plain, concrete, friendly (1 to 2 word labels, no brackets explaining labels).
- **Arabic:** Light Egyptian Arabic (friendly, everyday, easy for kids to read) with full `dir="rtl"` mirroring.
- **Directional safety:** Wrap IP addresses, ports, domain names, versions, and units in `<bdi dir="ltr">` inside Arabic layouts. Mirror summary chevrons, progress alignment, and logical `start`/`end` spacing.
- **Zero em-dash (`U+2014`)** anywhere in UI copy, tooltips, ARIA labels, or comments.

## 5. Motion & Animation Frame Contract
Every animation frame must serve comprehension or tactile delight while staying silky at 60 fps (zero CPU drain on idle Windows/Android/iOS machines):

- **Compositor-only rule:** Inside `@keyframes`, animate **only** `transform`, `opacity`, and `filter`. **Never** animate layout properties (`width`, `height`, `top`, `left`, `right`, `bottom`, `margin`, `padding`) in looping keyframes.
- **Duration & easing tokens:**
  - Press compression: `80ms` (`translateY(1px) scale(0.985)`)
  - Hover / focus ring: `160ms`
  - State transitions: `240ms` (`cubic-bezier(0.22, 1, 0.36, 1)`)
  - Entrance rise (`cardRise`): `360ms` (`cubic-bezier(0.22, 1, 0.36, 1)`, 60ms stagger, runs once on load)
  - Ambient live pulse (`prismPulse`): `2800ms` ease-in-out infinite **only** while actively saving
- **State-driven live dot:**
  - `saving`: luminous teal/emerald breathing pulse
  - `idle`: calm steady teal (zero wasted pulse)
  - `paused`: steady warm amber (`Paused for Games`)
  - `error`: steady alert red (`Needs Attention`)
- **Metric update tick:** Brief non-jitter highlight wash when `#savedTotal` increments; `tabular-nums` / `.monospacedDigit()` locks column width.
- **Mandatory reduced motion:** Guard every transition and keyframe with `@media (prefers-reduced-motion: reduce)` (CSS) or `@Environment(\.accessibilityReduceMotion)` (SwiftUI).

## 6. Brand-Signature Motif Rule ("No Generic SaaS Slop")
Every FiberSaver screen must look unmistakably crafted for FiberSaver, never like a generic template:
1. **Optical dot-lattice canvas:** Subtle 22px radial-gradient micro-dot backdrop echoing precision optical hardware (low contrast so copy always leads).
2. **Fiber-trace top edge:** Every primary hero/surface card wears a 2px luminous top hairline (`#14B8A6 -> #5EEAD4 -> transparent`), echoing light entering a fiber strand.
3. **Fiber Prism watermark & diamond kickers:** Oversized faint geometric Fiber Prism watermark tucked behind the hero corner (mirrored in RTL), paired with tiny 45-degree rotated diamond markers beside section kickers.
4. **Fiber-Stream progress rail:** Never ship plain flat stock progress bars; render an optical tick track, teal-to-mint beam fill, luminous leading bead, and compositor-only `barFlow` sheen.
5. **No placeholder chrome:** Stock rounded boxes, plain letter monograms, unstyled default buttons, or raw stock progress bars are rejected by code review and `scripts/check_repo.py`.

## 7. Anti-Quick-Patch Checklist (Required Before Finishing Any UI Edit)
Before claiming a UI/UX task is complete, verify all 8 items:
1. **Identity:** Uses the Fiber Prism emblem and exact brand palette tokens (no random default colors or letter-box placeholders).
2. **Signature:** Carries the dot-lattice canvas, fiber-trace top hairline, diamond kicker/watermark motif, and Fiber-Stream progress rail.
3. **Hierarchy:** One clear hero anchor; secondary controls visibly quieter; zero bolted-on orphan cards.
4. **Typography:** Tabular/monospaced numerals on every live metric; readable contrast in both light and dark modes.
5. **Motion:** Compositor-only `@keyframes` (`transform`/`opacity` only), `cubic-bezier(0.22, 1, 0.36, 1)` settle curve, live state-driven status dot, subtle entrance & metric tick.
6. **Accessibility:** Hover/active/focus-visible feedback, `prefers-reduced-motion` / `accessibilityReduceMotion`, keyboard navigation, screen-reader labels/ARIA, small and large viewports.
7. **Inclusivity:** Full EN + light Egyptian Arabic RTL parity with `<bdi dir="ltr">` isolation.
8. **Honesty:** Real states (`empty`, `warming`, `idle`, `error`, `bad input`), plain copy, zero networking acronyms on default views.
