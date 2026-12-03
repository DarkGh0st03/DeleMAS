# DeleMAS console — visual identity

The Engineer console (`poc/engineer-console/public/`) is meant to read as an
engineering instrument for delegated authorization, not as a generic
dashboard. These conventions keep later changes consistent.

## Name and wordmark

- The application is **DeleMAS** (Delegated authorization for Multi-Agent
  Systems). The wordmark sets "Dele" in IBM Plex Sans and "MAS" in IBM Plex
  Mono: cyan on the dark header, violet on light surfaces.
- The glyph (`#glyph` in `index.html`) shows the Engineer's authority (cyan
  root node) delegated to agents (three child nodes) inside the signed scope
  (frame). It uses `currentColor` and needs no image files.
- The words "delegation" and "Delegation Credential" remain technical terms;
  they are not branding.

## Colour

All colours are CSS variables at the top of `style.css`.

| Role | Token | Use |
|---|---|---|
| Ink | `--ink-950`, `--ink-900` | Header and sign-in panel |
| Paper | `--bg`, `--surface`, `--surface-2` | Page and data surfaces |
| Delegate violet | `--violet` | Authority, primary actions, completed steps |
| Trace cyan | `--cyan-bright` | The delegation path: header rule, glyph root, sign-in chain |
| Status | `--ok`, `--warn`, `--err` (+ `-bg`, `-line`) | Always paired with text, never colour alone |
| Agent roles | `--role-*` | Role tags in the activity feed |

The only gradient is the 2 px "delegation trace" under the header (violet
handing over to cyan). There is no glassmorphism and no decorative imagery;
the faint grid on the sign-in panel is the console's drawing board.

## Typography

- IBM Plex Sans (400/500/600) for text; IBM Plex Mono (400/500) for
  identifiers, timestamps, operation names, status badges and section labels.
- The fonts are bundled in `public/fonts/` (SIL Open Font License 1.1, see
  `OFL-LICENSE.txt`) and served from a fixed allow-list by `src/app.mjs`, so
  the strict Content-Security-Policy (`default-src 'self'`) is unchanged.
- Section labels (`.eyebrow`) are small mono capitals above each heading.

## Shape and components

- Radii 5–9 px, 1 px hairline borders, one subtle shadow level for cards and a
  stronger one only for dialogs.
- Buttons: solid violet (primary), violet tint (secondary), bordered
  (ghost), solid red (danger). Focus is a visible 2 px violet ring.
- Status badges and session markers are small squares with uppercase mono
  text; the activity feed is a timeline joined by a single hairline.
- Motion is limited to state changes (a pulsing marker for busy states) and is
  disabled under `prefers-reduced-motion`.

## Language

The whole interface, the session activity log and the console's error
messages are in English. Session logs recorded before the localization stay in
Italian; the front-end still classifies them correctly.
