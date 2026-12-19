# DeleMAS console — visual identity

The Engineer console (`poc/engineer-console/public/`) is meant to read as a
security console for delegated authorization, not as a generic dashboard.
These conventions keep later changes consistent.

## Name and wordmark

- The application is **DeleMAS** (Delegated authorization for Multi-Agent
  Systems). The wordmark sets "Dele" in Host Grotesk and "MAS" in Atkinson
  Hyperlegible Mono, in light petrol on the graphite header.
- The glyph (`#glyph` in `index.html`) shows the Engineer's authority (root
  node) delegated to agents (three child nodes) inside the signed scope
  (frame). It uses `currentColor` and needs no image files.
- The words "delegation" and "Delegation Credential" remain technical terms;
  they are not branding.

## Colour

All colours are CSS variables (OKLCH) at the top of `style.css`.

| Role | Token | Use |
|---|---|---|
| Graphite chrome | `--color-chrome*` | Header, sign-in panel |
| Paper | `--color-paper`, `--color-paper-2`, `--color-paper-3` | Page and data surfaces (near-white panels, light greys) |
| Ink | `--color-ink`, `--color-ink-2`, `--color-muted` | Text, secondary text, metadata |
| Petrol (instrument) | `--color-accent*` | The Gateway, verification, the agents, the active step, selection, primary actions |
| Amber (person) | `--color-person*` | The Engineer, human approval and the signature (the amber diamond on the Approval step, the signing block) |
| Status | `--color-ok*`, `--color-bad*` | Allow, deny and outcomes only; always paired with text, never colour alone |

There are no gradients, no glassmorphism and no decorative imagery.

## Typography

- Host Grotesk (400/500/600) for text; Atkinson Hyperlegible Mono (400/500)
  for identifiers, commits, branches, timestamps, permissions and operation
  names.
- The fonts are bundled in `public/fonts/` (SIL Open Font License 1.1, see
  `OFL-host-grotesk.txt` and `OFL-atkinson-hyperlegible-mono.txt`) and served
  from a fixed allow-list by `src/app.mjs`, so the strict
  Content-Security-Policy (`default-src 'self'`) is unchanged.
- Body text stays at 15 px; the layout adapts to short laptop screens through
  spacing, not by shrinking the type.

## Layout

- Home: repositories on the left, session history on the right (two columns
  from 1200 px), and the composer under the repositories. The composer has
  three rows: context (repository, branch, commit, policy), the requirement,
  and the settings next to Start Planning.
- The requirement field starts at three lines and grows with the text; while
  a long requirement is being typed (the state is set from the `input` event,
  never from focus) the repository list yields its extra rows on short
  screens, so Start Planning stays in the first screen.
- Sessions show the execution trail (Planning, Approval, Execution, Tests,
  Draft PR) with the Engineer's approval as an amber diamond.

## Shape and components

- Radii 4–8 px and 1 px hairline rules instead of shadows; dialogs sit on a
  graphite scrim, and the permission review carries an amber top rule.
- One filled control per view: Start Planning on the home, Review permissions
  or Stop and revoke on a session, Approve and sign in the review dialog.
- Gateway decisions show the reason in words; the raw reason code stays in
  the tooltip.
- Focus is a visible 2 px petrol ring. Motion is limited to state changes and
  is disabled under `prefers-reduced-motion`.

## Language

The whole interface, the session activity log and the console's error
messages are in English. Session logs recorded before the localization stay in
Italian: the front-end classifies them correctly and shows known server strings
in English at display time only (the raw value stays in the tooltip). Logs,
audit records, API responses and stored data are never rewritten.
