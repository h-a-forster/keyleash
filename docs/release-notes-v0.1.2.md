# keyleash v0.1.2 (unreleased)

## Proxy

- A response ends for the client only after its request is settled, so a
  status or usage read straight after a request includes its cost.

## Pricing

- `gpt-5.6-sol` keeps its promotional price until 2026-11-30; after that it
  is unpriced (requests follow `models.unknown`) until the standard rate is
  entered.

## Docs

- The README no longer suggests a pass is bound to the machine by anything
  beyond the loopback-only proxy, nor that DPAPI or a second slot can be
  added; the spec's config example loads (a test now checks it matches the
  recommended defaults), and its admin endpoints, proxy reasons and audit
  file names match the code. USAGE says a limit can be overshot by a bill
  above the worst-case estimate.
