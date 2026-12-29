# Project constraints

This gem sits on the request hot path around Rack::Attack and before
application routing. Its middleware runs after Rack::Attack blocking; its
predicates run inside Rack::Attack rules. Every predicate can receive
attacker-controlled paths, query strings, methods, and headers. Treat
request-time code as security-sensitive first; honeypot behavior is the core
product, path and pack checks are secondary.

## Request-time invariants

- Bound attacker-controlled input before any conversion, decoding,
  normalization, regex, or large allocation. Reject overlong or malformed input
  closed using the limits in Path; do not let operations scale with unbounded
  input.
- Do not cache attacker-derived data in env, globals, class variables, or
  growing collections. Prefer cheap bounded stateless work over retained state.
- Bound and validate before converting attacker data: query strings must be
  capped before binary copies. IP extraction, ban keys, blocking, cache stores,
  and trusted proxy settings belong to Rack::Attack/application rules; do not add
  forwarded-header parsing, IP helpers, or scanner logging/dry-run hooks to the
  gem.
- Keep path normalization minimal: slash shape only, percent escapes left
  literal. Do not reintroduce Rails/Journey path emulation or percent-decoding.
  Trap paths reject percent escapes; scanner paths list both percent-escape
  case variants.
- Treat query strings as bytes; decode only candidate keys and values. Invalid
  or non-ASCII-compatible encodings must fail closed and never raise out of a
  predicate.
- Use exact path membership only for scanner matching and fixed query-key
  checks for trap response variants; do not add request-time regex or broad
  extension-scanning heuristics.
- Keep method and header handling bounded and one-pass. Do not scan whole
  attacker strings to classify them.
- Never read, parse, store, or log request bodies or credentials. Responses
  contain only static frozen content; do not interpolate request data.
- No sleeps, tarpits, or blocking work in request workers.
- Route collision checks are report-only, target Rails route sets directly,
  skip explicit root not-found globs, honor manual disables and collision
  allowances, and never run at Rails boot.
- Configuration must reject NUL/internal sentinel paths, non-ASCII-compatible
  paths, percent-containing trap paths, and oversized or reserved methods so
  fail-closed sentinels cannot match user configuration.

## Growth and structure

The gem is a honeypot first. Exact trap paths, static trap pages, and one exact
known-scanner path pack are the core. Built-in PHP trap pages are active
together; response variants are data-driven. Avoid adding dynamic detection,
broad heuristics, combinatorial branches, new abstraction layers, or
speculative helpers. Prefer flat modules, small explicit constants, and
deleting unused helpers over adding indirection. Keep request-time logic small
enough to audit in one sitting.

Keep integration to one canonical path: Rails apps call
`Rack::Attack::Honeypot.install!` from `config/initializers/honeypot.rb` after
configuring, and `install!` wires middleware after Rack::Attack, one shared
Fail2Ban blocklist rule, and built-in 204 asset stubs. The rule records a fresh
trap interaction's ban but passes that one request to middleware for its fake
response; scanner matches and cached bans block with Rack::Attack's native
responder. Scanner blocking is opt-in via `block_known_scanner_paths: true` and
shares the `honeypot:#{request.ip}` ban state with trap interactions. Public
classification (`Honeypot.classify`) stays pure and cache-free for application
observability. The Railtie only supplies the collision rake task. Do not add
automatic install hooks, parallel install APIs, responder chaining, or duplicate
rule definitions in documentation and tests. Route collision checks stay
CI/deploy only and expose one gem rake task, `honeypot:check_collisions`.

## Verification expectations

- Add adversarial regression tests for every cap, encoding policy,
  malformed-header, or route-error change.
- Measure worst-case CPU time and allocations at cap boundaries for request
  predicate changes, using crafted percent-heavy paths, many-part queries,
  oversized methods/headers, and exact scanner matches. Average-case benchmarks
  alone are insufficient.
- Temporary Big List of Naughty Strings probes
  (https://github.com/minimaxir/big-list-of-naughty-strings) or other fuzz
  probes must never be committed.
