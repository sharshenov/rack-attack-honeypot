# Changelog

## 0.1.2 - 2026-12-29

- Consolidated trap and known-scanner enforcement into one Rack::Attack
  Fail2Ban blocklist rule with shared expiring per-IP ban state.
- Added `install!(block_known_scanner_paths: true)` to opt in to known-scanner
  path blocking; disabled by default.
- Added pure `Honeypot.classify(request)` classification for application metrics
  and structured logs, including observation without enforcement.
- Disabled scanner paths now cover equivalent percent-escape case variants in
  the scanner pack.
- Documented shared ban semantics, cache operation counts, distributed cache
  requirements, and observation integration.

## 0.1.1 - 2026-12-24

- Simplified internal trap request classification, response dispatch,
  middleware registration, and collision reporting without changing behavior.

## 0.1.0 - 2026-12-24

- Initial release.
- PHP-stack honeypot middleware for bodyless GET/HEAD trap pages, built-in
  204 asset stubs, and one fake trap interaction response per ban cycle; later
  blocked requests from that IP use Rack::Attack's native responder.
- `install!` wires middleware after Rack::Attack, the trap interaction blocklist
  rule, and built-in 204 asset stubs from a Rails config initializer or Rack
  middleware stack.
- Opt-in exact known-scanner path predicate for app-owned Rack::Attack rules,
  including WordPress REST paths and exposure probes.
- Built-in WordPress, phpMyAdmin, Adminer, PHPUnit, Laravel debug, PHP CGI,
  Joomla, Drupal, and Magento trap pages active together.
- Rails rake task and programmatic route/public-file collision checks for
  exact targets, suitable for CI/deploy rather than boot.
- Noindex headers, meta robots, no-store caching, and nosniff headers on trap
  responses.
