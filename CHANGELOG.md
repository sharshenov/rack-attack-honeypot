# Changelog

## 0.1.0 - 2026-12-22

- Initial release.
- PHP-stack honeypot middleware for GET/HEAD pages, asset stubs, and static
  responder responses.
- Rack::Attack predicates for trap interactions and always-on exact known
  scanner paths, including WordPress REST query fullpaths and exposure probes.
- Built-in WordPress, phpMyAdmin, Adminer, PHPUnit, Laravel debug, PHP CGI,
  Joomla, Drupal, and Magento trap pages active together.
- `install!` wires middleware, canonical trap/scanner rules, built-in 204 asset
  stubs, and the responder chain from a Rails config initializer or Rack
  middleware stack.
- Rails rake task and programmatic route/public-file collision checks for
  exact targets, suitable for CI/deploy rather than boot.
- Noindex headers, meta robots, no-store caching, and nosniff headers on trap
  responses.
