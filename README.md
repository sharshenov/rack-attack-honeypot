# rack-attack-honeypot

[![Gem Version](https://badge.fury.io/rb/rack-attack-honeypot.svg)](https://rubygems.org/gems/rack-attack-honeypot)

A thin Rack::Attack add-on for Rails and Rack applications with three duties:

- serve static PHP-stack trap pages to lure scanners into POST requests
- expose the trap interaction predicate for Rack::Attack rules
- expose an opt-in exact known-scanner path predicate

Blocking, IP extraction, ban keys, and cache policy stay in Rack::Attack and the
application. The gem never reads request bodies or captures credentials.

## Install

Ruby 3.3 or newer and Rack 2.2 or newer are required. Add Rack::Attack and the
gem to the application Gemfile:

```ruby
gem "rack-attack"
gem "rack-attack-honeypot", "~> 0.1"
```

The gem runtime depends on `rack`; `rack-attack` is supplied by the host
application.

## Rails integration

Call `install!` from a normal config initializer:

```ruby
# config/initializers/honeypot.rb
Rack::Attack::Honeypot.install!(Rails.application)
```

`install!` wires the honeypot in one pass:

- inserts `Rack::Attack::Honeypot::Middleware` after `Rack::Attack`
- registers exact 204 asset stubs for all built-in trap asset paths
- installs the `honeypot trap interactions` blocklist rule using the
  `honeypot:#{request.ip}` Fail2Ban discriminator, with `ban_findtime:`
  defaulting to one minute and `ban_bantime:` defaulting to one day

The trap rule records the ban on the first trap interaction but returns false so
that request reaches middleware for its one fake interaction response. Every
later request from that banned IP, including trap POSTs, is blocked by
Rack::Attack and gets its native blocklisted response (plain `403` unless the app
configured another responder). `install!` does not replace or chain
`Rack::Attack.blocklisted_responder`.

It does not install a scanner blocklist rule. `known_scanner_path?` is an
opt-in predicate for app-owned Rack::Attack rules.

Rack::Attack defaults to `Rails.cache`. If `Rack::Attack.cache.store` is unset,
`install!` raises `ArgumentError` before changing middleware or rules. Pass
`ban_findtime:` / `ban_bantime:` only when changing the defaults; Rails apps can
pass ActiveSupport durations such as `1.minute` and `1.day`. Options are validated
before changing state, and repeated calls replace the trap rule without
duplicating middleware.

The middleware runs after Rack::Attack and before Rails routing. Blocklisted and
throttled requests never reach it. Non-blocked requests reach the middleware,
which serves bodyless GET/HEAD trap pages, asset stubs, and the single fake
interaction response that triggered the ban.

### Request flow

```mermaid
flowchart TD
  request["HTTP request enters Rails middleware stack"]
  rack_attack["Rack::Attack<br/>trap rule records fresh interaction ban<br/>optional app scanner rule"]
  blocked{"Blocklisted or throttled?"}
  block_response["Native blocklisted/throttled responder<br/>plain 403 by default"]
  middleware["Honeypot::Middleware<br/>after Rack::Attack, before Rails app"]
  trap_page{"Bodyless GET/HEAD<br/>to an active trap path?"}
  trap_response["Static trap page or 204 asset stub"]
  trap_interaction{"Trap interaction?"}
  fake_response["Single fake interaction response"]
  app["Rails routes and controllers"]
  response["HTTP response"]

  request --> rack_attack --> blocked
  blocked -->|yes| block_response --> response
  blocked -->|no| middleware --> trap_page
  trap_page -->|yes| trap_response --> response
  trap_page -->|no| trap_interaction
  trap_interaction -->|yes| fake_response --> response
  trap_interaction -->|no| app --> response
```

## Trap interactions

Trap paths are matched exactly after slash-shape normalization: duplicate and
trailing slashes collapse (`/phpmyadmin/` matches `/phpmyadmin`). Percent escapes
stay literal, and trap paths containing percent escapes are rejected at
configuration time. `Honeypot.trap?` is true for active trap paths with:

- GET/HEAD carrying a body indicator: non-zero, empty, malformed, conflicting,
  or oversized `Content-Length`, or any `Transfer-Encoding` header; no body bytes
  are read
- any method that is neither a viewing method (`GET`, `HEAD`) nor a safe method
  (`OPTIONS`) by default
- a custom trap's configured `trigger_methods`, which replace the default policy
  for non-viewing methods

Viewing methods take precedence for pages: a bodyless GET/HEAD request gets the
trap page, while a body indicator makes it an interaction. The triggering
interaction gets one fake response and records the IP ban; subsequent requests
from that IP, including trap POSTs, get the native `403` blocklisted response.
`config.viewing_methods=` only accepts `GET` and `HEAD`; `config.safe_methods=`
is configurable but should not include normal mutating application methods unless
intentionally trapped. There is no global method-only ban rule.

### Built-in trap pages

All built-in traps are active together and checked by the collision task:

- WordPress: `/wp-login.php` (login page; `?action=lostpassword` shows lost
  password), `/xmlrpc.php` (GET 405 with `Allow: POST`; `?rsd` shows the RSD
  document), `/wp-admin/admin-ajax.php` (400 body `0`), `/wp-admin/admin-post.php`
  (empty 200), and `/wp-admin`, `/wp-admin/index.php`, `/wp-admin/admin.php`,
  `/wp-admin/edit.php`, `/wp-admin/options-general.php`, `/wp-admin/options.php`,
  `/wp-admin/post.php`, `/wp-admin/post-new.php`, `/wp-admin/profile.php`,
  `/wp-admin/users.php`, `/wp-admin/upload.php` (302 to a static relative login
  redirect)
- phpMyAdmin: `/phpmyadmin`, `/phpmyadmin/index.php`, `/phpMyAdmin`, `/pma`,
  `/pmd`, `/_phpmyadmin`; setup at `/phpmyadmin/setup/index.php`,
  `/phpmyadmin/scripts/setup.php`, `/scripts/setup.php`, `/setup/index.php`
- PHP and CMS: `/admin.php`, `/phpinfo.php`, `/info.php`, `/test.php`,
  `/phpversion.php`, `/_profiler/phpinfo`, `/_debugbar/open`, `/__clockwork`,
  `/_ignition/health-check`, `/_ignition/execute-solution`,
  `/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php`, `/adminer.php`,
  `/adminer`, `/adminer/index.php`, `/index.php`, `/administrator/index.php`,
  `/core/install.php`, `/downloader/index.php`

Trap pages are static HTML/XML/JSON files loaded once into deeply frozen
responses. Version markers, tokens, form values, paths, and headers are fixed
synthetic values. Query parameters, cookies, `Host`, and request headers are
never reflected into bodies, hidden fields, or headers; no external hosts or
analytics are referenced.

Add custom traps with `add_trap(path, response:, trigger_methods: nil)` or
`add_asset_stub(path)`. Supported response types are
`Rack::Attack::Honeypot::Responses::SUPPORTED_RESPONSE_TYPES`.

### Asset stubs

Built-in trap pages reference same-origin asset paths; `install!` registers exact
204 stubs for all built-in paths. Manual wiring can call
`config.add_builtin_asset_stubs!` and `config.add_asset_stub(path)`. Stubs return
204 with no body, no `Content-Type`, and no `Content-Length`, while keeping
no-store, nosniff, and robots headers. Non-viewing methods on stub paths are
trapped under the normal policy; do not intercept broad asset prefixes.

## Known scanner paths

`known_scanner_path?` is an opt-in predicate for application-owned Rack::Attack
rules. It matches exact paths only, ignores query strings, skips disabled scanner
paths and active trap paths, and covers dotfiles, environment/VCS/credential
files, CI/deploy files, SQL dumps, backups, logs, PHP/WordPress/phpMyAdmin/
PHPUnit/Laravel probes, WordPress REST paths, and route-plausible exposure paths.
There are no per-request regexes or extension-family heuristics.

Path normalization changes slash shape only. Percent escapes stay literal, and
the pack lists both lowercase and uppercase escape variants. Because the
middleware runs after Rack::Attack, Rails requests already have Rack::Attack's
normalized `PATH_INFO`; the predicates and middleware still enforce their own
size and encoding bounds.

To enable scanner blocking, add an app-owned rule with your own IP and cache
policy:

```ruby
Rack::Attack.blocklist("honeypot known scanner paths") do |request|
  Rack::Attack::Fail2Ban.filter(
    "honeypot-scanner:#{request.ip}",
    maxretry: 0,
    findtime: 1.minute,
    bantime: 1.day
  ) { Rack::Attack::Honeypot.known_scanner_path?(request) }
end
```

## Blocked responses

`install!` leaves `Rack::Attack.blocklisted_responder` untouched. Rack::Attack's
default responder returns a plain `Forbidden` 403 for blocked and throttled
requests; apps that configure a custom responder keep it. The honeypot serves
fake interaction responses only for the single request that triggered the ban,
from middleware. Banned IPs requesting trap GET/HEAD pages or trap POST endpoints
get the native blocklisted response.

## Configuration

The configuration surface is small:

- `viewing_methods=` and `safe_methods=`
- `add_trap(path, response:, trigger_methods: nil)`
- `add_builtin_asset_stubs!` and `add_asset_stub(path)`
- `disable_trap_path(path)` and `disable_scanner_path(path)`
- `allow_collision(path)` and `allow_collision_route("controller#action")`

Built-in traps and the scanner pack are always available; scanner blocking is
opt-in through app-owned rules. Trap paths cannot contain percent escapes.

## Collision checks

Run the gem task in CI or a deploy preflight:

```sh
bundle exec rake honeypot:check_collisions
```

The task loads `:environment`, checks active trap paths, asset stubs, and Pack
scanner paths against `Rails.application.routes` for GET/HEAD/POST/PUT/PATCH/DELETE
and against `Rails.public_path`, prints `no collisions (N targets checked)`, and
exits non-zero on collisions. It is report-only and does not mutate config.
Explicit root not-found glob catch-alls are skipped automatically. Use
`config.allow_collision("/path")` for an individual intentional collision or
`config.allow_collision_route("cars#index")` to allow a controller/action route;
manual `disable_*` paths are skipped. Route collision checks never run at boot.

## Logging and metrics

Block events use Rack::Attack's ActiveSupport::Notifications integration. The
canonical trap rule name is available in `request.env["rack.attack.matched"]` as
`honeypot trap interactions`; app-owned scanner rules choose their own name.
Notifications fire for cached trap bans and fresh scanner-rule matches. The first
trap interaction records its ban and reaches middleware, so it does not emit a
blocklist notification; bodyless GET/HEAD trap pages served by the middleware
emit none either. Sanitize paths before logging raw notification payloads.

### Safelisting authorised scanners

```ruby
AUTHORISED_PENTESTERS = ["203.0.113.50"].freeze

Rack::Attack.safelist("authorised pentesters") do |request|
  AUTHORISED_PENTESTERS.include?(request.ip)
end
```

`safelist` bypasses blocklist and throttle rules; safelisted requests still pass
through the honeypot middleware, so trap pages and fake interaction responses are
served without banning the IP. Use `disable_trap_path` when authorised scanners
need normal routing. If you write manual Rack::Attack rules, check the allowlist
before calling `Fail2Ban.filter`.

## Search index suppression

Every trap response sends `X-Robots-Tag: noindex, nofollow, noarchive`,
`Cache-Control: no-store, private, max-age=0`, and `X-Content-Type-Options:
nosniff`. HTML pages also include a matching meta robots tag. Do not rely on
`robots.txt`; keep trap paths crawlable and do not link them from real pages.
Redirect responses target `/wp-login.php`, which must stay an active trap or be
owned by an application sending equivalent noindex headers.

## Safety properties

- Submitted credentials are never stored, parsed, logged, or read from bodies.
- Trap pages and headers are static, deeply frozen, and never interpolated.
- Request paths over 2048 bytes fail closed without normalization. Trap variant
  queries are capped at 512 bytes before binary conversion and scan at most 16
  components. Methods and Content-Length headers are capped at 64 bytes.
- Configuration rejects NUL/sentinel paths, non-ASCII-compatible paths,
  percent-containing trap paths, and oversized or reserved methods.
- Scanner and trap matching use exact hash membership only.
- One fake interaction response is served per ban cycle; later blocked requests
  use Rack::Attack's native responder and cached bans do not refresh the bantime.
- No tarpit, sleep, or blocking work runs in request workers.
- IP extraction, ban keys, blocking, cache store, and trusted proxy settings are
  Rack::Attack/application policy.

## Development

`bin/ci` runs Minitest and a fresh-process standalone Rack smoke test on Ruby 4.0,
3.4, and 3.3 with Rails 8.1, Rack 3.2, and Rack::Attack 6.8, then tests Rails 8.0,
Rack 2.2, and Rack::Attack 6.6 on Ruby 3.3 via `gemfiles/minimum.gemfile`, and
checks gem packaging.

```sh
bin/ci
```

Path-list provenance and upstream licensing notes are in `NOTICE`.
