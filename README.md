# rack-attack-honeypot

[![Gem Version](https://badge.fury.io/rb/rack-attack-honeypot.svg)](https://rubygems.org/gems/rack-attack-honeypot)

A thin Rack::Attack add-on for Rails and Rack applications with three duties:

- serve static PHP-stack trap pages to lure scanners into POST requests
- install one Rack::Attack blocklist rule with shared per-IP ban state and
  optional known-scanner path blocking
- expose a pure request classifier and predicates for application rules and
  instrumentation

Enforcement stays in Rack::Attack: the gem uses `Rack::Attack::Fail2Ban` over
`Rack::Attack.cache`, and leaves the cache store, IP extraction, safelist, and
blocked responder policy to the application. The gem never reads request
bodies or captures credentials.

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
- installs one `honeypot trap interactions` blocklist rule using the
  `honeypot:#{request.ip}` Fail2Ban discriminator, with `ban_findtime:`
  defaulting to one minute, `ban_bantime:` defaulting to one day, and
  `block_known_scanner_paths:` defaulting to false

The trap rule records the ban on a fresh trap interaction but returns false so
that request reaches middleware for its fake interaction response. When
`block_known_scanner_paths: true` is passed, the same rule also matches known
scanner paths; the first scanner match records the same IP ban and returns true
for an immediate `403`. Every later request from that banned IP, including trap
POSTs and scanner probes, is blocked by Rack::Attack and gets its native
blocklisted response (plain `403` unless the app configured another responder).
`install!` does not replace or chain `Rack::Attack.blocklisted_responder`.

Scanner blocking is opt-in:

```ruby
# Trap pages and trap interaction bans only (default)
Rack::Attack::Honeypot.install!(Rails.application)

# Trap pages plus known-scanner path blocking with one shared IP ban
Rack::Attack::Honeypot.install!(
  Rails.application,
  block_known_scanner_paths: true
)
```

Rack::Attack defaults to `Rails.cache`. If `Rack::Attack.cache.store` is unset,
`install!` raises `ArgumentError` before changing middleware or rules. Pass
`ban_findtime:` / `ban_bantime:` only when changing the defaults; Rails apps can
pass ActiveSupport durations such as `1.minute` and `1.day`. Options are validated
before changing state, and repeated calls replace the rule without duplicating
middleware.

The middleware runs after Rack::Attack and before Rails routing. Blocklisted and
throttled requests never reach it. Non-blocked requests reach the middleware,
which serves bodyless GET/HEAD trap pages, asset stubs, and the fake interaction
response for the trap interaction that triggered the ban.

### Request flow

```mermaid
flowchart TD
  request["HTTP request enters Rails middleware stack"]
  rack_attack["Rack::Attack<br/>one honeypot rule checks shared ban key<br/>matches trap interactions and opt-in scanner paths"]
  blocked{"Blocklisted or throttled?"}
  block_response["Native Rack::Attack responders<br/>403 blocklist by default, 429 throttle"]
  middleware["Honeypot::Middleware<br/>after Rack::Attack, before Rails app"]
  trap_page{"Bodyless GET/HEAD<br/>to an active trap path?"}
  trap_response["Static trap page or 204 asset stub"]
  trap_interaction{"Trap interaction?"}
  fake_response["Fake interaction response<br/>ban already recorded"]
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
configuration time. `Honeypot.classify` distinguishes `:trap_page`,
`:trap_interaction`, and `:scanner`; `Honeypot.trap?` is true for trap
interactions on active trap paths with:

- GET/HEAD carrying a body indicator: non-zero, empty, malformed, conflicting,
  or oversized `Content-Length`, or any `Transfer-Encoding` header; no body bytes
  are read
- any method that is neither a viewing method (`GET`, `HEAD`) nor a safe method
  (`OPTIONS`) by default
- a custom trap's configured `trigger_methods`, which replace the default policy
  for non-viewing methods

Viewing methods take precedence for pages: a bodyless GET/HEAD request gets the
trap page, while a body indicator makes it an interaction. Normally the
triggering interaction gets one fake response and records the IP ban; once the
ban is visible, subsequent requests from that IP, including trap POSTs, get the
native `403` blocklisted response.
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
`Honeypot.classify` reports trap pages and active asset stubs as `:trap_page`.
Because `install!` registers the built-in stubs, observation-only setups that
classify before installation should call `config.add_builtin_asset_stubs!` first
if they need the same observable paths.

## Known scanner paths

`Honeypot.known_scanner_path?` and `Honeypot.classify` match exact paths only,
ignore query strings, skip disabled scanner paths and active trap paths, and
cover dotfiles, environment/VCS/credential files, CI/deploy files, SQL dumps,
backups, logs, PHP/WordPress/phpMyAdmin/PHPUnit/Laravel probes, WordPress REST
paths, and route-plausible exposure paths. There are no per-request regexes or
extension-family heuristics.

Path normalization changes slash shape only. Percent escapes stay literal, and
the pack lists both lowercase and uppercase escape variants. Disabling a scanner
path also disables its equivalent percent-escape case variants in the pack.
Because the middleware runs after Rack::Attack, Rails requests already have
Rack::Attack's normalized `PATH_INFO`; the predicates and middleware still
enforce their own size and encoding bounds.

Scanner blocking is opt-in through `install!`:

```ruby
Rack::Attack::Honeypot.install!(
  Rails.application,
  block_known_scanner_paths: true
)
```

With the default `block_known_scanner_paths: false`, known scanner paths pass
through to the application without creating a ban. With it enabled, the single
honeypot blocklist rule matches scanner paths as well as trap interactions. When
evaluation reaches the honeypot rule, the first scanner match writes the shared
`honeypot:#{request.ip}` ban and gets an immediate `403`; trap pages still take
precedence over scanner matching for active trap paths.

## Shared ban and cache operations

Trap interactions and enabled scanner matches write the same
`honeypot:#{request.ip}` Fail2Ban ban key. `ban_bantime:` controls how long that
ban lasts (one day by default). `ban_findtime:` is still passed through to
Fail2Ban unchanged (one minute by default); with `maxretry: 0`, the first match
bans immediately regardless of the count window.

These guarantees apply when `Rack::Attack` is enabled and evaluation reaches the
installed honeypot rule. Safelists and earlier matching blocklists may bypass
it. Logical Fail2Ban operations attributable to the installed honeypot rule are:

| Scenario | Logical reads | Logical writes |
|---|---:|---:|
| Ordinary request | 1 | 0 |
| Trap page visit | 1 | 0 |
| Scanner path, blocking disabled | 1 | 0 |
| First trap interaction | 1 | 2 |
| First scanner match, blocking enabled | 1 | 2 |
| Already banned IP, any path | 1 | 0 |
| Safelisted IP | 0 | 0 |
| Observation only or `Honeypot.classify` | 0 | 0 |

The read is Fail2Ban's ban-key check. On the first match, Fail2Ban logically
performs a count increment and writes the ban flag, so matches do two writes.
These are logical operations, not a guarantee of physical store commands: some
cache backends return `nil` from `increment`, in which case Rack::Attack performs
an additional counter-initialization write (a `read`, `increment`, `write`,
`write` sequence). The match predicate is evaluated only after the ban-key read
misses. There is no process-local ban cache: every request that reaches the
honeypot rule consults the shared store so a banned IP is blocked on any path.

Fail2Ban's ban check and ban writes are not atomic. Sequential requests from a
newly banned IP get their 403s, but concurrent trap interactions that all
evaluate the ban-key miss before the first write becomes visible may each receive
a fake interaction response.

Use a shared cache store in production, configured through
`Rack::Attack.cache.store` (for example Redis or Memcached). All Puma processes
and Kubernetes pods must use the same store; `ActiveSupport::Cache::MemoryStore`
is per-process and does not share bans. The gem uses Rack::Attack's cache and
Fail2Ban APIs and is not tied to a specific backend.

## Blocked responses

`install!` leaves `Rack::Attack.blocklisted_responder` untouched. Rack::Attack's
default blocklisted responder returns a plain `Forbidden` 403; its default
throttled responder returns `429` (`Retry later`). Apps that configure custom
responders keep them. The honeypot serves fake interaction responses from
middleware, normally for the trap interaction that triggered the ban. Fresh
scanner matches and banned IPs requesting any path, including trap GET/HEAD
pages or trap POST endpoints, get the native blocklisted response.

## Configuration

The configuration surface is small:

- `install!(app = nil, block_known_scanner_paths: false, ban_findtime: 60, ban_bantime: 86_400)`
- `Honeypot.classify(request)` and the `trap?` / `known_scanner_path?` predicates
- `viewing_methods=` and `safe_methods=`
- `add_trap(path, response:, trigger_methods: nil)`
- `add_builtin_asset_stubs!` and `add_asset_stub(path)`
- `disable_trap_path(path)` and `disable_scanner_path(path)`
- `allow_collision(path)` and `allow_collision_route("controller#action")`

Built-in traps and the scanner pack are always available; scanner blocking is
opt-in through `block_known_scanner_paths: true`. Trap paths cannot contain
percent escapes.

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

`Rack::Attack::Honeypot.classify(request)` is a pure classifier: it performs no
cache operations and returns `nil`, `:trap_page`, `:trap_interaction`, or
`:scanner`. `:trap_page` includes trap pages and active asset stubs; `install!`
registers the built-in stubs. Applications can use classification for metrics,
structured logs, or observation-only mode without depending on internal
configuration objects or adding Prometheus, Rails logging, or other dependencies
to the gem.

For observability independent of enforcement, place an observer middleware
before `Rack::Attack`. It classifies the path as presented at that middleware
position for every request, including already-banned and safelisted IPs, before
the honeypot rule runs. Because `Rack::Attack` normalizes `PATH_INFO` before
evaluating rules, observation and enforcement can classify malformed or overlong
slash-padded paths differently; the gem does not reproduce framework path
normalization:

```ruby
class HoneypotObserver
  def initialize(app, on_match)
    @app = app
    @on_match = on_match
  end

  def call(env)
    match = Rack::Attack::Honeypot.classify(env)
    @on_match.call(match, env) if match
    @app.call(env)
  end
end

on_match = lambda do |match, _env|
  kind = match == :scanner ? "scanner" : "trap"
  trap_action = {
    trap_page: "page",
    trap_interaction: "interaction"
  }[match]
  # Emit kind and trap_action to your telemetry backend.
end

use HoneypotObserver, on_match
```

`kind` is bounded to `trap` or `scanner`. Keep IPs, paths, and user agents out
of metric labels. The callback receives the raw Rack env; bound and sanitize any
attacker-controlled values before logging them, and never log bodies or
credentials.

Observation-only mode means installing no honeypot blocking rule: do not call
`install!` (or mount the middleware manually if trap pages are still wanted) and
place the observer before routing. It records trap pages, trap interactions, and
scanner paths with zero cache operations and never bans or blocks an IP. When
enforcing, the observer still sees matches from already-banned IPs because it
runs before `Rack::Attack`.

Block events also use Rack::Attack's ActiveSupport::Notifications integration.
The canonical rule name is `honeypot trap interactions` in
`request.env["rack.attack.matched"]`. Notifications fire for cached bans and
fresh scanner matches. The first trap interaction records its ban but returns
false for its fake middleware response, so it does not emit a blocklist
notification; bodyless GET/HEAD trap pages emit none either.

### Safelisting authorised scanners

```ruby
AUTHORISED_PENTESTERS = ["203.0.113.50"].freeze

Rack::Attack.safelist("authorised pentesters") do |request|
  AUTHORISED_PENTESTERS.include?(request.ip)
end
```

`safelist` bypasses blocklist and throttle rules, so safelisted requests do not
issue a honeypot cache read and never create a ban. They still pass through the
honeypot middleware, so trap pages and fake interaction responses are served
without banning the IP; scanner paths pass through to the application. Use
`disable_trap_path` when authorised scanners need normal routing. If you write
manual Rack::Attack rules, check the allowlist before calling `Fail2Ban.filter`.
An observer middleware before `Rack::Attack` still sees safelisted matches if
desired.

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
- Sequential requests get one fake interaction response per ban cycle; concurrent
  trap interactions evaluated before the ban write is visible may each receive a
  fake response. Later blocked requests use Rack::Attack's native responder and
  cached bans do not refresh the bantime.
- Trap interactions and enabled scanner matches share the same Fail2Ban ban key;
  the classifier and observation-only mode use no cache operations.
- No tarpit, sleep, or blocking work runs in request workers.
- IP extraction, cache store, blocked responder, and trusted proxy settings are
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
