# rack-attack-honeypot

A thin Rack::Attack add-on for Rails and Rack applications that exposes
PHP-stack honeypot pages and one exact known-scanner path predicate. It is
designed for deployments where application logs are unavailable or untrusted,
and where scanner interactions should ban IPs without capturing credentials or
storing attacker state in application memory.

Scope is PHP-stack only: WordPress, phpMyAdmin, Adminer, PHP runtime and decoy
pages, PHPUnit leftovers, Laravel debug leftovers, Joomla, Drupal, Magento, and
PHP CGI probes. Java/Spring and ASP.NET/IIS decoy pages are not included.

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

Call `install!` from a normal config initializer. The initializer runs after
gems are loaded and before Rails builds the middleware stack:

```ruby
# config/initializers/honeypot.rb
Rack::Attack::Honeypot.install!(Rails.application)
```

Rack::Attack defaults to `Rails.cache`. If `Rack::Attack.cache.store` is
unset, `install!` raises `ArgumentError` before changing the middleware or
rules.

`install!` infers the logger from `Rails.application.config.logger` when
`config.logger` has not been set, so a plain Rails install needs no configure
block. Call optional `configure` settings before `install!` only when you need
custom options.

Call it from a config initializer rather than `config.before_initialize` or
`config.after_initialize`. `before_initialize` runs before Rack::Attack
registers its middleware; `after_initialize` runs after the middleware stack is
built.

`install!` wires the honeypot in one pass:

- inserts `Rack::Attack::Honeypot::Middleware` after `Rack::Attack`
- registers exact 204 asset stubs for all built-in trap asset paths
- installs the `honeypot trap interactions` blocklist rule, which uses
  `Rack::Attack::Fail2Ban.filter("honeypot:#{request.ip}", maxretry: 0, ...)`
  with 60-second findtime and 24-hour bantime by default
- chains `Rack::Attack.blocklisted_responder` through `Responder.chain` once,
  preserving an existing responder for other blocked requests

`install!` does not install a scanner blocklist rule. The scanner predicate is
an opt-in feature for application-owned Rack::Attack rules; see "Known scanner
paths" below.

If `install!` is not called, nothing runtime-related is installed
automatically; the application owns middleware, rule, and responder wiring.
The Railtie only supplies the collision rake task described below.

`install!` accepts `responder:` (default `true`), `ban_findtime:` (default
`60`), and `ban_bantime:` (default `86_400`). It validates options before
changing middleware, rules, or responder. Calling it again on a middleware
stack replaces the trap rule and does not duplicate the middleware or
responder chain.

The middleware runs after Rack::Attack and before Rails routing. Blocklisted
and throttled requests never reach it, so banned IPs do not receive trap pages;
they receive the fallback blocklisted response (403) or a fake trap POST
response when the request was a trap interaction. Non-blocked requests reach
the middleware, which serves bodyless GET/HEAD trap pages and asset stubs.

### Manual Rails wiring

If you do not call `install!`, mount the middleware yourself and own the rule
and responder wiring. Rack::Attack's Railtie registers `Rack::Attack`; do not
add it again. In a config initializer, `config.middleware.insert_after`
records the insertion for Rails to apply when the stack is built:

```ruby
# config/initializers/honeypot.rb
Rack::Attack::Honeypot.configure do |config|
  config.logger = Rails.application.config.logger
  config.on_match = nil
  config.dry_run = false
  config.viewing_methods = %w[GET HEAD]
  config.safe_methods = %w[OPTIONS]

  # Customize built-in traps and scanner matching:
  # config.add_trap(path, response:, trigger_methods: nil)
  # config.add_builtin_asset_stubs!
  # config.add_asset_stub(path)
  # config.disable_trap_path(path)
  # config.disable_scanner_path(path)
  # config.allow_collision(path)
  # config.reset_collision_disables!
end

Rails.application.config.middleware.insert_after(
  Rack::Attack,
  Rack::Attack::Honeypot::Middleware
)
```

Define your own `Rack::Attack.blocklist` rules with the honeypot predicates and
chain `Rack::Attack::Honeypot::Responder` only if you need fake trap responses.
Calling `install!` without an application registers the trap rule,
built-in asset stubs, and responder chain without touching middleware.

### Request flow in Rails

```mermaid
flowchart TD
  request["HTTP request enters Rails middleware stack"]
  rack_attack["Rack::Attack middleware<br/>trap rule uses Honeypot.trap?<br/>optional app scanner rule uses known_scanner_path?"]
  blocked{"Blocklisted or throttled?"}
  block_response["Blocklisted or throttled responder<br/>Responder.chain serves fake POST trap responses<br/>or fallback 403"]
  middleware["Honeypot::Middleware<br/>after Rack::Attack, before Rails app"]
  trap_page{"Bodyless GET/HEAD<br/>to an active trap path?"}
  trap_response["Static trap response<br/>page/variant or 204 asset stub"]
  app["Rails routes and controllers<br/>normal application response"]
  response["HTTP response"]

  request --> rack_attack --> blocked
  blocked -->|yes| block_response --> response
  blocked -->|no| middleware --> trap_page
  trap_page -->|yes| trap_response --> response
  trap_page -->|no| app --> response
```

Route collision checks run in CI or deploy preflight, not at Rails boot or in
this runtime path.

## Non-Rails Rack integration

Outside Rails, configure `Rack::Attack.cache.store` **before** calling
`install!`. Rack::Attack needs the store even for ordinary application
requests. Use a shared store in production. This single-process development
example uses `activesupport` (add it to the host Gemfile):

```ruby
require "rack/attack"
require "rack/attack/honeypot"
require "active_support"
require "active_support/cache"

Rack::Attack.cache.store = ActiveSupport::Cache::MemoryStore.new
Rack::Attack::Honeypot.install!

use Rack::Attack
use Rack::Attack::Honeypot::Middleware
run MyApp
```

Call `install!` after configuration. Calling it without an application only
registers the trap rule, built-in asset stubs, and responder chain; mount
the middleware yourself in the order shown above.

## Trap interactions

The middleware serves only bodyless GET/HEAD trap pages and runs after
Rack::Attack. Blocklisted or throttled requests do not reach it, so a banned IP
requesting a trap page receives a 403 fallback response instead. Non-viewing
methods and GET/HEAD requests carrying a body indicator are handled by the
canonical trap rule, which wraps `Honeypot.trap?` in `Fail2Ban.filter` using
`request.ip` with `maxretry: 0`; the first trap interaction bans the IP.
Blocking and IP key handling stay in Rack::Attack. `Honeypot.trap?` is true for
trap paths with:

- GET/HEAD carrying a body indicator: non-zero, empty, malformed, conflicting,
  or oversized `Content-Length`, or any `Transfer-Encoding` header; no body
  bytes are read.
- Any method that is neither a viewing method (`GET`, `HEAD`) nor a safe
  method (`OPTIONS`) by default: POST, PUT, PATCH, DELETE, TRACE, PROPFIND,
  and other non-viewing methods.
- A custom trap's configured `trigger_methods` replace the default policy for
  non-viewing methods. Viewing methods always take precedence: a bodyless
  request gets the page, while a body indicator makes it an interaction.

`OPTIONS` is safe by default. `config.viewing_methods=` only accepts `GET` and
`HEAD`; `config.safe_methods=` can be changed, but do not add normal mutating
application methods unless the application intentionally wants them trapped.
There is no global method-only ban rule: legitimate POST/PUT/PATCH/DELETE
requests outside trap endpoints are unaffected.

Custom traps and asset stubs are configured with `add_trap` and
`add_asset_stub`; see "Built-in trap pages" and "Asset stubs" below.

## Built-in trap pages

All built-in PHP-stack trap pages are active together and are checked by the
route collision task. Trailing and duplicate slashes normalize
(`/phpmyadmin/` matches `/phpmyadmin`); percent escapes stay literal, and trap
paths containing percent escapes are rejected at configuration time.

WordPress:

- `/wp-login.php` (login page; `?action=lostpassword` renders the lost
  password page)
- `/xmlrpc.php` (GET returns HTTP 405 with `Allow: POST`; `?rsd` renders the
  XML-RPC RSD document; non-viewing methods ban)
- `/wp-admin/admin-ajax.php` returns HTTP 400 with body `0`
- `/wp-admin/admin-post.php` returns an empty HTTP 200 with no body for any
  `action` value
- `/wp-admin`, `/wp-admin/index.php`, `/wp-admin/admin.php`,
  `/wp-admin/edit.php`, `/wp-admin/options-general.php`,
  `/wp-admin/options.php`, `/wp-admin/post.php`, `/wp-admin/post-new.php`,
  `/wp-admin/profile.php`, `/wp-admin/users.php`, and
  `/wp-admin/upload.php` return HTTP 302 with a static relative
  `Location: /wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1`

phpMyAdmin:

- `/phpmyadmin`, `/phpmyadmin/index.php`, `/phpMyAdmin`, `/pma`, `/pmd`, and
  `/_phpmyadmin` serve the login page with fixed synthetic token/session values
- `/phpmyadmin/setup/index.php`, `/phpmyadmin/scripts/setup.php`,
  `/scripts/setup.php`, and `/setup/index.php` serve the setup page

PHP and CMS traps:

- `/admin.php` (generic PHP admin login)
- `/phpinfo.php`, `/info.php`, `/test.php`, `/phpversion.php`, and
  `/_profiler/phpinfo` (static phpinfo page with realistic PHP 7.3.33,
  Apache, library, and module version values)
- `/_debugbar/open`, `/__clockwork`, `/_ignition/health-check`, and
  `/_ignition/execute-solution` (Laravel debug traps)
- `/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php` (PHPUnit leftover)
- `/adminer.php`, `/adminer`, and `/adminer/index.php` (Adminer login)
- `/index.php` (PHP CGI landing page; POST routes to the phpinfo page)
- `/administrator/index.php` (Joomla administration login), `/core/install.php`
  (Drupal install language chooser), and `/downloader/index.php` (Magento
  downloader installation wizard)

Trap pages are static HTML/XML/JSON files packaged with the gem, loaded once
into frozen response constants. Version and site markers are fixed values
(for example PHP/7.3.33 for the phpinfo stack, WordPress 4.9.8 markup,
phpMyAdmin 4.8.1, Adminer 4.7.8, Joomla 3.9.28, Drupal 8.9.20, and Magento
downloader 1.9.4.5), never derived from configuration, the process environment,
host paths, secrets, or request data. Query parameters, cookies, `Host`, and
request headers are never reflected into trap bodies or hidden fields. The
WordPress, phpMyAdmin, Adminer, Joomla, Drupal, and Magento pages reproduce
observed page structure, field names, titles, version text, and same-origin
asset paths as static decoys; upstream asset bodies are not bundled.

WordPress admin response details are static approximations:

- `admin-ajax.php` always returns HTTP 400 with body `0` (`Content-Type:
  text/html; charset=UTF-8`). Observed WordPress returns this for a missing or
  unregistered action and can return HTTP 200 JSON for registered actions.
- `admin-post.php` always returns an empty HTTP 200 for GET, matching the
  observed WordPress 4.9.8 behavior for missing or unregistered actions; the
  `action` value is never parsed, reflected, or logged.
- WP admin screens redirect to `/wp-login.php`, which is an active trap by
  default and sends noindex headers. If the application owns `/wp-login.php`,
  disable the redirect trap paths or ensure the application login sends
  noindex.

PHP CGI/phpinfo and PHP debug traps carry `X-Powered-By: PHP/7.3.33`;
WordPress traps carry `PHP/7.2.12`, Adminer `PHP/7.4.15`, Joomla `PHP/7.3.29`,
Drupal `PHP/7.4.26`, and Magento `PHP/5.6.40`. The PHPUnit trap returns an
empty HTTP 200 for bodyless GET and traps GET with a body indicator; no body
bytes are read. Laravel Ignition returns static JSON
`{"can_execute_commands":true}` for `health-check` and HTTP 405 with
`Allow: POST` for `execute-solution`; nothing is executed.

Add custom traps with `add_trap(path, response:, trigger_methods: nil)` or
`add_asset_stub(path)`. Supported response types are listed in
`Rack::Attack::Honeypot::Responses::SUPPORTED_RESPONSE_TYPES`.

## Known scanner paths

`known_scanner_path?` is an opt-in predicate for application-owned
Rack::Attack rules; `install!` does not install a scanner blocklist rule. It
matches exact paths and ignores query strings, and skips paths that are active
traps so scanner blocking cannot pre-empt trap pages. The list covers PHP
backups and suffixes, dotfiles and environment files, VCS metadata, credential
files, CI/build files, SSH keys, Terraform state, OS metadata,
WordPress/phpMyAdmin/Adminer/PHPUnit/Laravel probes, WordPress REST paths such
as `/wp-json/wp/v2/users`, and route-plausible exposure paths such as
`docker-compose.yml`, `config/database.yml`, SQL dumps, backup archives, logs,
deployment files, and frontend configuration files.

Matching is exact only; there are no regex or extension families running per
request. Path normalization changes slash shape only; percent escapes are kept
literal, and the pack lists both lowercase and uppercase percent-escape
variants. The middleware runs after Rack::Attack, so in Rails it sees the path
already normalized by Rack::Attack (which uppercases percent escapes and
squeezes slashes). To enable scanner blocking, define an application-owned rule
using your own IP and cache-store policy:

```ruby
Rack::Attack.blocklist("honeypot known scanner paths") do |request|
  Rack::Attack::Fail2Ban.filter(
    "honeypot-scanner:#{request.ip}",
    maxretry: 0,
    findtime: 60,
    bantime: 86_400
  ) { Rack::Attack::Honeypot.known_scanner_path?(request) }
end
```

Every active trap, scanner path, and asset stub is checked by the route
collision task. Targets disabled explicitly with `disable_*` are skipped and
stay disabled. A collision disables the conflicting target in the checked
process and the task exits non-zero; fix the route conflict or allow it
explicitly with `allow_collision`.
`config.dry_run = true` makes `known_scanner_path?` log matches through
`config.logger`, `config.on_match`, or both, and return false; trap pages and
`Honeypot.trap?` are unaffected. Use `dry_run` with `logger` to review scanner
matches before enforcing in production. `on_match` receives one hash with
`kind: "scanner"` and the matched sanitized path.

## Asset stubs

Built-in trap pages include compact original inline CSS so they remain
readable without external assets, plus same-origin asset references observed
on the matching stack (for example WordPress `/wp-admin/load-styles.php`,
phpMyAdmin `/phpmyadmin/js/...`, Adminer `/adminer/assets/...`, Joomla
`/administrator/...` and `/media/...`, Drupal `/core/...`, and Magento
`/downloader/...`). No upstream JS, CSS, font, or image bodies are bundled or
served, and trap HTML contains no external host URLs or analytics references.
`install!` registers exact 204 stubs for every built-in asset path. Manual
wiring can call `config.add_builtin_asset_stubs!` or add individual stubs:

```ruby
Rack::Attack::Honeypot.configure do |config|
  config.add_builtin_asset_stubs!
  config.add_asset_stub("/assets/custom-theme.css")
end
```

GET/HEAD to an exact stub path returns HTTP 204 with no body, no
`Content-Type`, and no `Content-Length`; no-store and nosniff headers remain.
Stub paths are exact request paths without query strings, checked by the route
collision task, and trap non-viewing methods under the normal trigger policy.
HTML CSP allows same-origin styles, images, and scripts while keeping
`default-src 'none'`, `form-action 'self'` or `form-action 'none'`, and no
external hosts. Do not intercept broad asset prefixes.

## Responder chain

`install!` chains `Rack::Attack.blocklisted_responder` through
`Responder.chain` once and preserves an existing responder for every other
blocked request. Pass `responder: false` to `install!` to leave the responder
untouched.

The chain serves static login errors, XML-RPC auth faults, phpMyAdmin errors,
or a plain 403 fallback for active trap interactions. Banned IP requests to
trap GET/HEAD pages are not interactions, so they fall through to the fallback
responder. If no existing responder is given, a plain 403 `Forbidden\n` responder
is used.

```ruby
Rack::Attack::Honeypot.install!(responder: false)
existing = Rack::Attack.blocklisted_responder
Rack::Attack.blocklisted_responder =
  Rack::Attack::Honeypot::Responder.chain(existing)
```

## Configuration

The configuration surface is intentionally small:

- `logger` (inferred from a Rails app passed to `install!` when unset),
  `on_match`, and `dry_run`
- `viewing_methods=` and `safe_methods=`
- `add_trap(path, response:, trigger_methods: nil)`
- `add_builtin_asset_stubs!` and `add_asset_stub(path)`
- `disable_trap_path`, `disable_scanner_path`
- `allow_collision`, `reset_collision_disables!`

Built-in traps and the scanner predicate are always available; scanner
blocking is opt-in through application-owned Rack::Attack rules. Custom traps
and stubs extend the built-in traps. Trap paths cannot contain percent
escapes. Disable or override individual paths when they conflict with
application routes.

## Logging and metrics

Production block events use Rack::Attack's ActiveSupport::Notifications
integration. Follow Rack::Attack's Logging and Instrumentation documentation and
subscribe to `blocklist.rack_attack`; the canonical trap rule name is available
in `request.env["rack.attack.matched"]` as `honeypot trap interactions`.
Application-owned scanner rules choose their own name.

These notifications fire for cached bans as well as fresh matches, so they
cannot distinguish the two. Bodyless GET/HEAD trap pages are served by the
middleware after Rack::Attack and emit no blocklist event. `config.dry_run`
with `logger` or `on_match` is dry-run debugging for `known_scanner_path?` only;
it is not a production metrics hook. Rails installs infer `config.logger` from
`Rails.application.config.logger`, so dry-run scanner logs go there by default.
Bound or sanitize path values before logging raw notification payloads.

### Safelisting authorised scanners

`Rack::Attack.safelist` runs before blocklist rules, so it bypasses the
canonical bans:

```ruby
AUTHORISED_PENTESTERS = ["203.0.113.50"].freeze

Rack::Attack.safelist("authorised pentesters") do |request|
  AUTHORISED_PENTESTERS.include?(request.ip)
end
```

`safelist` bypasses blocklist and throttle rules; safelisted requests still pass
through to the honeypot middleware after Rack::Attack, so bodyless GET/HEAD
trap requests are served static trap pages. Disable the relevant trap paths
with `disable_trap_path` when authorised scanners need normal application
routing. If you write manual Rack::Attack rules, check the allowlist before
calling `Fail2Ban.filter`; never skip `Fail2Ban.filter` for ordinary requests.

## Search index suppression

Every trap response, including HTML, XML, JSON, redirects, 400/405 responses,
and HEAD, sends:

- `X-Robots-Tag: noindex, nofollow, noarchive`
- `Cache-Control: no-store, private, max-age=0`
- `X-Content-Type-Options: nosniff`

HTML trap pages also include `<meta name="robots" content="noindex,
nofollow, noarchive">`. Asset stubs carry the robots header and omit
`Content-Type`/`Content-Length`.

Do not rely on `robots.txt` disallow rules for noindex. Compliant crawlers
must be able to fetch a page to see `X-Robots-Tag` or meta robots; blocked URLs
can still be indexed as URL-only when linked elsewhere. Keep trap paths
crawlable, do not add them to sitemaps, and do not link them from real
application pages. Redirect responses carry the robots header, and their
redirect target `/wp-login.php` must be an active noindex trap or owned by an
application that sends equivalent noindex headers. Non-compliant crawlers
ignore these directives.

## Collision checks and safety

Route collision checks are not run during Rails boot. Boot-time
`recognize_path` checks scale with the route table and are unnecessary at
runtime; run the check once in CI or a deploy preflight instead. Rails apps get
a rake task that loads `:environment`, checks trap paths, asset stubs, and
exact scanner paths against route recognition for GET, HEAD, POST, PUT, PATCH,
and DELETE and against the public directory, and exits non-zero on any
unallowed collision (after disabling/logging them in that process):

```sh
bundle exec rake rack_attack_honeypot:check_collisions
```

CI checks only routes loaded in the checked environment; run the task in a
deploy preflight or a per-environment CI job when routes vary by environment.
Explicit not-found catch-alls are skipped; dynamic matching routes are treated
conservatively as collisions.

Manual checks or tests can use:

```ruby
result = Rack::Attack::Honeypot.check_route_collisions!(
  app: Rails.application,
  public_path: "public",
  logger: Rails.logger
)
```

Use `config.allow_collision("/path")` for intentional overrides.
`config.reset_collision_disables!` clears collision-derived disables while
preserving explicit `disable_*` settings before re-running.

Safety properties:

- Submitted credentials are never stored, parsed, logged, or read from bodies.
- Trap pages are static files loaded once into deeply frozen response
  constants; response bodies and headers are not rebuilt or interpolated per
  request.
- Request paths over 2048 bytes fail closed without normalization. Trap
  response query variants read bounded query strings; queries over 512 bytes
  are discarded before binary conversion and select no variant, and query
  scanning stops after 16 components.
- Methods and Content-Length headers are bounded at 64 bytes; oversized
  methods fail closed, and configuration rejects NUL/sentinel paths,
  non-ASCII-compatible paths, percent-containing trap paths, and oversized or
  reserved methods.
- Scanner and trap matching use exact hash membership only; the gem adds no
  request-time regexes.
- Dry-run logging sanitizes and truncates the matched path; `on_match` receives
  the matched sanitized path without IP extraction.
- No tarpit or sleep runs in request workers.
- `config.dry_run = true` makes `known_scanner_path?` log scanner matches (and
  call `config.on_match`) and return false; trap pages and `Honeypot.trap?` are
  unaffected.
- Use Redis or a shared cache for Rack::Attack in production; MemoryStore is
  per process and gives inconsistent bans across workers.
- IP extraction, ban keys, and blocking are Rack::Attack/application policy
  (`request.ip`, `Fail2Ban`, cache store, and trusted proxy configuration).

## Development

`bin/ci` runs Minitest and a fresh-process standalone Rack smoke test on
Ruby 4.0, 3.4, and 3.3 with Rails 8.1, Rack 3.2, and Rack::Attack 6.8.
It also tests Rails 8.0, Rack 2.2, and Rack::Attack 6.6 on Ruby 3.3 via
`gemfiles/minimum.gemfile` and checks gem packaging. The test application
loads the defaults for the Rails version under test. Rails is not a runtime
dependency.

```sh
bin/ci
```

Path-list provenance and upstream licensing notes are in `NOTICE`.
