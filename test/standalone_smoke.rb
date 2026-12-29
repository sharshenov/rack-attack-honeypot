# Run in a fresh process, without Rails or test_helper's cache setup.
require "rack/attack"
require "rack/attack/honeypot"
require "active_support"
require "active_support/cache"

abort "unexpected Rails dependency" if defined?(Rails)
begin
  Rack::Attack::Honeypot.install!
  abort "expected a missing cache error"
rescue ArgumentError => error
  raise unless error.message.include?("Rack::Attack.cache.store")
end
abort "rules installed prematurely" unless Rack::Attack.configuration.blocklists.empty?

Rack::Attack.cache.store = ActiveSupport::Cache::MemoryStore.new
Rack::Attack::Honeypot.install!
app = Rack::Builder.new do
  use Rack::Attack
  use Rack::Attack::Honeypot::Middleware
  run ->(_) { [200, { "content-type" => "text/plain" }, ["app"]] }
end.to_app

client = Rack::MockRequest.new(app)
options = { "REMOTE_ADDR" => "192.0.2.1" }
abort "application unavailable" unless client.get("/", options).body == "app"
abort "page unavailable" unless client.get("/admin.php", options).body.include?("Sign In")
abort "unexpected interaction response" unless client.post("/admin.php", options).status == 401
abort "cache not used" unless client.get("/", options).status == 403
abort "banned trap POST must be forbidden" unless client.post("/admin.php", options).status == 403

Rack::Attack::Honeypot.install!(block_known_scanner_paths: true)
scanner_options = { "REMOTE_ADDR" => "192.0.2.2" }
abort "scanner probe not blocked" unless client.get("/wp-config.php", scanner_options).status == 403
abort "scanner ban not shared" unless client.get("/", scanner_options).status == 403
