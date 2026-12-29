require "minitest/autorun"
require "rails"
require "action_controller/railtie"
require "logger"
require "fileutils"
require "rack"
require "rack/attack"
require "rack/attack/honeypot"
require "stringio"
require "tmpdir"

class StringLogger
  attr_reader :messages

  def initialize
    @messages = []
  end

  def info(message)
    @messages << message
  end

  def warn(message)
    @messages << message
  end

  def to_s
    @messages.join("\n")
  end
end

class CapturingApp
  attr_reader :calls

  def initialize
    @calls = []
  end

  def call(env)
    @calls << [env["REQUEST_METHOD"], env["PATH_INFO"]]
    [200, { "content-type" => "text/plain" }, ["app"]]
  end
end

class HoneypotTestCase < Minitest::Test
  def setup
    Rack::Attack.enabled = true
    Rack::Attack.clear_configuration
    Rack::Attack.cache.store = ActiveSupport::Cache::MemoryStore.new
    Rack::Attack::Honeypot.reset!
  end

  def teardown
    Rack::Attack.clear_configuration
    Rack::Attack.enabled = true
    Rack::Attack::Honeypot.reset!
  end

  def install_rules
    Rack::Attack::Honeypot.install!(ban_bantime: 3600)
  end

  def stack_with(app, order: [:attack, :honeypot])
    middleware = { honeypot: Rack::Attack::Honeypot::Middleware, attack: Rack::Attack }
    builder = Rack::Builder.new
    order.each { |item| builder.use(middleware.fetch(item)) }
    builder.run(app)
    builder.to_app
  end

  def call_stack(stack, method, path, ip, headers = {})
    env = Rack::MockRequest.env_for(path, method: method, input: String.new)
    env["REMOTE_ADDR"] = ip
    env.merge!(headers)
    stack.call(env)
  end

  def call_direct(path, method: "GET", env: {})
    app = lambda do |app_env|
      [200, { "content-type" => "text/plain" }, ["app:#{app_env['REQUEST_METHOD']}:#{app_env['PATH_INFO']}"]]
    end
    middleware = Rack::Attack::Honeypot::Middleware.new(app)
    request_env = Rack::MockRequest.env_for(path, method: method, input: String.new)
    request_env.merge!(env)
    middleware.call(request_env)
  end

  def trap_page?(request)
    config = Rack::Attack::Honeypot.configuration
    match = config.trap_match(request.env)
    match ? match.page? : false
  end

  def request_for(method, path, query: "", env: {})
    path_info, query_string = path.split("?", 2)
    base = {
      "REQUEST_METHOD" => method.to_s.upcase,
      "PATH_INFO" => path_info,
      "QUERY_STRING" => query_string || query.to_s,
      "REMOTE_ADDR" => "203.0.113.10",
      "rack.input" => StringIO.new("")
    }
    Rack::Request.new(base.merge(env))
  end
end
