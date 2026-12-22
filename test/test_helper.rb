require "minitest/autorun"
require "rails"
require "action_controller/railtie"
require "logger"
require "fileutils"
require "rack"
require "rack/test"
require "rack/attack"
require "rack/attack/honeypot"
require "stringio"
require "tmpdir"

class MemoryCacheStore
  def initialize
    @data = {}
  end

  def read(key)
    entry = @data[key]
    return nil unless entry
    return nil if entry[:expires_at] && Time.now.to_f >= entry[:expires_at]
    entry[:value]
  end

  def write(key, value, expires_in: nil)
    @data[key] = { value: value, expires_at: expires_in ? Time.now.to_f + expires_in : nil }
    value
  end

  def increment(key, amount = 1, expires_in: nil)
    current = read(key).to_i
    write(key, current + amount, expires_in: expires_in)
  end

  def delete(key)
    @data.delete(key)
  end

  def delete_matched(pattern)
    @data.delete_if { |key, _| key.match?(pattern) }
  end
end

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

class HoneypotTestCase < Minitest::Test
  def setup
    Rack::Attack.enabled = true
    Rack::Attack.clear_configuration
    Rack::Attack.cache.store = MemoryCacheStore.new
    Rack::Attack::Honeypot.reset!
  end

  def teardown
    Rack::Attack.clear_configuration
    Rack::Attack.enabled = true
    Rack::Attack::Honeypot.reset!
  end

  def trap_rule
    Rack::Attack::Honeypot::Installer.install!(
      responder: false,
      ban_findtime: 60,
      ban_bantime: 3600
    )
  end

  def scanner_rule
    trap_rule
  end

  def build_stack(&app_block)
    app_block ||= lambda do |env|
      [200, { "content-type" => "text/plain" }, ["app:#{env['PATH_INFO']}"]]
    end

    Rack::Builder.new do
      use Rack::Attack::Honeypot::Middleware
      use Rack::Attack
      run app_block
    end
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
