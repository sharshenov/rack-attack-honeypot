require_relative "test_helper"

class CacheOperationsTest < HoneypotTestCase
  class RecordingStore
    attr_reader :operations

    def initialize(store = ActiveSupport::Cache::MemoryStore.new)
      @store = store
      @operations = []
    end

    def read(...)
      @operations << :read
      @store.read(...)
    end

    def write(...)
      @operations << :write
      @store.write(...)
    end

    def increment(...)
      @operations << :increment
      @store.increment(...)
    end
  end

  def setup
    super
    @store = RecordingStore.new
    Rack::Attack.cache.store = @store
    @app = CapturingApp.new
  end

  def request(method, path, ip)
    call_stack(stack_with(@app), method, path, ip)
  end

  def test_ordinary_request_does_one_read_and_no_writes
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    @store.operations.clear

    status, = request("GET", "/real-page", "203.0.113.50")

    assert_equal 200, status
    assert_equal [["GET", "/real-page"]], @app.calls
    assert_equal [:read], @store.operations
  end

  def test_trap_page_visit_does_one_read_and_no_writes
    Rack::Attack::Honeypot.install!(ban_bantime: 3600)
    @store.operations.clear

    status, _headers, body = request("GET", "/wp-login.php", "203.0.113.51")

    assert_equal 200, status
    assert_includes body.join, 'name="log"'
    assert_empty @app.calls
    assert_equal [:read], @store.operations
  end

  def test_scanner_path_with_blocking_disabled_does_one_read_and_no_writes
    Rack::Attack::Honeypot.install!(ban_bantime: 3600)
    @store.operations.clear

    status, = request("GET", "/wp-config.php", "203.0.113.52")

    assert_equal 200, status
    assert_equal [["GET", "/wp-config.php"]], @app.calls
    assert_equal [:read], @store.operations
  end

  def test_first_trap_interaction_does_one_read_and_two_writes
    Rack::Attack::Honeypot.install!(ban_bantime: 3600)
    @store.operations.clear

    status, _headers, body = request("POST", "/wp-login.php", "203.0.113.53")

    assert_equal 200, status
    assert_includes body.join, "Invalid username."
    assert_empty @app.calls
    assert_equal [:read, :increment, :write], @store.operations
  end

  def test_first_scanner_match_does_one_read_and_two_writes
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    @store.operations.clear

    status, _headers, body = request("GET", "/wp-config.php", "203.0.113.54")

    assert_equal 403, status
    assert_equal ["Forbidden\n"], body
    assert_empty @app.calls
    assert_equal [:read, :increment, :write], @store.operations
  end

  def test_already_banned_ip_does_one_read_and_no_writes
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    ip = "203.0.113.55"
    request("POST", "/wp-login.php", ip)

    @store.operations.clear
    status, _headers, body = request("GET", "/real-page", ip)

    assert_equal 403, status
    assert_equal ["Forbidden\n"], body
    assert_empty @app.calls
    assert_equal [:read], @store.operations
  end

  def test_safelisted_ip_does_no_cache_operations
    ip = "203.0.113.56"
    Rack::Attack.safelist("trusted") { |request| request.ip == ip }
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    @store.operations.clear

    status, = request("GET", "/wp-config.php", ip)

    assert_equal 200, status
    assert_equal [["GET", "/wp-config.php"]], @app.calls
    assert_empty @store.operations
  end

  def test_observation_only_does_no_cache_operations
    @store.operations.clear

    assert_equal :trap_page, Rack::Attack::Honeypot.classify(request_for("GET", "/wp-login.php"))
    assert_equal :trap_interaction, Rack::Attack::Honeypot.classify(request_for("POST", "/wp-login.php"))
    assert_equal :scanner, Rack::Attack::Honeypot.classify(request_for("GET", "/wp-config.php"))
    assert_empty @store.operations
  end
end
