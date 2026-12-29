require_relative "test_helper"

class ObservationMiddleware
  attr_reader :matches

  def initialize(app)
    @app = app
    @matches = []
  end

  def call(env)
    match = Rack::Attack::Honeypot.classify(env)
    @matches << match if match
    @app.call(env)
  end
end

class ObservabilityTest < HoneypotTestCase
  def test_observation_only_records_matches_without_installing_blocking_rules
    app = CapturingApp.new
    observer = ObservationMiddleware.new(app)
    ip = "203.0.113.60"

    assert_equal 200, call_stack(observer, "GET", "/wp-login.php", ip)[0]
    assert_equal 200, call_stack(observer, "POST", "/wp-login.php", ip)[0]
    assert_equal 200, call_stack(observer, "GET", "/wp-config.php", ip)[0]
    assert_equal 200, call_stack(observer, "GET", "/real-page", ip)[0]

    assert_equal [
      ["GET", "/wp-login.php"],
      ["POST", "/wp-login.php"],
      ["GET", "/wp-config.php"],
      ["GET", "/real-page"]
    ], app.calls
    assert_equal [
      :trap_page,
      :trap_interaction,
      :scanner
    ], observer.matches
    assert_empty Rack::Attack.configuration.blocklists

    follow_up = call_stack(observer, "GET", "/real-page", ip)
    assert_equal 200, follow_up[0]
    assert_equal 5, app.calls.size
  end

  def test_observer_before_enforcement_records_matches_for_banned_and_safelisted_ips
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    observer = ObservationMiddleware.new(stack_with(app))
    ip = "203.0.113.61"

    assert_equal 200, call_stack(observer, "POST", "/wp-login.php", ip)[0]
    assert_equal 403, call_stack(observer, "GET", "/wp-config.php", ip)[0]
    assert_equal 403, call_stack(observer, "POST", "/wp-login.php", ip)[0]
    assert_equal 403, call_stack(observer, "GET", "/real-page", ip)[0]

    assert_equal [
      :trap_interaction,
      :scanner,
      :trap_interaction
    ], observer.matches
    assert_empty app.calls

    trusted_ip = "198.51.100.9"
    Rack::Attack.safelist("trusted") { |request| request.ip == trusted_ip }
    blocked_matches = observer.matches.length

    assert_equal 200, call_stack(observer, "GET", "/wp-config.php", trusted_ip)[0]
    assert_equal 200, call_stack(observer, "POST", "/wp-login.php", trusted_ip)[0]
    assert_equal [:scanner, :trap_interaction], observer.matches.drop(blocked_matches)
    assert_equal [["GET", "/wp-config.php"]], app.calls
  end

  def test_blocklist_notifications_follow_enforcement_outcomes
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)
    events = []
    callback = lambda do |_name, _start, _finish, _id, payload|
      events << payload[:request].env["rack.attack.matched"]
    end

    ActiveSupport::Notifications.subscribed(callback, "blocklist.rack_attack") do
      trap_ip = "203.0.113.90"
      assert_equal 200, call_stack(stack, "GET", "/wp-login.php", trap_ip)[0]
      assert_equal 200, call_stack(stack, "POST", "/wp-login.php", trap_ip)[0]
      assert_empty events

      assert_equal 403, call_stack(stack, "GET", "/real-page", trap_ip)[0]
      assert_equal ["honeypot trap interactions"], events

      scanner_ip = "203.0.113.91"
      assert_equal 403, call_stack(stack, "GET", "/wp-config.php", scanner_ip)[0]
      assert_equal 403, call_stack(stack, "GET", "/real-page", scanner_ip)[0]
    end

    assert_equal [
      "honeypot trap interactions",
      "honeypot trap interactions",
      "honeypot trap interactions"
    ], events
    assert_empty app.calls
  end

  def test_observer_classifies_path_as_presented_before_rack_attack_normalization
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    observer = ObservationMiddleware.new(stack_with(app))
    padded_path = "/wp-config.php/" + ("/" * 2040)

    assert_operator padded_path.bytesize, :>, Rack::Attack::Honeypot::Path::MAX_PATH_BYTES

    response = call_stack(observer, "GET", padded_path, "203.0.113.62")

    assert_equal 403, response[0]
    assert_empty observer.matches
  end
end
