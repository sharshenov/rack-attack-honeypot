require_relative "test_helper"
require "active_support/testing/time_helpers"

class RackAttackIntegrationTest < HoneypotTestCase
  include ActiveSupport::Testing::TimeHelpers

  def test_head_interaction_has_no_body_and_preserves_representation_length
    Rack::Attack::Honeypot.configure { |config| config.viewing_methods = %w[GET] }
    Rack::Attack::Honeypot.install!
    stack = stack_with(CapturingApp.new)
    status, headers, body = call_stack(stack, "HEAD", "/wp-login.php", "203.0.113.18")
    assert_equal 200, status
    assert_empty body
    assert_operator headers.fetch("content-length").to_i, :>, 0
  end

  def test_get_trap_page_is_served_after_rack_attack_and_before_app
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)

    status, headers, body = call_stack(stack, "GET", "/wp-login.php", "203.0.113.10")
    assert_equal 200, status
    assert_includes body.join, 'name="log"'
    assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]
    assert_empty app.calls
  end

  def test_post_trap_serves_one_fake_response_then_blocks_follow_ups
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.11"

    response = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 200, response[0]
    assert_includes response[2].join, "Invalid username."
    assert_empty app.calls

    follow_up = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 403, follow_up[0]
    assert_empty app.calls

    get_trap = call_stack(stack, "GET", "/wp-login.php", ip)
    assert_equal 403, get_trap[0]
    assert_equal ["Forbidden\n"], get_trap[2]
    assert_empty app.calls

    second_post = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 403, second_post[0]
    assert_equal ["Forbidden\n"], second_post[2]
    assert_empty app.calls

    fresh_ip = "203.0.113.19"
    fresh_page = call_stack(stack, "GET", "/wp-login.php", fresh_ip)
    assert_equal 200, fresh_page[0]
    assert_includes fresh_page[2].join, 'name="log"'
    assert_empty app.calls
  end

  def test_all_mutating_and_unusual_methods_trigger_first_hit_ban
    install_rules
    methods = %w[POST PUT PATCH DELETE TRACE CONNECT PROPFIND MKCOL COPY MOVE LOCK UNLOCK PURGE CUSTOM]
    methods.each_with_index do |method, index|
      app = CapturingApp.new
      stack = stack_with(app)
      ip = "203.0.113.#{100 + index}"

      response = call_stack(stack, method, "/wp-login.php", ip)
      assert_equal 200, response[0], "#{method} should get the fake response"
      assert_includes response[2].join, "Invalid username."
      assert_empty app.calls, "#{method} should not reach the app"

      follow_up = call_stack(stack, "GET", "/real-page", ip)
      assert_equal 403, follow_up[0], "#{method} should ban the IP"
    end
  end

  def test_options_is_safe_and_does_not_ban
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.20"

    response = call_stack(stack, "OPTIONS", "/wp-login.php", ip)
    assert_equal 200, response[0]
    assert_equal [["OPTIONS", "/wp-login.php"]], app.calls

    follow_up = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 200, follow_up[0]
    assert_equal 2, app.calls.size
  end

  def test_get_and_head_with_body_indicator_serves_fake_response_and_bans
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.21"

    response = call_stack(stack, "GET", "/wp-login.php", ip, { "CONTENT_LENGTH" => "15" })
    assert_equal 200, response[0]
    assert_includes response[2].join, "Invalid username."
    assert_empty app.calls

    follow_up = call_stack(stack, "HEAD", "/real-page", ip, { "CONTENT_LENGTH" => "0" })
    assert_equal 403, follow_up[0]

    another_ip = "203.0.113.22"
    transfer = call_stack(stack, "GET", "/wp-login.php", another_ip, { "HTTP_TRANSFER_ENCODING" => "chunked" })
    assert_equal 200, transfer[0]
    assert_includes transfer[2].join, "Invalid username."
    assert_empty app.calls
  end

  def test_non_trap_mutating_requests_are_not_banned_by_method_alone
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.23"

    %w[/real-page /login /api /graphql /user/register].each do |path|
      response = call_stack(stack, "POST", path, ip)
      assert_equal 200, response[0]
    end
    assert_equal 5, app.calls.size

    follow_up = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 200, follow_up[0]
    assert_equal 6, app.calls.size
  end

  def test_safelisted_ip_is_not_banned_for_post_trap
    Rack::Attack.safelist("trusted") { |req| req.ip == "198.51.100.7" }
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)

    response = call_stack(stack, "POST", "/wp-login.php", "198.51.100.7")
    assert_equal 200, response[0]
    assert_includes response[2].join, "Invalid username."
    assert_empty app.calls

    follow_up = call_stack(stack, "GET", "/real-page", "198.51.100.7")
    assert_equal 200, follow_up[0]
    assert_equal [["GET", "/real-page"]], app.calls
  end

  def test_middleware_order_blocks_banned_ip_trap_pages
    install_rules
    app = CapturingApp.new
    correct_stack = stack_with(app, order: [:attack, :honeypot])
    wrong_stack = stack_with(app, order: [:honeypot, :attack])
    ip = "203.0.113.30"

    call_stack(correct_stack, "POST", "/wp-login.php", ip)
    assert_equal 403, call_stack(correct_stack, "GET", "/wp-login.php", ip)[0]

    wrong_ip = "203.0.113.130"
    call_stack(wrong_stack, "POST", "/wp-login.php", wrong_ip)
    assert_equal 200, call_stack(wrong_stack, "GET", "/wp-login.php", wrong_ip)[0]
    assert_empty app.calls
  end

  def test_fake_response_only_serves_triggered_trap_interactions
    get_response = call_direct("/wp-login.php")
    assert_equal 200, get_response[0]
    assert_includes get_response[2].join, 'name="log"'
    refute_includes get_response[2].join, "Invalid username."

    post_response = call_direct("/wp-login.php", method: "POST")
    assert_equal 200, post_response[0]
    assert_includes post_response[2].join, "Invalid username."
  end

  def test_install_preserves_existing_responder
    existing_calls = []
    existing = lambda do |request|
      existing_calls << request.path
      [418, { "content-type" => "text/plain" }, ["existing"]]
    end
    Rack::Attack.blocklisted_responder = existing
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.31"

    fake = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 200, fake[0]
    assert_includes fake[2].join, "Invalid username."
    assert_empty existing_calls
    assert_empty app.calls

    blocked = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 418, blocked[0]
    assert_equal ["existing"], blocked[2]
    assert_equal ["/real-page"], existing_calls
    assert_empty app.calls
  end

  def test_asset_stub_trap_interaction_falls_back_to_forbidden
    Rack::Attack::Honeypot.configure { |config| config.add_asset_stub("/assets/style.css") }
    existing_calls = []
    existing = lambda do |request|
      existing_calls << request.path
      [418, { "content-type" => "text/plain" }, ["existing"]]
    end
    Rack::Attack.blocklisted_responder = existing
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.36"

    response = call_stack(stack, "POST", "/assets/style.css", ip)
    assert_equal 403, response[0]
    assert_equal ["Forbidden\n"], response[2]
    assert_empty existing_calls
    assert_empty app.calls
  end

  def test_shared_cache_blocks_across_middleware_stack_instances
    install_rules
    app_one = CapturingApp.new
    app_two = CapturingApp.new
    stack_one = stack_with(app_one)
    stack_two = stack_with(app_two)
    ip = "203.0.113.35"

    first = call_stack(stack_one, "DELETE", "/admin.php", ip)
    assert_equal 401, first[0]
    assert_includes first[2].join, "Sign In"
    assert_equal 403, call_stack(stack_two, "GET", "/real-page", ip)[0]
    assert_empty app_one.calls
    assert_empty app_two.calls
  end

  def test_builtin_scanner_blocking_is_disabled_by_default
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.39"

    response = call_stack(stack, "GET", "/wp-config.php", ip)
    assert_equal 200, response[0]
    assert_equal [["GET", "/wp-config.php"]], app.calls

    follow_up = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 200, follow_up[0]
    assert_equal 2, app.calls.size
  end

  def test_builtin_scanner_blocking_bans_first_match_and_shares_ban_with_traps
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)
    scanner_ip = "203.0.113.40"

    scanner = call_stack(stack, "GET", "/wp-config.php", scanner_ip)
    assert_equal 403, scanner[0]
    assert_equal ["Forbidden\n"], scanner[2]
    assert Rack::Attack::Fail2Ban.banned?("honeypot:#{scanner_ip}")
    assert_empty app.calls

    follow_up = call_stack(stack, "GET", "/real-page", scanner_ip)
    assert_equal 403, follow_up[0]
    assert_empty app.calls

    trap_after_scanner = call_stack(stack, "POST", "/wp-login.php", scanner_ip)
    assert_equal 403, trap_after_scanner[0]
    assert_equal ["Forbidden\n"], trap_after_scanner[2]
    assert_empty app.calls

    trap_ip = "203.0.113.41"
    trap = call_stack(stack, "POST", "/wp-login.php", trap_ip)
    assert_equal 200, trap[0]
    assert_includes trap[2].join, "Invalid username."
    assert Rack::Attack::Fail2Ban.banned?("honeypot:#{trap_ip}")
    assert_empty app.calls

    scanner_after_trap = call_stack(stack, "GET", "/wp-config.php", trap_ip)
    assert_equal 403, scanner_after_trap[0]
    assert_equal ["Forbidden\n"], scanner_after_trap[2]
    assert_empty app.calls
  end

  def test_builtin_scanner_blocking_blocks_post_scanner_probes
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.42"

    response = call_stack(stack, "POST", "/wp-config.php", ip)
    assert_equal 403, response[0]
    assert_equal ["Forbidden\n"], response[2]
    assert_empty app.calls

    follow_up = call_stack(stack, "GET", "/wp-login.php", ip)
    assert_equal 403, follow_up[0]
    assert_equal ["Forbidden\n"], follow_up[2]
    assert_empty app.calls
  end

  def test_safelisted_ip_bypasses_builtin_scanner_ban
    trusted_ip = "198.51.100.8"
    Rack::Attack.safelist("trusted") { |request| request.ip == trusted_ip }
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)

    scanner = call_stack(stack, "GET", "/wp-config.php", trusted_ip)
    assert_equal 200, scanner[0]
    assert_equal [["GET", "/wp-config.php"]], app.calls

    follow_up = call_stack(stack, "GET", "/real-page", trusted_ip)
    assert_equal 200, follow_up[0]
    assert_equal 2, app.calls.size

    trap = call_stack(stack, "POST", "/wp-login.php", trusted_ip)
    assert_equal 200, trap[0]
    assert_includes trap[2].join, "Invalid username."

    after_trap = call_stack(stack, "GET", "/real-page", trusted_ip)
    assert_equal 200, after_trap[0]
    assert_equal 3, app.calls.size
  end

  def test_ban_expiry_allows_new_fake_response_and_ban_cycle
    travel_to Time.utc(2026, 1, 1, 12, 0, 0)
    Rack::Attack::Honeypot.install!(ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.43"

    first = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 200, first[0]
    assert_includes first[2].join, "Invalid username."
    assert_equal 403, call_stack(stack, "GET", "/real-page", ip)[0]

    travel 3599
    assert_equal 403, call_stack(stack, "GET", "/real-page", ip)[0]

    travel 2
    next_cycle = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 200, next_cycle[0]
    assert_includes next_cycle[2].join, "Invalid username."
    assert_equal 403, call_stack(stack, "GET", "/real-page", ip)[0]
    assert_empty app.calls
  end

  def test_scanner_ban_expires_after_configured_bantime
    travel_to Time.utc(2026, 1, 1, 12, 0, 0)
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.67"

    scanner = call_stack(stack, "GET", "/wp-config.php", ip)
    assert_equal 403, scanner[0]

    travel 3599
    assert_equal 403, call_stack(stack, "GET", "/real-page", ip)[0]

    travel 2
    after_expiry = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 200, after_expiry[0]
    assert_equal [["GET", "/real-page"]], app.calls
  end

  def test_disabled_percent_escape_scanner_path_variants_do_not_ban_through_rack_attack
    Rack::Attack::Honeypot.configure { |config| config.disable_scanner_path("/index.php/%0a") }
    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.63"

    lower = call_stack(stack, "GET", "/index.php/%0a", ip)
    assert_equal 200, lower[0]
    follow_up = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 200, follow_up[0]

    upper_ip = "203.0.113.64"
    upper = call_stack(stack, "GET", "/index.php/%0A", upper_ip)
    assert_equal 200, upper[0]
    assert_equal [
      ["GET", "/index.php/%0A"],
      ["GET", "/real-page"],
      ["GET", "/index.php/%0A"]
    ], app.calls
    refute Rack::Attack::Fail2Ban.banned?("honeypot:#{ip}")
    refute Rack::Attack::Fail2Ban.banned?("honeypot:#{upper_ip}")
  end

  def test_default_install_does_not_run_scanner_lookup
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    config = Rack::Attack::Honeypot.configuration
    config.define_singleton_method(:scanner_path?) do |_path|
      raise "unexpected scanner lookup"
    end

    assert_equal 200, call_stack(stack, "GET", "/real-page", "203.0.113.68")[0]
    assert_equal 200, call_stack(stack, "GET", "/wp-config.php", "203.0.113.68")[0]
    trap = call_stack(stack, "POST", "/wp-login.php", "203.0.113.69")
    assert_equal 200, trap[0]
    assert_includes trap[2].join, "Invalid username."

    assert_equal [
      ["GET", "/real-page"],
      ["GET", "/wp-config.php"]
    ], app.calls
  end

  def test_reinstalling_replaces_scanner_blocking_mode
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.44"

    assert_equal 200, call_stack(stack, "GET", "/wp-config.php", ip)[0]
    assert_equal 1, app.calls.size

    Rack::Attack::Honeypot.install!(block_known_scanner_paths: true, ban_bantime: 3600)
    blocked = call_stack(stack, "GET", "/wp-config.php", "203.0.113.45")
    assert_equal 403, blocked[0]
    assert_equal 1, Rack::Attack.configuration.blocklists.size
  end

  def test_banned_trap_post_does_not_read_body_or_reach_app
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.38"

    input = Object.new
    def input.read(*)
      raise "body must not be read"
    end

    first_env = Rack::MockRequest.env_for("/wp-login.php", method: "POST", input: String.new)
    first_env["REMOTE_ADDR"] = ip
    first_env["rack.input"] = input
    first_env["CONTENT_LENGTH"] = "12"
    first = stack.call(first_env)
    assert_equal 200, first[0]

    blocked_env = Rack::MockRequest.env_for("/wp-login.php", method: "POST", input: String.new)
    blocked_env["REMOTE_ADDR"] = ip
    blocked_env["rack.input"] = input
    blocked_env["CONTENT_LENGTH"] = "12"
    blocked = stack.call(blocked_env)
    assert_equal 403, blocked[0]
    assert_equal ["Forbidden\n"], blocked[2]
    assert_empty app.calls
  end
end
