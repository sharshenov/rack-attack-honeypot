require_relative "test_helper"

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

class RackAttackIntegrationTest < HoneypotTestCase
  def test_head_interaction_has_no_body_and_preserves_representation_length
    Rack::Attack::Honeypot.configure { |config| config.viewing_methods = %w[GET] }
    Rack::Attack::Honeypot.install!
    stack = stack_with(CapturingApp.new)
    status, headers, body = call_stack(stack, "HEAD", "/wp-login.php", "203.0.113.18")
    assert_equal 200, status
    assert_empty body
    assert_operator headers.fetch("content-length").to_i, :>, 0
  end

  def install_scanner_rule(findtime: 60, bantime: 3600)
    Rack::Attack.blocklist("honeypot known scanner paths") do |request|
      Rack::Attack::Fail2Ban.filter(
        "honeypot-scanner:#{request.ip}",
        maxretry: 0,
        findtime: findtime,
        bantime: bantime
      ) { Rack::Attack::Honeypot.known_scanner_path?(request) }
    end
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

  def test_scanner_rule_is_opt_in_and_bans_on_first_hit
    install_rules
    install_scanner_rule
    app = CapturingApp.new
    stack = stack_with(app)
    live_ip = "203.0.113.33"

    live = call_stack(stack, "GET", "/wp-config.php", live_ip)
    assert_equal 403, live[0]
    assert_empty app.calls

    follow_up = call_stack(stack, "GET", "/real-page", live_ip)
    assert_equal 403, follow_up[0]

    trap_post = call_stack(stack, "POST", "/wp-login.php", live_ip)
    assert_equal 403, trap_post[0]
    assert_equal ["Forbidden\n"], trap_post[2]
    assert_empty app.calls
  end

  def test_known_scanner_path_rule_is_not_installed_by_default
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)

    response = call_stack(stack, "GET", "/wp-config.php", "203.0.113.34")
    assert_equal 200, response[0]
    assert_equal [["GET", "/wp-config.php"]], app.calls

    install_scanner_rule
    blocked = call_stack(stack, "GET", "/wp-config.php", "203.0.113.135")
    assert_equal 403, blocked[0]
    assert_equal [["GET", "/wp-config.php"]], app.calls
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

  def test_next_interaction_after_ban_expiry_serves_one_fake_response_again
    install_rules
    app = CapturingApp.new
    stack = stack_with(app)
    ip = "203.0.113.37"

    first = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 200, first[0]
    assert_includes first[2].join, "Invalid username."

    blocked = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 403, blocked[0]

    Rack::Attack::Fail2Ban.reset("honeypot:#{ip}", findtime: 60)

    next_cycle = call_stack(stack, "POST", "/wp-login.php", ip)
    assert_equal 200, next_cycle[0]
    assert_includes next_cycle[2].join, "Invalid username."

    blocked_again = call_stack(stack, "GET", "/real-page", ip)
    assert_equal 403, blocked_again[0]
    assert_empty app.calls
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
