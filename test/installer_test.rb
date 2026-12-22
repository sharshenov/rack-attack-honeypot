require_relative "test_helper"

class InstallerTest < HoneypotTestCase
  Installer = Rack::Attack::Honeypot::Installer

  def stack_with(app)
    builder = Rack::Builder.new
    builder.use(Rack::Attack::Honeypot::Middleware)
    builder.use(Rack::Attack)
    builder.run(app)
    builder.to_app
  end

  def call_stack(stack, method, path, ip)
    env = Rack::MockRequest.env_for(path, method: method, input: String.new)
    env["REMOTE_ADDR"] = ip
    stack.call(env)
  end

  def test_install_validates_options_before_changing_rules_or_middleware
    stack = ActionDispatch::MiddlewareStack.new
    stack.use(Rack::Attack)
    before_names = stack.map(&:name)
    assert_empty Rack::Attack.configuration.blocklists

    assert_raises(ArgumentError) { Rack::Attack::Honeypot.install!(stack, ban_findtime: "60") }
    assert_raises(ArgumentError) { Rack::Attack::Honeypot.install!(stack, ban_bantime: 0) }
    assert_raises(ArgumentError) { Rack::Attack::Honeypot.install!(stack, ban_findtime: Float::INFINITY) }
    assert_raises(ArgumentError) { Rack::Attack::Honeypot.install!(stack, ban_bantime: Float::NAN) }

    assert_equal before_names, stack.map(&:name)
    assert_empty Rack::Attack.configuration.blocklists
  end

  def test_install_with_app_inserts_middleware_once_and_installs_canonical_rules
    stack = ActionDispatch::MiddlewareStack.new
    stack.use(Rack::Attack)

    Rack::Attack::Honeypot.install!(stack, responder: false)
    Rack::Attack::Honeypot.install!(stack, responder: false)

    assert_equal [
      "Rack::Attack::Honeypot::Middleware",
      "Rack::Attack"
    ], stack.map(&:name)
    assert_equal [
      Installer::TRAP_RULE_NAME,
      Installer::SCANNER_RULE_NAME
    ], Rack::Attack.configuration.blocklists.keys
  end

  def test_install_infers_app_logger_when_unset_and_preserves_configured_logger
    stack = ActionDispatch::MiddlewareStack.new
    stack.use(Rack::Attack)
    app_logger = StringLogger.new
    app_config = Struct.new(:middleware, :logger).new(stack, app_logger)
    app = Struct.new(:config).new(app_config)

    Rack::Attack::Honeypot.install!(app, responder: false)
    assert_same app_logger, Rack::Attack::Honeypot.configuration.logger

    configured_logger = StringLogger.new
    Rack::Attack::Honeypot.configuration.logger = configured_logger
    Rack::Attack::Honeypot.install!(app, responder: false)
    assert_same configured_logger, Rack::Attack::Honeypot.configuration.logger
  end

  def test_install_without_app_registers_rules_without_inserting_middleware
    original_responder = Rack::Attack.blocklisted_responder
    Rack::Attack::Honeypot.install!(responder: false)

    assert_equal [
      Installer::TRAP_RULE_NAME,
      Installer::SCANNER_RULE_NAME
    ], Rack::Attack.configuration.blocklists.keys
    assert_same original_responder, Rack::Attack.blocklisted_responder
  end

  def test_install_with_app_waits_for_rack_attack_middleware_when_registered_later
    stack = ActionDispatch::MiddlewareStack.new
    Rack::Attack::Honeypot.install!(stack, responder: false)
    stack.use(Rack::Attack)

    assert_equal [
      "Rack::Attack::Honeypot::Middleware",
      "Rack::Attack"
    ], stack.map(&:name)
  end

  def test_install_bans_trap_and_known_scanner_interactions_on_first_hit
    Rack::Attack::Honeypot.install!(ban_findtime: 60, ban_bantime: 3600)

    app_calls = []
    app = lambda do |env|
      app_calls << [env["REQUEST_METHOD"], env["PATH_INFO"]]
      [200, { "content-type" => "text/plain" }, ["app"]]
    end
    stack = stack_with(app)

    trap_ip = "203.0.113.71"
    trap = call_stack(stack, "POST", "/wp-login.php", trap_ip)
    assert_equal 200, trap[0]
    assert_includes trap[2].join, "ERROR: The username or password you entered is incorrect."
    assert_empty app_calls

    blocked = call_stack(stack, "GET", "/real-page", trap_ip)
    assert_equal 403, blocked[0]
    assert_equal ["Forbidden\n"], blocked[2]
    assert_empty app_calls

    page = call_stack(stack, "GET", "/wp-login.php", trap_ip)
    assert_equal 200, page[0]
    assert_includes page[2].join, "Username or Email Address"
    assert_empty app_calls

    scanner_ip = "203.0.113.72"
    scanner = call_stack(stack, "GET", "/wp-config.php", scanner_ip)
    assert_equal 403, scanner[0]
    assert_empty app_calls
    scanner_follow_up = call_stack(stack, "GET", "/real-page", scanner_ip)
    assert_equal 403, scanner_follow_up[0]
    assert_empty app_calls

    exposure_ip = "203.0.113.73"
    exposure = call_stack(stack, "GET", "/docker-compose.yml", exposure_ip)
    assert_equal 403, exposure[0]
    assert_empty app_calls
    exposure_follow_up = call_stack(stack, "GET", "/real-page", exposure_ip)
    assert_equal 403, exposure_follow_up[0]
    assert_empty app_calls
  end

  def test_install_does_not_double_chain_manually_chained_responder
    existing = lambda do |_request|
      [418, { "content-type" => "text/plain" }, ["existing"]]
    end
    manual = Rack::Attack::Honeypot::Responder.chain(existing)
    assert_same manual, Rack::Attack::Honeypot::Responder.chain(manual)
    Rack::Attack.blocklisted_responder = manual

    Installer.install!

    assert_same manual, Rack::Attack.blocklisted_responder
  end

  def test_install_preserves_existing_responder_and_is_idempotent
    existing_calls = []
    existing = lambda do |request|
      existing_calls << request.path
      [418, { "content-type" => "text/plain" }, ["existing"]]
    end
    Rack::Attack.blocklisted_responder = existing

    Rack::Attack::Honeypot.install!
    chained = Rack::Attack.blocklisted_responder
    Rack::Attack::Honeypot.install!
    assert_same chained, Rack::Attack.blocklisted_responder

    app = lambda { |_env| [200, { "content-type" => "text/plain" }, ["app"]] }
    stack = stack_with(app)
    trap = call_stack(stack, "POST", "/wp-login.php", "203.0.113.74")
    assert_equal 200, trap[0]
    assert_includes trap[2].join, "ERROR: The username or password you entered is incorrect."
    assert_empty existing_calls

    scanner = call_stack(stack, "GET", "/wp-config.php", "203.0.113.75")
    assert_equal 418, scanner[0]
    assert_equal ["/wp-config.php"], existing_calls
  end
end
