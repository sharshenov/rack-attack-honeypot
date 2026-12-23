require_relative "test_helper"

class InstallerTest < HoneypotTestCase
  Installer = Rack::Attack::Honeypot::Installer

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

  def test_install_rejects_missing_store_before_changing_state_even_when_rails_is_loaded
    store = Rack::Attack.cache.store
    Rack::Attack.cache.store = nil
    stack = ActionDispatch::MiddlewareStack.new
    stack.use(Rack::Attack)
    responder = Rack::Attack.blocklisted_responder
    config = Rack::Attack::Honeypot.configuration
    trap_paths = config.traps.keys

    error = assert_raises(ArgumentError) { Rack::Attack::Honeypot.install!(stack) }

    assert_includes error.message, "Rack::Attack.cache.store"
    assert_equal ["Rack::Attack"], stack.map(&:name)
    assert_equal trap_paths, config.traps.keys
    assert_empty Rack::Attack.configuration.blocklists
    assert_same responder, Rack::Attack.blocklisted_responder
  ensure
    Rack::Attack.cache.store = store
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

  def test_install_registers_builtin_asset_stubs_and_serves_204
    Rack::Attack::Honeypot.install!(responder: false)
    config = Rack::Attack::Honeypot.configuration
    assets = Rack::Attack::Honeypot::Builtins::ASSET_STUBS

    refute_empty assets
    assert_equal assets.length, assets.uniq.length
    assets.each do |path|
      trap = config.active_trap(path)
      assert trap, "#{path} should be an active built-in asset stub"
      assert trap.stub?, "#{path} should use the asset stub response"
    end

    app_calls = []
    app = lambda do |env|
      app_calls << env["PATH_INFO"]
      [200, { "content-type" => "text/plain" }, ["app"]]
    end
    stack = stack_with(app)

    requests = [
      ["/wp-admin/load-styles.php", "c=0&dir=ltr&ver=4.9.8"],
      ["/phpmyadmin/js/vendor/jquery/jquery.min.js", "v=4.8.1"],
      ["/adminer/assets/default.css", "file=default.css&version=4.7.8"],
      ["/core/themes/seven/css/theme/install-page.css", "0"],
      ["/administrator/templates/isis/css/template.css", "3e4479299b1c30324b3571b5932489e3"],
      ["/downloader/js/prototype.js", ""],
      ["/phpinfo/php-logo.png", ""]
    ]
    requests.each do |path, query|
      url = query.empty? ? path : "#{path}?#{query}"
      env = Rack::MockRequest.env_for(url, method: "GET", input: String.new)
      env["REMOTE_ADDR"] = "203.0.113.80"
      status, headers, body = stack.call(env)

      assert_equal 204, status, "#{url} should be stubbed"
      assert_empty body
      refute headers.key?("content-type")
      refute headers.key?("content-length")
      assert_equal "no-store, private, max-age=0", headers["cache-control"]
      assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]
      assert_equal "nosniff", headers["x-content-type-options"]
    end
    assert_empty app_calls
  end

  def test_install_asset_stubs_are_idempotent_and_respect_disabled_paths
    Rack::Attack::Honeypot.configure do |config|
      config.disable_trap_path("/wp-admin/load-styles.php")
    end

    Rack::Attack::Honeypot.install!(responder: false)
    config = Rack::Attack::Honeypot.configuration
    asset_stubs = config.traps.values.select(&:stub?)

    assert_equal Rack::Attack::Honeypot::Builtins::ASSET_STUBS.length - 1, asset_stubs.length
    refute config.active_trap("/wp-admin/load-styles.php")
    assert config.active_trap("/phpmyadmin/js/vendor/jquery/jquery.min.js")

    stub_count = config.traps.length
    Rack::Attack::Honeypot.install!(responder: false)
    assert_equal stub_count, Rack::Attack::Honeypot.configuration.traps.length
    refute Rack::Attack::Honeypot.configuration.active_trap("/wp-admin/load-styles.php")
  end

  def test_malformed_ip_matches_block_without_sharing_a_ban_key
    Rack::Attack::Honeypot.install!(responder: false, ban_findtime: 60, ban_bantime: 3600)
    app_calls = []
    app = lambda do |env|
      app_calls << [env["REQUEST_METHOD"], env["PATH_INFO"]]
      [200, { "content-type" => "text/plain" }, ["app"]]
    end
    stack = stack_with(app)
    oversized_ip = "a" * (Rack::Attack::Honeypot::Path::MAX_IP_BYTES + 1)
    invalid_ip = "1.2.3.4\xFF".dup.force_encoding(Encoding::UTF_8)

    assert_equal 403, call_stack(stack, "POST", "/wp-login.php", oversized_ip)[0]
    assert_equal 200, call_stack(stack, "GET", "/real-page", invalid_ip)[0]
    assert_equal 403, call_stack(stack, "GET", "/wp-config.php", invalid_ip)[0]
    assert_equal 200, call_stack(stack, "GET", "/real-page", oversized_ip)[0]
    assert_equal [["GET", "/real-page"], ["GET", "/real-page"]], app_calls

    assert_equal 403, call_stack(stack, "POST", "/wp-login.php", "203.0.113.90")[0]
    assert_equal 403, call_stack(stack, "GET", "/real-page", "203.0.113.90")[0]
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
    assert_includes trap[2].join, "Invalid username."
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
    assert_includes trap[2].join, "Invalid username."
    assert_empty existing_calls

    scanner = call_stack(stack, "GET", "/wp-config.php", "203.0.113.75")
    assert_equal 418, scanner[0]
    assert_equal ["/wp-config.php"], existing_calls
  end
end
