require_relative "test_helper"

class MiddlewareTest < HoneypotTestCase
  def test_wordpress_login_get_is_static_and_realistic
    response = call_direct("/wp-login.php")
    status, headers, body = response

    assert_equal 200, status
    assert_equal "text/html; charset=UTF-8", headers["content-type"]
    assert_equal headers["content-length"].to_i, body.join.bytesize
    assert_equal "no-store, private, max-age=0", headers["cache-control"]
    assert_equal "nosniff", headers["x-content-type-options"]
    assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]
    assert_includes headers["content-security-policy"], "form-action 'self'"
    assert_includes headers["content-security-policy"], "default-src 'none'"
    assert_includes headers["content-security-policy"], "style-src 'self' 'unsafe-inline'"
    assert_includes headers["content-security-policy"], "img-src 'self'"
    assert_includes headers["content-security-policy"], "script-src 'self'"

    html = body.join
    assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">'
    assert_includes html, 'action="/wp-login.php"'
    assert_includes html, 'name="log"'
    assert_includes html, 'name="pwd"'
    assert_includes html, 'name="rememberme"'
    assert_includes html, 'name="wp-submit"'
    assert_includes html, 'name="redirect_to"'
    assert_includes html, 'name="testcookie"'
    assert_includes html, "Log In"
    assert_includes html, "Example"
    assert_includes html, "/wp-admin/load-styles.php"
    assert_includes html, "login-action-login"
    assert_equal "PHP/7.2.12", headers["x-powered-by"]
    assert body.all?(&:frozen?)
  end

  def test_head_trap_has_headers_but_no_body
    response = call_direct("/wp-login.php", method: "HEAD")
    status, headers, body = response

    assert_equal 200, status
    assert_equal "text/html; charset=UTF-8", headers["content-type"]
    assert_operator headers["content-length"].to_i, :>, 0
    assert_empty body
  end

  def test_phpmyadmin_login_get_has_observed_fields_and_static_values
    response = call_direct("/phpmyadmin/index.php")
    status, headers, body = response
    html = body.join

    assert_equal 200, status
    assert_equal "text/html; charset=UTF-8", headers["content-type"]
    assert_includes html, 'action="/phpmyadmin/index.php"'
    assert_includes html, 'name="pma_username"'
    assert_includes html, 'name="pma_password"'
    assert_includes html, 'name="server"'
    assert_includes html, 'name="set_session"'
    assert_includes html, 'name="token"'
    assert_includes html, "synthetic8f3a2c1d9b4e"
    assert_includes html, "a9f3c7d2e8b14650c2d7e4f1a6b8390d"
    assert_includes html, "phpMyAdmin 4.8.1"
    assert_includes html, '<meta name="generator" content="phpMyAdmin 4.8.1">'
    assert_includes html, "Welcome to phpMyAdmin"
    assert_includes html, "js/vendor/jquery/jquery.min.js?v=4.8.1"
  end

  def test_phpmyadmin_trailing_slash_and_aliases
    response = call_direct("/phpmyadmin/")
    assert_equal 200, response[0]
    assert_includes response[2].join, "Welcome to phpMyAdmin"

    login_alias = call_direct("/pma/")
    assert_equal 200, login_alias[0]
    assert_includes login_alias[2].join, 'name="pma_username"'

    setup_alias = call_direct("/scripts/setup.php")
    assert_equal 200, setup_alias[0]
    assert_includes setup_alias[2].join, "phpMyAdmin setup"

    assert_equal ["app:OPTIONS:/pma"], call_direct("/pma", method: "OPTIONS")[2]
  end

  def test_phpmyadmin_setup_has_observed_text_and_no_reflection
    response = call_direct("/phpmyadmin/setup/index.php", env: { "QUERY_STRING" => "marker=<script>alert(1)</script>", "HTTP_HOST" => "evil.example" })
    status, headers, body = response
    html = body.join

    assert_equal 200, status
    assert_includes headers["content-type"], "text/html"
    assert_includes html, "<title>phpMyAdmin setup</title>"
    assert_includes html, "<h2>Overview</h2>"
    assert_includes html, "<legend>Servers</legend>"
    assert_includes html, "<legend>Configuration file</legend>"
    assert_includes html, "New server"
    assert_includes html, 'name="token"'
    assert_includes html, "a9f3c7d2e8b14650c2d7e4f1a6b8390d"
    refute_includes html, "alert(1)"
    refute_includes html, "FormDisplay.php"
    refute_includes html, "targeting switch"
    refute_includes html, "evil.example"
  end

  def test_xmlrpc_get_and_rsd
    response = call_direct("/xmlrpc.php")
    status, headers, body = response

    assert_equal 405, status
    assert_equal "POST", headers["allow"]
    assert_equal "text/plain; charset=utf-8", headers["content-type"]
    assert_equal "XML-RPC server accepts POST requests only.", body.join

    rsd = call_direct("/xmlrpc.php?rsd")
    assert_equal 200, rsd[0]
    assert_equal "application/rsd+xml; charset=UTF-8", rsd[1]["content-type"]
    xml = rsd[2].join
    assert_includes xml, "<rsd version=\"1.0\""
    assert_includes xml, "<engineName>WordPress</engineName>"
    assert_includes xml, 'apiLink="http://example.test/xmlrpc.php"'
    assert_includes xml, '<homePageLink>http://example.test/</homePageLink>'
    assert_includes xml, '<api name="WP-API" blogID="1" preferred="false" apiLink="http://example.test/index.php?rest_route=/" />'
  end

  def test_generic_admin_get
    response = call_direct("/admin.php")
    html = response[2].join

    assert_equal 200, response[0]
    assert_includes html, 'action="/admin.php"'
    assert_includes html, 'name="username"'
    assert_includes html, 'name="password"'
    assert_includes html, "Sign In"
  end

  def test_lostpassword_variant_and_query_never_reflected
    response = call_direct("/wp-login.php", env: { "QUERY_STRING" => "action=lostpassword&marker=QUERY_SECRET" })
    html = response[2].join

    assert_equal 200, response[0]
    assert_includes html, "Lost Password"
    assert_includes html, "Please enter your username or email address."
    assert_includes html, "Get New Password"
    assert_includes html, 'name="user_login"'
    assert_includes html, 'action="/wp-login.php?action=lostpassword"'
    refute_includes html, "QUERY_SECRET"
  end

  def test_host_headers_are_not_reflected
    response = call_direct("/wp-login.php", env: { "HTTP_HOST" => "evil.example", "HTTP_X_FORWARDED_HOST" => "evil.example" })
    refute_includes response[2].join, "evil.example"
  end

  def test_post_and_other_methods_pass_through_without_reading_body
    input = Object.new
    def input.read(*)
      raise "body must not be read"
    end

    post_env = Rack::MockRequest.env_for("/wp-login.php", method: "POST", input: String.new)
    post_env["rack.input"] = input
    post_env["CONTENT_LENGTH"] = "12"
    app = lambda { |env| [200, { "content-type" => "text/plain" }, ["app:#{env['REQUEST_METHOD']}"]] }
    middleware = Rack::Attack::Honeypot::Middleware.new(app)

    assert_equal [200, { "content-type" => "text/plain" }, ["app:POST"]], middleware.call(post_env)

    options_env = Rack::MockRequest.env_for("/wp-login.php", method: "OPTIONS", input: String.new)
    assert_equal ["app:OPTIONS"], middleware.call(options_env)[2]

    unknown_env = Rack::MockRequest.env_for("/real-page", method: "GET", input: String.new)
    assert_equal ["app:GET"], middleware.call(unknown_env)[2]
  end

  def test_get_with_body_indicator_passes_through
    response = call_direct("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", env: { "CONTENT_LENGTH" => "15" })
    assert_equal ["app:GET:/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"], response[2]

    transfer = call_direct("/wp-login.php", env: { "HTTP_TRANSFER_ENCODING" => "chunked" })
    assert_equal ["app:GET:/wp-login.php"], transfer[2]
  end

  def test_middleware_never_reads_request_body
    input = Object.new
    def input.read(*)
      raise "body must not be read"
    end

    app = ->(_env) { raise "app must not be reached" }
    middleware = Rack::Attack::Honeypot::Middleware.new(app)
    get_env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    get_env["rack.input"] = input
    status, _headers, _body = middleware.call(get_env)
    assert_equal 200, status

    post_env = Rack::MockRequest.env_for("/wp-login.php", method: "POST", input: String.new)
    post_env["rack.input"] = input
    post_env["CONTENT_LENGTH"] = "1"
    assert_raises(RuntimeError) { middleware.call(post_env) }
  end

  def test_invalid_encoding_query_string_does_not_break_trap_page
    env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    env["QUERY_STRING"] = "action=\xFF".dup.force_encoding(Encoding::UTF_8)
    app = ->(_env) { [200, { "content-type" => "text/plain" }, ["app"]] }
    response = Rack::Attack::Honeypot::Middleware.new(app).call(env)

    assert_equal 200, response[0]
    assert_includes response[2].join, "Log In"
  end

  def test_middleware_does_not_log_credentials_or_query_values
    logger = StringLogger.new
    Rack::Attack::Honeypot.configure do |config|
      config.logger = logger
      config.on_match = ->(match) { logger.info(match.inspect) }
    end

    response = call_direct("/wp-login.php?log=admin&pwd=hunter2")
    assert_equal 200, response[0]
    refute_includes response[2].join, "hunter2"
    assert_empty logger.messages
  end

  def test_asset_stub_returns_204_without_body_or_length
    Rack::Attack::Honeypot.configure do |config|
      config.add_asset_stub("/wp-content/themes/twentytwenty/style.css")
    end

    app = lambda { |_env| [200, { "content-type" => "text/plain" }, ["app"]] }
    middleware = Rack::Attack::Honeypot::Middleware.new(app)
    env = Rack::MockRequest.env_for("/wp-content/themes/twentytwenty/style.css", method: "GET", input: String.new)
    status, headers, body = middleware.call(env)

    assert_equal 204, status
    assert_empty body
    refute headers.key?("content-type")
    refute headers.key?("content-length")
    assert_equal "no-store, private, max-age=0", headers["cache-control"]
    assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]

    post_env = Rack::MockRequest.env_for("/wp-content/themes/twentytwenty/style.css", method: "POST", input: String.new)
    assert_equal ["app"], middleware.call(post_env)[2]
  end

  def test_middleware_follows_current_configuration_after_reset
    Rack::Attack::Honeypot.configure do |config|
      config.add_trap("/custom.php", response: :generic_admin)
    end

    app = ->(_env) { [200, { "content-type" => "text/plain" }, ["app"]] }
    middleware = Rack::Attack::Honeypot::Middleware.new(app)

    custom_env = Rack::MockRequest.env_for("/custom.php", method: "GET", input: String.new)
    assert_includes middleware.call(custom_env)[2].join, "Sign In"

    Rack::Attack::Honeypot.reset!
    reset_env = Rack::MockRequest.env_for("/custom.php", method: "GET", input: String.new)
    assert_equal ["app"], middleware.call(reset_env)[2]
  end

  def test_middleware_honors_explicit_config
    Rack::Attack::Honeypot.configure do |config|
      config.add_trap("/custom.php", response: :generic_admin)
    end
    pinned = Rack::Attack::Honeypot.configuration
    Rack::Attack::Honeypot.reset!

    app = ->(_env) { [200, { "content-type" => "text/plain" }, ["app"]] }
    middleware = Rack::Attack::Honeypot::Middleware.new(app, config: pinned)
    custom_env = Rack::MockRequest.env_for("/custom.php", method: "GET", input: String.new)
    assert_includes middleware.call(custom_env)[2].join, "Sign In"
  end

  def test_custom_trap_and_disabled_trap_pass_through
    Rack::Attack::Honeypot.configure do |config|
      config.add_trap("/custom-trap.php", response: :generic_admin)
    end

    response = call_direct("/custom-trap.php")
    assert_equal 200, response[0]
    assert_includes response[2].join, 'name="username"'

    config = Rack::Attack::Honeypot.configuration
    config.disable_trap_path("/wp-login.php")
    assert_equal ["app:GET:/wp-login.php"], call_direct("/wp-login.php")[2]
  end

  def test_custom_trap_rejects_unknown_response_at_configuration_time
    config = Rack::Attack::Honeypot.configuration
    error = assert_raises(ArgumentError) { config.add_trap("/custom.php", response: :does_not_exist) }
    assert_match(/unknown honeypot response/, error.message)
    assert_raises(ArgumentError) { config.add_trap("/custom.php", response: nil) }
    assert_raises(ArgumentError) do
      config.add_trap("/#{'a' * Rack::Attack::Honeypot::Path::MAX_PATH_BYTES}", response: :generic_admin)
    end
    refute config.traps.key?("/custom.php")
  end

  def test_response_headers_and_body_are_isolated_from_mutation
    first = call_direct("/wp-login.php")
    assert_equal "nosniff", first[1]["x-content-type-options"]
    assert first[1].values.all?(&:frozen?)
    assert first[2].all?(&:frozen?)
    assert_raises(FrozenError) { first[1]["x-content-type-options"] << "MUTATED" }

    second = call_direct("/wp-login.php")
    assert_equal "nosniff", second[1]["x-content-type-options"]
    assert_equal first[1]["content-length"], second[1]["content-length"]
  end
end
