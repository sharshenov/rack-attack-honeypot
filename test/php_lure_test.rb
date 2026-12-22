require_relative "test_helper"

class PhpLureTest < HoneypotTestCase
  def test_phpinfo_trap_is_static_and_synthetic
    response = call_direct("/phpinfo.php", env: { "QUERY_STRING" => "SECRET_MARKER=abc", "HTTP_HOST" => "evil.example" })
    status, headers, body = response
    html = body.join

    assert_equal 200, status
    assert_equal "text/html; charset=UTF-8", headers["content-type"]
    assert_equal "PHP/7.3.10", headers["x-powered-by"]
    assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]
    assert_equal "no-store, private, max-age=0", headers["cache-control"]
    assert_includes html, "PHP Version 7.3.10"
    assert_includes html, "PHP Extension"
    assert_includes html, "System"
    assert_includes html, "Linux server 4.19.0 x86_64"
    assert_includes html, "Server API"
    assert_includes html, "FPM/FastCGI"
    assert_includes html, "phpinfo()"
    assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">'
    refute_includes html, "SECRET_MARKER"
    refute_includes html, "evil.example"
    refute_includes html, Dir.pwd
    refute_includes html, ENV["HOME"] if ENV["HOME"] && !ENV["HOME"].empty?
    refute_includes html, "<script"
    assert body.all?(&:frozen?)
  end

  def test_phpinfo_aliases_are_active_by_default
    %w[/phpinfo.php /info.php /test.php /phpversion.php].each do |path|
      assert_equal 200, call_direct(path)[0], "#{path} should be a phpinfo trap"
      assert Rack::Attack::Honeypot.trap?(request_for("POST", path))
    end
  end

  def test_every_supported_response_type_resolves_get_and_post_responses
    responses = Rack::Attack::Honeypot::Responses
    responses::SUPPORTED_RESPONSE_TYPES.each do |name|
      trap = Rack::Attack::Honeypot::Config::Trap.new("/trap", name, nil, nil)
      get = responses.response_for(trap, { "QUERY_STRING" => "" })
      post = responses.post_response(trap)
      assert_kind_of responses::Response, get, "#{name} get response"
      assert_kind_of responses::Response, post, "#{name} post response"
      assert responses::STATIC_RESPONSES.value?(get), "#{name} get response is not registered"
      assert responses::STATIC_RESPONSES.value?(post), "#{name} post response is not registered"
    end
  end

  def test_oversized_query_strings_do_not_select_page_variants
    query = "action=lostpassword&pad=#{'a' * Rack::Attack::Honeypot::Path::MAX_QUERY_BYTES}"
    response = call_direct("/wp-login.php", env: { "QUERY_STRING" => query })
    html = response[2].join
    assert_equal 200, response[0]
    assert_includes html, "Username or Email Address"
    refute_includes html, "Get New Password"

    rsd = call_direct("/xmlrpc.php", env: { "QUERY_STRING" => "rsd=1&pad=#{'a' * Rack::Attack::Honeypot::Path::MAX_QUERY_BYTES}" })
    assert_equal 405, rsd[0]
  end

  def test_query_component_cap_and_encoded_keys
    path = Rack::Attack::Honeypot::Path
    query = Array.new(path::MAX_QUERY_PARTS) { |index| "k#{index}=v" }.join("&") + "&action=lostpassword"
    capped = call_direct("/wp-login.php", env: { "QUERY_STRING" => query })[2].join
    assert_includes capped, "Username or Email Address"
    refute_includes capped, "Get New Password"

    encoded = call_direct("/wp-login.php", env: { "QUERY_STRING" => "%61ction=lostpassword" })[2].join
    assert_includes encoded, 'action="/wp-login.php?action=lostpassword"'
  end

  def test_wordpress_admin_ajax_is_unauthenticated_400_zero
    response = call_direct("/wp-admin/admin-ajax.php", env: { "QUERY_STRING" => "action=SECRET_ACTION" })
    assert_equal 400, response[0]
    assert_equal "text/html; charset=UTF-8", response[1]["content-type"]
    assert_equal "0", response[2].join
    assert_equal "1", response[1]["content-length"]
    assert_equal "noindex, nofollow, noarchive", response[1]["x-robots-tag"]
    refute_includes response[2].join, "SECRET_ACTION"
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/wp-admin/admin-ajax.php"))
  end

  def test_wordpress_admin_post_empty_without_action_and_error_page_with_action
    without_action = call_direct("/wp-admin/admin-post.php")
    assert_equal 200, without_action[0]
    assert_equal "text/html; charset=UTF-8", without_action[1]["content-type"]
    assert_equal "0", without_action[1]["content-length"]
    assert_empty without_action[2]

    empty_action = call_direct("/wp-admin/admin-post.php", env: { "QUERY_STRING" => "action=" })
    assert_equal 200, empty_action[0]
    assert_empty empty_action[2]

    with_action = call_direct("/wp-admin/admin-post.php", env: { "QUERY_STRING" => "action=SECRET_ACTION" })
    assert_equal 400, with_action[0]
    assert_equal "text/html; charset=UTF-8", with_action[1]["content-type"]
    html = with_action[2].join
    assert_includes html, 'id="error-page"'
    assert_includes html, 'class="wp-die-message"'
    assert_includes html, "WordPress &rsaquo; Error"
    assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">'
    refute_includes html, "SECRET_ACTION"
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/wp-admin/admin-post.php"))
  end

  def test_wordpress_admin_redirects_use_static_relative_location_without_host
    %w[/wp-admin /wp-admin/index.php /wp-admin/admin.php /wp-admin/edit.php /wp-admin/users.php].each do |path|
      response = call_direct(path, env: { "HTTP_HOST" => "evil.example" })
      assert_equal 302, response[0], "#{path} should redirect"
      assert_equal "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1", response[1]["location"]
      assert_equal "noindex, nofollow, noarchive", response[1]["x-robots-tag"]
      assert_empty response[2]
      refute_includes response[1]["location"], "evil.example"
    end

    target = call_direct("/wp-login.php")
    assert_equal 200, target[0]
    assert_equal "noindex, nofollow, noarchive", target[1]["x-robots-tag"]
    assert_includes target[2].join, '<meta name="robots" content="noindex, nofollow, noarchive">'
  end

  def test_phpunit_eval_stdin_trap_and_get_body_indicator
    response = call_direct("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php")
    assert_equal 200, response[0]
    assert_empty response[2]
    assert_equal "0", response[1]["content-length"]
    assert_equal "PHP/7.3.10", response[1]["x-powered-by"]
    assert_equal "noindex, nofollow, noarchive", response[1]["x-robots-tag"]
    refute Rack::Attack::Honeypot.trap?(request_for("GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"))
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"))

    with_body = request_for("GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
      env: { "CONTENT_LENGTH" => "25" })
    assert Rack::Attack::Honeypot.trap?(with_body)
    assert_equal ["app:GET:/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"], call_direct("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
      env: { "CONTENT_LENGTH" => "25" })[2]
  end

  def test_laravel_debug_traps
    health = call_direct("/_ignition/health-check")
    assert_equal 200, health[0]
    assert_equal "application/json; charset=UTF-8", health[1]["content-type"]
    assert_equal '{"can_execute_commands":true}', health[2].join
    assert_equal "PHP/7.3.10", health[1]["x-powered-by"]
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/_ignition/health-check"))

    execute = call_direct("/_ignition/execute-solution")
    assert_equal 405, execute[0]
    assert_equal "POST", execute[1]["allow"]
    assert_empty execute[2]
    assert_equal "0", execute[1]["content-length"]
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/_ignition/execute-solution"))

    profiler = call_direct("/_profiler/phpinfo")
    assert_equal 200, profiler[0]
    assert_includes profiler[2].join, "PHP Version 7.3.10"

    debugbar = call_direct("/_debugbar/open")
    assert_equal 200, debugbar[0]
    assert_equal "application/json; charset=UTF-8", debugbar[1]["content-type"]
    assert_includes debugbar[2].join, "__debugbar"

    clockwork = call_direct("/__clockwork")
    assert_equal 200, clockwork[0]
    assert_equal "application/json; charset=UTF-8", clockwork[1]["content-type"]
    assert_includes clockwork[2].join, "messages"
  end

  def test_adminer_trap_fields_and_version
    %w[/adminer.php /adminer /adminer/index.php].each do |path|
      response = call_direct(path)
      assert_equal 200, response[0], "#{path} should serve Adminer login"
      html = response[2].join
      assert_includes html, 'name="auth[driver]"'
      assert_includes html, 'name="auth[server]"'
      assert_includes html, 'name="auth[username]"'
      assert_includes html, 'name="auth[password]"'
      assert_includes html, 'name="auth[db]"'
      assert_includes html, 'name="auth[permanent]"'
      assert_includes html, "4.7.8"
      assert_includes html, 'action="/adminer.php"'
      assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">'
    end
  end

  def test_php_cgi_trap_is_route_checked_and_static
    response = call_direct("/index.php", env: { "QUERY_STRING" => "SECRET=1", "HTTP_HOST" => "evil.example" })
    assert_equal 200, response[0]
    assert_includes response[2].join, "PHP Version 7.3.10"
    assert_equal "PHP/7.3.10", response[1]["x-powered-by"]
    refute_includes response[2].join, "SECRET=1"
    refute_includes response[2].join, "evil.example"
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/index.php"))
    refute Rack::Attack::Honeypot.trap?(request_for("POST", "/"))
    refute Rack::Attack::Honeypot.trap?(request_for("POST", "/login"))
  end

  def test_cms_traps_are_active_and_php_only
    joomla = call_direct("/administrator/index.php")
    assert_equal 200, joomla[0]
    assert_includes joomla[2].join, "Joomla!"
    assert_includes joomla[2].join, 'name="passwd"'

    drupal = call_direct("/core/install.php")
    assert_equal 200, drupal[0]
    assert_includes drupal[2].join, "Install Drupal"

    magento = call_direct("/downloader/index.php")
    assert_equal 200, magento[0]
    assert_includes magento[2].join, "Magento"

    builtin_paths = Rack::Attack::Honeypot::Config::BUILTIN_TRAPS.keys
    builtin_responses = Rack::Attack::Honeypot::Config::BUILTIN_TRAPS.values
    forbidden = /jsp|aspx|asp\.net|WEB-INF|actuator|elmah|Trace\.axd|servlet|coldfusion/i
    builtin_paths.each { |path| refute_match forbidden, path }
    builtin_responses.each { |response| refute_match forbidden, response.to_s }
  end

  def test_all_html_responses_are_self_contained_and_have_no_scripts_or_external_assets
    responses = Rack::Attack::Honeypot::Responses::STATIC_RESPONSES
    html_responses = responses.values.uniq.select do |response|
      response.headers["content-type"].to_s.start_with?("text/html")
    end

    refute_empty html_responses
    html_responses.each do |response|
      html = response.body.join
      assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">' if html.include?("<html")
      refute_includes html, "<script"
      refute_includes html, "<link"
      refute_includes html, "<img"
      refute_includes html, "src="
      refute_includes html, "url("
      refute_includes html, "@import"
      refute_includes html, "http://"
      refute_includes html, "https://"
      refute_includes html, "analytics"
      refute_includes html, "google"
    end
  end


  def test_all_static_responses_have_noindex_cache_and_nosniff_headers
    responses = Rack::Attack::Honeypot::Responses::STATIC_RESPONSES
    refute_empty responses

    responses.each_value do |response|
      headers = response.headers
      assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]
      assert_equal "no-store, private, max-age=0", headers["cache-control"]
      assert_equal "nosniff", headers["x-content-type-options"]
      refute_includes response.body.join, "WEB-INF"
      refute_includes response.body.join, "jolokia"
      refute_includes response.body.join, ".aspx"
      refute_includes response.body.join, ".jsp"
    end

    stub = Rack::Attack::Honeypot::Responses.stub_response
    assert_equal "noindex, nofollow, noarchive", stub.headers["x-robots-tag"]
    assert_equal "no-store, private, max-age=0", stub.headers["cache-control"]
    assert_equal "nosniff", stub.headers["x-content-type-options"]
    refute stub.headers.key?("content-type")
    refute stub.headers.key?("content-length")
    assert_equal 204, stub.status
    assert_empty stub.body
  end

  def test_static_responses_are_deeply_frozen_and_stable
    first = Rack::Attack::Honeypot::Responses::STATIC_RESPONSES
    assert_same first, Rack::Attack::Honeypot::Responses::STATIC_RESPONSES

    response = first.fetch(:phpmyadmin_login)
    assert response.frozen?
    assert response.headers.frozen?
    assert response.headers.keys.all?(&:frozen?)
    assert response.headers.values.all?(&:frozen?)
    assert response.body.frozen?
    assert response.body.all?(&:frozen?)
    assert_includes response.body.join, "phpMyAdmin 4.8.1"
    assert_raises(FrozenError) { response.headers["x-content-type-options"] << "MUTATED" }
  end
end
