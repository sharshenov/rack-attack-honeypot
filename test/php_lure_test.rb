require_relative "test_helper"
require "nokogiri"
require "json"
require "uri"

class PhpLureTest < HoneypotTestCase
  def test_phpinfo_trap_is_static_and_realistic
    response = call_direct("/phpinfo.php", env: { "QUERY_STRING" => "SECRET_MARKER=abc", "HTTP_HOST" => "evil.example" })
    status, headers, body = response
    html = body.join

    assert_equal 200, status
    assert_equal "text/html; charset=UTF-8", headers["content-type"]
    assert_equal "PHP/7.3.33", headers["x-powered-by"]
    assert_equal "noindex, nofollow, noarchive", headers["x-robots-tag"]
    assert_equal "no-store, private, max-age=0", headers["cache-control"]
    assert_includes html, "PHP Version 7.3.33"
    assert_includes html, "PHP Extension"
    assert_includes html, "System"
    assert_includes html, "Linux web01 4.19.0-16-amd64 #1 SMP Debian 4.19.171-2 x86_64"
    assert_includes html, "Server API"
    assert_includes html, "Apache 2.0 Handler"
    assert_includes html, "Apache/2.4.52 (Debian)"
    assert_includes html, "7.74.0"
    assert_includes html, "OpenSSL 1.1.1k"
    assert_includes html, "libxml Version"
    assert_includes html, "2.9.10"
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
      trap = Rack::Attack::Honeypot::Config::Trap.new("/trap", name, nil)
      get = responses.page_response(trap, { "QUERY_STRING" => "" })
      post = responses.interaction_response(trap)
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

  def test_wordpress_admin_post_is_empty_200_for_any_action
    ["", "action=", "action=SECRET_ACTION"].each do |query|
      response = call_direct("/wp-admin/admin-post.php", env: { "QUERY_STRING" => query })
      assert_equal 200, response[0]
      assert_equal "text/html; charset=UTF-8", response[1]["content-type"]
      assert_equal "0", response[1]["content-length"]
      assert_equal "PHP/7.2.12", response[1]["x-powered-by"]
      assert_equal "noindex, nofollow, noarchive", response[1]["x-robots-tag"]
      assert_empty response[2]
    end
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
    assert_equal "PHP/7.3.33", response[1]["x-powered-by"]
    assert_equal "noindex, nofollow, noarchive", response[1]["x-robots-tag"]
    refute Rack::Attack::Honeypot.trap?(request_for("GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"))
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"))

    with_body = request_for("GET", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
      env: { "CONTENT_LENGTH" => "25" })
    assert Rack::Attack::Honeypot.trap?(with_body)
    response = call_direct("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
      env: { "CONTENT_LENGTH" => "25" })
    assert_equal 403, response[0]
    assert_equal "Forbidden\n", response[2].join
  end

  def test_laravel_debug_traps
    health = call_direct("/_ignition/health-check")
    assert_equal 200, health[0]
    assert_equal "application/json; charset=UTF-8", health[1]["content-type"]
    assert_equal '{"can_execute_commands":true}', health[2].join
    assert_equal "PHP/7.3.33", health[1]["x-powered-by"]
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/_ignition/health-check"))

    execute = call_direct("/_ignition/execute-solution")
    assert_equal 405, execute[0]
    assert_equal "POST", execute[1]["allow"]
    assert_empty execute[2]
    assert_equal "0", execute[1]["content-length"]
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/_ignition/execute-solution"))

    profiler = call_direct("/_profiler/phpinfo")
    assert_equal 200, profiler[0]
    assert_includes profiler[2].join, "PHP Version 7.3.33"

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
      assert_includes html, 'action=""'
      assert_includes html, 'href="/adminer/assets/default.css?file=default.css&amp;version=4.7.8"'
      assert_includes html, "<title>Login - Adminer</title>"
      assert_includes html, 'name="lang"'
      assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">'
    end
  end

  def test_php_cgi_trap_is_route_checked_and_static
    response = call_direct("/index.php", env: { "QUERY_STRING" => "SECRET=1", "HTTP_HOST" => "evil.example" })
    assert_equal 200, response[0]
    assert_includes response[2].join, "PHP Version 7.3.33"
    assert_equal "PHP/7.3.33", response[1]["x-powered-by"]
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

    assert_includes joomla[2].join, "<title>Example Site - Administration</title>"
    assert_includes joomla[2].join, 'id="form-login"'
    assert_includes joomla[2].join, "8f2a1c4d7b9e0f3a5c6d7e8f9a0b1c2d"

    drupal = call_direct("/core/install.php")
    assert_equal 200, drupal[0]
    assert_includes drupal[2].join, "Choose language | Drupal"
    assert_includes drupal[2].join, '<span class="site-version">8.9.20</span>'
    assert_includes drupal[2].join, 'id="install-select-language-form"'
    assert_includes drupal[2].join, 'name="form_build_id"'
    assert_includes drupal[2].join, "form-8f3a2c1d9b4e7a6f5c4d3e2b1a0"

    magento = call_direct("/downloader/index.php")
    assert_equal 200, magento[0]
    assert_includes magento[2].join, "<title>Magento Installation Wizard</title>"
    assert_includes magento[2].join, "Welcome to Magento's Installation Wizard!"
    assert_includes magento[2].join, 'id="install_all"'
    assert_includes magento[2].join, "Downloader ver. 1.9.4.5"

    builtin_paths = Rack::Attack::Honeypot::Builtins::TRAPS.keys
    builtin_responses = Rack::Attack::Honeypot::Builtins::TRAPS.values
    forbidden = /jsp|aspx|asp\.net|WEB-INF|actuator|elmah|Trace\.axd|servlet|coldfusion/i
    builtin_paths.each { |path| refute_match forbidden, path }
    builtin_responses.each { |response| refute_match forbidden, response.to_s }
  end

  def test_all_html_responses_use_relative_assets_and_no_external_hosts
    responses = Rack::Attack::Honeypot::Responses::STATIC_RESPONSES
    html_responses = responses.values.uniq.select do |response|
      response.headers["content-type"].to_s.start_with?("text/html")
    end

    refute_empty html_responses
    html_responses.each do |response|
      html = response.body.join
      assert_includes html, '<meta name="robots" content="noindex, nofollow, noarchive">' if html.include?("<html")
      refute_includes html, "http://"
      refute_includes html, "https://"
      refute_includes html, "url("
      refute_includes html, "@import"
      refute_includes html, "analytics"
      refute_includes html, "google"
      refute_includes html, "localhost:180"
      refute_includes html, "172.25."
      refute_includes html, "hp-mysql"
      refute_includes html, 'src="//"'
      refute_includes html, 'href="//"'
    end

    joined = html_responses.map { |response| response.body.join }.join
    assert_includes joined, "/wp-admin/load-styles.php"
    assert_includes joined, "/adminer/assets/default.css?file=default.css&amp;version=4.7.8"
    assert_includes joined, "/phpmyadmin/js/vendor/jquery/jquery.min.js?v=4.8.1"
    assert_includes joined, "/core/themes/seven/css/theme/install-page.css"
    assert_includes joined, 'content="phpMyAdmin 4.8.1"'
    assert_includes joined, "<link"
    assert_includes joined, "<script"
    assert_includes joined, "<img"
  end

  def test_html_bodies_have_no_executable_inline_scripts_or_handlers
    Dir.glob("*.html", base: Rack::Attack::Honeypot::Responses::BODIES_DIR).each do |file|
      document = Nokogiri::HTML5(Rack::Attack::Honeypot::Responses.read_body(file))
      document.css("script").each do |script|
        next if script["src"] && script.text.strip.empty?

        assert_equal "application/json", script["type"], "#{file}:#{script.line}"
        JSON.parse(script.text)
      end
      handlers = document.xpath("//@*").select { |attribute| attribute.name.start_with?("on") }
      assert_empty handlers, file
    end
  end

  def test_form_actions_resolve_to_active_pages_from_every_builtin_alias
    config = Rack::Attack::Honeypot.configuration
    config.traps.each_value do |trap|
      origin = URI("https://example.test#{trap.path}")
      responses = Rack::Attack::Honeypot::Responses
      pages = [responses.page_response(trap, {}), responses.interaction_response(trap)]
      pages << responses.page_response(trap, { "QUERY_STRING" => "action=lostpassword" }) if trap.response == :wp_login
      pages.uniq.each do |page|
        next unless page.headers["content-type"].start_with?("text/html")

        Nokogiri::HTML5(page.body.join).css("form").each do |form|
          target = origin.merge(form["action"].to_s)
          assert_equal origin.origin, target.origin
          assert config.active_trap(target.path), "#{trap.path} submits to #{target.path}"
        end
      end
    end
  end

  def test_all_bundled_asset_urls_are_builtin_stubs
    stubs = Rack::Attack::Honeypot::Builtins::ASSET_STUBS
    checked = 0

    Rack::Attack::Honeypot::Responses::STATIC_RESPONSES.each_value do |response|
      next unless response.headers["content-type"].to_s.start_with?("text/html")

      asset_urls_for(response.body.join).each do |url|
        path = url.split("?", 2).first
        assert path.start_with?("/"), "#{url} must be absolute"
        assert_includes stubs, path, "#{url} must be registered as a built-in asset stub"
        checked += 1
      end
    end

    assert_operator checked, :>, 0
  end

  def test_phpmyadmin_aliases_reference_only_stubbed_canonical_assets
    Rack::Attack::Honeypot.configure do |config|
      config.add_builtin_asset_stubs!
    end
    config = Rack::Attack::Honeypot.configuration

    %w[/phpmyadmin /phpmyadmin/index.php /pma /pmd /phpMyAdmin /_phpmyadmin].each do |path|
      html = call_direct(path)[2].join
      asset_urls = asset_urls_for(html)

      refute_empty asset_urls
      asset_urls.each do |url|
        asset_path = url.split("?", 2).first
        assert asset_path.start_with?("/phpmyadmin/"), "#{path} references non-canonical asset #{url}"
        trap = config.active_trap(asset_path)
        assert trap&.stub?, "#{path} asset #{asset_path} must map to an active 204 stub"
      end
      assert_includes html, 'action="/phpmyadmin/index.php"'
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

    stub = Rack::Attack::Honeypot::Responses::STUB_RESPONSE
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

  private

  def asset_urls_for(html)
    html.scan(/<(?:link|script|img)\b[^>]*>/im).flat_map do |tag|
      tag.scan(/\b(?:href|src)=["']([^"']+)["']/i).flatten
    end
  end
end
