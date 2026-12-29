require_relative "test_helper"

class PatternPackTest < HoneypotTestCase
  def request(method, path, query: "", env: {})
    request_for(method, path, query: query, env: env)
  end

  def test_known_scanner_paths_are_enabled_by_default
    %w[
      /wp-config.php
      /.env
      /app/.env
      /.git/config
      /docker-compose.yml
      /config/database.yml
      /credentials.json
      /dump.sql.gz
      /storage/logs/laravel.log
      /backup.zip
    ].each do |path|
      assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", path)), "#{path} should match"
    end

    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/login"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/real-page"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-login.php"))
  end

  def test_scanner_exact_paths_match_after_normalization_and_any_method
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php/"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "//wp-config.php//"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/docker-compose.yml/"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("POST", "/wp-config.php"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("PROPFIND", "/wp-config.php"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/index.php/%0Atest"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/index.php/%0atest"))
  end

  def test_scanner_matching_is_exact_only
    %w[
      /nested/.env.staging
      /custom/random.php.bak
      /custom/random.php~
      /index.php/%0Afoo
      /cgi-bin/php7
      /wp-admin/random.php
    ].each do |path|
      refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", path)), "#{path} should not match"
    end

    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/php-cgi.exe"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/cgi-bin/php5"))
  end

  def test_scanner_matching_is_path_only_and_ignores_queries
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/", query: "rest_route=/wp/v2/users"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/", query: "rest_route=/wp/v2/users/me"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp/v2/users"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php", query: "rest_route=/wp/v2/users"))
  end

  def test_scanner_paths_skip_overlong_paths
    overlong = "/#{'a' * (Rack::Attack::Honeypot::Path::MAX_PATH_BYTES + 1)}"
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", overlong))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "#{overlong}/.env"))
  end

  def test_known_scanner_path_skips_active_trap_paths
    Rack::Attack::Honeypot.configure do |config|
      config.add_trap("/.env", response: :generic_admin)
    end

    assert_raises(ArgumentError) do
      Rack::Attack::Honeypot.configure do |config|
        config.add_trap("/custom%2f.php", response: :generic_admin)
      end
    end
    assert trap_page?(request("GET", "/.env"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/.env"))

    Rack::Attack::Honeypot.configuration.disable_trap_path("/.env")
    refute trap_page?(request("GET", "/.env"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/.env"))
  end

  def test_disabling_scanner_path_covers_percent_escape_case_variants
    config = Rack::Attack::Honeypot.configuration
    config.disable_scanner_path("/index.php/%0a")

    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/index.php/%0a"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/index.php/%0A"))
    assert config.disabled_scanner_paths.include?("/index.php/%0a")
    assert config.disabled_scanner_paths.include?("/index.php/%0A")

    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/index.php/%0atest"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/index.php/%0Atest"))
  end

  def test_pack_data_is_frozen
    pack = Rack::Attack::Honeypot::Pack

    assert pack::EXACT_PATHS.frozen?
    assert pack::EXACT_PATHS.all?(&:frozen?)
    assert pack::EXACT_PATHS.include?("/docker-compose.yml")
    assert pack::EXACT_PATHS.include?("/storage/logs/laravel.log")
    refute pack::EXACT_PATHS.include?("/wp-login.php")

    assert pack::VARIANTS.frozen?
    assert pack::VARIANTS.values.all?(&:frozen?)
    assert_equal ["/index.php/%0a", "/index.php/%0A"], pack::VARIANTS.fetch("/index.php/%0a")
  end

  def test_pack_contains_no_java_or_asp_extensions
    pack = Rack::Attack::Honeypot::Pack

    pack::EXACT_PATHS.each do |path|
      refute_match(/\.(?:jsp|jspx|aspx|ashx|asmx|cfm)\z/i, path)
      refute_includes path, "/WEB-INF"
    end
  end
end
