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

  def test_query_fullpaths_match_wordpress_rest_probes
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/", query: "rest_route=/wp/v2/users"))
    assert Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/", query: "rest_route=/wp/v2/users/me"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/", query: "page=2"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp/v2/users"))
  end

  def test_scanner_paths_skip_overlong_paths_and_queries
    overlong = "/#{'a' * (Rack::Attack::Honeypot::Path::MAX_PATH_BYTES + 1)}"
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", overlong))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "#{overlong}/.env"))

    oversized_query = "rest_route=/wp/v2/users&pad=#{'a' * (Rack::Attack::Honeypot::Path::MAX_QUERY_BYTES + 1)}"
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/", query: oversized_query))
  end

  def test_dry_run_logs_scanner_matches_without_blocking
    logger = StringLogger.new
    matches = []
    Rack::Attack::Honeypot.configure do |config|
      config.dry_run = true
      config.logger = logger
      config.on_match = ->(match) { matches << match }
    end

    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php", env: { "REMOTE_ADDR" => "198.51.100.9" }))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/docker-compose.yml", env: { "REMOTE_ADDR" => "198.51.100.9" }))

    assert_includes logger.to_s, "dry-run scanner match path=/wp-config.php"
    assert_includes logger.to_s, "dry-run scanner match path=/docker-compose.yml"
    assert_equal [
      { kind: "scanner", path: "/wp-config.php", ip: "198.51.100.9" },
      { kind: "scanner", path: "/docker-compose.yml", ip: "198.51.100.9" }
    ], matches
  end

  def test_dry_run_log_escapes_control_bytes_and_truncates_values
    logger = StringLogger.new
    matches = []
    config = Rack::Attack::Honeypot.configuration
    config.dry_run = true
    config.logger = logger
    config.on_match = ->(match) { matches << match }

    path = "/wp-config.php\r\x1b[31m#{'a' * 400}"
    request = request("GET", "/wp-config.php", env: { "REMOTE_ADDR" => "198.51.100.9" })
    Rack::Attack::Honeypot::DryRun.log_match(request, path, logger: logger, on_match: config.on_match)

    message = logger.messages.first
    refute_includes message, "\r"
    refute_includes message, "\x1b"
    assert_includes message, "\\x0D"
    assert_includes message, "\\x1B"
    assert_includes message, "...[truncated]"
    assert_includes message, "ip=198.51.100.9"

    callback_path = matches.first[:path]
    refute_includes callback_path, "\r"
    refute_includes callback_path, "\x1b"
    assert_includes callback_path, "\\x0D"
    assert_includes callback_path, "\\x1B"
    assert_includes callback_path, "...[truncated]"
  end

  def test_dry_run_fullpath_match_logs_and_callbacks_with_fullpath
    logger = StringLogger.new
    matches = []
    Rack::Attack::Honeypot.configure do |config|
      config.dry_run = true
      config.logger = logger
      config.on_match = ->(match) { matches << match }
    end

    refute Rack::Attack::Honeypot.known_scanner_path?(
      request("GET", "/", query: "rest_route=/wp/v2/users", env: { "REMOTE_ADDR" => "198.51.100.9" })
    )

    assert_includes logger.to_s, "dry-run scanner match path=/?rest_route=/wp/v2/users"
    assert_equal [
      { kind: "scanner", path: "/?rest_route=/wp/v2/users", ip: "198.51.100.9" }
    ], matches
  end

  def test_dry_run_logging_uses_bounded_non_throwing_ip_handling
    path = Rack::Attack::Honeypot::Path
    logger = StringLogger.new
    matches = []
    Rack::Attack::Honeypot.configure do |config|
      config.dry_run = true
      config.logger = logger
      config.on_match = ->(match) { matches << match }
    end

    env = { "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => "198.51.100.9" }
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php", env: env))
    assert_equal "198.51.100.9", matches.last[:ip]
    assert_includes logger.to_s, "ip=198.51.100.9"

    invalid_forwarded = "1.2.3.4\xFF".dup.force_encoding(Encoding::UTF_8)
    env = { "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => invalid_forwarded }
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php", env: env))
    assert_equal "127.0.0.1", matches.last[:ip]
    assert_includes logger.to_s, "ip=127.0.0.1"

    huge_forwarded = "1.2.3.4,#{'a' * (path::MAX_IP_HEADER_BYTES + 1)}"
    env = { "REMOTE_ADDR" => "127.0.0.1", "HTTP_X_FORWARDED_FOR" => huge_forwarded }
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php", env: env))
    assert_equal "127.0.0.1", matches.last[:ip]

    env = { "REMOTE_ADDR" => "a" * (path::MAX_IP_BYTES + 1) }
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/wp-config.php", env: env))
    assert_nil matches.last[:ip]
  end

  def test_pack_data_is_frozen_and_provenance_is_recorded
    pack = Rack::Attack::Honeypot::Pack

    assert pack::EXACT_PATHS.frozen?
    assert pack::EXACT_PATHS.all?(&:frozen?)
    assert pack::FULL_PATHS.frozen?
    assert pack::EXACT_PATHS.include?("/docker-compose.yml")
    assert pack::EXACT_PATHS.include?("/storage/logs/laravel.log")
    refute pack::EXACT_PATHS.include?("/wp-login.php")
    assert pack::PROVENANCE.frozen?
    assert_includes pack::PROVENANCE.keys, "SecLists"
    assert_includes pack::PROVENANCE.keys, "projectdiscovery/nuclei-templates"
    assert_includes pack::PROVENANCE.keys, "Oxyconit/url_ban_list"
    assert_includes pack::PROVENANCE.keys, "fleet log review"
    assert_equal "MIT", pack::PROVENANCE["SecLists"][:license]
    assert_equal "MIT", pack::PROVENANCE["projectdiscovery/nuclei-templates"][:license]
  end

  def test_pack_contains_no_java_or_asp_extensions
    pack = Rack::Attack::Honeypot::Pack

    pack::EXACT_PATH_LIST.each do |path|
      refute_match(/\.(?:jsp|jspx|aspx|ashx|asmx|cfm)\z/i, path)
      refute_includes path, "/WEB-INF"
    end
    pack::FULL_PATH_LIST.each do |fullpath|
      refute_match(/\.(?:jsp|jspx|aspx|ashx|asmx|cfm)\z/i, fullpath)
      refute_includes fullpath, "/WEB-INF"
    end
  end
end
