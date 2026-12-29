require_relative "test_helper"

class PredicatesTest < HoneypotTestCase
  TRAP_PATH = "/wp-login.php"

  def request(method, path = TRAP_PATH, env: {})
    request_for(method, path, env: env)
  end

  def test_trap_page_is_true_only_for_bodyless_get_and_head
    assert trap_page?(request("GET"))
    assert trap_page?(request("HEAD"))
    refute trap_page?(request("POST"))
    refute trap_page?(request("OPTIONS"))
    refute trap_page?(request("GET", env: { "CONTENT_LENGTH" => "5" }))
    refute trap_page?(request("GET", env: { "HTTP_TRANSFER_ENCODING" => "chunked" }))
  end

  def test_trap_trigger_covers_non_viewing_and_unusual_methods
    %w[POST PUT PATCH DELETE TRACE CONNECT PROPFIND MKCOL COPY MOVE LOCK UNLOCK PURGE FOOBAR].each do |method|
      assert Rack::Attack::Honeypot.trap?(request(method)), "#{method} should trigger trap"
    end

    refute Rack::Attack::Honeypot.trap?(request("GET"))
    refute Rack::Attack::Honeypot.trap?(request("HEAD"))
    refute Rack::Attack::Honeypot.trap?(request("OPTIONS"))
  end

  def test_get_and_head_with_body_indicator_trigger_trap
    assert Rack::Attack::Honeypot.trap?(request("GET", env: { "CONTENT_LENGTH" => "15" }))
    assert Rack::Attack::Honeypot.trap?(request("GET", env: { "HTTP_TRANSFER_ENCODING" => "chunked" }))
    assert Rack::Attack::Honeypot.trap?(request("HEAD", env: { "CONTENT_LENGTH" => "1" }))
    refute Rack::Attack::Honeypot.trap?(request("GET", env: { "CONTENT_LENGTH" => "0" }))
    assert Rack::Attack::Honeypot.trap?(request("GET", env: { "CONTENT_LENGTH" => "invalid" }))
  end

  def test_conflicting_or_empty_content_length_headers_fail_closed
    conflicts = [
      { "CONTENT_LENGTH" => "0", "HTTP_CONTENT_LENGTH" => "1" },
      { "CONTENT_LENGTH" => "1", "HTTP_CONTENT_LENGTH" => "0" },
      { "CONTENT_LENGTH" => "0", "HTTP_CONTENT_LENGTH" => "00" },
      { "CONTENT_LENGTH" => "" },
      { "CONTENT_LENGTH" => "0", "HTTP_TRANSFER_ENCODING" => "" }
    ]
    conflicts.each do |env|
      assert Rack::Attack::Honeypot.trap?(request("GET", env: env)), "#{env.inspect} should trigger trap"
      refute trap_page?(request("GET", env: env)), "#{env.inspect} must not serve page"
    end
  end

  def test_trap_is_path_and_configured_method_scoped
    refute Rack::Attack::Honeypot.trap?(request("POST", "/real-page"))
    refute Rack::Attack::Honeypot.trap?(request("DELETE", "/login"))
    refute Rack::Attack::Honeypot.trap?(request("POST", "/wp-login.php.bak"))
    assert Rack::Attack::Honeypot.trap?(request("POST", "/phpmyadmin/"))
    assert Rack::Attack::Honeypot.trap?(request("POST", "/admin.php"))
    assert Rack::Attack::Honeypot.trap?(request("POST", "/xmlrpc.php"))
  end

  def test_path_normalization_matches_duplicate_and_trailing_slashes
    assert Rack::Attack::Honeypot.trap?(request("POST", "//wp-login.php//"))
    assert trap_page?(request("GET", "/phpmyadmin/"))
    assert Rack::Attack::Honeypot.trap?(request("POST", "/phpmyadmin/setup/index.php/"))
  end

  def test_per_trap_trigger_method_override
    Rack::Attack::Honeypot.configure do |config|
      config.add_trap("/custom.php", response: :generic_admin, trigger_methods: %w[POST PUT])
    end

    assert Rack::Attack::Honeypot.trap?(request("POST", "/custom.php"))
    assert Rack::Attack::Honeypot.trap?(request("PUT", "/custom.php"))
    refute Rack::Attack::Honeypot.trap?(request("DELETE", "/custom.php"))
    refute Rack::Attack::Honeypot.trap?(request("GET", "/custom.php"))
    refute Rack::Attack::Honeypot.trap?(request("OPTIONS", "/custom.php"))
  end

  def test_viewing_methods_cannot_include_mutating_methods
    config = Rack::Attack::Honeypot.configuration
    assert_raises(ArgumentError) { config.viewing_methods = %w[GET POST] }
    config.viewing_methods = %w[GET]
    refute trap_page?(request("HEAD"))
    assert Rack::Attack::Honeypot.trap?(request("HEAD"))
  end

  def test_viewing_policy_takes_precedence_over_overlapping_trigger_methods
    config = Rack::Attack::Honeypot.configuration
    config.add_trap("/custom", response: :generic_admin, trigger_methods: [:get, :head, :post])

    %w[GET HEAD].each do |method|
      view = request(method, "/custom").env
      assert config.trap_match(view).page?
      refute config.trap?(view)
      interaction = request(method, "/custom", env: { "CONTENT_LENGTH" => "1" }).env
      assert config.trap_match(interaction).interaction?
      assert config.trap?(interaction)
    end
    assert config.trap?(request("POST", "/custom").env)
    refute config.trap?(request("PUT", "/custom").env)
    assert_nil config.trap_match(request("PUT", "/custom").env)
  end

  def test_stub_paths_are_trap_paths_but_only_for_non_viewing_methods
    Rack::Attack::Honeypot.configure do |config|
      config.add_asset_stub("/assets/style.css")
    end

    assert trap_page?(request("GET", "/assets/style.css"))
    refute Rack::Attack::Honeypot.trap?(request("GET", "/assets/style.css"))
    assert Rack::Attack::Honeypot.trap?(request("POST", "/assets/style.css"))
    assert Rack::Attack::Honeypot.trap?(request("GET", "/assets/style.css", env: { "CONTENT_LENGTH" => "3" }))
  end

  def test_request_paths_are_bounded_before_matching
    path = "/#{'a' * (Rack::Attack::Honeypot::Path::MAX_PATH_BYTES + 1)}"
    refute Rack::Attack::Honeypot.trap?(request("POST", path))
    refute trap_page?(request("GET", path))

    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "#{path}/.env"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", path))
  end

  def test_request_query_is_bounded_before_conversion
    path = Rack::Attack::Honeypot::Path
    oversized = "action=lostpassword&pad=#{'a' * (path::MAX_QUERY_BYTES + 1)}"
    assert_same path::EMPTY_QUERY, path.request_query({ "QUERY_STRING" => oversized })
    assert_equal false, path.query_has_key?(oversized, "action")

    bounded = path.request_query({ "QUERY_STRING" => "action=x" })
    assert_equal Encoding::BINARY, bounded.encoding
    assert_equal true, path.query_has_key?(bounded, "action")
  end

  def test_sentinel_paths_and_methods_cannot_be_configured
    path = Rack::Attack::Honeypot::Path
    config = Rack::Attack::Honeypot.configuration
    assert_raises(ArgumentError) do
      config.add_trap(path::OVERLONG_PATH, response: :generic_admin)
    end
    assert_raises(ArgumentError) do
      config.add_asset_stub("/assets/bad\u0000.css")
    end
    assert_raises(ArgumentError) { config.safe_methods = [path::OVERSIZED_METHOD] }
    assert_raises(ArgumentError) { config.safe_methods = ["A" * (path::MAX_METHOD_BYTES + 1)] }
    assert_raises(ArgumentError) do
      config.add_trap("/custom.php", response: :generic_admin, trigger_methods: [path::OVERSIZED_METHOD])
    end
    assert_raises(ArgumentError) do
      config.safe_methods = ["GE\xFFT".dup.force_encoding(Encoding::UTF_8)]
    end
    assert_raises(ArgumentError) { config.safe_methods = ["GET\n"] }
    assert_raises(ArgumentError) { config.safe_methods = ["G\u00C9T"] }
  end

  def test_config_path_mutators_validate_and_normalize
    path = Rack::Attack::Honeypot::Path
    config = Rack::Attack::Honeypot.configuration

    assert_raises(ArgumentError) { config.allow_collision("/x\u0000y") }
    assert_raises(ArgumentError) { config.allow_collision("missing-leading-slash") }
    assert_raises(ArgumentError) { config.allow_collision(path::OVERLONG_PATH) }
    assert_raises(ArgumentError) { config.disable_trap_path(path::OVERLONG_PATH) }
    assert_raises(ArgumentError) do
      config.disable_scanner_path("/#{'a' * (path::MAX_PATH_BYTES + 1)}")
    end
    assert_raises(ArgumentError) do
      config.allow_collision("/\xFF".dup.force_encoding(Encoding::UTF_8))
    end

    config.allow_collision("//wp-login.php//")
    config.disable_scanner_path("//wp-config.php//")
    assert config.allow_collisions.include?("/wp-login.php")
    assert config.disabled_scanner_paths.include?("/wp-config.php")
  end

  def test_invalid_encoding_request_paths_fail_closed
    path = Rack::Attack::Honeypot::Path
    invalid = "/\xFF".dup.force_encoding(Encoding::UTF_8)
    utf16 = "/wp-login.php".encode(Encoding::UTF_16LE)
    [invalid, utf16].each do |bad_path|
      request = Rack::Request.new(
        "REQUEST_METHOD" => "GET",
        "PATH_INFO" => bad_path,
        "rack.input" => StringIO.new("")
      )
      assert_equal path::OVERLONG_PATH, path.request_path(request.env)
      refute Rack::Attack::Honeypot.trap?(request)
      refute trap_page?(request)

      refute Rack::Attack::Honeypot.known_scanner_path?(request)
    end
    assert_raises(ArgumentError) { path.normalize(invalid) }
  end

  def test_utf16_query_strings_do_not_raise_in_query_or_scanner_predicates
    query = "a".encode(Encoding::UTF_16LE)
    env = Rack::MockRequest.env_for("/", method: "GET", input: String.new)
    env["QUERY_STRING"] = query

    assert_equal false, Rack::Attack::Honeypot.known_scanner_path?(Rack::Request.new(env))
    path = Rack::Attack::Honeypot::Path
    assert_equal false, path.query_has_key?(query, "a")
    assert_nil path.query_value(query, "action")
  end

  def test_oversized_method_and_content_length_headers_are_bounded
    path = Rack::Attack::Honeypot::Path
    long_method = "A" * (path::MAX_METHOD_BYTES + 1)
    env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    env["REQUEST_METHOD"] = long_method
    request = Rack::Request.new(env)
    assert_equal true, Rack::Attack::Honeypot.trap?(request)
    assert_equal false, trap_page?(request)

    long_zero_length = "0" * (path::MAX_CONTENT_LENGTH_BYTES + 1)
    env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    env["CONTENT_LENGTH"] = long_zero_length
    request = Rack::Request.new(env)
    assert_equal true, Rack::Attack::Honeypot.trap?(request)
    assert_equal false, trap_page?(request)
  end

  def test_query_scanning_is_component_capped_and_decodes_candidate_keys
    path = Rack::Attack::Honeypot::Path
    capped = Array.new(path::MAX_QUERY_PARTS) { |index| "k#{index}=v" }.join("&")
    query = "#{capped}&action=lostpassword"
    assert_operator query.bytesize, :<=, path::MAX_QUERY_BYTES
    assert_equal false, path.query_has_key?(query, "action")

    assert_equal true, path.query_has_key?("%61ction=lostpassword", "action")
    assert_equal "lostpassword", path.query_value("%61ction=lost%70assword", "action")
  end

  def test_invalid_percent_decoded_query_components_fail_closed
    path = Rack::Attack::Honeypot::Path

    assert_nil path.query_value("action=%FF", "action")
    assert_nil path.query_value("action=lostpassword%FF", "action")
    assert_equal false, path.query_has_key?("%FF=1", "action")
  end

  def test_invalid_encoding_method_and_headers_fail_closed
    env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    env["REQUEST_METHOD"] = "GE\xFFT".dup.force_encoding(Encoding::UTF_8)
    request = Rack::Request.new(env)
    assert Rack::Attack::Honeypot.trap?(request)
    refute trap_page?(request)

    env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    env["CONTENT_LENGTH"] = "1\xFF".dup.force_encoding(Encoding::UTF_8)
    request = Rack::Request.new(env)
    assert Rack::Attack::Honeypot.trap?(request)
    refute trap_page?(request)

    env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
    env["QUERY_STRING"] = "action=\xFF".dup.force_encoding(Encoding::UTF_8)
    assert trap_page?(Rack::Request.new(env))
    assert_nil Rack::Attack::Honeypot::Path.query_value("\xFF=\xFE".dup.force_encoding(Encoding::UTF_8), "action")
  end

  def test_request_path_is_repeatable_without_mutating_env
    path = Rack::Attack::Honeypot::Path
    env = { "PATH_INFO" => "//wp-login.php//", "REQUEST_METHOD" => "GET" }
    snapshot = env.dup
    assert_equal "/wp-login.php", path.request_path(env)
    assert_equal "/wp-login.php", path.request_path(env)
    assert_equal snapshot, env

    env["PATH_INFO"] = "/admin.php"
    assert_equal "/admin.php", path.request_path(env)
  end

  def test_classify_distinguishes_pages_interactions_and_scanners
    assert_nil Rack::Attack::Honeypot.classify(request("GET", "/real-page"))
    assert_equal :trap_page, Rack::Attack::Honeypot.classify(request("GET"))
    assert_equal :trap_interaction, Rack::Attack::Honeypot.classify(request("POST"))
    assert_equal :trap_interaction, Rack::Attack::Honeypot.classify(request("GET", env: { "CONTENT_LENGTH" => "1" }))
    assert_equal :scanner, Rack::Attack::Honeypot.classify(request("GET", "/wp-config.php"))
    assert_nil Rack::Attack::Honeypot.classify(request("OPTIONS"))
  end

  def test_classify_reports_registered_builtin_asset_stubs_as_trap_pages
    stub_path = "/wp-admin/load-styles.php"
    assert_nil Rack::Attack::Honeypot.classify(request("GET", stub_path))

    Rack::Attack::Honeypot.configuration.add_builtin_asset_stubs!

    assert_equal :trap_page, Rack::Attack::Honeypot.classify(request("GET", stub_path))
  end

  def test_specialized_predicates_match_classifier_across_trap_and_scanner_inputs
    config = Rack::Attack::Honeypot.configure do |current|
      current.add_builtin_asset_stubs!
      current.disable_scanner_path("/wp-config.php")
      current.disable_trap_path("/admin.php")
    end
    paths = (
      config.traps.keys +
      Rack::Attack::Honeypot::Pack::EXACT_PATHS.to_a +
      ["/real-page"]
    ).uniq
    variants = [
      ["GET", {}],
      ["HEAD", {}],
      ["GET", { "CONTENT_LENGTH" => "1" }],
      ["POST", {}],
      ["OPTIONS", {}]
    ]

    paths.each do |path|
      variants.each do |method, env|
        request = request_for(method, path, env: env)
        match = Rack::Attack::Honeypot.classify(request)
        label = "#{method} #{path}"

        assert_equal match == :trap_interaction, Rack::Attack::Honeypot.trap?(request), "#{label} trap?"
        assert_equal match == :scanner, Rack::Attack::Honeypot.known_scanner_path?(request), "#{label} scanner?"

        trap_match = config.trap_match(request.env)
        trap_outcome = trap_match && (trap_match.page? ? :trap_page : :trap_interaction)
        expected_trap_outcome = match == :scanner ? nil : match
        if expected_trap_outcome.nil?
          assert_nil trap_outcome, "#{label} trap_match"
        else
          assert_equal expected_trap_outcome, trap_outcome, "#{label} trap_match"
        end
      end
    end
  end

  def test_classify_prefers_active_trap_paths_over_scanner_paths
    Rack::Attack::Honeypot.configure do |config|
      config.add_trap("/.env", response: :generic_admin)
    end

    assert_equal :trap_page, Rack::Attack::Honeypot.classify(request("GET", "/.env"))
    assert_equal :trap_interaction, Rack::Attack::Honeypot.classify(request("POST", "/.env"))
    assert_nil Rack::Attack::Honeypot.classify(request("OPTIONS", "/.env"))
    refute Rack::Attack::Honeypot.known_scanner_path?(request("GET", "/.env"))
  end

  def test_predicates_return_strict_booleans
    assert_equal true, trap_page?(request("GET"))
    assert_equal false, Rack::Attack::Honeypot.trap?(request("GET"))
    assert_equal false, trap_page?(request("POST"))
    assert_equal false, Rack::Attack::Honeypot.trap?(request("GET", "/real-page"))
    assert_equal false, Rack::Attack::Honeypot::Path.body_indicator?({})
    assert_equal false, Rack::Attack::Honeypot::Path.query_has_key?("a=1", "b")
    assert_equal true, Rack::Attack::Honeypot::Path.query_has_key?("a=1&b=2", "b")
    assert_nil Rack::Attack::Honeypot::Path.query_value("a=1", "b")
  end
end
