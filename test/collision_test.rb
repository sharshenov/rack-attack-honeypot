require_relative "test_helper"

class FakeRoutingError < StandardError; end
class CollisionErrorsController < ActionController::Base; end

class FakeRoutes
  attr_reader :lookups

  def initialize(&resolver)
    @resolver = resolver
    @lookups = []
  end

  def recognize_path(path, env = {})
    method = env[:method] || env["method"]
    @lookups << [path, method]
    @resolver.call(path, method)
  end
end

class CollisionTest < HoneypotTestCase
  def test_route_and_public_file_collisions_disable_only_conflicting_targets
    Dir.mktmpdir do |public_dir|
      File.write(File.join(public_dir, "docker-compose.yml"), "synthetic")
      File.write(File.join(public_dir, "wp-config.php"), "synthetic")

      logger = StringLogger.new
      routes = FakeRoutes.new do |path, _method|
        case path
        when "/wp-login.php"
          { controller: "sessions", action: "new" }
        when "/pma"
          { controller: "pma", action: "login" }
        when "/admin.php"
          { controller: "application", action: "not_found", path: "admin.php" }
        else
          nil
        end
      end

      result = Rack::Attack::Honeypot.check_route_collisions!(
        routes: routes,
        public_path: public_dir,
        logger: logger
      )
      details = result.collisions.map { |collision| [collision.kind, collision.path, collision.detail] }

      refute_includes details, [:trap, "/admin.php", "route matched (GET)"]
      assert_includes details, [:trap, "/wp-login.php", "route matched (GET)"]
      assert_includes details, [:trap, "/pma", "route matched (GET)"]
      assert_includes details, [:scanner, "/wp-config.php", "public file exists"]
      assert_includes details, [:scanner, "/docker-compose.yml", "public file exists"]

      config = Rack::Attack::Honeypot.configuration
      refute config.active_trap("/wp-login.php")
      refute config.active_trap("/pma")
      assert config.active_trap("/admin.php")
      refute Rack::Attack::Honeypot.trap?(request_for("POST", "/wp-login.php"))
      assert Rack::Attack::Honeypot.trap?(request_for("POST", "/admin.php"))
      refute Rack::Attack::Honeypot.known_scanner_path?(request_for("GET", "/wp-config.php"))
      refute Rack::Attack::Honeypot.known_scanner_path?(request_for("GET", "/docker-compose.yml"))

      assert_includes logger.to_s, "disabled trap /wp-login.php"
      assert_includes logger.to_s, "disabled scanner /wp-config.php"
      assert_includes logger.to_s, "disabled scanner /docker-compose.yml"

      middleware = Rack::Attack::Honeypot::Middleware.new(->(_env) { [200, {}, ["app"]] })
      env = Rack::MockRequest.env_for("/wp-login.php", method: "GET", input: String.new)
      assert_equal ["app"], middleware.call(env)[2]
    end
  end

  def test_real_rails_catch_all_skips_dotted_and_encoded_targets_but_not_dynamic_routes
    config = Rack::Attack::Honeypot.configuration
    config.add_builtin_asset_stubs!
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      get "/:slug", to: "collision_errors#not_found", constraints: { slug: /pma/ }
      get "*path", to: "collision_errors#not_found"
    end
    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    assert_equal ["/pma"], result.collisions.map(&:path)
    assert config.active_trap("/admin.php")
    assert config.active_trap("/wp-admin/load-styles.php")
  end

  def test_explicit_not_found_catch_all_is_skipped_and_dynamic_route_is_flagged
    logger = StringLogger.new
    routes = FakeRoutes.new do |path, _method|
      case path
      when "/admin.php"
        { controller: "application", action: "not_found", path: path.delete_prefix("/") }
      when "/xmlrpc.php"
        { controller: "fallback", action: "method_not_allowed", path: "xmlrpc.php" }
      when "/pma"
        { controller: "pages", action: "show", slug: "pma" }
      when "/phpmyadmin"
        { controller: "application", action: "not_found", path: "prefix-phpmyadmin-suffix" }
      else
        nil
      end
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: logger)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }

    refute_includes details.map(&:first), "/admin.php"
    refute_includes details.map(&:first), "/xmlrpc.php"
    assert_includes details, ["/pma", "route matched (GET)"]
    assert_includes details, ["/phpmyadmin", "route matched (GET)"]
    config = Rack::Attack::Honeypot.configuration
    assert config.active_trap("/admin.php")
    assert config.active_trap("/xmlrpc.php")
    refute config.active_trap("/pma")
    refute config.active_trap("/phpmyadmin")
    assert_includes logger.to_s, "disabled trap /pma"
  end


  def test_asset_stubs_are_route_and_public_file_checked
    Dir.mktmpdir do |public_dir|
      FileUtils.mkdir_p(File.join(public_dir, "assets"))
      File.write(File.join(public_dir, "assets", "theme.css"), "synthetic")
      logger = StringLogger.new
      Rack::Attack::Honeypot.configure do |config|
        config.add_asset_stub("/assets/theme.css")
        config.add_asset_stub("/assets/route-stub.css")
        config.add_asset_stub("/assets/stub.css")
      end
      routes = FakeRoutes.new do |path, _method|
        { controller: "assets", action: "show" } if path == "/assets/route-stub.css"
      end

      result = Rack::Attack::Honeypot.check_route_collisions!(
        routes: routes,
        public_path: public_dir,
        logger: logger
      )
      details = result.collisions.map { |collision| [collision.kind, collision.path, collision.detail] }
      assert_includes details, [:trap, "/assets/theme.css", "public file exists"]
      assert_includes details, [:trap, "/assets/route-stub.css", "route matched (GET)"]
      refute Rack::Attack::Honeypot.configuration.active_trap("/assets/theme.css")
      refute Rack::Attack::Honeypot.configuration.active_trap("/assets/route-stub.css")
      assert Rack::Attack::Honeypot.configuration.active_trap("/assets/stub.css")
      refute Rack::Attack::Honeypot.trap_page?(request_for("GET", "/assets/theme.css"))
      assert Rack::Attack::Honeypot.trap_page?(request_for("GET", "/assets/stub.css"))
    end
  end

  def test_unrelated_route_lookup_error_is_re_raised_without_clearing_previous_disables
    routes = FakeRoutes.new do |path, _method|
      { controller: "sessions", action: "new" } if path == "/wp-login.php"
    end
    Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    refute Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")

    failing = FakeRoutes.new do |_path, _method|
      raise RuntimeError, "database not found"
    end
    assert_raises(RuntimeError) { Rack::Attack::Honeypot.check_route_collisions!(routes: failing, logger: StringLogger.new) }
    refute Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
  end

  def test_route_lookup_errors_that_mean_no_route_are_treated_as_misses
    routes = FakeRoutes.new do |path, _method|
      raise FakeRoutingError, "No route matches #{path}"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes)
    assert_empty result.collisions
    assert Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
  end

  def test_missing_controller_routing_errors_count_as_route_collisions
    routes = FakeRoutes.new do |path, _method|
      if path == "/wp-login.php"
        raise FakeRoutingError, "A route matches \"/wp-login.php\", but references missing controller: MissingController"
      end
      raise FakeRoutingError, "No route matches #{path}"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }
    assert_includes details, ["/wp-login.php", "route matched (GET)"]
    refute Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
  end

  def test_real_rails_missing_controller_routing_error_is_detected
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      get "/wp-login.php", to: "missing_honeypot_controller#new"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }
    assert_includes details, ["/wp-login.php", "route matched (GET)"]
  end

  def test_head_only_routes_are_collision_checked
    routes = FakeRoutes.new do |path, method|
      { controller: "sessions", action: "new" } if path == "/wp-login.php" && method == "HEAD"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }
    assert_includes details, ["/wp-login.php", "route matched (HEAD)"]
    refute Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
  end

  def test_real_rails_head_only_route_is_collision_checked
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      match "/wp-login.php", to: "missing_head_controller#new", via: :head
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }
    assert_includes details, ["/wp-login.php", "route matched (HEAD)"]
  end

  def test_manual_disables_are_preserved_and_skipped_by_collision_checks
    config = Rack::Attack::Honeypot.configure do |current|
      current.disable_trap_path("/wp-login.php")
      current.disable_trap_path("/admin.php")
      current.disable_scanner_path("/wp-config.php")
      current.disable_scanner_fullpath("/?rest_route=/wp/v2/users")
      Rack::Attack::Honeypot::Pack::FULL_PATHS.each do |fullpath|
        next if fullpath == "/?rest_route=/wp/v2/users"

        current.allow_collision_fullpath(fullpath)
      end
    end
    logger = StringLogger.new
    routes = FakeRoutes.new do |path, _method|
      case path
      when "/wp-login.php"
        { controller: "sessions", action: "new" }
      when "/wp-config.php"
        { controller: "config", action: "show" }
      when "/"
        { controller: "home", action: "index" }
      end
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: logger)
    details = result.collisions.map { |collision| [collision.kind, collision.path, collision.fullpath] }

    refute_includes details.map { |item| item.first(2) }, [:trap, "/wp-login.php"]
    refute_includes details.map { |item| item.first(2) }, [:scanner, "/wp-config.php"]
    refute_includes details, [:scanner_fullpath, "/", "/?rest_route=/wp/v2/users"]
    refute config.active_trap("/wp-login.php")
    refute config.active_trap("/admin.php")
    refute Rack::Attack::Honeypot.known_scanner_path?(request_for("GET", "/wp-config.php"))
    refute Rack::Attack::Honeypot.known_scanner_path?(
      request_for("GET", "/", query: "rest_route=/wp/v2/users")
    )
    assert_empty logger.messages
  end

  def test_reset_collision_disables_preserves_manual_disables
    config = Rack::Attack::Honeypot.configure do |current|
      current.disable_trap_path("/admin.php")
    end
    routes = FakeRoutes.new do |path, _method|
      { controller: "sessions", action: "new" } if path == "/wp-login.php"
    end

    Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    refute config.active_trap("/wp-login.php")

    config.reset_collision_disables!
    assert config.active_trap("/wp-login.php")
    refute config.active_trap("/admin.php")
  end

  def test_allow_collision_keeps_target_enabled
    logger = StringLogger.new
    Rack::Attack::Honeypot.configure do |config|
      config.allow_collision("/wp-login.php")
      config.logger = logger
    end
    routes = FakeRoutes.new do |path, _method|
      { controller: "sessions", action: "new" } if path == "/wp-login.php"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: logger)
    assert_empty result.collisions
    assert Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
    assert Rack::Attack::Honeypot.trap?(request_for("POST", "/wp-login.php"))
    assert_empty logger.messages
  end

  def test_allow_collision_fullpath_keeps_only_that_query_target_enabled
    Rack::Attack::Honeypot.configure do |config|
      config.allow_collision_fullpath("/?rest_route=/wp/v2/users")
    end
    routes = FakeRoutes.new do |path, _method|
      { controller: "home", action: "index" } if path == "/"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.kind, collision.fullpath] }

    assert_includes details, [:scanner_fullpath, "/?rest_route=/wp/v2/users/me"]
    assert Rack::Attack::Honeypot.known_scanner_path?(
      request_for("GET", "/", query: "rest_route=/wp/v2/users")
    )
    refute Rack::Attack::Honeypot.known_scanner_path?(
      request_for("GET", "/", query: "rest_route=/wp/v2/users/me")
    )
  end

  def test_query_fullpath_route_collision_disables_colliding_fullpaths
    logger = StringLogger.new
    routes = FakeRoutes.new do |path, _method|
      { controller: "home", action: "index" } if path == "/"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: logger)
    fullpath_collisions = result.collisions.select { |collision| collision.kind == :scanner_fullpath }
    fullpaths = Rack::Attack::Honeypot::Pack::FULL_PATHS
    assert_equal fullpaths.length, fullpath_collisions.size

    fullpaths.each do |fullpath|
      path, query = fullpath.split("?", 2)
      refute Rack::Attack::Honeypot.known_scanner_path?(request_for("GET", path, query: query)),
        "#{fullpath} should be disabled by the root route collision"
    end
  end

  def test_disabled_scanner_path_excludes_its_query_variants_from_preflight
    config = Rack::Attack::Honeypot.configuration
    config.disable_scanner_path("/")
    routes = FakeRoutes.new { |path, _| { controller: "home", action: "index" } if path == "/" }

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    assert_empty result.collisions
    refute_includes routes.lookups.map(&:first), "/"
    assert_empty config.disabled_scanner_fullpaths
    refute config.known_scanner_path?(request_for("GET", "/?rest_route=/wp/v2/users"))
  end

  def test_collision_check_covers_all_traps_and_exact_scanner_targets
    routes = FakeRoutes.new do |_path, _method|
      nil
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes)
    assert_empty result.collisions
    expected = Rack::Attack::Honeypot::Builtins::TRAPS.size +
      Rack::Attack::Honeypot::Pack::EXACT_PATH_LIST.size +
      Rack::Attack::Honeypot::Pack::FULL_PATH_LIST.size
    assert_equal expected, result.checked

    looked_up_paths = routes.lookups.map(&:first).uniq
    assert_includes looked_up_paths, "/wp-config.php"
    assert_includes looked_up_paths, "/docker-compose.yml"
    refute_includes looked_up_paths, "/custom-random.php.bak"
    refute_includes looked_up_paths, "/nested/.env.staging"
    assert_equal Rack::Attack::Honeypot::Collision::RECOGNITION_METHODS.length * result.checked, routes.lookups.length
  end

  def test_public_path_traversal_candidates_are_not_flagged_as_files
    Dir.mktmpdir do |public_dir|
      File.write(File.join(public_dir, "secret.txt"), "synthetic")
      Rack::Attack::Honeypot.configure do |config|
        config.add_trap("/../secret.txt", response: :generic_admin)
      end
      routes = FakeRoutes.new { |_path, _method| nil }
      result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, public_path: public_dir)
      assert_empty result.collisions
      assert Rack::Attack::Honeypot.configuration.active_trap("/../secret.txt")
    end
  end

  def test_manual_disable_after_collision_disable_survives_reset
    config = Rack::Attack::Honeypot.configuration
    routes = FakeRoutes.new do |path, _method|
      { controller: "sessions", action: "new" } if path == "/wp-login.php"
    end

    Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    refute config.active_trap("/wp-login.php")

    config.disable_trap_path("/wp-login.php")
    config.reset_collision_disables!
    refute config.active_trap("/wp-login.php")
  end

  def test_reset_collision_disables_reevaluates_after_config_changes
    routes = FakeRoutes.new do |path, _method|
      { controller: "sessions", action: "new" } if path == "/wp-login.php"
    end
    Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    refute Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")

    Rack::Attack::Honeypot.configure { |config| config.allow_collision("/wp-login.php") }
    Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    assert Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
  end
end
