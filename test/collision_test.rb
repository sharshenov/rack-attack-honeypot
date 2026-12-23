require_relative "test_helper"

class CollisionTest < HoneypotTestCase
  def test_reports_route_and_public_file_collisions_without_mutating_config
    Dir.mktmpdir do |public_dir|
      File.write(File.join(public_dir, "docker-compose.yml"), "synthetic")
      File.write(File.join(public_dir, "wp-config.php"), "synthetic")

      routes = ActionDispatch::Routing::RouteSet.new
      routes.draw do
        get "/wp-login.php", to: "sessions#new"
        get "/:slug", to: "pages#show", constraints: { slug: /pma/ }
        get "*path", to: "application#not_found", format: false
      end

      logger = StringLogger.new
      result = Rack::Attack::Honeypot.check_route_collisions!(
        routes: routes,
        public_path: public_dir,
        logger: logger
      )
      details = result.collisions.map { |collision| [collision.kind, collision.path, collision.detail] }

      assert_includes details, [:trap, "/wp-login.php", "route matched (GET)"]
      assert_includes details, [:trap, "/pma", "route matched (GET)"]
      assert_includes details, [:scanner, "/wp-config.php", "public file exists"]
      assert_includes details, [:scanner, "/docker-compose.yml", "public file exists"]
      assert_operator result.checked, :>, result.collisions.length

      config = Rack::Attack::Honeypot.configuration
      assert config.active_trap("/wp-login.php")
      assert config.active_trap("/pma")
      assert config.active_trap("/admin.php")
      assert Rack::Attack::Honeypot.trap?(request_for("POST", "/wp-login.php"))
      assert Rack::Attack::Honeypot.known_scanner_path?(request_for("GET", "/wp-config.php"))
      assert_includes logger.to_s, "collision: trap /wp-login.php"
      assert_includes logger.to_s, "collision: scanner /wp-config.php"
    end
  end

  def test_explicit_not_found_glob_skips_dotted_and_encoded_targets_but_flags_dynamic_routes
    config = Rack::Attack::Honeypot.configuration
    config.add_builtin_asset_stubs!
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      get "/:slug", to: "pages#show", constraints: { slug: /pma/ }
      get "*path", to: "application#not_found", format: false
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    assert_equal ["/pma"], result.collisions.map(&:path)
    assert config.active_trap("/admin.php")
    assert config.active_trap("/wp-admin/load-styles.php")
  end

  def test_missing_controller_route_is_detected
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      get "/wp-login.php", to: "missing_honeypot_controller#new"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }

    assert_includes details, ["/wp-login.php", "route matched (GET)"]
  end

  def test_head_only_routes_are_collision_checked
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      match "/wp-login.php", to: "missing_head_controller#new", via: :head
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    details = result.collisions.map { |collision| [collision.path, collision.detail] }

    assert_includes details, ["/wp-login.php", "route matched (HEAD)"]
  end

  def test_allow_collision_route_skips_intentional_dynamic_routes
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      resources :cars, only: :index, path: "/" do
        get ":maker", on: :collection, controller: :cars, action: :index
        get ":maker/:model", on: :collection, controller: :cars, action: :index
      end
      get "*path", to: "application#not_found", format: false
    end

    without_allowance = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    refute_empty without_allowance.collisions
    assert_includes without_allowance.collisions.map(&:path), "/wp-login.php"

    config = Rack::Attack::Honeypot.configuration
    config.allow_collision_route("cars#index")
    with_allowance = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)

    assert_empty with_allowance.collisions
    assert_includes config.allowed_collision_routes, "cars#index"
    assert_raises(ArgumentError) { config.allow_collision_route("cars") }
    assert_raises(ArgumentError) { config.allow_collision_route("#index") }
  end

  def test_asset_stubs_and_manual_disables_are_checked_and_skippable
    Dir.mktmpdir do |public_dir|
      FileUtils.mkdir_p(File.join(public_dir, "assets"))
      File.write(File.join(public_dir, "assets", "theme.css"), "synthetic")
      config = Rack::Attack::Honeypot.configure do |current|
        current.add_asset_stub("/assets/theme.css")
        current.add_asset_stub("/assets/route-stub.css")
        current.add_asset_stub("/assets/stub.css")
      end
      routes = ActionDispatch::Routing::RouteSet.new
      routes.draw do
        get "/assets/route-stub.css", to: "assets#show"
      end

      result = Rack::Attack::Honeypot.check_route_collisions!(
        routes: routes,
        public_path: public_dir,
        logger: StringLogger.new
      )
      details = result.collisions.map { |collision| [collision.kind, collision.path, collision.detail] }

      assert_includes details, [:trap, "/assets/theme.css", "public file exists"]
      assert_includes details, [:trap, "/assets/route-stub.css", "route matched (GET)"]
      refute_includes details, [:trap, "/assets/stub.css", nil]
      assert config.active_trap("/assets/theme.css")
      assert config.active_trap("/assets/route-stub.css")

      config.disable_trap_path("/assets/theme.css")
      config.disable_scanner_path("/wp-config.php")
      second = Rack::Attack::Honeypot.check_route_collisions!(
        routes: routes,
        public_path: public_dir,
        logger: StringLogger.new
      )
      skipped = second.collisions.map(&:path)
      refute_includes skipped, "/assets/theme.css"
      refute_includes skipped, "/wp-config.php"
    end
  end

  def test_public_path_traversal_candidates_are_not_flagged_as_files
    Dir.mktmpdir do |public_dir|
      File.write(File.join(public_dir, "secret.txt"), "synthetic")
      Rack::Attack::Honeypot.configure do |config|
        config.add_trap("/../secret.txt", response: :generic_admin)
      end
      routes = ActionDispatch::Routing::RouteSet.new
      routes.draw {}

      result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, public_path: public_dir)
      assert_empty result.collisions
      assert Rack::Attack::Honeypot.configuration.active_trap("/../secret.txt")
    end
  end

  def test_allow_collision_keeps_target_reportable
    logger = StringLogger.new
    Rack::Attack::Honeypot.configure do |config|
      config.allow_collision("/wp-login.php")
    end
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      get "/wp-login.php", to: "sessions#new"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: logger)
    assert_empty result.collisions
    assert Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
    assert_empty logger.messages
  end

  def test_manual_disables_are_skipped_by_collision_checks
    config = Rack::Attack::Honeypot.configure do |current|
      current.disable_trap_path("/wp-login.php")
      current.disable_trap_path("/admin.php")
      current.disable_scanner_path("/wp-config.php")
    end
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw do
      get "/wp-login.php", to: "sessions#new"
      get "/wp-config.php", to: "config#show"
    end

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes, logger: StringLogger.new)
    refute_includes result.collisions.map(&:path), "/wp-login.php"
    refute_includes result.collisions.map(&:path), "/wp-config.php"
    refute config.active_trap("/wp-login.php")
    refute config.active_trap("/admin.php")
    refute Rack::Attack::Honeypot.known_scanner_path?(request_for("GET", "/wp-config.php"))
  end

  def test_collision_check_covers_all_traps_and_exact_scanner_targets
    routes = ActionDispatch::Routing::RouteSet.new
    routes.draw {}

    result = Rack::Attack::Honeypot.check_route_collisions!(routes: routes)
    assert_empty result.collisions
    expected = Rack::Attack::Honeypot::Builtins::TRAPS.size +
      Rack::Attack::Honeypot::Pack::EXACT_PATHS.size
    assert_equal expected, result.checked
  end
end
