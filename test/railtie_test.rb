require_relative "test_helper"
require "rake"

class PagesController < ActionController::Base; end
class SessionsController < ActionController::Base; end

module HoneypotTestRailsApp
  class Application < Rails::Application
    config.root = File.expand_path("../tmp/railtie-test-app", __dir__)
    config.load_defaults "#{Rails::VERSION::MAJOR}.#{Rails::VERSION::MINOR}"
    config.eager_load = false
    config.secret_key_base = "test-secret-key-base"
    config.logger = Logger.new(nil)
    config.log_level = :fatal
  end
end

class FakeMiddlewareProxy
  attr_reader :calls

  def initialize
    @calls = []
  end

  def insert_before(*args)
    @calls << args
  end
end

FakeConfiguration = Struct.new(:middleware)
FakeMiddlewareHost = Struct.new(:config)

class RailtieTest < HoneypotTestCase
  def boot_test_app!
    root = HoneypotTestRailsApp::Application.config.root
    FileUtils.mkdir_p(File.join(root, "config", "initializers"))
    File.write(File.join(root, "config", "routes.rb"), <<~RUBY)
      Rails.application.routes.draw do
        get "/wp-login.php", to: "sessions#new"
        get "/real-page", to: "pages#show"
      end
    RUBY
    File.write(File.join(root, "config", "initializers", "honeypot.rb"), <<~RUBY)
      2.times { Rack::Attack::Honeypot.install!(Rails.application) }
    RUBY
    if HoneypotTestRailsApp::Application.initialized?
      Rack::Attack::Honeypot.install!(Rails.application)
    else
      HoneypotTestRailsApp::Application.initialize!
    end
  end

  def with_collision_rake_task
    original = Rake.application
    app = Rake::Application.new
    Rake.application = app
    app.define_task(Rake::Task, "environment")
    load File.expand_path("../lib/rack/attack/honeypot/tasks.rb", __dir__)
    yield
  ensure
    Rake.application = original
  end

  def test_railtie_has_no_runtime_install_initializer
    initializer = HoneypotTestRailsApp::Application.instance.initializers.find do |item|
      item.name == "rack-attack-honeypot.install"
    end
    assert_nil initializer
  end

  def test_config_initializer_installs_middleware_rules_and_responder_without_route_checks
    boot_test_app!

    middleware_names = HoneypotTestRailsApp::Application.middleware.map(&:name)
    assert_includes middleware_names, "Rack::Attack"
    assert_equal 1, middleware_names.count("Rack::Attack::Honeypot::Middleware")
    assert_operator middleware_names.index("Rack::Attack::Honeypot::Middleware"), :<, middleware_names.index("Rack::Attack")

    assert_equal [
      Rack::Attack::Honeypot::Installer::TRAP_RULE_NAME,
      Rack::Attack::Honeypot::Installer::SCANNER_RULE_NAME
    ], Rack::Attack.configuration.blocklists.keys
    responder = Rack::Attack.blocklisted_responder
    assert_kind_of Rack::Attack::Honeypot::Responder::Chain, responder
    assert_same HoneypotTestRailsApp::Application.config.logger,
      Rack::Attack::Honeypot.configuration.logger
    assert Rack::Attack::Honeypot.configuration.active_trap("/wp-login.php")
  end

  def test_collision_rake_task_fails_with_collisions
    boot_test_app!

    with_collision_rake_task do
      _stdout, stderr = capture_io do
        error = assert_raises(SystemExit) do
          Rake::Task["rack_attack_honeypot:check_collisions"].invoke
        end
        assert_equal 1, error.status
      end

      assert_includes stderr, "collision(s)"
      assert_includes stderr, "/wp-login.php"
    end
  end

  def test_collision_rake_task_succeeds_when_routes_are_allowed
    boot_test_app!
    Rack::Attack::Honeypot.configure do |config|
      config.allow_collision("/wp-login.php")
      Rack::Attack::Honeypot::Pack::FULL_PATHS.each do |fullpath|
        config.allow_collision_fullpath(fullpath)
      end
    end

    with_collision_rake_task do
      stdout, stderr = capture_io do
        Rake::Task["rack_attack_honeypot:check_collisions"].invoke
      end

      assert_includes stdout, "no collisions"
      assert_empty stderr
    end
  end

  def test_install_helper_inserts_middleware_and_installs_rules
    proxy = FakeMiddlewareProxy.new
    host = FakeMiddlewareHost.new(FakeConfiguration.new(proxy))

    Rack::Attack::Honeypot.install!(host)

    assert_equal [[Rack::Attack, Rack::Attack::Honeypot::Middleware]], proxy.calls
    assert_equal [
      Rack::Attack::Honeypot::Installer::TRAP_RULE_NAME,
      Rack::Attack::Honeypot::Installer::SCANNER_RULE_NAME
    ], Rack::Attack.configuration.blocklists.keys
  end

  def test_install_helper_rejects_target_without_insert_before_before_installing_rules
    error = assert_raises(ArgumentError) { Rack::Attack::Honeypot.install!(Object.new) }
    assert_match(/insert_before/, error.message)
    assert_empty Rack::Attack.configuration.blocklists
  end
end
