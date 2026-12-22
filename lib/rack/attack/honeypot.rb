require "rack"
require_relative "honeypot/version"
require_relative "honeypot/path"
require_relative "honeypot/pack"
require_relative "honeypot/responses"
require_relative "honeypot/config"
require_relative "honeypot/middleware"
require_relative "honeypot/responder"
require_relative "honeypot/installer"
require_relative "honeypot/collision"

module Rack
  class Attack
    module Honeypot
      class << self
        def configuration
          @configuration ||= Config.new
        end

        def configure
          config = configuration
          yield config
          config
        end

        def reset!
          @configuration = Config.new
        end

        def trap_page?(request)
          configuration.trap_page?(request)
        end

        def trap?(request)
          configuration.trap?(request)
        end

        def known_scanner_path?(request)
          configuration.known_scanner_path?(request)
        end

        def rack_attack_loaded?
          defined?(::Rack::Attack) &&
            ::Rack::Attack.respond_to?(:configuration) &&
            ::Rack::Attack.respond_to?(:blocklist)
        end

        # Installs canonical honeypot protection: named Rack::Attack rules for
        # trap interactions and known scanner paths plus the responder chain.
        # When an app or middleware stack is passed, inserts Honeypot::Middleware
        # before Rack::Attack as well. Rails apps call this from a config
        # initializer after configuring the honeypot.
        def install!(app = nil, **options)
          Installer.install!(app, **options)
        end

        def check_route_collisions!(app: nil, routes: nil, public_path: nil, logger: nil)
          Collision.check!(
            configuration,
            app: app,
            routes: routes,
            public_path: public_path,
            logger: logger
          )
        end
      end
    end
  end
end

require_relative "honeypot/railtie" if defined?(Rails::Railtie) || defined?(Rails)
