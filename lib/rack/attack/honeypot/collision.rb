require "rack/mock"
require_relative "config"

module Rack
  class Attack
    module Honeypot
      module Collision
        Collision = Data.define(:kind, :path, :detail) do
          def to_s
            "#{kind} #{path} (#{detail})"
          end
        end
        Result = Data.define(:collisions, :checked)

        RECOGNITION_METHODS = %w[GET HEAD POST PUT PATCH DELETE].freeze
        NOT_FOUND_ACTIONS = /\A(?:not_found|notfound|method_not_allowed|routing_error)\z/i.freeze
        ROOT_GLOB = %r{\A/\*\w+(?:\(\.:format\))?\z}

        module_function

        def check!(config, app: nil, routes: nil, public_path: nil, logger: nil)
          routes ||= app.routes if app && app.respond_to?(:routes)
          routes ||= rails_routes if routes.nil?
          # Rails 8's LazyRouteSet defers route loading until a route-set method runs.
          routes.routes if routes && routes.respond_to?(:routes)

          root = public_path || app_public_path(app) || rails_public_path
          checked = 0
          collisions = []

          config.each_collision_target do |kind, path|
            checked += 1
            next if config.allow_collisions.include?(path)

            detail = if root && public_collision?(root, path)
              "public file exists"
            elsif routes
              route_collision_detail(routes, path, config.allowed_collision_routes)
            end
            collisions << Collision.new(kind, path, detail) if detail
          end

          warn_collisions(collisions, logger)
          Result.new(collisions.freeze, checked)
        end

        def public_collision?(public_root, path)
          relative = path.delete_prefix("/")
          return false if relative.empty? || relative.split("/").include?("..")

          root = ::File.expand_path(public_root.to_s)
          candidate = ::File.expand_path(::File.join(root, relative))
          return false unless candidate == root || candidate.start_with?(root + ::File::SEPARATOR)

          ::File.exist?(candidate)
        end

        def route_collision_detail(routes, path, allowed_routes)
          RECOGNITION_METHODS.each do |method|
            return "route matched (#{method})" if route_matches?(routes, path, method, allowed_routes)
          end
          nil
        end

        def route_matches?(routes, path, method, allowed_routes)
          request = ActionDispatch::Request.new(Rack::MockRequest.env_for(path, method: method))
          matched = false
          routes.router.recognize(request) do |route, params|
            next if benign_route?(route, params, allowed_routes)

            matched = true
          end
          matched
        rescue ArgumentError, URI::InvalidURIError, Encoding::CompatibilityError
          true
        end

        def benign_route?(route, params, allowed_routes)
          action = params[:action] || params["action"]
          controller = params[:controller] || params["controller"]
          return true if explicit_not_found_route?(route, action)

          allowed_routes.include?("#{controller}##{action}")
        end

        def explicit_not_found_route?(route, action)
          route.glob? &&
            NOT_FOUND_ACTIONS.match?(action.to_s) &&
            ROOT_GLOB.match?(route.path.spec.to_s)
        end

        def warn_collisions(collisions, logger)
          return if collisions.empty?

          target = logger || rails_logger
          collisions.each do |collision|
            message = "[rack-attack-honeypot] collision: #{collision}"
            if target && target.respond_to?(:warn)
              target.warn(message)
            else
              Kernel.warn(message)
            end
          end
        end

        def rails_routes
          app = rails_application
          return nil unless app && app.respond_to?(:routes)

          app.routes
        end

        def rails_public_path
          app = rails_application
          app_public_path(app) if app
        end

        def rails_logger
          return nil unless defined?(Rails) && Rails.respond_to?(:logger)

          Rails.logger
        end

        def rails_application
          return nil unless defined?(Rails) && Rails.respond_to?(:application)

          Rails.application
        end

        def app_public_path(app)
          return nil unless app

          if app.respond_to?(:public_path)
            app.public_path
          elsif app.respond_to?(:root) && app.root
            app.root.join("public")
          end
        end
      end
    end
  end
end
