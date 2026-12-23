require_relative "config"

module Rack
  class Attack
    module Honeypot
      module Collision
        Collision = Data.define(:kind, :path, :detail, :fullpath)
        Result = Data.define(:collisions, :checked)

        RECOGNITION_METHODS = %w[GET HEAD POST PUT PATCH DELETE].freeze
        NOT_FOUND_ACTIONS = /\A(?:not_found|notfound|method_not_allowed|routing_error)\z/i.freeze
        ROOT_GLOB = %r{\A/\*\w+(?:\(\.:format\))?\z}

        module_function

        def check!(config, app: nil, routes: nil, public_path: nil, logger: nil)
          routes ||= app.routes if app && app.respond_to?(:routes)
          routes ||= rails_routes if routes.nil?

          root = public_path || app_public_path(app) || rails_public_path
          checked = 0
          collisions = []

          config.each_collision_target do |kind, path, fullpath|
            checked += 1
            next if config.allow_collisions.include?(path) || config.allow_collisions.include?(fullpath)

            detail = if root && public_collision?(root, path)
              "public file exists"
            elsif routes
              route_collision_detail(routes, path)
            end
            collisions << Collision.new(kind, path, detail, fullpath) if detail
          end

          config.replace_collision_disables!(collisions)
          warn_collisions(config, collisions, logger)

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

        def route_collision_detail(routes, path)
          RECOGNITION_METHODS.each do |method|
            begin
              params = routes.recognize_path(path, { method: method })
            rescue StandardError => error
              if no_route_error?(error)
                next
              elsif route_match_error?(error)
                return "route matched (#{method})"
              end

              raise
            end

            next if params.nil?
            next if explicit_not_found_route?(routes, params, path, method)

            return "route matched (#{method})"
          end
          nil
        end

        def routing_error?(error)
          error.class.name.to_s.end_with?("RoutingError")
        end
        private_class_method :routing_error?

        def no_route_error?(error)
          routing_error?(error) && !route_match_error?(error)
        end
        private_class_method :no_route_error?

        def route_match_error?(error)
          return false unless routing_error?(error)

          message = error.message.to_s
          message.match?(/\A\s*a route matches\b/i) || message.match?(/missing controller/i)
        end
        private_class_method :route_match_error?

        def explicit_not_found_route?(routes, params, path, method)
          return false unless params.respond_to?(:to_hash)

          hash = params.to_hash
          action = hash[:action] || hash["action"]
          return false unless action.to_s.match?(NOT_FOUND_ACTIONS)

          # Rails splits formats and decodes captures. Inspect the actual route
          # instead of trying to reconstruct the original path from parameters.
          if defined?(ActionDispatch::Routing::RouteSet) && routes.is_a?(ActionDispatch::Routing::RouteSet)
            request = ActionDispatch::Request.new(Rack::MockRequest.env_for(path, method: method))
            routes.router.recognize(request) do |route, candidate|
              return candidate[:controller] == hash[:controller] && candidate[:action] == action &&
                route.glob? && ROOT_GLOB.match?(route.path.spec.to_s)
            end
            return false
          end

          segment = path.delete_prefix("/")
          return false if segment.empty?

          hash.any? do |key, value|
            next false if %w[controller action].include?(key.to_s)

            value = value.to_s
            value == segment || value == path
          end
        end

        def warn_collisions(config, collisions, logger)
          return if collisions.empty?

          target = logger || config.logger || rails_logger
          collisions.each do |collision|
            message = "[rack-attack-honeypot] disabled #{collision.kind} #{collision.fullpath || collision.path} (#{collision.detail})"
            if target && target.respond_to?(:warn)
              target.warn(message)
            else
              Kernel.warn(message)
            end
          end
        end

        def rails_routes
          return nil unless defined?(Rails) && Rails.respond_to?(:application) && Rails.application
          return nil unless Rails.application.respond_to?(:routes)

          Rails.application.routes
        end

        def rails_public_path
          return nil unless defined?(Rails) && Rails.respond_to?(:application) && Rails.application

          app_public_path(Rails.application)
        end

        def rails_logger
          return nil unless defined?(Rails) && Rails.respond_to?(:logger)

          Rails.logger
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
