require_relative "responder"

module Rack
  class Attack
    module Honeypot
      module Installer
        TRAP_RULE_NAME = "honeypot trap interactions".freeze
        # Rails' deferred middleware proxy records operations but cannot answer include?.
        REGISTERED_PROXIES = ObjectSpace::WeakMap.new
        private_constant :REGISTERED_PROXIES

        module_function

        def install!(app = nil, responder: true, ban_findtime: 60, ban_bantime: 86_400)
          unless ::Rack::Attack::Honeypot.rack_attack_loaded?
            raise ArgumentError, "Rack::Attack must be loaded before installing honeypot protection"
          end

          validate_period!(ban_findtime, "ban_findtime")
          validate_period!(ban_bantime, "ban_bantime")
          unless ::Rack::Attack.cache.store
            raise ArgumentError, "Configure Rack::Attack.cache.store before installing honeypot protection"
          end

          install_middleware!(app) if app
          ::Rack::Attack::Honeypot.configuration.add_builtin_asset_stubs!
          install_trap_rule(ban_findtime, ban_bantime)
          install_responder! if responder
          true
        end

        def install_middleware!(app)
          target = middleware_target(app)
          unless target.respond_to?(:insert_after)
            raise ArgumentError, "Target does not support middleware.insert_after"
          end
          unless target.respond_to?(:include?)
            return if REGISTERED_PROXIES.key?(target)

            target.insert_after(::Rack::Attack, Middleware)
            REGISTERED_PROXIES[target] = true
            return
          end

          return if target.include?(Middleware)

          target.insert_after(::Rack::Attack, Middleware)
        end
        private_class_method :install_middleware!

        def middleware_target(target)
          if target.respond_to?(:config) && target.config.respond_to?(:middleware)
            target.config.middleware
          elsif target.respond_to?(:middleware) && target.middleware.respond_to?(:insert_after)
            target.middleware
          else
            target
          end
        end
        private_class_method :middleware_target

        def install_trap_rule(findtime, bantime)
          ::Rack::Attack.blocklist(TRAP_RULE_NAME) do |request|
            ::Rack::Attack::Fail2Ban.filter(
              "honeypot:#{request.ip}",
              maxretry: 0,
              findtime: findtime,
              bantime: bantime
            ) { ::Rack::Attack::Honeypot.trap?(request) }
          end
        end
        private_class_method :install_trap_rule

        def install_responder!
          existing = ::Rack::Attack.blocklisted_responder
          ::Rack::Attack.blocklisted_responder = ::Rack::Attack::Honeypot::Responder.chain(existing)
        end
        private_class_method :install_responder!

        def positive_period?(value)
          return false unless value.is_a?(Numeric) && value.real?

          float = value.to_f
          float.finite? && float > 0
        rescue StandardError
          false
        end
        private_class_method :positive_period?

        def validate_period!(value, name)
          raise ArgumentError, "#{name} must be a positive number" unless positive_period?(value)
        end
        private_class_method :validate_period!
      end
    end
  end
end
