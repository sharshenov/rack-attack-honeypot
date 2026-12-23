require_relative "path"
require_relative "responder"

module Rack
  class Attack
    module Honeypot
      module Installer
        TRAP_RULE_NAME = "honeypot trap interactions".freeze
        SCANNER_RULE_NAME = "honeypot known scanner paths".freeze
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
          unless defined?(::Rails) || ::Rack::Attack.cache.store
            raise ArgumentError, "Configure Rack::Attack.cache.store before installing honeypot protection"
          end

          install_middleware!(app) if app
          install_app_logger!(app) if app
          ::Rack::Attack::Honeypot.configuration.add_builtin_asset_stubs!
          install_trap_rule(ban_findtime, ban_bantime)
          install_scanner_rule(ban_findtime, ban_bantime)
          install_responder! if responder
          true
        end

        def install_middleware!(app)
          target = middleware_target(app)
          unless target.respond_to?(:insert_before)
            raise ArgumentError, "Target does not support middleware.insert_before"
          end
          unless target.respond_to?(:include?)
            return if REGISTERED_PROXIES.key?(target)

            target.insert_before(::Rack::Attack, Middleware)
            REGISTERED_PROXIES[target] = true
            return
          end

          return if target.include?(Middleware)
          if !target.include?(::Rack::Attack) && target.respond_to?(:use)
            target.use(Middleware)
          else
            target.insert_before(::Rack::Attack, Middleware)
          end
        end
        private_class_method :install_middleware!

        def middleware_target(target)
          if target.respond_to?(:config) && target.config.respond_to?(:middleware)
            target.config.middleware
          elsif target.respond_to?(:middleware) && target.middleware.respond_to?(:insert_before)
            target.middleware
          else
            target
          end
        end
        private_class_method :middleware_target

        def install_app_logger!(app)
          config = ::Rack::Attack::Honeypot.configuration
          return if config.logger
          return unless app.respond_to?(:config)

          app_config = app.config
          return unless app_config.respond_to?(:logger)

          config.logger = app_config.logger if app_config.logger
        end
        private_class_method :install_app_logger!

        def install_trap_rule(findtime, bantime)
          install_blocklist_rule(
            TRAP_RULE_NAME,
            "honeypot",
            findtime,
            bantime,
            ::Rack::Attack::Honeypot.method(:trap?)
          )
        end
        private_class_method :install_trap_rule

        def install_scanner_rule(findtime, bantime)
          install_blocklist_rule(
            SCANNER_RULE_NAME,
            "honeypot-scanner",
            findtime,
            bantime,
            ::Rack::Attack::Honeypot.method(:known_scanner_path?)
          )
        end
        private_class_method :install_scanner_rule

        def install_blocklist_rule(name, discriminator_prefix, findtime, bantime, predicate)
          ::Rack::Attack.blocklist(name) do |request|
            ip = ::Rack::Attack::Honeypot::Path.request_ip(request)
            if ip.nil?
              predicate.call(request)
            else
              ::Rack::Attack::Fail2Ban.filter(
                "#{discriminator_prefix}:#{ip}",
                maxretry: 0,
                findtime: findtime,
                bantime: bantime
              ) { predicate.call(request) }
            end
          end
        end
        private_class_method :install_blocklist_rule

        def install_responder!
          existing = ::Rack::Attack.blocklisted_responder
          ::Rack::Attack.blocklisted_responder = ::Rack::Attack::Honeypot::Responder.chain(existing)
        end
        private_class_method :install_responder!

        def positive_period?(value)
          value.is_a?(Numeric) && value.real? && value.to_f.finite? && value.to_f > 0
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
