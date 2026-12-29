require "set"
require_relative "path"
require_relative "pack"
require_relative "responses"
require_relative "builtins"

module Rack
  class Attack
    module Honeypot
      class Config
        Trap = Data.define(:path, :response, :trigger_methods) do
          def stub?
            response.nil?
          end
        end

        TrapMatch = Data.define(:trap, :action) do
          def page?
            action == :trap_page
          end

          def interaction?
            action == :trap_interaction
          end
        end

        attr_reader :traps
        attr_reader :viewing_methods
        attr_reader :safe_methods
        attr_reader :allow_collisions
        attr_reader :allowed_collision_routes
        attr_reader :disabled_trap_paths
        attr_reader :disabled_scanner_paths

        def initialize
          @viewing_methods = %w[GET HEAD].freeze
          @safe_methods = %w[OPTIONS].freeze

          @traps = {}
          @allow_collisions = Set.new
          @allowed_collision_routes = Set.new
          @disabled_trap_paths = Set.new
          @disabled_scanner_paths = Set.new

          Builtins::TRAPS.each { |path, response| add_trap(path, response: response) }
        end

        def viewing_methods=(methods)
          normalized = normalize_methods(methods)
          unless (normalized - %w[GET HEAD]).empty?
            raise ArgumentError, "viewing_methods may only include GET and HEAD"
          end

          @viewing_methods = normalized
          self
        end

        def safe_methods=(methods)
          @safe_methods = normalize_methods(methods)
          self
        end

        def add_trap(path, response:, trigger_methods: nil)
          response_name = response.to_sym if response.respond_to?(:to_sym)
          unless response_name && Responses::SUPPORTED_RESPONSE_TYPES.include?(response_name)
            raise ArgumentError, "unknown honeypot response: #{response.inspect}"
          end

          register_trap(path, response_name, trigger_methods)
        end

        def add_asset_stub(path)
          register_trap(path, nil, nil)
        end

        def add_builtin_asset_stubs!
          Builtins::ASSET_STUBS.each do |path|
            next if @disabled_trap_paths.include?(path)
            next if @traps.key?(path)

            add_asset_stub(path)
          end
          self
        end

        def allow_collision(path)
          @allow_collisions.add(normalize_configured_path!(path))
          self
        end

        def allow_collision_route(route)
          parts = route.to_s.split("#")
          unless parts.length == 2 && !parts[0].empty? && !parts[1].empty?
            raise ArgumentError, "route must be controller#action"
          end

          @allowed_collision_routes.add(parts.join("#").freeze)
          self
        end

        def each_collision_target
          @traps.each_key do |path|
            yield :trap, path unless @disabled_trap_paths.include?(path)
          end
          Pack::EXACT_PATHS.each do |path|
            yield :scanner, path unless @disabled_scanner_paths.include?(path)
          end
        end

        def disable_trap_path(path)
          @disabled_trap_paths.add(normalize_configured_path!(path))
          self
        end

        def disable_scanner_path(path)
          normalized = normalize_configured_path!(path)
          @disabled_scanner_paths.merge(Pack::VARIANTS.fetch(normalized, [normalized]))
          self
        end

        def active_trap(path)
          active_trap_normalized(Path.normalize(path))
        end

        def trap_match(env)
          trap = active_trap_normalized(Path.request_path(env))
          return unless trap

          action = trap_action(trap, env)
          TrapMatch.new(trap, action) if action
        end

        # Full classification contract; the predicates below are intentional fast
        # paths whose behavior is kept aligned in predicates_test.rb.
        def classify(env, include_scanners: true)
          path = Path.request_path(env)
          trap = active_trap_normalized(path)
          return trap_action(trap, env) if trap

          :scanner if include_scanners && scanner_path?(path)
        end

        def trap?(env)
          classify(env, include_scanners: false) == :trap_interaction
        end

        def known_scanner_path?(env)
          path = Path.request_path(env)
          !active_trap_normalized(path) && scanner_path?(path)
        end

        private

        def scanner_path?(path)
          !@disabled_scanner_paths.include?(path) &&
            Pack::EXACT_PATHS.include?(path)
        end

        def trap_action(trap, env)
          method = Path.request_method(env)
          if @viewing_methods.include?(method)
            Path.body_indicator?(env) ? :trap_interaction : :trap_page
          else
            triggers = trap.trigger_methods
            trapped = triggers ? triggers.include?(method) : !@safe_methods.include?(method)
            :trap_interaction if trapped
          end
        end

        def register_trap(path, response, trigger_methods)
          normalized = normalize_configured_path!(path)
          raise ArgumentError, "trap path must not contain percent escapes" if normalized.include?("%")

          triggers = normalize_methods(trigger_methods) if trigger_methods
          trap = Trap.new(normalized, response, triggers)
          @disabled_trap_paths.delete(normalized)
          @traps[normalized] = trap
        end

        def normalize_methods(methods)
          Array(methods).map { |method| normalize_configured_method(method) }.uniq.freeze
        end

        def normalize_configured_path!(path)
          raise ArgumentError, "path must be a String" unless path.is_a?(String)
          raise ArgumentError, "path is too long" if path.bytesize > Path::MAX_PATH_BYTES
          unless path.valid_encoding? && path.encoding.ascii_compatible?
            raise ArgumentError, "path must use an ASCII-compatible encoding"
          end

          bytes = path.b
          raise ArgumentError, "path must start with /" unless bytes.start_with?("/")
          raise ArgumentError, "path contains a NUL byte" if bytes.include?("\x00".b)

          Path.normalize(path)
        end

        def normalize_configured_method(method)
          raise ArgumentError, "method must be a String or Symbol" unless method.is_a?(String) || method.is_a?(Symbol)

          raw = method.to_s
          raise ArgumentError, "method is too long" if raw.bytesize > Path::MAX_METHOD_BYTES
          unless raw.valid_encoding? && raw.encoding.ascii_compatible?
            raise ArgumentError, "method must use an ASCII-compatible encoding"
          end

          bytes = raw.b
          if bytes.empty? || bytes.each_byte.any? { |byte| byte <= 0x20 || byte >= 0x7f }
            raise ArgumentError, "invalid method"
          end

          normalized = Path.normalize_method(raw)
          if normalized.empty? || normalized == Path::OVERSIZED_METHOD || normalized.b.include?("\x00".b)
            raise ArgumentError, "invalid method"
          end

          normalized.freeze
        end

        def active_trap_normalized(normalized)
          return nil if @disabled_trap_paths.include?(normalized)

          @traps[normalized]
        end
      end
    end
  end
end
