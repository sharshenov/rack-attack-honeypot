require "set"
require_relative "path"
require_relative "pack"
require_relative "responses"
require_relative "builtins"
require_relative "dry_run"

module Rack
  class Attack
    module Honeypot
      class Config
        MANUAL_DISABLE = :manual
        COLLISION_DISABLE = :collision
        private_constant :MANUAL_DISABLE, :COLLISION_DISABLE

        Trap = Data.define(:path, :response, :trigger_methods) do
          def stub?
            response.nil?
          end
        end

        attr_reader :traps
        attr_reader :viewing_methods
        attr_reader :safe_methods
        attr_reader :allow_collisions
        attr_reader :disabled_trap_paths
        attr_reader :disabled_scanner_paths
        attr_accessor :dry_run, :logger, :on_match

        def initialize
          @viewing_methods = %w[GET HEAD].freeze
          @safe_methods = %w[OPTIONS].freeze
          @dry_run = false
          @logger = nil
          @on_match = nil

          @traps = {}
          @allow_collisions = Set.new
          @disabled_trap_paths = {}
          @disabled_scanner_paths = {}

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
            next if @disabled_trap_paths.key?(path)
            next if @traps.key?(path)

            add_asset_stub(path)
          end
          self
        end

        def allow_collision(path)
          @allow_collisions.add(normalize_configured_path!(path))
          self
        end

        # Recheck previous collisions; only explicit disables survive a successful scan.
        def each_collision_target
          @traps.each_key do |path|
            yield :trap, path unless @disabled_trap_paths[path] == MANUAL_DISABLE
          end
          Pack::EXACT_PATHS.each do |path|
            yield :scanner, path unless @disabled_scanner_paths[path] == MANUAL_DISABLE
          end
        end

        def replace_collision_disables!(collisions)
          reset_collision_disables!
          collisions.each do |collision|
            paths = collision.kind == :trap ? @disabled_trap_paths : @disabled_scanner_paths
            paths[collision.path] ||= COLLISION_DISABLE
          end
        end

        def reset_collision_disables!
          [@disabled_trap_paths, @disabled_scanner_paths].each do |paths|
            paths.delete_if { |_path, source| source == COLLISION_DISABLE }
          end
          self
        end

        def disable_trap_path(path)
          @disabled_trap_paths[normalize_configured_path!(path)] = MANUAL_DISABLE
          self
        end

        def disable_scanner_path(path)
          @disabled_scanner_paths[normalize_configured_path!(path)] = MANUAL_DISABLE
          self
        end

        def active_trap(path)
          active_trap_normalized(Path.normalize(path))
        end

        def page_trap(request)
          env = Path.request_env(request)
          return unless @viewing_methods.include?(Path.request_method(request))

          trap = active_trap_normalized(Path.request_path(request, env))
          return unless trap

          trap unless Path.body_indicator?(env)
        end

        def trap_page?(request)
          !page_trap(request).nil?
        end

        def trap_interaction(request)
          env = Path.request_env(request)
          trap = active_trap_normalized(Path.request_path(request, env))
          return unless trap

          method = Path.request_method(request)
          if @viewing_methods.include?(method)
            return trap if Path.body_indicator?(env)
            return nil
          end

          triggers = trap.trigger_methods
          interaction = triggers ? triggers.include?(method) : !@safe_methods.include?(method)
          trap if interaction
        end

        def trap?(request)
          !trap_interaction(request).nil?
        end

        def known_scanner_path?(request)
          path = Path.request_path(request)
          return false if @disabled_scanner_paths.key?(path)
          return false if active_trap_normalized(path)
          return false unless Pack.match(path)
          return true unless @dry_run

          DryRun.log_match(path, logger: @logger, on_match: @on_match)
          false
        end

        private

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
          return nil if @disabled_trap_paths.key?(normalized)

          @traps[normalized]
        end
      end
    end
  end
end
