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
        ASSET_STUB_RESPONSE = :asset_stub.freeze
        MANUAL_DISABLE = :manual
        COLLISION_DISABLE = :collision
        private_constant :MANUAL_DISABLE, :COLLISION_DISABLE

        Trap = Data.define(:path, :response, :trigger_methods, :label) do
          def stub?
            response == ASSET_STUB_RESPONSE
          end
        end

        attr_reader :traps
        attr_reader :viewing_methods
        attr_reader :safe_methods
        attr_reader :allow_collisions
        attr_reader :disabled_trap_paths
        attr_reader :disabled_scanner_paths
        attr_reader :disabled_scanner_fullpaths
        attr_accessor :dry_run, :logger, :on_match

        def initialize
          @viewing_methods = %w[GET HEAD].freeze
          @safe_methods = %w[OPTIONS].freeze
          @dry_run = false
          @logger = nil
          @on_match = nil

          @traps = {}
          @allow_collisions = Set.new
          @disabled = { trap: {}, scanner: {}, scanner_fullpath: {} }.freeze
          @disabled_trap_paths = @disabled.fetch(:trap)
          @disabled_scanner_paths = @disabled.fetch(:scanner)
          @disabled_scanner_fullpaths = @disabled.fetch(:scanner_fullpath)

          Builtins::TRAPS.each { |path, response| add_trap(path, response: response, label: "builtin") }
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

        def add_trap(path, response:, trigger_methods: nil, label: nil)
          response_name = response.to_sym if response.respond_to?(:to_sym)
          unless response_name && Responses::SUPPORTED_RESPONSE_TYPES.include?(response_name)
            raise ArgumentError, "unknown honeypot response: #{response.inspect}"
          end

          register_trap(path, response_name, trigger_methods, label)
        end

        def add_asset_stub(path, label: nil)
          register_trap(path, ASSET_STUB_RESPONSE, nil, label)
        end

        def add_builtin_asset_stubs!
          Builtins::ASSET_STUBS.each do |path|
            next if @disabled_trap_paths.key?(path)
            next if @traps.key?(path)

            add_asset_stub(path, label: "builtin")
          end
          self
        end

        def allow_collision(path)
          @allow_collisions.add(normalize_configured_path!(path))
          self
        end

        def allow_collision_fullpath(fullpath)
          @allow_collisions.add(normalize_configured_fullpath!(fullpath))
          self
        end

        # Recheck previous collisions; only explicit disables survive a successful scan.
        def each_collision_target
          @traps.each_key do |path|
            yield :trap, path, nil unless @disabled_trap_paths[path] == MANUAL_DISABLE
          end
          Pack::EXACT_PATHS.each do |path|
            yield :scanner, path, nil unless @disabled_scanner_paths[path] == MANUAL_DISABLE
          end
          Pack::QUERIES_BY_PATH.each do |path, queries|
            next if @disabled_scanner_paths[path] == MANUAL_DISABLE

            queries.each_value do |fullpath|
              yield :scanner_fullpath, path, fullpath unless @disabled_scanner_fullpaths[fullpath] == MANUAL_DISABLE
            end
          end
        end

        def replace_collision_disables!(collisions)
          reset_collision_disables!
          collisions.each do |collision|
            @disabled.fetch(collision.kind)[collision.fullpath || collision.path] ||= COLLISION_DISABLE
          end
        end

        def reset_collision_disables!
          @disabled.each_value { |paths| paths.delete_if { |_path, source| source == COLLISION_DISABLE } }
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

        def disable_scanner_fullpath(fullpath)
          @disabled_scanner_fullpaths[normalize_configured_fullpath!(fullpath)] = MANUAL_DISABLE
          self
        end

        def active_trap(path)
          active_trap_normalized(Path.normalize(path))
        end

        def page_trap(request)
          trap_for(request, :page)
        end

        def trap_page?(request)
          !page_trap(request).nil?
        end

        def trap_interaction(request)
          trap_for(request, :interaction)
        end

        def trap?(request)
          !trap_interaction(request).nil?
        end

        def known_scanner_path?(request)
          env = Path.request_env(request)
          path = Path.request_path(request, env)
          return false if @disabled_scanner_paths.key?(path)

          matched = Pack.match(path, env)
          return false unless matched
          return false if matched != path && @disabled_scanner_fullpaths.key?(matched)
          return true unless @dry_run

          DryRun.log_match(request, matched, logger: @logger, on_match: @on_match)
          false
        end

        private

        def register_trap(path, response, trigger_methods, label)
          normalized = normalize_configured_path!(path)
          triggers = normalize_methods(trigger_methods) if trigger_methods
          trap = Trap.new(normalized, response, triggers, label && label.to_s.freeze)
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

        def normalize_configured_fullpath!(fullpath)
          raise ArgumentError, "fullpath must be a String" unless fullpath.is_a?(String)
          if fullpath.bytesize > Path::MAX_PATH_BYTES + 1 + Path::MAX_QUERY_BYTES
            raise ArgumentError, "fullpath is too long"
          end
          unless fullpath.valid_encoding? && fullpath.encoding.ascii_compatible?
            raise ArgumentError, "fullpath must use an ASCII-compatible encoding"
          end
          raise ArgumentError, "fullpath contains a NUL byte" if fullpath.b.include?("\x00".b)

          path, query = fullpath.split("?", 2)
          normalized = normalize_configured_path!(path)
          return normalized unless query
          raise ArgumentError, "fullpath query is too long" if query.bytesize > Path::MAX_QUERY_BYTES

          "#{normalized}?#{query}".freeze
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

        def trap_for(request, kind)
          env = Path.request_env(request)
          trap = active_trap_normalized(Path.request_path(request, env))
          return unless trap

          trap if classify(trap, Path.request_method(request), env) == kind
        end

        def classify(trap, method, env)
          if @viewing_methods.include?(method)
            return Path.body_indicator?(env) ? :interaction : :page
          end

          triggers = trap.trigger_methods
          interaction = triggers ? triggers.include?(method) : !@safe_methods.include?(method)
          interaction ? :interaction : :pass
        end
      end
    end
  end
end
