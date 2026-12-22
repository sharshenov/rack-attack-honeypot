require "rack/utils"

module Rack
  class Attack
    module Honeypot
      module Path
        MAX_QUERY_BYTES = 512
        MAX_QUERY_PARTS = 16
        MAX_PATH_BYTES = 2048
        MAX_METHOD_BYTES = 64
        MAX_CONTENT_LENGTH_BYTES = 64
        MAX_IP_HEADER_BYTES = 512
        MAX_IP_BYTES = 256
        EMPTY_QUERY = "".b.freeze
        OVERLONG_PATH = "/\u0000".freeze
        OVERSIZED_METHOD = "INVALID".freeze
        IP_HEADERS = %w[REMOTE_ADDR HTTP_FORWARDED HTTP_X_FORWARDED_FOR].freeze

        module_function

        # Normalizes only slash shape. Inputs over MAX_PATH_BYTES are rejected
        # before any string operation; percent escapes are left untouched.
        def normalize(path)
          return "/".freeze unless path

          path = path.to_s
          return OVERLONG_PATH if path.bytesize > MAX_PATH_BYTES

          encoding = path.encoding
          path = path.start_with?("/") ? path.dup : "/#{path}"
          path.squeeze!("/")
          path.delete_suffix!("/") unless path == "/"
          path.force_encoding(encoding).freeze
        end

        def normalize_method(method)
          string = method.to_s
          return OVERSIZED_METHOD if string.bytesize > MAX_METHOD_BYTES
          return string.upcase if string.valid_encoding? && string.encoding.ascii_compatible?

          string.b.upcase
        rescue ArgumentError, Encoding::CompatibilityError
          binary = method.to_s.b
          return OVERSIZED_METHOD if binary.bytesize > MAX_METHOD_BYTES

          binary.upcase
        end

        def request_env(request)
          request.respond_to?(:env) ? request.env : request
        end

        def request_method(request)
          env = request_env(request)
          raw = env["REQUEST_METHOD"] || (request.respond_to?(:request_method) ? request.request_method : "")
          normalize_method(raw)
        end

        def request_path(request, env = request_env(request))
          raw = env["PATH_INFO"]
          raw = request.path_info if raw.nil? && request.respond_to?(:path_info)
          return normalize(raw) if raw.nil?

          text = raw.to_s
          return OVERLONG_PATH if text.bytesize > MAX_PATH_BYTES
          return OVERLONG_PATH unless text.valid_encoding? && text.encoding.ascii_compatible?

          normalize(text)
        rescue ArgumentError, Encoding::CompatibilityError
          OVERLONG_PATH
        end

        def request_query(request, env = request_env(request))
          bounded_query(env["QUERY_STRING"])
        end

        def request_ip(request, env = request_env(request))
          raw = safe_ip_headers?(env) && request.respond_to?(:ip) ? request.ip : nil
          raw = env["REMOTE_ADDR"] if raw.nil?
          bounded_ip(raw)
        rescue StandardError
          bounded_ip(env["REMOTE_ADDR"])
        end

        def body_indicator?(env)
          lengths = []
          %w[CONTENT_LENGTH HTTP_CONTENT_LENGTH].each do |header|
            value = env[header]
            next if value.nil?

            text = value.is_a?(String) ? value : value.to_s
            return true if text.empty? || text.bytesize > MAX_CONTENT_LENGTH_BYTES

            return true unless zero_content_length?(text)
            lengths << text
          end
          return true if lengths.length == 2 && lengths[0] != lengths[1]

          %w[HTTP_TRANSFER_ENCODING TRANSFER_ENCODING].any? { |header| !env[header].nil? }
        end

        def zero_content_length?(text)
          text.each_byte.all? { |byte| byte == 48 }
        end
        private_class_method :zero_content_length?

        def query_has_key?(query, wanted)
          each_query_part(query) do |part|
            key, _value = part.split("=", 2)
            next if key.nil? || key.empty?

            return true if query_key_matches?(key, wanted)
          end
          false
        end

        def query_has_nonempty_value?(query, wanted)
          each_query_part(query) do |part|
            key, value = part.split("=", 2)
            next if key.nil? || key.empty?
            next unless query_key_matches?(key, wanted)

            return true unless decode_query_component(value).empty?
          end
          false
        end

        def query_value(query, wanted)
          each_query_part(query) do |part|
            key, value = part.split("=", 2)
            next if key.nil? || key.empty?

            return decode_query_component(value) if query_key_matches?(key, wanted)
          end
          nil
        end

        def query_key_matches?(key, wanted)
          return key == wanted unless key.include?("%") || key.include?("+")

          decode_query_component(key) == wanted
        end
        private_class_method :query_key_matches?

        def each_query_part(query)
          query = bounded_query(query)
          return if query.empty?

          start = 0
          length = query.bytesize
          parts = 0
          while start < length
            parts += 1
            return if parts > MAX_QUERY_PARTS

            separator = query.index("&", start)
            finish = separator || length
            yield query.byteslice(start, finish - start)
            break unless separator

            start = separator + 1
          end
        end

        def bounded_query(query)
          return EMPTY_QUERY if query.nil?

          text = query.is_a?(String) ? query : query.to_s
          return EMPTY_QUERY if text.empty? || text.bytesize > MAX_QUERY_BYTES
          text.encoding == Encoding::BINARY ? text : text.b
        end
        private_class_method :bounded_query

        def safe_ip_headers?(env)
          IP_HEADERS.all? do |header|
            value = env[header]
            next true if value.nil?
            next false unless value.is_a?(String)
            next false if value.bytesize > MAX_IP_HEADER_BYTES

            value.valid_encoding? && value.encoding.ascii_compatible?
          end
        end
        private_class_method :safe_ip_headers?

        def bounded_ip(value)
          return nil if value.nil?

          text = value.is_a?(String) ? value : value.to_s
          return nil if text.empty? || text.bytesize > MAX_IP_BYTES
          return nil unless text.valid_encoding? && text.encoding.ascii_compatible?

          text.b
        rescue StandardError
          nil
        end
        private_class_method :bounded_ip

        def decode_query_component(component)
          return "" if component.nil?

          Rack::Utils.unescape(component.to_s)
        rescue ArgumentError, Encoding::CompatibilityError
          component.to_s
        end
      end
    end
  end
end
