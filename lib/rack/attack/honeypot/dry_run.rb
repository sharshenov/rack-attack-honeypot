module Rack
  class Attack
    module Honeypot
      module DryRun
        MAX_LOG_VALUE_BYTES = 256

        module_function

        def log_match(target, logger:, on_match:)
          path = sanitize(target)
          logger&.info("[rack-attack-honeypot] dry-run scanner match path=#{path}")
          on_match&.call(kind: "scanner", path: path)
        end

        def sanitize(text)
          bytes = text.byteslice(0, MAX_LOG_VALUE_BYTES).b
          escaped = bytes.each_byte.map do |byte|
            byte.between?(0x20, 0x7e) ? byte.chr : format("\\x%02X", byte)
          end.join
          escaped << "...[truncated]" if text.bytesize > MAX_LOG_VALUE_BYTES
          escaped
        end
        private_class_method :sanitize
      end
    end
  end
end
