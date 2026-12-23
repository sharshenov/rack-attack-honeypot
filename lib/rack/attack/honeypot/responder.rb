require_relative "config"
require_relative "responses"

module Rack
  class Attack
    module Honeypot
      module Responder
        module_function

        DEFAULT_RESPONSE = Responses.freeze_response(
          403, { "content-type" => Responses::PLAIN_TYPE, "content-length" => "10" }, "Forbidden\n"
        )

        class Chain
          def initialize(fallback, config: nil)
            @fallback = fallback
            @config = config
          end

          def call(request)
            Responder.fake_response(request, config: @config) || @fallback.call(request)
          end
        end

        # Returns a responder that serves a static fake POST response for trap
        # interactions and delegates every other blocked request to the
        # existing responder. This helper does not mutate
        # Rack::Attack.blocklisted_responder itself.
        def chain(existing_responder = nil, config: nil)
          return existing_responder if existing_responder.is_a?(Chain)

          Chain.new(existing_responder || DEFAULT_RESPONSE.method(:to_rack), config: config)
        end

        def fake_response(request, config: nil)
          active_config = config || Honeypot.configuration
          trap = active_config.trap_interaction(request)
          return nil unless trap

          Responses.post_response(trap)&.to_rack(request)
        end
      end
    end
  end
end
