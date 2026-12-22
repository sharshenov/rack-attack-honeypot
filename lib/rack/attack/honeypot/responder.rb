require_relative "config"
require_relative "responses"

module Rack
  class Attack
    module Honeypot
      module Responder
        module_function

        def default_responder
          lambda do |_request|
            [
              403,
              { "content-type" => "text/plain; charset=utf-8", "content-length" => "10" },
              ["Forbidden\n"]
            ]
          end
        end

        class Chain
          def initialize(fallback, config: nil)
            @fallback = fallback
            @config = config
          end

          def call(request)
            active_config = @config || Honeypot.configuration
            return @fallback.call(request) unless active_config.trap?(request)

            fake = Responder.fake_response(request, config: active_config)
            fake || @fallback.call(request)
          end
        end

        # Returns a responder that serves a static fake POST response for trap
        # interactions and delegates every other blocked request to the
        # existing responder. This helper does not mutate
        # Rack::Attack.blocklisted_responder itself.
        def chain(existing_responder = nil, config: nil)
          return existing_responder if existing_responder.is_a?(Chain)

          Chain.new(existing_responder || default_responder, config: config)
        end

        def fake_response(request, config: nil)
          active_config = config || Honeypot.configuration
          trap = active_config.active_trap_for_request(request)
          return nil unless trap

          response = Responses.post_response(trap)
          return nil unless response

          [response.status, response.headers.dup, response.body]
        end
      end
    end
  end
end
