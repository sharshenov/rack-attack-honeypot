require_relative "config"
require_relative "path"
require_relative "responses"

module Rack
  class Attack
    module Honeypot
      class Middleware
        def initialize(app, config: nil)
          @app = app
          @config = config
        end

        def call(env)
          config = @config || Honeypot.configuration

          if (trap = config.page_trap(env))
            return Responses.response_for(trap, env).to_rack(env)
          end

          if (trap = config.trap_interaction(env))
            response = Responses.post_response(trap) || Responses::STATIC_RESPONSES.fetch(:forbidden)
            return response.to_rack(env)
          end

          @app.call(env)
        end
      end
    end
  end
end
