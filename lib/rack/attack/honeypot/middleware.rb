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
          match = config.trap_match(env)
          return @app.call(env) unless match

          if match.page?
            Responses.page_response(match.trap, env).to_rack(env)
          else
            Responses.interaction_response(match.trap).to_rack(env)
          end
        end
      end
    end
  end
end
