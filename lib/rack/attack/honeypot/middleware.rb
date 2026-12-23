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
          trap = config.page_trap(env)
          return @app.call(env) unless trap

          Responses.response_for(trap, env).to_rack(env)
        end
      end
    end
  end
end
