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

          return materialize(Responses.stub_response) if trap.stub?

          method = Path.request_method(env)
          response = Responses.response_for(trap, env)
          materialize(response, head: method == "HEAD")
        end

        private

        def materialize(response, head: false)
          headers = response.headers.dup
          body = head ? Responses::EMPTY_BODY : response.body
          [response.status, headers, body]
        end
      end
    end
  end
end
