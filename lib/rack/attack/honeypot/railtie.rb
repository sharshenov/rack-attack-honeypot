begin
  require "rails/railtie"
rescue LoadError
  return
end

module Rack
  class Attack
    module Honeypot
      class Railtie < ::Rails::Railtie
        rake_tasks do
          load ::File.expand_path("tasks.rb", __dir__)
        end
      end
    end
  end
end
