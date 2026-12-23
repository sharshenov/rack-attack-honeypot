require_relative "lib/rack/attack/honeypot/version"

Gem::Specification.new do |spec|
  spec.name = "rack-attack-honeypot"
  spec.version = Rack::Attack::Honeypot::VERSION
  spec.authors = ["Rustam Sharshenov"]
  spec.summary = "PHP-stack honeypot pages and scanner predicates for Rack::Attack"
  spec.description = "A thin Rack::Attack add-on serving static PHP-stack trap pages on GET/HEAD and exposing predicates for banning scanner interactions without capturing credentials."
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.3.0"

  spec.files = Dir[
    "lib/**/*",
    "README.md",
    "LICENSE",
    "NOTICE",
    "CHANGELOG.md"
  ].select { |path| File.file?(path) }.sort
  spec.require_paths = ["lib"]

  spec.homepage = "https://github.com/sharshenov/rack-attack-honeypot"
  spec.metadata = {
    "source_code_uri" => "https://github.com/sharshenov/rack-attack-honeypot",
    "changelog_uri" => "https://github.com/sharshenov/rack-attack-honeypot/blob/main/CHANGELOG.md",
    "rubygems_mfa_required" => "true"
  }

  spec.add_dependency "rack", ">= 2.2", "< 4"
  spec.add_development_dependency "minitest", ">= 5.0"
  spec.add_development_dependency "nokogiri", ">= 1.12"
  spec.add_development_dependency "rack-attack", ">= 6.6"
  spec.add_development_dependency "rails", ">= 7.1"
  spec.add_development_dependency "rake", ">= 13.0"
end
