namespace :rack_attack_honeypot do
  desc "Check honeypot trap and scanner targets against routes and public files"
  task check_collisions: :environment do
    config = Rack::Attack::Honeypot.configuration
    result = Rack::Attack::Honeypot.check_route_collisions!(
      app: Rails.application,
      logger: config.logger || Rails.logger
    )

    if result.collisions.empty?
      puts "[rack-attack-honeypot] no collisions (#{result.checked} targets checked)"
    else
      collisions = result.collisions.map do |collision|
        "#{collision.kind} #{collision.fullpath || collision.path} (#{collision.detail})"
      end.join(", ")
      abort "[rack-attack-honeypot] #{result.collisions.length} collision(s): #{collisions}"
    end
  end
end
