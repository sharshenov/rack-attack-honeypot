namespace :honeypot do
  desc "Check honeypot targets against routes and public files"
  task check_collisions: :environment do
    result = Rack::Attack::Honeypot.check_route_collisions!(
      app: Rails.application,
      logger: Rails.logger
    )

    if result.collisions.empty?
      puts "[rack-attack-honeypot] no collisions (#{result.checked} targets checked)"
    else
      collisions = result.collisions.map do |collision|
        "#{collision.kind} #{collision.path} (#{collision.detail})"
      end.join(", ")
      abort "[rack-attack-honeypot] #{result.collisions.length} collision(s): #{collisions}"
    end
  end
end
