require "set"
require_relative "path"

module Rack
  class Attack
    module Honeypot
      # Exact known-scanner paths, including route-plausible exposure probes.
      # Matching is exact only; no regex or extension heuristics run per request.
      module Pack
        module_function

        def normalize_paths(paths)
          paths.map { |path| Path.normalize(path) }.freeze
        end

        def normalize_fullpaths(entries)
          entries.map do |entry|
            path, query = entry.split("?", 2)
            normalized = Path.normalize(path)
            query ? "#{normalized}?#{query}".freeze : normalized
          end.freeze
        end

        EXACT_PATH_LIST = normalize_paths(%w[
          /.env
          /.env.local
          /.env.production
          /.env.staging
          /.env.development
          /.env.test
          /.env.backup
          /.env.bak
          /.env.old
          /.env.save
          /.env.swp
          /.env~
          /app/.env
          /backend/.env
          /admin/.env
          /api/.env
          /vendor/.env
          /laravel/.env
          /public/.env
          /.git/config
          /.git/HEAD
          /.git/index
          /.git/logs/HEAD
          /.git/packed-refs
          /.git/COMMIT_EDITMSG
          /.git/.env
          /api/.git/config
          /.gitignore
          /.svn/entries
          /.svn/wc.db
          /.hg/requires
          /.bzr/branch/branch.conf
          /.DS_Store
          /.idea/workspace.xml
          /.idea/dataSources.xml
          /.idea/deployment.xml
          /.netrc
          /_netrc
          /.pgpass
          /.my.cnf
          /.mysql_history
          /.psql_history
          /.bash_history
          /.zsh_history
          /.sh_history
          /.python_history
          /.pypirc
          /.npmrc
          /.git-credentials
          /.htpasswd
          /.htpasswd.bak
          /.htpasswd.old
          /.htpasswd.bak2
          /.s3cfg
          /.dockercfg
          /.dockerignore
          /.composer-auth.json
          /.msmtprc
          /.esmtprc
          /.credentials
          /.aws/credentials
          /.aws/config
          /.config/gcloud/application_default_credentials.json
          /.config/gcloud/configurations/config_default
          /.config/gcloud/credentials.db
          /.config/gcloud/access_tokens.db
          /.config/sftp.json
          /.ssh/id_rsa
          /.ssh/id_rsa.pub
          /.ssh/id_dsa
          /.ssh/id_ecdsa
          /.ssh/id_ed25519
          /.ssh/authorized_keys
          /id_rsa
          /id_dsa
          /id_ecdsa
          /id_ed25519
          /authorized_keys
          /ssh/id_rsa
          /ssh/id_rsa.pub
          /.github/workflows/main.yml
          /.github/workflows/ci.yml
          /.circleci/config.yml
          /.circleci/ssh-config
          /.gitlab-ci.yml
          /.drone.yml
          /.travis.yml
          /.gitmodules
          /.htaccess
          /terraform.tfstate
          /terraform.tfstate.backup
          /terraform.tfvars
          /.terraform/terraform.tfstate
          /etc/passwd
          /etc/shadow
          /etc/hosts
          /etc/hostname
          /proc/self/environ
          /proc/self/cmdline
          /wp-config.php
          /wp-config.php.bak
          /wp-config.php.old
          /wp-config.php.orig
          /wp-config.php.save
          /wp-config.php.swp
          /wp-config.php~
          /wp-config.php.txt
          /wp-config.php.bak2
          /wp-content/debug.log
          /wp-content/uploads/.php
          /wp-content/uploads/simple-file-list/.php
          /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php
          /wp-content/plugins/wp-file-manager/lib/php/connector.php
          /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php.bak
          /wp-content/plugins/adaptive-images/adaptive-images-script.php
          /wp-content/plugins/bj-lazy-load/thumb.php
          /wp-content/plugins/cherry-plugin/admin/import-export/download-content.php
          /wp-content/plugins/media-library-assistant/includes/mla-file-downloader.php
          /wp-content/plugins/site-editor/editor/extensions/pagebuilder/includes/ajax_shortcode_pattern.php
          /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php.old
          /wp-admin/tools.php
          /wp-admin/term.php
          /wp-json/wp/v2/users
          /wp-json/wp/v2/users/me
          /wp-json/wp/v2/pages
          /wp-json/oembed/1.0/proxy
          /phpmyadmin/tbl_zoom_select.php
          /phpmyadmin/tbl_find_replace.php
          /phpmyadmin/import.php
          /phpmyadmin/export.php
          /phpmyadmin/libraries/advisory_rules_generic.php
          /lib/phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /vendor/phpunit/phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /phpunit/phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /laravel/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /yii/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /zend/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
          /php-cgi/php-cgi.exe
          /php-cgi/php-cgi
          /php-cgi.exe
          /cgi-bin/php
          /cgi-bin/php5
          /cgi-bin/php-cgi
          /cgi-bin/php.cgi
          /cgi-bin/php-fcgi
          /cgi-bin/php5.cgi
          /index.php/%0a
          /index.php/%0atest
          /index.php/%0A
          /index.php/%0Atest
          /elFinder/php/connector.minimal.php
          /editor/elfinder/php/connector.php
          /__debugging_center_utils___.php
          /docker-compose.yml
          /docker-compose.prod.yml
          /docker-compose.production.yml
          /docker-compose.yaml
          /config/database.yml
          /config/secrets.yml
          /config.yml
          /credentials.json
          /credentials
          /auth.json
          /service-account-credentials.json
          /deployment-config.json
          /env.js
          /config/env.js
          /env.production.js
          /config/runtime-env.js
          /runtime-config.js
          /config.json
          /dump.sql
          /dump.sql.gz
          /dump.sql.zip
          /database.sql
          /db.sql.gz
          /backup.sql
          /backup.sql.gz
          /backup.sql.zip
          /backup.zip
          /backup.tar.gz
          /backup.tgz
          /backup.rar
          /backup.7z
          /db.zip
          /dump.zip
          /storage/logs/laravel.log
          /error.log
          /error_log
          /access.log
          /firebase-debug.log
          /sftp-config.json
          /sftp.json
          /ftpsync.settings
          /sendgrid.env
          /Procfile
          /buildspec.yml
          /appspec.yml
        ]).freeze

        EXACT_PATHS = Set.new(EXACT_PATH_LIST).freeze
        FULL_PATH_LIST = normalize_fullpaths(%w[
          /?rest_route=/wp/v2/users
          /?rest_route=/wp/v2/users/
          /?rest_route=/wp/v2/users/me
          /?rest_route=/wp/v2/users/me/
          /?rest_route=/wp/v2/pages
          /?rest_route=/wp/v2/pages/
          /?rest_route=/wp/v2/posts
          /?rest_route=/wp/v2/settings
        ]).freeze
        FULL_PATHS = Set.new(FULL_PATH_LIST).freeze
        # Keep the canonical fullpath as the value: requests only look up raw
        # bytes, and preflight can enumerate the same targets without parsing.
        QUERIES_BY_PATH = FULL_PATHS.each_with_object({}) do |fullpath, paths|
          path, query = fullpath.split("?", 2)
          (paths[path] ||= {})[query.b] = fullpath
        end.transform_values(&:freeze).freeze

        PROVENANCE = {
          "SecLists" => {
            license: "MIT",
            url: "https://github.com/danielmiessler/SecLists",
            usage: "bounded recall input for common PHP/web scanner paths"
          }.freeze,
          "projectdiscovery/nuclei-templates" => {
            license: "MIT",
            url: "https://github.com/projectdiscovery/nuclei-templates",
            usage: "PHP-stack paths reviewed for scanner probes"
          }.freeze,
          "Oxyconit/url_ban_list" => {
            license: "MIT",
            url: "https://github.com/Oxyconit/url_ban_list",
            usage: "query-string scanner path conventions"
          }.freeze,
          "fleet log review" => {
            usage: "observed route-plausible exposure probes"
          }.freeze
        }.freeze

        def match(path, env)
          return path if EXACT_PATHS.include?(path)
          queries = QUERIES_BY_PATH[path]
          queries[Path.request_query(env)] if queries
        end
      end
    end
  end
end
