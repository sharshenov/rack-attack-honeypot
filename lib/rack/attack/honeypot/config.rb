require "set"
require_relative "path"
require_relative "pack"
require_relative "responses"

module Rack
  class Attack
    module Honeypot
      class Config
        ASSET_STUB_RESPONSE = :asset_stub.freeze
        MAX_LOG_VALUE_BYTES = 256

        Trap = Data.define(:path, :response, :trigger_methods, :label) do
          def stub?
            response == ASSET_STUB_RESPONSE
          end
        end

        BUILTIN_TRAPS = {
          "/wp-login.php" => :wp_login,
          "/xmlrpc.php" => :xmlrpc,
          "/admin.php" => :generic_admin,
          "/phpmyadmin" => :phpmyadmin_login,
          "/phpmyadmin/index.php" => :phpmyadmin_login,
          "/phpmyadmin/setup/index.php" => :phpmyadmin_setup,
          "/phpmyadmin/scripts/setup.php" => :phpmyadmin_setup,
          "/phpinfo.php" => :phpinfo,
          "/info.php" => :phpinfo,
          "/test.php" => :phpinfo,
          "/phpversion.php" => :phpinfo,
          "/phpMyAdmin" => :phpmyadmin_login,
          "/pma" => :phpmyadmin_login,
          "/pmd" => :phpmyadmin_login,
          "/_phpmyadmin" => :phpmyadmin_login,
          "/scripts/setup.php" => :phpmyadmin_setup,
          "/setup/index.php" => :phpmyadmin_setup,
          "/wp-admin/admin-ajax.php" => :wordpress_admin_ajax,
          "/wp-admin/admin-post.php" => :wordpress_admin_post,
          "/wp-admin" => :wordpress_admin_redirect,
          "/wp-admin/index.php" => :wordpress_admin_redirect,
          "/wp-admin/admin.php" => :wordpress_admin_redirect,
          "/wp-admin/edit.php" => :wordpress_admin_redirect,
          "/wp-admin/options-general.php" => :wordpress_admin_redirect,
          "/wp-admin/options.php" => :wordpress_admin_redirect,
          "/wp-admin/post.php" => :wordpress_admin_redirect,
          "/wp-admin/post-new.php" => :wordpress_admin_redirect,
          "/wp-admin/profile.php" => :wordpress_admin_redirect,
          "/wp-admin/users.php" => :wordpress_admin_redirect,
          "/wp-admin/upload.php" => :wordpress_admin_redirect,
          "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php" => :phpunit_eval,
          "/_ignition/health-check" => :ignition_health,
          "/_ignition/execute-solution" => :ignition_execute_solution,
          "/_profiler/phpinfo" => :profiler_phpinfo,
          "/_debugbar/open" => :debugbar_open,
          "/__clockwork" => :clockwork,
          "/adminer.php" => :adminer_login,
          "/adminer" => :adminer_login,
          "/adminer/index.php" => :adminer_login,
          "/index.php" => :php_cgi_landing,
          "/administrator/index.php" => :joomla_login,
          "/core/install.php" => :drupal_install,
          "/downloader/index.php" => :magento_downloader
        }.transform_keys { |path| Path.normalize(path) }.freeze

        BUILTIN_ASSET_STUBS = %w[
          /adminer/assets/default.css
          /adminer/assets/favicon.ico
          /adminer/assets/functions.js
          /administrator/templates/isis/css/template.css
          /administrator/templates/isis/favicon.ico
          /administrator/templates/isis/images/joomla.png
          /core/assets/vendor/html5shiv/html5shiv.min.js
          /core/assets/vendor/jquery-once/jquery.once.min.js
          /core/assets/vendor/jquery/jquery.min.js
          /core/assets/vendor/normalize-css/normalize.css
          /core/misc/drupal.init.js
          /core/misc/drupal.js
          /core/misc/drupalSettingsLoader.js
          /core/misc/favicon.ico
          /core/misc/normalize-fixes.css
          /core/misc/states.js
          /core/themes/seven/css/base/elements.css
          /core/themes/seven/css/base/print.css
          /core/themes/seven/css/base/typography.css
          /core/themes/seven/css/classy/components/action-links.css
          /core/themes/seven/css/classy/components/breadcrumb.css
          /core/themes/seven/css/classy/components/button.css
          /core/themes/seven/css/classy/components/collapse-processed.css
          /core/themes/seven/css/classy/components/container-inline.css
          /core/themes/seven/css/classy/components/exposed-filters.css
          /core/themes/seven/css/classy/components/field.css
          /core/themes/seven/css/classy/components/form.css
          /core/themes/seven/css/classy/components/icons.css
          /core/themes/seven/css/classy/components/inline-form.css
          /core/themes/seven/css/classy/components/item-list.css
          /core/themes/seven/css/classy/components/link.css
          /core/themes/seven/css/classy/components/links.css
          /core/themes/seven/css/classy/components/menu.css
          /core/themes/seven/css/classy/components/messages.css
          /core/themes/seven/css/classy/components/more-link.css
          /core/themes/seven/css/classy/components/pager.css
          /core/themes/seven/css/classy/components/tabledrag.css
          /core/themes/seven/css/classy/components/tableselect.css
          /core/themes/seven/css/classy/components/tablesort.css
          /core/themes/seven/css/classy/components/tabs.css
          /core/themes/seven/css/classy/components/textarea.css
          /core/themes/seven/css/classy/components/ui-dialog.css
          /core/themes/seven/css/components/admin-list.css
          /core/themes/seven/css/components/breadcrumb.css
          /core/themes/seven/css/components/buttons.css
          /core/themes/seven/css/components/container-inline.css
          /core/themes/seven/css/components/container-inline.module.css
          /core/themes/seven/css/components/content-header.css
          /core/themes/seven/css/components/details.css
          /core/themes/seven/css/components/dropbutton.component.css
          /core/themes/seven/css/components/entity-meta.css
          /core/themes/seven/css/components/field-ui.css
          /core/themes/seven/css/components/form.css
          /core/themes/seven/css/components/help.css
          /core/themes/seven/css/components/menus-and-lists.css
          /core/themes/seven/css/components/messages.css
          /core/themes/seven/css/components/modules-page.css
          /core/themes/seven/css/components/node.css
          /core/themes/seven/css/components/page-title.css
          /core/themes/seven/css/components/pager.css
          /core/themes/seven/css/components/panel.css
          /core/themes/seven/css/components/search-admin-settings.css
          /core/themes/seven/css/components/skip-link.css
          /core/themes/seven/css/components/system-status-counter.css
          /core/themes/seven/css/components/system-status-report-counters.css
          /core/themes/seven/css/components/system-status-report-general-info.css
          /core/themes/seven/css/components/system-status-report.css
          /core/themes/seven/css/components/tables.css
          /core/themes/seven/css/components/tablesort-indicator.css
          /core/themes/seven/css/components/tabs.css
          /core/themes/seven/css/components/views-ui.css
          /core/themes/seven/css/layout/layout.css
          /core/themes/seven/css/theme/colors.css
          /core/themes/seven/css/theme/install-page.css
          /core/themes/seven/css/theme/maintenance-page.css
          /core/themes/seven/js/mobile.install.js
          /core/themes/stable/css/system/components/ajax-progress.module.css
          /core/themes/stable/css/system/components/align.module.css
          /core/themes/stable/css/system/components/autocomplete-loading.module.css
          /core/themes/stable/css/system/components/clearfix.module.css
          /core/themes/stable/css/system/components/container-inline.module.css
          /core/themes/stable/css/system/components/details.module.css
          /core/themes/stable/css/system/components/fieldgroup.module.css
          /core/themes/stable/css/system/components/hidden.module.css
          /core/themes/stable/css/system/components/item-list.module.css
          /core/themes/stable/css/system/components/js.module.css
          /core/themes/stable/css/system/components/nowrap.module.css
          /core/themes/stable/css/system/components/position-container.module.css
          /core/themes/stable/css/system/components/progress.module.css
          /core/themes/stable/css/system/components/reset-appearance.module.css
          /core/themes/stable/css/system/components/resize.module.css
          /core/themes/stable/css/system/components/sticky-header.module.css
          /core/themes/stable/css/system/components/tabledrag.module.css
          /core/themes/stable/css/system/components/tablesort.module.css
          /core/themes/stable/css/system/components/tree-child.module.css
          /core/themes/stable/css/system/system.admin.css
          /core/themes/stable/css/system/system.maintenance.css
          /downloader/favicon.ico
          /downloader/js/prototype.js
          /downloader/skin/install/boxes.css
          /downloader/skin/install/clears.css
          /downloader/skin/install/ie7minus.css
          /downloader/skin/install/iestyles.css
          /downloader/skin/install/images/logo.gif
          /downloader/skin/install/reset.css
          /media/jui/js/bootstrap.min.js
          /media/jui/js/html5.js
          /media/jui/js/jquery-migrate.min.js
          /media/jui/js/jquery-noconflict.js
          /media/jui/js/jquery.min.js
          /media/system/js/core.js
          /media/system/js/keepalive.js
          /media/system/js/polyfill.event.js
          /phpinfo/php-logo.png
          /phpinfo/zend-logo.png
          /phpmyadmin/favicon.ico
          /phpmyadmin/js/ajax.js
          /phpmyadmin/js/codemirror/addon/lint/sql-lint.js
          /phpmyadmin/js/common.js
          /phpmyadmin/js/config.js
          /phpmyadmin/js/console.js
          /phpmyadmin/js/cross_framing_protection.js
          /phpmyadmin/js/doclinks.js
          /phpmyadmin/js/error_report.js
          /phpmyadmin/js/functions.js
          /phpmyadmin/js/indexes.js
          /phpmyadmin/js/keyhandler.js
          /phpmyadmin/js/menu-resizer.js
          /phpmyadmin/js/messages.php
          /phpmyadmin/js/navigation.js
          /phpmyadmin/js/page_settings.js
          /phpmyadmin/js/rte.js
          /phpmyadmin/js/shortcuts_handler.js
          /phpmyadmin/js/vendor/codemirror/addon/hint/show-hint.css
          /phpmyadmin/js/vendor/codemirror/addon/hint/show-hint.js
          /phpmyadmin/js/vendor/codemirror/addon/hint/sql-hint.js
          /phpmyadmin/js/vendor/codemirror/addon/lint/lint.css
          /phpmyadmin/js/vendor/codemirror/addon/lint/lint.js
          /phpmyadmin/js/vendor/codemirror/addon/runmode/runmode.js
          /phpmyadmin/js/vendor/codemirror/lib/codemirror.css
          /phpmyadmin/js/vendor/codemirror/lib/codemirror.js
          /phpmyadmin/js/vendor/codemirror/mode/sql/sql.js
          /phpmyadmin/js/vendor/jquery/jquery-migrate.js
          /phpmyadmin/js/vendor/jquery/jquery-ui-timepicker-addon.js
          /phpmyadmin/js/vendor/jquery/jquery-ui.min.js
          /phpmyadmin/js/vendor/jquery/jquery.ba-hashchange-1.3.js
          /phpmyadmin/js/vendor/jquery/jquery.debounce-1.0.5.js
          /phpmyadmin/js/vendor/jquery/jquery.event.drag-2.2.js
          /phpmyadmin/js/vendor/jquery/jquery.min.js
          /phpmyadmin/js/vendor/jquery/jquery.mousewheel.js
          /phpmyadmin/js/vendor/jquery/jquery.validate.js
          /phpmyadmin/js/vendor/js.cookie.js
          /phpmyadmin/js/vendor/sprintf.js
          /phpmyadmin/js/vendor/tracekit.js
          /phpmyadmin/js/whitelist.php
          /phpmyadmin/phpmyadmin.css.php
          /phpmyadmin/setup/ajax.js
          /phpmyadmin/setup/scripts.js
          /phpmyadmin/setup/styles.css
          /phpmyadmin/themes/dot.gif
          /phpmyadmin/themes/pmahomme/css/printview.css
          /phpmyadmin/themes/pmahomme/img/b_help.png
          /phpmyadmin/themes/pmahomme/img/logo_right.png
          /phpmyadmin/themes/pmahomme/jquery/jquery-ui.css
          /wp-admin/load-styles.php
        ].map { |path| Path.normalize(path) }.freeze

        attr_reader :traps
        attr_reader :viewing_methods
        attr_reader :safe_methods
        attr_reader :logger
        attr_reader :on_match
        attr_reader :allow_collisions
        attr_reader :disabled_trap_paths
        attr_reader :disabled_scanner_paths
        attr_reader :disabled_scanner_fullpaths
        attr_accessor :dry_run

        def initialize
          @viewing_methods = %w[GET HEAD].freeze
          @safe_methods = %w[OPTIONS].freeze
          @dry_run = false
          @logger = nil
          @on_match = nil

          @traps = {}
          @allow_collisions = Set.new
          @disabled_trap_paths = Set.new
          @disabled_scanner_paths = Set.new
          @disabled_scanner_fullpaths = Set.new
          @collision_disabled_trap_paths = Set.new
          @collision_disabled_scanner_paths = Set.new
          @collision_disabled_scanner_fullpaths = Set.new

          BUILTIN_TRAPS.each { |path, response| add_trap(path, response: response, label: "builtin") }
        end

        def viewing_methods=(methods)
          normalized = Array(methods).map { |method| normalize_configured_method(method) }.uniq.freeze
          unless (normalized - %w[GET HEAD]).empty?
            raise ArgumentError, "viewing_methods may only include GET and HEAD"
          end

          @viewing_methods = normalized
          self
        end

        def safe_methods=(methods)
          @safe_methods = Array(methods).map { |method| normalize_configured_method(method) }.uniq.freeze
          self
        end

        attr_writer :logger, :on_match

        def add_trap(path, response:, trigger_methods: nil, label: nil)
          normalized = normalize_configured_path!(path)
          response_name = response.to_sym if response.respond_to?(:to_sym)
          unless response_name && Responses::SUPPORTED_RESPONSE_TYPES.include?(response_name)
            raise ArgumentError, "unknown honeypot response: #{response.inspect}"
          end

          triggers = trigger_methods && Array(trigger_methods).map { |method| normalize_configured_method(method) }.uniq.freeze
          trap = Trap.new(normalized, response_name, triggers, label && label.to_s.freeze).freeze
          @traps[normalized] = trap
          @disabled_trap_paths.delete(normalized)
          @collision_disabled_trap_paths.delete(normalized)
          trap
        end

        def add_asset_stub(path, label: nil)
          normalized = normalize_configured_path!(path)
          trap = Trap.new(normalized, ASSET_STUB_RESPONSE, nil, label && label.to_s.freeze).freeze
          @traps[normalized] = trap
          @disabled_trap_paths.delete(normalized)
          @collision_disabled_trap_paths.delete(normalized)
          trap
        end

        def add_builtin_asset_stubs!
          BUILTIN_ASSET_STUBS.each do |path|
            next if @disabled_trap_paths.include?(path) ||
              @collision_disabled_trap_paths.include?(path)
            next if @traps.key?(path)

            add_asset_stub(path, label: "builtin")
          end
          self
        end

        def allow_collision(path)
          @allow_collisions.add(normalize_configured_path!(path))
          self
        end

        def allow_collision_fullpath(fullpath)
          @allow_collisions.add(normalize_configured_fullpath!(fullpath))
          self
        end

        def reset_collision_disables!
          @collision_disabled_trap_paths.clear
          @collision_disabled_scanner_paths.clear
          @collision_disabled_scanner_fullpaths.clear
          self
        end

        def disable_trap_path(path)
          @disabled_trap_paths.add(normalize_configured_path!(path))
          self
        end

        def disable_scanner_path(path)
          @disabled_scanner_paths.add(normalize_configured_path!(path))
          self
        end

        def disable_scanner_fullpath(fullpath)
          @disabled_scanner_fullpaths.add(normalize_configured_fullpath!(fullpath))
          self
        end

        def disable_collision_trap_path(path)
          @collision_disabled_trap_paths.add(normalize_configured_path!(path))
          self
        end

        def disable_collision_scanner_path(path)
          @collision_disabled_scanner_paths.add(normalize_configured_path!(path))
          self
        end

        def disable_collision_scanner_fullpath(fullpath)
          @collision_disabled_scanner_fullpaths.add(normalize_configured_fullpath!(fullpath))
          self
        end

        def active_trap(path)
          active_trap_normalized(Path.normalize(path))
        end

        def active_trap_for_request(request)
          active_trap_normalized(Path.request_path(request))
        end

        def page_trap(request)
          trap = active_trap_for_request(request)
          return nil unless trap

          env = Path.request_env(request)
          method = Path.request_method(request)
          @viewing_methods.include?(method) && !Path.body_indicator?(env) ? trap : nil
        end

        def trap_page?(request)
          !page_trap(request).nil?
        end

        def trap?(request)
          trap = active_trap_for_request(request)
          return false unless trap

          env = Path.request_env(request)
          method = Path.request_method(request)

          if trap.trigger_methods
            return true if trap.trigger_methods.include?(method)
            return @viewing_methods.include?(method) && Path.body_indicator?(env)
          end

          if @viewing_methods.include?(method)
            Path.body_indicator?(env)
          elsif @safe_methods.include?(method)
            false
          else
            true
          end
        end

        def known_scanner_path?(request)
          env = Path.request_env(request)
          path = Path.request_path(request, env)
          if @disabled_scanner_paths.include?(path) || @collision_disabled_scanner_paths.include?(path)
            return false
          end

          matched = Pack.exact_path?(path) ? path : nil
          unless matched
            query = Path.request_query(request, env)
            if !query.empty? && path.bytesize + 1 + query.bytesize <= Pack::MAX_FULL_PATH_BYTES
              fullpath = path.b + "?" + query
              if Pack.full_path?(fullpath) &&
                  !@disabled_scanner_fullpaths.include?(fullpath) &&
                  !@collision_disabled_scanner_fullpaths.include?(fullpath)
                matched = fullpath
              end
            end
          end
          return false unless matched

          handle_match(request, matched)
        end

        private

        def normalize_configured_path!(path)
          raise ArgumentError, "path must be a String" unless path.is_a?(String)
          raise ArgumentError, "path is too long" if path.bytesize > Path::MAX_PATH_BYTES
          unless path.valid_encoding? && path.encoding.ascii_compatible?
            raise ArgumentError, "path must use an ASCII-compatible encoding"
          end

          bytes = path.b
          raise ArgumentError, "path must start with /" unless bytes.start_with?("/")
          raise ArgumentError, "path contains a NUL byte" if bytes.include?("\x00".b)

          Path.normalize(path)
        end

        def normalize_configured_fullpath!(fullpath)
          raise ArgumentError, "fullpath must be a String" unless fullpath.is_a?(String)
          if fullpath.bytesize > Path::MAX_PATH_BYTES + 1 + Path::MAX_QUERY_BYTES
            raise ArgumentError, "fullpath is too long"
          end
          unless fullpath.valid_encoding? && fullpath.encoding.ascii_compatible?
            raise ArgumentError, "fullpath must use an ASCII-compatible encoding"
          end
          raise ArgumentError, "fullpath contains a NUL byte" if fullpath.b.include?("\x00".b)

          path, query = fullpath.split("?", 2)
          normalized = normalize_configured_path!(path)
          return normalized unless query
          raise ArgumentError, "fullpath query is too long" if query.bytesize > Path::MAX_QUERY_BYTES

          "#{normalized}?#{query}".freeze
        end

        def normalize_configured_method(method)
          raise ArgumentError, "method must be a String or Symbol" unless method.is_a?(String) || method.is_a?(Symbol)

          raw = method.to_s
          raise ArgumentError, "method is too long" if raw.bytesize > Path::MAX_METHOD_BYTES
          unless raw.valid_encoding? && raw.encoding.ascii_compatible?
            raise ArgumentError, "method must use an ASCII-compatible encoding"
          end

          bytes = raw.b
          if bytes.empty? || bytes.each_byte.any? { |byte| byte <= 0x20 || byte >= 0x7f }
            raise ArgumentError, "invalid method"
          end

          normalized = Path.normalize_method(raw)
          if normalized.empty? || normalized == Path::OVERSIZED_METHOD || normalized.b.include?("\x00".b)
            raise ArgumentError, "invalid method"
          end

          normalized
        end

        def active_trap_normalized(normalized)
          if @disabled_trap_paths.include?(normalized) ||
              @collision_disabled_trap_paths.include?(normalized)
            return nil
          end

          @traps[normalized]
        end

        def handle_match(request, target)
          return true unless @dry_run

          log_match(request, target)
          false
        end

        def log_match(request, target)
          ip = Path.request_ip(request)
          sanitized_ip = ip && sanitize_log_value(ip)
          sanitized_target = sanitize_log_value(target)
          message = "[rack-attack-honeypot] dry-run scanner match path=#{sanitized_target}"
          message += " ip=#{sanitized_ip}" if sanitized_ip
          @logger&.info(message)
          @on_match&.call(kind: "scanner", path: sanitized_target, ip: sanitized_ip)
        end

        def sanitize_log_value(value)
          text = value.is_a?(String) ? value : value.to_s
          truncated = text.bytesize > MAX_LOG_VALUE_BYTES
          bytes = (truncated ? text.byteslice(0, MAX_LOG_VALUE_BYTES) : text).b
          escaped = bytes.each_byte.map do |byte|
            if byte >= 0x20 && byte <= 0x7e
              byte.chr
            else
              format("\\x%02X", byte)
            end
          end.join
          escaped << "...[truncated]" if truncated
          escaped
        end
      end
    end
  end
end
