require_relative "path"

module Rack
  class Attack
    module Honeypot
      module Builtins
        TRAPS = {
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

        ASSET_STUBS = %w[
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
      end
    end
  end
end
