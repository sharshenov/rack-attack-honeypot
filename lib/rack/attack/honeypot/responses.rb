require_relative "path"

module Rack
  class Attack
    module Honeypot
      module Responses
        Response = Data.define(:status, :headers, :body) do
          def to_rack(env)
            [status, headers.dup, Path.request_method(env) == "HEAD" ? EMPTY_BODY : body]
          end
        end

        EMPTY_BODY = [].freeze
        ROBOTS_TAG = "noindex, nofollow, noarchive".freeze
        CACHE_CONTROL = "no-store, private, max-age=0".freeze
        HTML_TYPE = "text/html; charset=UTF-8".freeze
        PLAIN_TYPE = "text/plain; charset=utf-8".freeze
        XML_TYPE = "text/xml; charset=UTF-8".freeze
        JSON_TYPE = "application/json; charset=UTF-8".freeze
        RSD_TYPE = "application/rsd+xml; charset=UTF-8".freeze
        HTML_CSP = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'".freeze
        HTML_NO_FORM_CSP = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self'; script-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'".freeze
        HTML_BASE_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'".freeze

        BODIES_DIR = ::File.expand_path("bodies", __dir__).freeze

        module_function

        def read_body(name)
          ::File.read(::File.join(BODIES_DIR, name), encoding: Encoding::UTF_8).freeze
        end

        def freeze_string(value)
          string = value.to_s
          string.frozen? ? string : string.dup.freeze
        end

        def freeze_response(status, headers, body)
          frozen_headers = headers.each_with_object({}) do |(key, value), result|
            result[freeze_string(key)] = freeze_string(value)
          end.freeze
          frozen_body = if body.is_a?(String)
            [freeze_string(body)].freeze
          else
            body.map { |part| freeze_string(part) }.freeze
          end

          Response.new(status, frozen_headers, frozen_body).freeze
        end

        def base_headers(content_type: nil, content_length: nil, csp: nil, extra: {})
          headers = {}
          headers["content-type"] = content_type if content_type
          headers["content-length"] = content_length unless content_length.nil?
          headers["cache-control"] = CACHE_CONTROL
          headers["x-content-type-options"] = "nosniff"
          headers["x-robots-tag"] = ROBOTS_TAG
          headers["content-security-policy"] = csp if csp
          headers.merge(extra)
        end

        def body_response(file, content_type:, csp: nil, status: 200, extra: {})
          body = read_body(file)
          headers = base_headers(
            content_type: content_type,
            content_length: body.bytesize.to_s,
            csp: csp,
            extra: extra
          )
          freeze_response(status, headers, body)
        end

        def html_response(file, csp:, status: 200, extra: {})
          body_response(file, content_type: HTML_TYPE, csp: csp, status: status, extra: extra)
        end

        def empty_response(status, content_type: nil, csp: nil, extra: {})
          headers = base_headers(content_type: content_type, content_length: "0", csp: csp, extra: extra)
          freeze_response(status, headers, EMPTY_BODY)
        end

        def text_response(status, text, content_type: PLAIN_TYPE, extra: {})
          headers = base_headers(
            content_type: content_type,
            content_length: text.bytesize.to_s,
            extra: extra
          )
          freeze_response(status, headers, text)
        end


        PHP73_POWERED = "PHP/7.3.33".freeze
        WORDPRESS_POWERED = "PHP/7.2.12".freeze
        ADMINER_POWERED = "PHP/7.4.15".freeze
        JOOMLA_POWERED = "PHP/7.3.29".freeze
        DRUPAL_POWERED = "PHP/7.4.26".freeze
        MAGENTO_POWERED = "PHP/5.6.40".freeze

        PHPINFO_RESPONSE = html_response("phpinfo.html", csp: HTML_NO_FORM_CSP, extra: { "x-powered-by" => PHP73_POWERED })

        STATIC_RESPONSES = {
          wp_login: html_response("wp_login.html", csp: HTML_CSP, extra: { "x-powered-by" => WORDPRESS_POWERED }),
          wp_login_error: html_response("wp_login_error.html", csp: HTML_CSP, extra: { "x-powered-by" => WORDPRESS_POWERED }),
          wp_login_lostpassword: html_response("wp_login_lostpassword.html", csp: HTML_CSP, extra: { "x-powered-by" => WORDPRESS_POWERED }),
          generic_admin: html_response("generic_admin.html", csp: HTML_CSP),
          generic_admin_error: html_response("generic_admin_error.html", csp: HTML_CSP, status: 401),
          xmlrpc_405: text_response(
            405,
            "XML-RPC server accepts POST requests only.",
            content_type: PLAIN_TYPE,
            extra: { "allow" => "POST", "x-powered-by" => WORDPRESS_POWERED }
          ),
          xmlrpc_rsd: body_response("xmlrpc_rsd.xml", content_type: RSD_TYPE, extra: { "x-powered-by" => WORDPRESS_POWERED }),
          xmlrpc_fault: body_response("xmlrpc_fault.xml", content_type: XML_TYPE, extra: { "x-powered-by" => WORDPRESS_POWERED }),
          phpmyadmin_login: html_response("phpmyadmin_login.html", csp: HTML_CSP),
          phpmyadmin_login_error: html_response("phpmyadmin_login_error.html", csp: HTML_CSP),
          phpmyadmin_setup: html_response("phpmyadmin_setup.html", csp: HTML_CSP, extra: { "x-powered-by" => PHP73_POWERED }),
          adminer_login: html_response("adminer_login.html", csp: HTML_CSP, extra: { "x-powered-by" => ADMINER_POWERED }),
          adminer_login_error: html_response("adminer_login_error.html", csp: HTML_CSP, extra: { "x-powered-by" => ADMINER_POWERED }),
          phpinfo: PHPINFO_RESPONSE,
          profiler_phpinfo: PHPINFO_RESPONSE,
          wordpress_admin_ajax: text_response(
            400,
            "0",
            content_type: HTML_TYPE,
            extra: {
              "content-security-policy" => HTML_BASE_CSP,
              "x-powered-by" => WORDPRESS_POWERED
            }
          ),
          wordpress_admin_post_empty: empty_response(
            200,
            content_type: HTML_TYPE,
            csp: HTML_BASE_CSP,
            extra: { "x-powered-by" => WORDPRESS_POWERED }
          ),
          wordpress_admin_redirect: empty_response(
            302,
            content_type: HTML_TYPE,
            csp: HTML_BASE_CSP,
            extra: {
              "location" => "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1",
              "x-powered-by" => WORDPRESS_POWERED
            }
          ),
          phpunit_eval: empty_response(
            200,
            content_type: HTML_TYPE,
            extra: { "x-powered-by" => PHP73_POWERED }
          ),
          ignition_health: body_response(
            "ignition_health.json",
            content_type: JSON_TYPE,
            extra: { "x-powered-by" => PHP73_POWERED }
          ),
          ignition_execute_solution: empty_response(
            405,
            content_type: HTML_TYPE,
            extra: { "allow" => "POST", "x-powered-by" => PHP73_POWERED }
          ),
          debugbar_open: body_response(
            "debugbar_open.json",
            content_type: JSON_TYPE,
            extra: { "x-powered-by" => PHP73_POWERED }
          ),
          clockwork: body_response(
            "clockwork.json",
            content_type: JSON_TYPE,
            extra: { "x-powered-by" => PHP73_POWERED }
          ),
          php_cgi_landing: html_response(
            "php_cgi_landing.html",
            csp: HTML_NO_FORM_CSP,
            extra: { "x-powered-by" => PHP73_POWERED }
          ),
          joomla_login: html_response("joomla_login.html", csp: HTML_CSP, extra: { "x-powered-by" => JOOMLA_POWERED }),
          drupal_install: html_response("drupal_install.html", csp: HTML_CSP, extra: { "x-powered-by" => DRUPAL_POWERED }),
          magento_downloader: html_response("magento_downloader.html", csp: HTML_CSP, extra: { "x-powered-by" => MAGENTO_POWERED }),
          forbidden: text_response(403, "Forbidden\n", content_type: PLAIN_TYPE)
        }.freeze

        STUB_RESPONSE = freeze_response(204, base_headers, EMPTY_BODY).freeze

        Definition = Data.define(:get, :post, :variant_key, :variant_value, :variant)

        def definition(get, post = :forbidden, variant_key: nil, variant_value: nil, variant: nil)
          Definition.new(
            STATIC_RESPONSES.fetch(get),
            STATIC_RESPONSES.fetch(post),
            variant_key,
            variant_value,
            variant && STATIC_RESPONSES.fetch(variant)
          )
        end

        DEFINITIONS = {
          wp_login: definition(
            :wp_login,
            :wp_login_error,
            variant_key: "action".freeze,
            variant_value: "lostpassword".freeze,
            variant: :wp_login_lostpassword
          ),
          xmlrpc: definition(:xmlrpc_405, :xmlrpc_fault, variant_key: "rsd".freeze, variant: :xmlrpc_rsd),
          generic_admin: definition(:generic_admin, :generic_admin_error),
          phpmyadmin_login: definition(:phpmyadmin_login, :phpmyadmin_login_error),
          phpmyadmin_setup: definition(:phpmyadmin_setup, :phpmyadmin_setup),
          phpinfo: definition(:phpinfo, :phpinfo),
          wordpress_admin_ajax: definition(:wordpress_admin_ajax),
          wordpress_admin_post: definition(:wordpress_admin_post_empty),
          wordpress_admin_redirect: definition(:wordpress_admin_redirect),
          phpunit_eval: definition(:phpunit_eval),
          ignition_health: definition(:ignition_health),
          ignition_execute_solution: definition(:ignition_execute_solution),
          profiler_phpinfo: definition(:profiler_phpinfo, :phpinfo),
          debugbar_open: definition(:debugbar_open),
          clockwork: definition(:clockwork),
          adminer_login: definition(:adminer_login, :adminer_login_error),
          php_cgi_landing: definition(:php_cgi_landing, :phpinfo),
          joomla_login: definition(:joomla_login),
          drupal_install: definition(:drupal_install),
          magento_downloader: definition(:magento_downloader)
        }.freeze

        SUPPORTED_RESPONSE_TYPES = DEFINITIONS.keys.freeze

        def page_response(trap, env)
          return STUB_RESPONSE if trap.stub?

          definition = DEFINITIONS.fetch(trap.response)
          if definition.variant
            query = Path.request_query(env)
            matched = if definition.variant_value
              Path.query_value(query, definition.variant_key) == definition.variant_value
            else
              Path.query_has_key?(query, definition.variant_key)
            end
            return definition.variant if matched
          end

          definition.get
        end

        def interaction_response(trap)
          return STATIC_RESPONSES.fetch(:forbidden) if trap.stub?

          DEFINITIONS.fetch(trap.response).post
        end
      end
    end
  end
end
