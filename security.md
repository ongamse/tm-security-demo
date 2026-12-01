# Security

Security rules for this repository. Marked blocks are maintained by Harness remediation. Text outside those blocks is left as written.


<!-- harness-remediation:sec-jwt-verified-claims -->
### sec-jwt-verified-claims — Read JWT claims only from the verified token

Do not re-decode a token with an unverified decode after verifying it, and do not treat a null result as a valid user. Read claims from the verifier's result and have callers fail closed (401) on any failure.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-deserialization-allowlist -->
### sec-deserialization-allowlist — Allowlist types for every deserialization sink

Untrusted data must not reach XStream.fromXML, ObjectInputStream.readObject or Yaml.load unconstrained. Use an XStream type allowlist (NoTypePermission + allowTypes), a class-allowlisting resolveClass instead of a deny-list, and SnakeYAML SafeConstructor. Reuse these controls for any new deserialization sink.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-committed-credentials -->
### sec-no-committed-credentials — Keep credentials out of properties files

Inject DB passwords and access-key secrets through environment variables via Spring placeholders (for example ${JSC_DB_PASSWORD}) and pass them through docker-compose. Rotate any value that was committed, since it remains in git history.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssti-fixed-template -->
### sec-ssti-fixed-template — Never use request text as a template body

Evaluate a fixed template string and pass the user value only as a context variable (for example userInput). Passing request input as the template argument to Velocity.evaluate gives template injection.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xss-escape-responses -->
### sec-xss-escape-responses — Escape untrusted data in String responses

Request, cookie, header and upload-derived strings returned from text/html handlers are reflected XSS. Wrap them with HtmlUtils.htmlEscape (or the project's XSS.encode) before returning.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-authz-self-or-admin -->
### sec-authz-self-or-admin — Check ownership before per-user lookups

Authentication alone does not authorize access to another user's row. Before any lookup keyed on caller-supplied username or id, enforce self-or-admin (getUserPrincipal plus isUserInRole("ADMIN")) and throw AccessDeniedException so the existing handler returns 403.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-header-crlf -->
### sec-header-crlf — Reject CR/LF in response header values

Request-derived values must be checked with a helper such as SecurityUtil.isSafeHeaderValue (rejects control characters other than tab) before setHeader/addHeader, failing closed with 400 or the existing forbidden path.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-sql-bound-params -->
### sec-sql-bound-params — Use bound parameters and allowlists for dynamic SQL

Use PreparedStatement placeholders and MyBatis #{} (with concat() for LIKE) instead of string concatenation or ${} substitution. For ORDER BY, use an explicit allowlist of columns (for example a MyBatis choose block).
<!-- /harness-remediation -->

<!-- harness-remediation:sec-xxe-parser-hardening -->
### sec-xxe-parser-hardening — Harden every XML parser factory before parsing

Set disallow-doctype-decl and disable external general and parameter entities on XMLReader, SAXBuilder, SAXParserFactory, Digester and DocumentBuilderFactory, and turn off XInclude where applicable. Apply the same configuration to every parser that reads request data.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-path-containment -->
### sec-path-containment — Contain untrusted file names and paths

Never concatenate client-supplied names onto a base directory. Strip directory components, reject empty, '.' and '..' names, normalize, and verify the resolved parent equals the base (plus a toRealPath check for reads).
<!-- /harness-remediation -->

<!-- harness-remediation:sec-no-forwarded-ip-trust -->
### sec-no-forwarded-ip-trust — Do not trust client-controlled forwarding headers

Use request.getRemoteAddr() for client identity rather than headers like X-Real-IP. Behind a real proxy, configure the container's remote-IP handling with an explicit trusted-proxy list instead of reading forwarding headers in controllers.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-redirect-allowlist -->
### sec-redirect-allowlist — Validate redirect targets strictly

Use a same-site path or a strict http/https URL on an allowlist, and parse hosts strictly. java.net.URL host parsing is defeated by backslash and userinfo tricks, so reject backslashes, userinfo, CR/LF and non-http schemes before redirecting.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-cors-exact-allowlist -->
### sec-cors-exact-allowlist — Use an exact-match CORS origin allowlist

Never reflect the request Origin or use a wildcard with credentials. Compare against a configurable exact-match list and set Allow-Origin and Allow-Credentials only for listed origins. Avoid suffix or contains matching.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-command-and-code-exec -->
### sec-command-and-code-exec — Constrain command, expression and script execution

Do not pass request data to Runtime.exec, sh -c, SpEL, Groovy or Nashorn unrestricted. Use an allowlisting helper with ProcessBuilder and no shell (argv with '--'), a restricted SpEL evaluation context, SecureASTCustomizer for Groovy, and bind RMI registries to loopback.
<!-- /harness-remediation -->

<!-- harness-remediation:sec-ssrf-destination-check -->
### sec-ssrf-destination-check — Check destinations before outbound requests

Route every user-supplied URL through a shared helper that checks the scheme and rejects internal addresses (for example HttpUtils.isSafeUrl using SSRFChecker), and do not follow redirects automatically.
<!-- /harness-remediation -->
