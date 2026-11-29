"""Rule-based remediation knowledge base for VULN-SCAN findings.

All guidance is rule-based and references verified standards (OWASP, MDN, RFC, NIST).
CVE identifiers are never fabricated.
"""

from __future__ import annotations

from typing import Any

REMEDIATION_RULES: dict[str, dict[str, Any]] = {
    "HDR_MISSING_CSP": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "default_severity": "Medium",
        "description": (
            "The HTTP response does not include a Content-Security-Policy (CSP) header. "
            "CSP restricts which scripts, styles, frames, and external resources the browser is permitted to load and execute."
        ),
        "why_it_matters": (
            "Without CSP, browsers rely solely on the Same-Origin Policy and will execute any inline or injected scripts if an XSS flaw exists."
        ),
        "possible_impact": (
            "Increases exposure to Cross-Site Scripting (XSS), unauthorized third-party script execution, and clickjacking attacks."
        ),
        "recommended_fix": (
            "Define a strict Content-Security-Policy header such as:\n"
            "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';"
        ),
        "references": [
            "https://owasp.org/www-project-secure-headers/#content-security-policy",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        ],
    },
    "HDR_MISSING_HSTS": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "default_severity": "Medium",
        "description": (
            "The HTTPS response omits the Strict-Transport-Security (HSTS) header, which instructs browsers to enforce HTTPS-only connections."
        ),
        "why_it_matters": (
            "Users typing the domain without https:// or clicking http:// links can be intercepted before an HTTP-to-HTTPS redirect completes."
        ),
        "possible_impact": (
            "Exposure to SSL stripping and man-in-the-middle interception on untrusted networks."
        ),
        "recommended_fix": (
            "Enable HSTS on HTTPS responses after verifying full TLS coverage:\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains"
        ),
        "references": [
            "https://owasp.org/www-project-secure-headers/#http-strict-transport-security",
            "https://datatracker.ietf.org/doc/html/rfc6797",
        ],
    },
    "HDR_MISSING_XFO": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "default_severity": "Low",
        "description": (
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was detected on the response."
        ),
        "why_it_matters": (
            "Pages without framing protections can be embedded inside hidden or deceptive iframes on external origins."
        ),
        "possible_impact": (
            "Clickjacking (UI redressing) attacks tricking authenticated users into unintended clicks."
        ),
        "recommended_fix": (
            "Add 'X-Frame-Options: DENY' (or 'SAMEORIGIN' if same-origin framing is required) and configure CSP 'frame-ancestors'."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Clickjacking",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
        ],
    },
    "HDR_MISSING_XCTO": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "default_severity": "Low",
        "description": (
            "The X-Content-Type-Options: nosniff header is missing from the HTTP response."
        ),
        "why_it_matters": (
            "Browsers may perform MIME-type sniffing on ambiguous responses and interpret non-executable content as JavaScript or HTML."
        ),
        "possible_impact": (
            "Facilitates MIME-confusion XSS when user-uploaded or dynamic files are served without strict content handling."
        ),
        "recommended_fix": "Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
        "references": [
            "https://owasp.org/www-project-secure-headers/#x-content-type-options",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        ],
    },
    "HDR_MISSING_REFERRER": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Low",
        "description": "The Referrer-Policy header is not configured.",
        "why_it_matters": (
            "Full URLs (including query parameters or internal path identifiers) may leak in the Referer header when navigating to external sites."
        ),
        "possible_impact": (
            "Unintended disclosure of URL paths, tokens, or search parameters to third-party analytics or external destinations."
        ),
        "recommended_fix": "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
        "references": [
            "https://owasp.org/www-project-secure-headers/#referrer-policy",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        ],
    },
    "HDR_MISSING_PERMISSIONS": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Informational",
        "description": "The Permissions-Policy header is not set.",
        "why_it_matters": (
            "Permissions-Policy explicitly restricts browser APIs such as geolocation, camera, microphone, and payment handlers."
        ),
        "possible_impact": (
            "Embedded third-party scripts or frames could request sensitive browser hardware APIs if not explicitly disabled."
        ),
        "recommended_fix": "Configure a minimal policy, e.g. 'Permissions-Policy: geolocation=(), microphone=(), camera=()'.",
        "references": [
            "https://owasp.org/www-project-secure-headers/#permissions-policy",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        ],
    },
    "HDR_INFO_DISCLOSURE": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Informational",
        "description": (
            "Server technology banners (such as Server, X-Powered-By, or X-AspNet-Version) are exposed in HTTP response headers."
        ),
        "why_it_matters": (
            "Version and framework headers reduce reconnaissance effort for attackers profiling the software stack."
        ),
        "possible_impact": (
            "Accelerates targeted fingerprinting of web server, framework, or runtime versions."
        ),
        "recommended_fix": (
            "Suppress or strip verbose Server/X-Powered-By headers in your reverse proxy or web framework configuration."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
        ],
    },
    "COOKIE_MISSING_HTTPONLY": {
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "default_severity": "Medium",
        "description": "One or more cookies are set without the HttpOnly attribute.",
        "why_it_matters": (
            "Cookies lacking HttpOnly are readable via JavaScript (document.cookie)."
        ),
        "possible_impact": (
            "If an XSS vulnerability occurs, session tokens or sensitive cookie values can be exfiltrated via script."
        ),
        "recommended_fix": "Append the 'HttpOnly' flag to all session and authentication Set-Cookie headers.",
        "references": [
            "https://owasp.org/www-community/HttpOnly",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies",
        ],
    },
    "COOKIE_MISSING_SECURE": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "default_severity": "Medium",
        "description": "One or more cookies lack the Secure attribute.",
        "why_it_matters": (
            "Without the Secure flag, browsers may transmit cookies over unencrypted HTTP requests."
        ),
        "possible_impact": (
            "Cookie values may be exposed in plaintext to passive network observers on non-TLS connections."
        ),
        "recommended_fix": "Add the 'Secure' flag to cookies and serve the application exclusively over HTTPS.",
        "references": [
            "https://owasp.org/www-community/controls/SecureCookieAttribute",
        ],
    },
    "COOKIE_MISSING_SAMESITE": {
        "owasp_category": "A01:2021 - Broken Access Control",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "default_severity": "Low",
        "description": "One or more cookies are missing an explicit SameSite attribute.",
        "why_it_matters": (
            "SameSite controls whether cookies are sent on cross-site requests, acting as defense-in-depth against CSRF."
        ),
        "possible_impact": (
            "Increases exposure to Cross-Site Request Forgery (CSRF) on older browsers or state-changing endpoints."
        ),
        "recommended_fix": "Set 'SameSite=Lax' (or 'SameSite=Strict' for sensitive cookies) on Set-Cookie headers.",
        "references": [
            "https://owasp.org/www-community/SameSite",
        ],
    },
    "TLS_DEPRECATED_PROTOCOL": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "default_severity": "High",
        "description": (
            "The server negotiated or supports a deprecated TLS/SSL protocol version (TLS 1.0 or TLS 1.1)."
        ),
        "why_it_matters": (
            "TLS 1.0 and 1.1 have known cryptographic weaknesses and were formally deprecated by RFC 8996."
        ),
        "possible_impact": (
            "Susceptibility to protocol downgrade attacks and weak cipher negotiation, risking traffic confidentiality."
        ),
        "recommended_fix": (
            "Disable SSLv3, TLS 1.0, and TLS 1.1 in server/reverse-proxy TLS settings; allow only TLS 1.2 and TLS 1.3."
        ),
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc8996",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "TLS_WEAK_CIPHER": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "default_severity": "High",
        "description": "The TLS endpoint negotiated a weak or legacy cipher suite (e.g., RC4, 3DES, NULL, or EXPORT).",
        "why_it_matters": (
            "Legacy ciphers fail to provide adequate confidentiality or forward secrecy under modern cryptanalysis."
        ),
        "possible_impact": (
            "Potential decryption of captured TLS sessions or degradation of transport integrity."
        ),
        "recommended_fix": (
            "Restrict TLS cipher suites to modern AEAD suites with ECDHE forward secrecy (AES-GCM, ChaCha20-Poly1305)."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "TLS_CERT_EXPIRED": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "default_severity": "High",
        "description": "The server's X.509 TLS certificate has expired.",
        "why_it_matters": (
            "Expired certificates break automated trust validation and train users to bypass browser security warnings."
        ),
        "possible_impact": (
            "Clients may reject connections (service disruption) or ignore certificate errors, enabling impersonation."
        ),
        "recommended_fix": "Renew and deploy a valid TLS certificate from a trusted Certificate Authority (e.g., via ACME/Let's Encrypt).",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "TLS_CERT_EXPIRING_SOON": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": None,
        "default_severity": "Low",
        "description": "The TLS certificate expires within 30 days.",
        "why_it_matters": "Unmonitored certificate expiration leads to sudden outages and trust failures.",
        "possible_impact": "Service interruption for browsers and API clients once the expiration timestamp passes.",
        "recommended_fix": "Automate certificate renewal before expiration using ACME or managed TLS rotation.",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "TLS_CERT_SELF_SIGNED_OR_UNTRUSTED": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "default_severity": "Medium",
        "description": "The TLS certificate failed standard CA trust verification or hostname validation.",
        "why_it_matters": (
            "Self-signed or mismatched certificates cannot prove server identity to external clients."
        ),
        "possible_impact": (
            "Users or automated clients disabling verification become vulnerable to man-in-the-middle impersonation."
        ),
        "recommended_fix": (
            "Provision a publicly trusted CA certificate whose Subject Alternative Name (SAN) matches the target hostname."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "TLS_UNAVAILABLE": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "default_severity": "High",
        "description": "The target appears to serve HTTP traffic without an active HTTPS/TLS listener or redirect.",
        "why_it_matters": (
            "Plaintext HTTP exposes credentials, session cookies, and application data on the wire."
        ),
        "possible_impact": (
            "Passive eavesdropping and active traffic tampering on any intermediate network hop."
        ),
        "recommended_fix": "Enable TLS 1.2/1.3 on port 443 and redirect all HTTP requests permanently (301/308) to HTTPS.",
        "references": [
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        ],
    },
    "CFG_PERMISSIVE_CORS": {
        "owasp_category": "A01:2021 - Broken Access Control",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "default_severity": "High",
        "description": (
            "The server reflects arbitrary Origin headers or returns wildcard CORS policies alongside credentialed access."
        ),
        "why_it_matters": (
            "Overly permissive Cross-Origin Resource Sharing lets untrusted third-party websites read API responses from a victim's browser."
        ),
        "possible_impact": (
            "Cross-origin data theft of authenticated user profiles, tokens, or internal API payloads."
        ),
        "recommended_fix": (
            "Replace wildcard or reflected Access-Control-Allow-Origin headers with an explicit allowlist of trusted origins."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
            "https://portswigger.net/web-security/cors",
        ],
    },
    "CFG_CORS_WILDCARD": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Low",
        "description": "The endpoint sets Access-Control-Allow-Origin: * without credential sharing.",
        "why_it_matters": (
            "Wildcard CORS allows any external website to read public responses; ensure no sensitive or internal-only data is returned."
        ),
        "possible_impact": (
            "If applied unintentionally to authenticated or internal endpoints, non-credentialed sensitive data may be readable cross-origin."
        ),
        "recommended_fix": "Verify wildcard CORS is strictly limited to public, non-sensitive assets.",
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        ],
    },
    "CFG_HTTP_TRACE_ENABLED": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "default_severity": "Medium",
        "description": "The web server accepts the HTTP TRACE method.",
        "why_it_matters": (
            "TRACE echoes back the received HTTP request including sensitive headers, which historically facilitated Cross-Site Tracing (XST)."
        ),
        "possible_impact": "Potential leakage of Authorization headers or diagnostic request metadata.",
        "recommended_fix": "Disable the TRACE and TRACK HTTP methods in your web server configuration.",
        "references": [
            "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
        ],
    },
    "CFG_ROBOTS_SENSITIVE_PATHS": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Informational",
        "description": "The robots.txt file references potentially sensitive administrative or internal paths.",
        "why_it_matters": (
            "robots.txt is publicly readable and often reveals administrative panels, backup endpoints, or internal API routes."
        ),
        "possible_impact": "Aids attacker enumeration of hidden or administrative URLs.",
        "recommended_fix": (
            "Do not rely on robots.txt for access control; enforce authentication/authorization on all sensitive endpoints."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage",
        ],
    },
    "CFG_DIRECTORY_LISTING": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "default_severity": "Medium",
        "description": "Directory indexing/listing appears enabled on a web path.",
        "why_it_matters": "Directory listings expose file names, backups, configuration files, and internal folder structure.",
        "possible_impact": "Unintended exposure of source files, logs, or unlinked assets.",
        "recommended_fix": "Disable directory listing (e.g., 'Options -Indexes' in Apache or 'autoindex off;' in Nginx).",
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
        ],
    },
    "CFG_INSECURE_FORM_ACTION": {
        "owasp_category": "A02:2021 - Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "default_severity": "High",
        "description": "A password or authentication form is served over plaintext HTTP or submits to an http:// action URL.",
        "why_it_matters": "Credentials entered into non-HTTPS forms can be captured in cleartext over the network.",
        "possible_impact": "Direct compromise of user credentials and account takeover.",
        "recommended_fix": "Serve all login pages over HTTPS and ensure form action URLs use HTTPS.",
        "references": [
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        ],
    },
    "NET_EXPOSED_SENSITIVE_PORT": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "default_severity": "Medium",
        "description": "A database, cache, remote-admin, or cleartext management port was detected open on the target host.",
        "why_it_matters": (
            "Exposing internal services (e.g., MySQL, PostgreSQL, Redis, MongoDB, Telnet, FTP, RDP, SMB) widens the network attack surface."
        ),
        "possible_impact": (
            "Unauthorized access attempts, credential brute-forcing, or data exposure if authentication or firewall controls are weak."
        ),
        "recommended_fix": (
            "Restrict administrative and datastore ports to localhost or private VPN/allowlisted IPs using firewall rules."
        ),
        "references": [
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        ],
    },
    "NET_OPEN_PORT_INFO": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Informational",
        "description": "An open network port and listening service were observed during port discovery.",
        "why_it_matters": "Maintaining an accurate inventory of listening ports helps confirm only intended services are exposed.",
        "possible_impact": "Unnecessary services increase patch management overhead and potential attack surface.",
        "recommended_fix": "Verify that the service is required for operations and apply vendor security updates regularly.",
        "references": [
            "https://nmap.org/book/man-port-scanning-basics.html",
        ],
    },
    "WEB_SQLI_INDICATOR": {
        "owasp_category": "A03:2021 - Injection",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "default_severity": "Critical",
        "description": (
            "Database error signatures or OWASP ZAP SQL injection indicators were observed in application responses."
        ),
        "why_it_matters": (
            "SQL injection indicators suggest user-supplied input may reach database queries without strict parameterization."
        ),
        "possible_impact": (
            "Unauthorized database read/write access, authentication bypass, or full datastore compromise."
        ),
        "recommended_fix": (
            "Use parameterized queries / prepared statements for all database access, validate input types, and suppress raw SQL error messages."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://owasp.org/Top10/A03_2021-Injection/",
        ],
    },
    "WEB_XSS_INDICATOR": {
        "owasp_category": "A03:2021 - Injection",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "default_severity": "High",
        "description": (
            "Potential Cross-Site Scripting (XSS) conditions or unsafe reflection indicators were reported by web inspection."
        ),
        "why_it_matters": (
            "Unencoded input rendered in HTML/JS contexts allows arbitrary client-side script execution in victim browsers."
        ),
        "possible_impact": (
            "Session hijacking, DOM manipulation, credential theft, or unauthorized actions executed on behalf of users."
        ),
        "recommended_fix": (
            "Apply context-aware output encoding, sanitize rich HTML with a vetted library (e.g., DOMPurify), and enforce a strong CSP."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            "https://owasp.org/www-community/attacks/xss/",
        ],
    },
    "ZAP_GENERIC_FINDING": {
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "cvss_vector": None,
        "default_severity": "Medium",
        "description": "Security alert reported by OWASP ZAP automated analysis.",
        "why_it_matters": "OWASP ZAP identified a web application behavior or configuration warranting security review.",
        "possible_impact": "Impact depends on application context; review the ZAP alert evidence and affected endpoint.",
        "recommended_fix": "Review the affected endpoint configuration and apply OWASP hardening guidance.",
        "references": [
            "https://www.zaproxy.org/docs/alerts/",
            "https://owasp.org/www-project-top-ten/",
        ],
    },
}


def get_remediation(rule_id: str) -> dict[str, Any]:
    """Return rule-based remediation metadata for a given rule_id."""
    rule = REMEDIATION_RULES.get(rule_id)
    if rule:
        return dict(rule)
    return dict(REMEDIATION_RULES["ZAP_GENERIC_FINDING"])
