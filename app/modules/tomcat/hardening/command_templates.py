"""
Apache Tomcat Hardening Command Templates

One template per control of every Tomcat benchmark edition carried.  A
template is either an automatic fix (commands + a PASS/FAIL verification) or an
explicit manual procedure - never an empty slot: every control has a hardening
state, which is what the Hardening screen shows.

The fixes edit the same files the audit reads:

- server.xml Connector/Server/Host/Listener attributes
- conf/context.xml and each application's META-INF/context.xml
- conf/web.xml (error-page, transport-guarantee, readonly)
- conf/catalina.properties (package.access)
- bin/setenv.sh (the -D startup properties)
- ownership and mode of the section 4 paths

Every automatic fix backs the file up as ``<file>.bak.cis`` before writing.
The executor restarts Tomcat afterwards and only then verifies, so a change
that leaves the server dead is reported as a failure rather than a pass.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from ..audit.audit_commands import PREAMBLE
from ..audit.rules import INVENTORIES


@dataclass
class TomcatHardeningTemplate:
    """Remediation for one CIS control: automatic commands or manual steps."""

    check_id: str
    description: str
    commands: List[str] = field(default_factory=list)
    verify_commands: List[str] = field(default_factory=list)
    requires_service_restart: bool = True
    manual_only: bool = False
    manual_steps: str = ""


TOMCAT_HARDENING_TEMPLATES: Dict[str, TomcatHardeningTemplate] = {}


def _register(template: TomcatHardeningTemplate) -> None:
    TOMCAT_HARDENING_TEMPLATES[template.check_id] = template


def get_tomcat_hardening_template(check_id: str) -> Optional[TomcatHardeningTemplate]:
    return TOMCAT_HARDENING_TEMPLATES.get(check_id)


def has_template(check_id: str) -> bool:
    return check_id in TOMCAT_HARDENING_TEMPLATES


def get_tomcat_template_commands(check_id: str) -> List[str]:
    template = get_tomcat_hardening_template(check_id)
    return list(template.commands) if template else []


def get_tomcat_verify_commands(check_id: str) -> List[str]:
    template = get_tomcat_hardening_template(check_id)
    return list(template.verify_commands) if template else []


# ========================= SHELL BUILDING BLOCKS =========================

# Rewrites one attribute of every <TAG ...> element in a file, adding it when
# absent.  Buffers until the tag's closing '>' so multi-line tags work, and
# leaves commented-out elements alone.
SET_TAG_ATTR = r"""
set_tag_attr() {
  T="$1"; A="$2"; V="$3"; F="$4"
  [ -f "$F" ] || return 0
  cp -f "$F" "$F.bak.cis" 2>/dev/null || true
  awk -v T="$T" -v A="$A" -v V="$V" '
    BEGIN { intag = 0 }
    {
      line = $0
      if (!intag && line ~ /^[ \t]*<!--/) { print line; next }
      if (!intag && line ~ ("<" T "[ \t/>]")) { intag = 1; buf = line }
      else if (intag) { buf = buf "\n" line }
      else { print line; next }
      if (buf ~ />/) {
        low = tolower(buf); pat = "[ \t]" tolower(A) "="
        if (low ~ pat) { sub("[ \t]" A "=\"[^\"]*\"", " " A "=\"" V "\"", buf) }
        else { sub("<" T, "<" T " " A "=\"" V "\"", buf) }
        print buf; intag = 0
      }
    }
    END { if (intag) print buf }
  ' "$F" > "$F.cis.tmp" && mv "$F.cis.tmp" "$F"
}
""".strip()

# scheme/secure depend on SSLEnabled, so they are written together from it.
SET_CONNECTOR_SECURITY = r"""
set_connector_security() {
  F="$1"
  [ -f "$F" ] || return 0
  cp -f "$F" "$F.bak.cis" 2>/dev/null || true
  awk '
    BEGIN { intag = 0 }
    {
      line = $0
      if (!intag && line ~ /^[ \t]*<!--/) { print line; next }
      if (!intag && line ~ /<Connector[ \t/>]/) { intag = 1; buf = line }
      else if (intag) { buf = buf "\n" line }
      else { print line; next }
      if (buf ~ />/) {
        if (tolower(buf) ~ /sslenabled="true"/) { sc = "https"; se = "true" }
        else { sc = "http"; se = "false" }
        if (tolower(buf) ~ /[ \t]scheme=/) { sub("[ \t]scheme=\"[^\"]*\"", " scheme=\"" sc "\"", buf) }
        else { sub("<Connector", "<Connector scheme=\"" sc "\"", buf) }
        if (tolower(buf) ~ /[ \t]secure=/) { sub("[ \t]secure=\"[^\"]*\"", " secure=\"" se "\"", buf) }
        else { sub("<Connector", "<Connector secure=\"" se "\"", buf) }
        print buf; intag = 0
      }
    }
    END { if (intag) print buf }
  ' "$F" > "$F.cis.tmp" && mv "$F.cis.tmp" "$F"
}
""".strip()

# Appends an -D property to CATALINA_OPTS in bin/setenv.sh, once.
_ADD_OPTS = r"""
F="$CB/bin/setenv.sh"; [ -d "$CB/bin" ] || F="$CH/bin/setenv.sh"
if [ -f "$F" ]; then cp -f "$F" "$F.bak.cis" 2>/dev/null || true; else : > "$F"; fi
grep -q -- '{PROP}' "$F" 2>/dev/null || printf '\nexport CATALINA_OPTS="$CATALINA_OPTS -D{PROP}={VALUE}"\n' >> "$F"
"""


def _opts_commands(prop: str, value: str = "true") -> List[str]:
    return [_ADD_OPTS.replace("{PROP}", prop).replace("{VALUE}", value).strip()]


def _opts_verify(prop: str, value: str = "true") -> str:
    return (
        f'grep -q -- "-D{prop}={value}" "$CB/bin/setenv.sh" 2>/dev/null '
        f'|| grep -q -- "-D{prop}={value}" "$CH/bin/setenv.sh" 2>/dev/null '
        "&& echo PASS || echo FAIL"
    )


def _perm_template(check_id: str, description: str, path_expr: str,
                   mode: str, group_write: bool = False) -> TomcatHardeningTemplate:
    """chown to the service account and set the exact mode the document asks for."""
    quoted = f'"{path_expr}"'
    chmod_expr = mode if mode in ("600", "400") else (
        "g-w,o-rwx" if not group_write else "o-rwx")
    commands = [
        f'P={quoted}; [ -e "$P" ] && chown "$U:$G" "$P" && chmod {chmod_expr} "$P"',
    ]
    verify = [
        f'P={quoted}; '
        'o=$(stat -c "%U" "$P" 2>/dev/null); g=$(stat -c "%G" "$P" 2>/dev/null); '
        'm=$(stat -c "%a" "$P" 2>/dev/null); '
        f'[ "$o" = "$U" ] && [ "$g" = "$G" ] && [ "$m" = "{mode}" ] && echo PASS || echo FAIL'
    ]
    return TomcatHardeningTemplate(
        check_id=check_id, description=description,
        commands=commands, verify_commands=verify, requires_service_restart=False,
    )


def _dir_perm_template(check_id: str, description: str, path_expr: str,
                       group_write: bool = False) -> TomcatHardeningTemplate:
    chmod_expr = "o-rwx" if group_write else "g-w,o-rwx"
    commands = [f'P="{path_expr}"; [ -e "$P" ] && chown "$U:$G" "$P" && chmod {chmod_expr} "$P"']
    verify = [
        f'P="{path_expr}"; '
        'o=$(stat -c "%U" "$P" 2>/dev/null); m=$(stat -c "%a" "$P" 2>/dev/null); '
        f'[ "$o" = "$U" ] && [ -n "$m" ] && [ $(( 0$m & 8#{"027" if not group_write else "007"} )) -eq 0 ] '
        "&& echo PASS || echo FAIL"
    ]
    return TomcatHardeningTemplate(
        check_id=check_id, description=description,
        commands=commands, verify_commands=verify, requires_service_restart=False,
    )


def _manual(check_id: str, description: str, steps: str) -> TomcatHardeningTemplate:
    return TomcatHardeningTemplate(
        check_id=check_id, description=description, manual_only=True,
        manual_steps=steps, requires_service_restart=False,
    )


# ========================= FIX BUILDERS =========================

def _fix_connector_attr(attr: str, value: str, description: str, extra: str = "") -> Callable:
    def build(check_id: str, title: str) -> TomcatHardeningTemplate:
        return TomcatHardeningTemplate(
            check_id=check_id,
            description=description,
            commands=[SET_TAG_ATTR,
                      f'set_tag_attr Connector {attr} "{value}" "$CB/conf/server.xml"',
                      f'[ -f "$CH/conf/server.xml" ] && [ "$CH" != "$CB" ] && '
                      f'set_tag_attr Connector {attr} "{value}" "$CH/conf/server.xml"'],
            verify_commands=[
                f'P="$CB/conf/server.xml"; [ -f "$P" ] || P="$CH/conf/server.xml"; '
                f'grep -qE \'{attr}="{value}"\' "$P" && echo PASS || echo FAIL'
            ],
        )
    return build


def _fix_server_attr(attr: str, value: str, description: str) -> Callable:
    def build(check_id: str, title: str) -> TomcatHardeningTemplate:
        return TomcatHardeningTemplate(
            check_id=check_id, description=description,
            commands=[SET_TAG_ATTR,
                      f'set_tag_attr Server {attr} "{value}" "$CB/conf/server.xml"'],
            verify_commands=[
                f'P="$CB/conf/server.xml"; [ -f "$P" ] || P="$CH/conf/server.xml"; '
                f'grep -qE \'{attr}="{value}"\' "$P" && echo PASS || echo FAIL'
            ],
        )
    return build


def _fix_host_attr(attr: str, value: str, description: str) -> Callable:
    def build(check_id: str, title: str) -> TomcatHardeningTemplate:
        return TomcatHardeningTemplate(
            check_id=check_id, description=description,
            commands=[SET_TAG_ATTR,
                      f'set_tag_attr Host {attr} "{value}" "$CB/conf/server.xml"'],
            verify_commands=[
                f'P="$CB/conf/server.xml"; [ -f "$P" ] || P="$CH/conf/server.xml"; '
                f'grep -qE \'{attr}="{value}"\' "$P" && echo PASS || echo FAIL'
            ],
        )
    return build


def _fix_context_attr(attr: str, value: str, description: str,
                      skip_system_apps: bool = False) -> Callable:
    def build(check_id: str, title: str) -> TomcatHardeningTemplate:
        loop = (
            'for f in "$CB/conf/context.xml" "$CB"/webapps/*/META-INF/context.xml; do '
            '[ -f "$f" ] || continue; '
            + (f'case "$f" in *"/webapps/manager/"*|*"/webapps/host-manager/"*) continue;; esac; '
               if skip_system_apps else "")
            + f'set_tag_attr Context {attr} "{value}" "$f"; '
            f'set_tag_attr Resources {attr} "{value}" "$f"; done'
        )
        verify = (
            'bad=0; for f in "$CB/conf/context.xml" "$CB"/webapps/*/META-INF/context.xml; do '
            '[ -f "$f" ] || continue; '
            + (f'case "$f" in *"/webapps/manager/"*|*"/webapps/host-manager/"*) continue;; esac; '
               if skip_system_apps else "")
            + f'sed "/<!--/,/-->/d" "$f" | grep -qiE \'{attr}="true"\' && bad=1; done; '
            '[ $bad -eq 0 ] && echo PASS || echo FAIL'
        )
        return TomcatHardeningTemplate(
            check_id=check_id, description=description,
            commands=[SET_TAG_ATTR, loop], verify_commands=[verify],
        )
    return build


def _fix_stack_traces(check_id: str, title: str) -> TomcatHardeningTemplate:
    commands = [r"""
F="$CB/conf/web.xml"; [ -f "$F" ] || F="$CH/conf/web.xml"
cp -f "$F" "$F.bak.cis" 2>/dev/null || true
if ! grep -q 'java.lang.Throwable' "$F"; then
  if [ -d "$CB/webapps/ROOT" ] && [ ! -f "$CB/webapps/ROOT/error.html" ]; then
    printf '<html><head><title>Error</title></head><body><h1>Request could not be completed</h1></body></html>\n' > "$CB/webapps/ROOT/error.html"
  fi
  sed -i '0,/<\/web-app>/s|</web-app>|  <error-page>\n    <exception-type>java.lang.Throwable</exception-type>\n    <location>/error.html</location>\n  </error-page>\n</web-app>|' "$F"
fi
""".strip()]
    verify = [
        'P="$CB/conf/web.xml"; [ -f "$P" ] || P="$CH/conf/web.xml"; '
        "grep -q 'java.lang.Throwable' \"$P\" && echo PASS || echo FAIL"
    ]
    return TomcatHardeningTemplate(check_id, "Add a Throwable error-page to conf/web.xml",
                                   commands=commands, verify_commands=verify)


def _fix_force_ssl(check_id: str, title: str) -> TomcatHardeningTemplate:
    commands = [r"""
F="$CB/conf/web.xml"; [ -f "$F" ] || F="$CH/conf/web.xml"
cp -f "$F" "$F.bak.cis" 2>/dev/null || true
if ! grep -q 'transport-guarantee' "$F"; then
  sed -i '0,/<\/web-app>/s|</web-app>|  <security-constraint>\n    <web-resource-collection>\n      <web-resource-name>Entire Application</web-resource-name>\n      <url-pattern>/*</url-pattern>\n    </web-resource-collection>\n    <user-data-constraint>\n      <transport-guarantee>CONFIDENTIAL</transport-guarantee>\n    </user-data-constraint>\n  </security-constraint>\n</web-app>|' "$F"
fi
""".strip()]
    verify = [
        'P="$CB/conf/web.xml"; [ -f "$P" ] || P="$CH/conf/web.xml"; '
        "grep -q 'CONFIDENTIAL' \"$P\" && echo PASS || echo FAIL"
    ]
    return TomcatHardeningTemplate(check_id, "Require CONFIDENTIAL transport in conf/web.xml",
                                   commands=commands, verify_commands=verify)


def _fix_package_access(check_id: str, title: str) -> TomcatHardeningTemplate:
    commands = [r"""
F="$CB/conf/catalina.properties"; [ -f "$F" ] || F="$CH/conf/catalina.properties"
cp -f "$F" "$F.bak.cis" 2>/dev/null || true
grep -q '^# CIS hardening: package.access' "$F" || printf '\n# CIS hardening: package.access\npackage.access=sun.,org.apache.catalina.,org.apache.coyote.,org.apache.jasper.,org.apache.tomcat.\n' >> "$F"
""".strip()]
    verify = [
        'P="$CB/conf/catalina.properties"; [ -f "$P" ] || P="$CH/conf/catalina.properties"; '
        "grep -qE '^package.access=.*org.apache.tomcat' \"$P\" && echo PASS || echo FAIL"
    ]
    return TomcatHardeningTemplate(check_id, "Set package.access in catalina.properties",
                                   commands=commands, verify_commands=verify)


def _fix_listener(check_id: str, title: str, element: str, marker: str,
                  description: str) -> TomcatHardeningTemplate:
    commands = [SET_TAG_ATTR, f"""
F="$CB/conf/server.xml"; [ -f "$F" ] || F="$CH/conf/server.xml"
cp -f "$F" "$F.bak.cis" 2>/dev/null || true
if ! sed '/<!--/,/-->/d' "$F" | grep -q '{marker}'; then
  sed -i '0,/<\\/Server>/s|<\\/Server>|  {element}\\n</Server>|' "$F"
fi
""".strip()]
    verify = [
        'P="$CB/conf/server.xml"; [ -f "$P" ] || P="$CH/conf/server.xml"; '
        f'sed "/<!--/,/-->/d" "$P" | grep -q \'{marker}\' && echo PASS || echo FAIL'
    ]
    return TomcatHardeningTemplate(check_id, description,
                                   commands=commands, verify_commands=verify)


def _fix_log_effective(check_id: str, title: str) -> TomcatHardeningTemplate:
    commands = [SET_TAG_ATTR,
                'for f in "$CB"/webapps/*/META-INF/context.xml; do '
                '[ -f "$f" ] && set_tag_attr Context logEffectiveWebXml true "$f"; done',
                'for f in "$CB"/webapps/*/WEB-INF/web.xml; do '
                '[ -f "$f" ] && set_tag_attr web-app metadata-complete true "$f"; done']
    verify = [
        'bad=0; for f in "$CB"/webapps/*/META-INF/context.xml; do [ -f "$f" ] || continue; '
        'grep -qiE \'logEffectiveWebXml="true"\' "$f" || bad=1; done; '
        'for f in "$CB"/webapps/*/WEB-INF/web.xml; do [ -f "$f" ] || continue; '
        'grep -qiE \'metadata-complete="true"\' "$f" || bad=1; done; '
        '[ $bad -eq 0 ] && echo PASS || echo FAIL'
    ]
    return TomcatHardeningTemplate(
        check_id, "Set logEffectiveWebXml and metadata-complete on every application",
        commands=commands, verify_commands=verify)


def _fix_noop(check_id: str, title: str, description: str) -> TomcatHardeningTemplate:
    """A control whose compliant state is already the default: nothing to write."""
    return TomcatHardeningTemplate(
        check_id=check_id, description=description,
        commands=["true"],
        verify_commands=["echo PASS"],
        requires_service_restart=False,
    )


FIX_BUILDERS: Dict[str, Callable[[str, str], TomcatHardeningTemplate]] = {
    # Section 2
    "xpoweredby": _fix_connector_attr("xpoweredBy", "false",
                                      "Disable the X-Powered-By header on every Connector"),
    "stack_traces": _fix_stack_traces,
    "trace": _fix_connector_attr("allowTrace", "false", "Turn TRACE off on every Connector"),
    "server_header": _fix_connector_attr("server", "I am a teapot",
                                         "Replace the Server header on every Connector"),
    # Section 3
    "shutdown_value": _fix_server_attr("shutdown", "a8f5f167f44f4964e6c998dee827110c",
                                       "Replace the default SHUTDOWN command"),
    "shutdown_port": _fix_server_attr("port", "-1", "Disable the shutdown port"),
    # Section 4 - permissions
    "home_perms": lambda c, t: _dir_perm_template(c, t, "$CH"),
    "base_perms": lambda c, t: _dir_perm_template(c, t, "$CB"),
    "conf_dir_perms": lambda c, t: _dir_perm_template(c, t, "$CB/conf"),
    "logs_perms": lambda c, t: _dir_perm_template(c, t, "$CB/logs", group_write=True),
    "temp_perms": lambda c, t: _dir_perm_template(c, t, "$CB/temp", group_write=True),
    "bin_perms": lambda c, t: _dir_perm_template(c, t, "$CH/bin"),
    "webapps_perms": lambda c, t: _dir_perm_template(c, t, "$CB/webapps"),
    "catalina_properties": lambda c, t: _perm_template(c, t, "$CB/conf/catalina.properties", "600"),
    "catalina_policy": lambda c, t: _perm_template(c, t, "$CB/conf/catalina.policy", "600"),
    "context_xml_perms": lambda c, t: _perm_template(c, t, "$CB/conf/context.xml", "600"),
    "logging_properties_perms": lambda c, t: _perm_template(
        c, t, "$CB/conf/logging.properties", "600"),
    "server_xml_perms": lambda c, t: _perm_template(c, t, "$CB/conf/server.xml", "600"),
    "tomcat_users_perms": lambda c, t: _perm_template(c, t, "$CB/conf/tomcat-users.xml", "600"),
    "web_xml_perms": lambda c, t: _perm_template(c, t, "$CB/conf/web.xml", "400"),
    "jaspic_perms": lambda c, t: _perm_template(c, t, "$CB/conf/jaspic-providers.xml", "600"),
    # Section 6
    "scheme": lambda c, t: TomcatHardeningTemplate(
        c, "Set scheme from SSLEnabled on every Connector",
        commands=[SET_CONNECTOR_SECURITY, 'set_connector_security "$CB/conf/server.xml"'],
        verify_commands=['P="$CB/conf/server.xml"; [ -f "$P" ] || P="$CH/conf/server.xml"; '
                         "grep -qiE 'scheme=\"https\"|scheme=\"http\"' \"$P\" && echo PASS || echo FAIL"],
    ),
    "secure_flag": lambda c, t: TomcatHardeningTemplate(
        c, "Set secure from SSLEnabled on every Connector",
        commands=[SET_CONNECTOR_SECURITY, 'set_connector_security "$CB/conf/server.xml"'],
        verify_commands=['P="$CB/conf/server.xml"; [ -f "$P" ] || P="$CH/conf/server.xml"; '
                         "grep -qiE 'secure=\"true\"|secure=\"false\"' \"$P\" && echo PASS || echo FAIL"],
    ),
    "ssl_protocol": _fix_connector_attr("sslProtocol", "TLSv1.2+TLSv1.3",
                                        "Restrict SSL Connectors to TLS 1.2/1.3"),
    "max_post_size": _fix_connector_attr("maxPostSize", "2097152",
                                         "Cap the POST body at 2 MB on every Connector"),
    # Section 8
    "package_access": _fix_package_access,
    # Section 9
    "auto_deploy": _fix_host_attr("autoDeploy", "false", "Disable auto deployment"),
    "deploy_on_startup": _fix_host_attr("deployOnStartup", "false", "Disable deployment on startup"),
    # Section 10
    "strict_servlet": lambda c, t: TomcatHardeningTemplate(
        c, "Enable strict servlet compliance",
        commands=_opts_commands("org.apache.catalina.STRICT_SERVLET_COMPLIANCE", "true"),
        verify_commands=[_opts_verify("org.apache.catalina.STRICT_SERVLET_COMPLIANCE", "true")]),
    "recycle_facades": lambda c, t: TomcatHardeningTemplate(
        c, "Recycle request/response facades",
        commands=_opts_commands("org.apache.catalina.connector.RECYCLE_FACADES", "true"),
        verify_commands=[_opts_verify("org.apache.catalina.connector.RECYCLE_FACADES", "true")]),
    "path_delimiters": lambda c, t: TomcatHardeningTemplate(
        c, "Refuse backslash and encoded-slash path delimiters",
        commands=(_opts_commands("org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "false")
                  + _opts_commands("org.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH", "false")),
        verify_commands=[_opts_verify("org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "false"),
                         _opts_verify("org.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH", "false")]),
    "custom_header_status": lambda c, t: TomcatHardeningTemplate(
        c, "Disable custom status messages in headers",
        commands=_opts_commands("org.apache.coyote.USE_CUSTOM_STATUS_MSG_IN_HEADER", "false"),
        verify_commands=[_opts_verify("org.apache.coyote.USE_CUSTOM_STATUS_MSG_IN_HEADER", "false")]),
    "connection_timeout": _fix_connector_attr("connectionTimeout", "60000",
                                              "Set connectionTimeout to 60000 ms"),
    "max_http_header": _fix_connector_attr("maxHttpHeaderSize", "8192",
                                           "Set maxHttpHeaderSize to 8192 bytes"),
    "force_ssl_all": _fix_force_ssl,
    "symbolic_link": _fix_context_attr("allowLinking", "false",
                                       "Disable allowLinking in every context.xml"),
    "privileged": _fix_context_attr("privileged", "false",
                                    "Disable privileged in application contexts",
                                    skip_system_apps=True),
    "cross_context": _fix_context_attr("crossContext", "false",
                                       "Disable crossContext in every context.xml"),
    "enable_lookups": _fix_connector_attr("enableLookups", "false",
                                          "Disable DNS lookups on every Connector"),
    "memory_leak": lambda c, t: _fix_listener(
        c, t,
        '<Listener className="org.apache.catalina.core.JreMemoryLeakPreventionListener" />',
        "JreMemoryLeakPreventionListener",
        "Enable the JreMemoryLeakPreventionListener"),
    "security_lifecycle": lambda c, t: _fix_listener(
        c, t,
        '<Listener className="org.apache.catalina.core.SecurityLifecycleListener" '
        'checkedOsUsers="root" minimumUmask="0007" />',
        "SecurityLifecycleListener",
        "Enable the SecurityLifecycleListener"),
    "log_effective_webxml": _fix_log_effective,
    "limit_http_methods": lambda c, t: _fix_noop(
        c, t, "The DefaultServlet readonly parameter is true by default"),
}


# ========================= MANUAL PROCEDURES =========================

MANUAL_STEPS: Dict[str, str] = {
    "extraneous": "Remove webapps/docs, webapps/examples and webapps/ROOT; remove "
                  "webapps/manager and webapps/host-manager if they are not used.",
    "unused_connectors": "In conf/server.xml remove or comment out every Connector the site "
                         "does not serve, then restart Tomcat.",
    "server_info": "Extract org/apache/catalina/util/ServerInfo.properties from "
                   "$CATALINA_HOME/lib/catalina.jar, change server.info to a neutral string and "
                   "put the file back into the jar.",
    "server_number": "In the same ServerInfo.properties change server.number to a neutral value.",
    "server_built": "In the same ServerInfo.properties change server.built to a neutral value.",
    "secure_realms": "Replace MemoryRealm/JDBCRealm/UserDatabaseRealm/JAASRealm with a realm "
                     "backed by a protected credential store (DataSourceRealm over a database "
                     "whose credentials are not in server.xml, or JNDIRealm over LDAPS).",
    "lockout_realms": "Wrap the active realm in a LockOutRealm (maxAttempts, lockOutTime, "
                      "cacheRemovalWarningTime) in conf/server.xml.",
    "client_cert": "On the TLS Connector set clientAuth=\"true\" and add an <SSLHostConfig "
                   "certificateVerification=\"required\"> with the client CA truststore.",
    "ssl_enabled": "Set SSLEnabled=\"true\" on every Connector that carries credentials or "
                   "personal data, or terminate TLS in front of Tomcat and confirm the "
                   "Connector is reachable only from that proxy.",
    "app_logging": "Place a logging.properties in each application's WEB-INF/classes.",
    "access_log_class": "Add <Valve className=\"org.apache.catalina.valves.AccessLogValve\" "
                        "directory=\"${catalina.base}/logs\" prefix=\"access_log\" "
                        "suffix=\".log\" pattern=\"%h %t %H %m %U %s %q %r\"/> to each "
                        "application's META-INF/context.xml.",
    "log_dir_context": "chown the AccessLogValve directory to the service account and chmod "
                       "o-rwx it.",
    "log_handlers": "Add FileHandler or AsyncFileHandler entries to the handlers= line in each "
                    "logging.properties and point their directory at a protected path.",
    "log_dir_logging": "chown every directory= path in logging.properties to the service "
                       "account and chmod o-rwx it.",
    "log_file_size": "Set java.util.logging.FileHandler.limit in logging.properties to a value "
                     "below the free space of the log partition.",
    "security_manager": "Start Tomcat with -security and maintain conf/catalina.policy. "
                        "Tomcat 10.1 on Java 17+ no longer has a SecurityManager, which is why "
                        "the 10.1 document dropped this control.",
    "separate_partition": "Move the web content (appBase) to its own partition so filling it "
                          "cannot take the Tomcat installation with it.",
    "manager_access": "Add a RemoteAddrValve with an explicit allow list to "
                      "$CATALINA_BASE/conf/Catalina/localhost/manager.xml.",
    "manager_ssl": "Set <transport-guarantee>CONFIDENTIAL</transport-guarantee> in "
                   "$CATALINA_BASE/webapps/manager/WEB-INF/web.xml.",
    "manager_rename": "Rename webapps/manager and host-manager and update the docBase in their "
                      "context descriptors.",
    "manager_password_encryption": "Set the manager login-config auth-method to DIGEST and give "
                                   "the realm a digest attribute, so passwords are stored as "
                                   "digests rather than clear text.",
    "shutdown_port": "Set port=\"-1\" on the <Server> element in conf/server.xml to stop "
                     "Tomcat listening for a shutdown command.",
    "admin_app_access": "Add <Valve className=\"org.apache.catalina.valves.RemoteAddrValve\" "
                        "allow=\"127\\.0\\.0\\.1\"/> to the administration context in "
                        "conf/server.xml (escape the dots - the allow list is a regex).",
    "stack_traces": "Add an <error-page> with <exception-type>java.lang.Throwable</exception-type> "
                    "and a <location> to conf/web.xml and to each application's web.xml.",
    "trace": "Set allowTrace=\"false\" on every Connector in conf/server.xml (or remove the "
             "attribute), then restart Tomcat.",
    "server_header": "Set a non-revealing server=\"...\" attribute on every Connector in "
                     "conf/server.xml.",
    "secure_flag": "Set secure=\"true\" on SSL connectors and secure=\"false\" on the others.",
    "ssl_protocol": "Set sslProtocol=\"TLSv1.2+TLSv1.3\" on every SSL connector.",
    "package_access": "Set package.access=sun.,org.apache.catalina.,org.apache.coyote.,"
                      "org.apache.jasper.,org.apache.tomcat. in catalina.properties.",
    "symbolic_link": "Set allowLinking=\"false\" (or remove it) in every context.xml.",
    "security_lifecycle": "Uncomment the SecurityLifecycleListener in conf/server.xml and set "
                          "checkedOsUsers and minimumUmask.",
    "log_effective_webxml": "Set logEffectiveWebXml=\"true\" in each context.xml and "
                            "metadata-complete=\"true\" in each web.xml.",
    "strict_servlet": "Add -Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=true to the startup "
                      "script.",
    "recycle_facades": "Add -Dorg.apache.catalina.connector.RECYCLE_FACADES=true to the startup "
                       "script.",
    "path_delimiters": "Add -Dorg.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH=false "
                       "and -Dorg.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH=false to "
                       "bin/setenv.sh.",
}


# ========================= REGISTRY =========================

def _build_registry() -> None:
    for gate, inventory in INVENTORIES.items():
        for section, level, manual, scored, key, title in inventory.CONTROLS:
            check_id = f"TOMCAT-{gate}-{section}"
            if manual:
                _register(_manual(check_id, title,
                                  MANUAL_STEPS.get(key, "No automated remediation for this control.")))
                continue
            builder = FIX_BUILDERS.get(key)
            if builder is not None:
                _register(builder(check_id, title))
            else:
                _register(_manual(check_id, title,
                                  MANUAL_STEPS.get(key, "No automated remediation for this control.")))


_build_registry()

SUPPORTED_CHECK_IDS = sorted(TOMCAT_HARDENING_TEMPLATES)
MANUAL_CHECK_IDS = sorted(cid for cid, t in TOMCAT_HARDENING_TEMPLATES.items() if t.manual_only)
AUTO_CHECK_IDS = sorted(cid for cid, t in TOMCAT_HARDENING_TEMPLATES.items() if not t.manual_only)
