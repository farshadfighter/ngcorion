"""
Apache Tomcat CIS Benchmark Audit Commands

Tomcat is read from the host it actually runs on: CATALINA_HOME/CATALINA_BASE
are discovered first (from the running JVM's -Dcatalina.home/-Dcatalina.base,
then from the usual install prefixes), and every later command reads through
that discovery.  Nothing assumes /opt/tomcat or /usr/share/tomcat.

Collected material, all of it needed by a control in the document:

- conf/server.xml, context.xml, web.xml, catalina.properties, catalina.policy,
  logging.properties, tomcat-users.xml, jaspic-providers.xml
- bin/catalina.sh and bin/setenv.sh (the startup properties)
- the deployed applications: each WEB-INF/web.xml, META-INF/context.xml and
  WEB-INF/classes/logging.properties, under ===APP:<name>=== markers
- owner/group/mode of every path section 4 restricts, plus the log directories
  named in logging.properties
- ServerInfo.properties out of catalina.jar (the advertised platform strings)
- df of the installation and of the web-content directory
"""

from typing import Any, Dict, List


# Resolves CATALINA_HOME, CATALINA_BASE and the account Tomcat runs as.
# Kept on one line because every command is executed in its own shell.
PREAMBLE = (
    'CH=""; '
    'for p in /opt/tomcat /opt/tomcat* /usr/share/tomcat* /usr/local/tomcat* '
    '/var/lib/tomcat* /srv/tomcat*; do '
    '[ -f "$p/bin/catalina.sh" ] && CH="$p" && break; done; '
    '[ -z "$CH" ] && CH=$(ps -eo args= 2>/dev/null '
    "| grep -oE '\\-Dcatalina\\.home=[^ ]+' | head -1 | cut -d= -f2); "
    'CB=$(ps -eo args= 2>/dev/null '
    "| grep -oE '\\-Dcatalina\\.base=[^ ]+' | head -1 | cut -d= -f2); "
    '[ -z "$CB" ] && CB="$CH"; '
    'U=$(ps -eo user=,args= 2>/dev/null | grep \'[c]atalina\' | head -1 | awk \'{print $1}\'); '
    'G=$(id -gn "$U" 2>/dev/null)'
)


def _read(*paths: str) -> str:
    """``cat`` the first of ``paths`` that exists, else print NOT_FOUND."""
    parts = [f'cat "{p}" 2>/dev/null' for p in paths]
    return " || ".join(parts) + " || echo NOT_FOUND"


def get_tomcat_audit_commands() -> List[Dict[str, Any]]:
    """Every command the Tomcat audit needs, each with its own result key."""
    P = PREAMBLE
    stats_paths = [
        '"$CH"', '"$CB"', '"$CH/conf"', '"$CB/conf"', '"$CH/logs"', '"$CB/logs"',
        '"$CH/temp"', '"$CB/temp"', '"$CH/bin"', '"$CB/bin"',
        '"$CH/webapps"', '"$CB/webapps"',
        '"$CH/conf/catalina.properties"', '"$CB/conf/catalina.properties"',
        '"$CH/conf/catalina.policy"', '"$CB/conf/catalina.policy"',
        '"$CH/conf/context.xml"', '"$CB/conf/context.xml"',
        '"$CH/conf/logging.properties"', '"$CB/conf/logging.properties"',
        '"$CH/conf/server.xml"', '"$CB/conf/server.xml"',
        '"$CH/conf/tomcat-users.xml"', '"$CB/conf/tomcat-users.xml"',
        '"$CH/conf/web.xml"', '"$CB/conf/web.xml"',
        '"$CH/conf/jaspic-providers.xml"', '"$CB/conf/jaspic-providers.xml"',
    ]

    commands: List[Dict[str, Any]] = [
        {
            "cmd": (
                f'{P}; echo "CATALINA_HOME=$CH"; echo "CATALINA_BASE=$CB"; '
                'echo "TOMCAT_USER=$U"; '
                'echo "TOMCAT_GROUP=$(id -gn "$U" 2>/dev/null)"; '
                'echo "TOMCAT_VERSION=$("$CH/bin/version.sh" 2>/dev/null '
                "| grep -m1 'Server version:')\"; "
                'echo "TOMCAT_BUILT=$("$CH/bin/version.sh" 2>/dev/null '
                "| sed -n 's/^Server built:[[:space:]]*//p' | head -1)\""
            ),
            "sudo": False, "key": "tomcat_env", "section": "1.0",
        },
        {
            "cmd": (
                f'{P}; for u in tomcat tomcat9 tomcat10 tomcat7 tomcat8; do '
                's=$(systemctl is-active "$u" 2>/dev/null); '
                '[ -n "$s" ] && echo "$u: $s"; done; echo "===END==="'
            ),
            "sudo": False, "key": "tomcat_service", "section": "1.0",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/server.xml", "$CH/conf/server.xml")}',
            "sudo": True, "key": "tomcat_server_xml", "section": "2.0",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/context.xml", "$CH/conf/context.xml")}',
            "sudo": True, "key": "tomcat_context_xml", "section": "2.0",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/web.xml", "$CH/conf/web.xml")}',
            "sudo": True, "key": "tomcat_web_xml", "section": "2.0",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/catalina.properties", "$CH/conf/catalina.properties")}',
            "sudo": True, "key": "tomcat_catalina_properties", "section": "8.1",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/catalina.policy", "$CH/conf/catalina.policy")}',
            "sudo": True, "key": "tomcat_catalina_policy", "section": "9.1",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/logging.properties", "$CH/conf/logging.properties")}',
            "sudo": True, "key": "tomcat_logging_properties", "section": "7.2",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/tomcat-users.xml", "$CH/conf/tomcat-users.xml")}',
            "sudo": True, "key": "tomcat_users_xml", "section": "4.13",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/jaspic-providers.xml", "$CH/conf/jaspic-providers.xml")}',
            "sudo": True, "key": "tomcat_jaspic_xml", "section": "4.15",
        },
        {
            "cmd": f'{P}; {_read("$CH/bin/catalina.sh", "$CB/bin/catalina.sh")}',
            "sudo": True, "key": "tomcat_catalina_sh", "section": "10.6",
        },
        {
            "cmd": f'{P}; {_read("$CB/bin/setenv.sh", "$CH/bin/setenv.sh")}',
            "sudo": True, "key": "tomcat_setenv_sh", "section": "10.8",
        },
        {
            "cmd": (
                f'{P}; ls -1 "$CB/webapps" 2>/dev/null || ls -1 "$CH/webapps" 2>/dev/null '
                '|| echo NOT_FOUND'
            ),
            "sudo": True, "key": "tomcat_webapps", "section": "1.1",
        },
        {
            "cmd": (
                f'{P}; for w in "$CB"/webapps/*; do [ -d "$w" ] || continue; '
                'echo "===APP:$(basename "$w")==="; '
                '[ -f "$w/WEB-INF/web.xml" ] && { echo "===WEBXML==="; cat "$w/WEB-INF/web.xml"; }; '
                '[ -f "$w/META-INF/context.xml" ] && { echo "===CONTEXTXML==="; '
                'cat "$w/META-INF/context.xml"; }; '
                '[ -f "$w/WEB-INF/classes/logging.properties" ] && { echo "===LOGGING==="; '
                'cat "$w/WEB-INF/classes/logging.properties"; }; done; echo "===END==="'
            ),
            "sudo": True, "key": "tomcat_apps", "section": "2.5",
        },
        {
            "cmd": f'{P}; {_read("$CB/webapps/manager/WEB-INF/web.xml")}',
            "sudo": True, "key": "tomcat_manager_web_xml", "section": "10.4",
        },
        {
            "cmd": f'{P}; {_read("$CB/conf/Catalina/localhost/manager.xml", "$CH/conf/Catalina/localhost/manager.xml")}',
            "sudo": True, "key": "tomcat_manager_context_xml", "section": "10.3",
        },
        {
            "cmd": f'{P}; {_read("$CB/webapps/host-manager/WEB-INF/web.xml")}',
            "sudo": True, "key": "tomcat_host_manager_web_xml", "section": "10.5",
        },
        {
            "cmd": (
                f'{P}; for f in {" ".join(stats_paths)}; do '
                '[ -e "$f" ] && stat -c \'%U|%G|%a|%n\' "$f" 2>/dev/null; done; '
                'echo "===END==="'
            ),
            "sudo": True, "key": "tomcat_file_stats", "section": "4.1",
        },
        {
            "cmd": (
                f'{P}; for f in "$CB/conf/logging.properties" '
                '"$CB"/webapps/*/WEB-INF/classes/logging.properties; do '
                '[ -f "$f" ] || continue; '
                'grep -hoE \'directory=[^ ]+\' "$f" 2>/dev/null | cut -d= -f2-; done '
                '| sort -u | while read -r d; do '
                'd=$(echo "$d" | sed -e "s|\\${{catalina.base}}|$CB|g" '
                '-e "s|\\${{catalina.home}}|$CH|g"); '
                '[ -n "$d" ] && stat -c \'%U|%G|%a|%n\' "$d" 2>/dev/null; done; '
                'echo "===END==="'
            ),
            "sudo": True, "key": "tomcat_logging_dirs", "section": "7.6",
        },
        {
            "cmd": (
                f'{P}; unzip -p "$CH/lib/catalina.jar" '
                'org/apache/catalina/util/ServerInfo.properties 2>/dev/null '
                '|| echo NOT_FOUND'
            ),
            "sudo": False, "key": "tomcat_serverinfo", "section": "2.1",
        },
        {
            "cmd": f'{P}; df -P "$CH" "$CB/webapps" 2>/dev/null || echo NOT_FOUND',
            "sudo": False, "key": "tomcat_df", "section": "10.1",
        },
    ]
    return commands
