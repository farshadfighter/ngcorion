"""Tomcat is scored against the document that matches the release it runs.

Five CIS documents are carried (7, 8, 9, 10 and 10.1) and they do not agree on
numbering: 4.8 is catalina.policy in Tomcat 7 and catalina.properties in Tomcat
8, and the 10.1 document dropped the SecurityManager control that 7-10 have.
These tests pin each edition's own numbering, the version routing, the
evaluation on a hardened and on a default configuration, and that every control
- automated or manual - has a hardening state.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.tomcat.audit import rules as R
from app.modules.tomcat.hardening.command_templates import (
    AUTO_CHECK_IDS,
    MANUAL_CHECK_IDS,
    get_tomcat_hardening_template,
)


SERVER = """<?xml version="1.0" encoding="UTF-8"?>
<Server port="-1" shutdown="a8f5f167f44f4964e6c998dee827110c">
  <Listener className="org.apache.catalina.core.JreMemoryLeakPreventionListener" />
  <Listener className="org.apache.catalina.core.SecurityLifecycleListener" checkedOsUsers="root" minimumUmask="0007" />
  <Service name="Catalina">
    <Connector port="8443" SSLEnabled="true" scheme="https" secure="true" clientAuth="true"
               sslProtocol="TLSv1.2+TLSv1.3" xpoweredBy="false" allowTrace="false"
               server="I am a teapot" enableLookups="false" connectionTimeout="60000"
               maxHttpHeaderSize="8192" maxPostSize="2097152" />
    <Connector port="8080" SSLEnabled="false" scheme="http" secure="false"
               xpoweredBy="false" allowTrace="false" server="I am a teapot"
               enableLookups="false" connectionTimeout="60000" maxHttpHeaderSize="8192"
               maxPostSize="2097152" />
    <Engine name="Catalina" defaultHost="localhost">
      <Realm className="org.apache.catalina.realm.LockOutRealm">
        <Realm className="org.apache.catalina.realm.DataSourceRealm" dataSourceName="jdbc/auth"/>
      </Realm>
      <Host name="localhost" appBase="webapps" autoDeploy="false" deployOnStartup="false">
        <Valve className="org.apache.catalina.valves.RemoteAddrValve" allow="127\\.0\\.0\\.1"/>
      </Host>
    </Engine>
  </Service>
</Server>
"""

WEB = """<web-app metadata-complete="true">
  <error-page><exception-type>java.lang.Throwable</exception-type><location>/error.html</location></error-page>
  <security-constraint><user-data-constraint>
    <transport-guarantee>CONFIDENTIAL</transport-guarantee>
  </user-data-constraint></security-constraint>
  <init-param><param-name>readonly</param-name><param-value>true</param-value></init-param>
</web-app>
"""

CONTEXT = """<Context allowLinking="false" crossContext="false" privileged="false" logEffectiveWebXml="true">
  <Valve className="org.apache.catalina.valves.AccessLogValve"
         directory="${catalina.base}/logs" prefix="access_log" suffix=".log"
         pattern="%h %t %H cookie:%{SESSIONID}c request:%{SESSIONID}r %m %U %s %q %r"/>
</Context>
"""

LOGGING = """handlers=1catalina.org.apache.juli.FileHandler, java.util.logging.ConsoleHandler
1catalina.org.apache.juli.FileHandler.directory=${catalina.base}/logs
java.util.logging.FileHandler.limit=10000000
"""

STARTUP = """#!/bin/sh
export CATALINA_OPTS="$CATALINA_OPTS -Djava.security.manager"
export CATALINA_OPTS="$CATALINA_OPTS -Dorg.apache.coyote.USE_CUSTOM_STATUS_MSG_IN_HEADER=false"
export CATALINA_OPTS="$CATALINA_OPTS -Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=true"
export CATALINA_OPTS="$CATALINA_OPTS -Dorg.apache.catalina.connector.RECYCLE_FACADES=true"
export CATALINA_OPTS="$CATALINA_OPTS -Dorg.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH=false"
export CATALINA_OPTS="$CATALINA_OPTS -Dorg.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH=false"
"""

BASE = "/opt/tomcat"


def _app(name):
    return (f"===APP:{name}===\n===WEBXML===\n{WEB}\n===CONTEXTXML===\n{CONTEXT}\n"
            f"===LOGGING===\n{LOGGING}\n")


def _stats():
    rows = [f"tomcat|tomcat|750|{p}" for p in
            (BASE, BASE + "/conf", BASE + "/logs", BASE + "/temp", BASE + "/bin", BASE + "/webapps")]
    rows += [f"tomcat|tomcat|600|{BASE}/conf/{f}" for f in
             ("catalina.properties", "catalina.policy", "context.xml", "logging.properties",
              "server.xml", "tomcat-users.xml", "jaspic-providers.xml")]
    rows.append(f"tomcat|tomcat|400|{BASE}/conf/web.xml")
    return "\n".join(rows)


HARDENED = {
    "tomcat_env": (f"CATALINA_HOME={BASE}\nCATALINA_BASE={BASE}\nTOMCAT_USER=tomcat\n"
                   "TOMCAT_GROUP=tomcat\nTOMCAT_VERSION=Server version: Apache Tomcat/10.1.24\n"
                   "TOMCAT_BUILT=Aug 20 2024\n"),
    "tomcat_server_xml": SERVER,
    "tomcat_context_xml": CONTEXT,
    "tomcat_web_xml": WEB,
    "tomcat_catalina_properties": ("package.access=sun.,org.apache.catalina.,org.apache.coyote.,"
                                   "org.apache.jasper.,org.apache.tomcat.\n"),
    "tomcat_catalina_policy": "# policy\n",
    "tomcat_logging_properties": LOGGING,
    "tomcat_users_xml": "<tomcat-users/>\n",
    "tomcat_jaspic_xml": "<jaspic-providers/>\n",
    "tomcat_catalina_sh": STARTUP,
    "tomcat_setenv_sh": STARTUP,
    "tomcat_webapps": "app\n",
    "tomcat_apps": _app("app"),
    "tomcat_manager_web_xml": ("<web-app><login-config><auth-method>DIGEST</auth-method>"
                               "</login-config><security-constraint><user-data-constraint>"
                               "<transport-guarantee>CONFIDENTIAL</transport-guarantee>"
                               "</user-data-constraint></security-constraint></web-app>"),
    "tomcat_manager_context_xml": ('<Context><Valve className="org.apache.catalina.valves.'
                                   'RemoteAddrValve" allow="127\\.0\\.0\\.1"/></Context>'),
    "tomcat_host_manager_web_xml": "<web-app/>",
    "tomcat_file_stats": _stats(),
    "tomcat_logging_dirs": f"tomcat|tomcat|750|{BASE}/logs",
    "tomcat_serverinfo": ("server.info=WebServer\nserver.number=0.0.0.0\n"
                          "server.built=Jan 1 2000\n"),
    "tomcat_df": ("Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                  f"/dev/sda1 10000000 1 1 1% {BASE}\n"),
}

DEFAULT = dict(HARDENED)
DEFAULT.update({
    "tomcat_server_xml": """<Server port="8005" shutdown="SHUTDOWN">
      <Service name="Catalina">
        <Connector port="8080" protocol="HTTP/1.1" />
        <Connector port="8009" protocol="AJP/1.3" />
        <Engine name="Catalina" defaultHost="localhost">
          <Realm className="org.apache.catalina.realm.UserDatabaseRealm" />
          <Host name="localhost" appBase="webapps" />
        </Engine>
      </Service>
    </Server>""",
    "tomcat_context_xml": "<Context><Resources/></Context>",
    "tomcat_web_xml": "<web-app></web-app>",
    "tomcat_catalina_properties": "package.access=\n",
    "tomcat_logging_properties": "handlers=java.util.logging.ConsoleHandler\n",
    "tomcat_catalina_sh": "#!/bin/sh\n",
    "tomcat_setenv_sh": "#!/bin/sh\n",
    "tomcat_webapps": "docs\nexamples\nROOT\nmanager\nhost-manager\n",
    "tomcat_apps": "",
    "tomcat_manager_web_xml": "<web-app><login-config><auth-method>BASIC</auth-method></login-config></web-app>",
    "tomcat_manager_context_xml": "<Context/>",
    "tomcat_file_stats": f"root|root|755|{BASE}\nroot|root|644|{BASE}/conf/server.xml\n",
    "tomcat_logging_dirs": f"root|root|755|{BASE}/logs",
    "tomcat_serverinfo": ("server.info=Apache Tomcat/10.1.24\nserver.number=10.1.24\n"
                          "server.built=Aug 20 2024\n"),
})


@pytest.mark.parametrize("gate,count", [("7", 61), ("8", 63), ("9", 62), ("10", 62), ("10.1", 61)])
def test_each_edition_carries_its_own_control_count(gate, count):
    assert len(R.build_rules(gate)) == count


@pytest.mark.parametrize("gate", ["7", "8", "9", "10", "10.1"])
def test_sections_are_unique_and_ids_carry_the_gate(gate):
    rules = R.build_rules(gate)
    assert len({r.cis_section for r in rules}) == len(rules)
    assert all(r.id == f"TOMCAT-{gate}-{r.cis_section}" for r in rules)


def test_the_same_number_is_a_different_control_in_different_editions():
    seven = {r.cis_section: r.title for r in R.build_rules("7")}
    eight = {r.cis_section: r.title for r in R.build_rules("8")}
    assert "catalina.policy" in seven["4.8"]
    assert "catalina.properties" in eight["4.8"]


def test_101_dropped_the_security_manager_control():
    ten = {r.title for r in R.build_rules("10")}
    t101 = {r.title for r in R.build_rules("10.1")}
    assert any("Security Manager" in t for t in ten)
    assert not any("Security Manager" in t for t in t101)


@pytest.mark.parametrize("version,gate", [("10.1.24", "10.1"), ("10.0.27", "10"), ("9.0.65", "9"),
                                          ("8.5.100", "8"), ("7.0.109", "7")])
def test_a_version_resolves_to_its_own_document(version, gate):
    assert R.detect_gate(version) == gate


def test_an_unknown_version_falls_back_to_the_newest_document():
    assert R.detect_gate("6.0.1") == "10.1"


@pytest.mark.parametrize("gate", ["7", "8", "9", "10", "10.1"])
def test_a_hardened_host_passes_every_automated_control(gate):
    report = R.evaluate_compliance(HARDENED, R.build_rules(gate), gate)
    failing = [(f["cis_section"], f["title"], f["evidence"][:120])
               for f in report["findings"] if not f["manual"] and not f["compliant"]]
    assert failing == []


@pytest.mark.parametrize("gate", ["7", "8", "9", "10", "10.1"])
def test_manual_controls_are_never_scored(gate):
    report = R.evaluate_compliance(HARDENED, R.build_rules(gate), gate)
    manual = [f for f in report["findings"] if f["manual"]]
    assert all(f["status"] == "skipped" and not f["scored"] for f in manual)
    assert report["summary"]["manual_checks"] == len(manual)


def test_a_default_configuration_fails_the_controls_it_should():
    report = R.evaluate_compliance(DEFAULT, R.build_rules("10.1"), "10.1")
    by_section = {f["cis_section"]: f for f in report["findings"]}
    for section in ("2.5", "2.7", "3.1", "3.2", "4.1", "4.12", "5.1", "5.2", "7.2", "8.1",
                    "9.1", "9.2", "10.2", "10.9", "10.16", "10.17"):
        assert not by_section[section]["compliant"], section


def test_an_attribute_absent_with_a_secure_default_is_compliant():
    """xpoweredBy, allowTrace, allowLinking and friends default to the safe
    value, and the documents accept their absence."""
    report = R.evaluate_compliance(DEFAULT, R.build_rules("10.1"), "10.1")
    by_section = {f["cis_section"]: f for f in report["findings"]}
    for section in ("2.4", "2.6", "6.3", "6.4", "10.12", "10.13", "10.14", "10.15"):
        assert by_section[section]["compliant"], section


def test_a_commented_out_listener_is_not_read_as_present():
    data = dict(DEFAULT)
    data["tomcat_server_xml"] = DEFAULT["tomcat_server_xml"].replace(
        "<Engine", '<!-- <Listener className="org.apache.catalina.core.'
                   'JreMemoryLeakPreventionListener" /> -->\n<Engine')
    report = R.evaluate_compliance(data, R.build_rules("10.1"), "10.1")
    assert not {f["cis_section"]: f for f in report["findings"]}["10.16"]["compliant"]


@pytest.mark.parametrize("gate", ["7", "8", "9", "10", "10.1"])
def test_every_control_has_a_hardening_state(gate):
    for rule in R.build_rules(gate):
        template = get_tomcat_hardening_template(rule.id)
        assert template is not None, rule.id
        # A control can be scored by the audit yet have no safe automatic fix
        # (removing the sample apps, enabling client certificates): its
        # hardening state is then the manual procedure, with its steps written.
        if template.manual_only:
            assert template.manual_steps, rule.id
        else:
            assert template.commands and template.verify_commands, rule.id


def test_the_auto_and_manual_sets_cover_every_supported_check():
    from app.modules.tomcat.audit.rules import build_all_tomcat_cis_rules

    all_ids = {r.id for r in build_all_tomcat_cis_rules()}
    assert set(AUTO_CHECK_IDS) | set(MANUAL_CHECK_IDS) == all_ids
    assert not (set(AUTO_CHECK_IDS) & set(MANUAL_CHECK_IDS))


@pytest.mark.parametrize("gate", ["7", "8", "9", "10", "10.1"])
def test_empty_collected_data_never_raises(gate):
    report = R.evaluate_compliance({}, R.build_rules(gate), gate)
    assert len(report["findings"]) == len(R.build_rules(gate))
