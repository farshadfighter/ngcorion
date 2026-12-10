"""
What Auditing and Hardening can run against.

The single list behind the target picker in both forms. A new audit or
hardening module (Sophos, MySQL, Kubernetes...) registers itself here with
its category, icon, versions and how it connects, and appears in both
pickers without touching the frontend.

`device_type` values are the ones the audit/hardening endpoints already take
(see front/src/store/*Slice getDeviceApiPath): "cisco", "linux-ubuntu-22",
"mssql-2019"... A target with versions has one device_type per version; one
without has a single device_type.

`family` is the device family assets are classified into
(app/utils/device_classification.py) and is what inventory counts use.
"""
from dataclasses import dataclass, field
from typing import Optional, Tuple

# Display order of the picker's category rail.
CATEGORIES: Tuple[Tuple[str, str], ...] = (
    ("network", "Network & security"),
    ("servers", "Servers & OS"),
    ("virtual", "Virtual machines"),
    ("platforms", "Containers & virtualisation"),
    ("databases", "Databases"),
    ("web", "Web & application servers"),
    ("services", "Directory & network services"),
)

MODES = ("audit", "hardening")

# Which assets a target offers. "any" is every asset of the family, physical or virtual; "virtual" is
# the guest operating systems only - a virtual machine is audited with the same benchmark as the same
# OS on physical hardware, so the virtual targets reuse the OS device types and differ only in the
# assets they offer.
SCOPES = ("any", "virtual")


@dataclass(frozen=True)
class TargetVersion:
    """One selectable version of a target (for example Ubuntu 22.04) and the device type its audit runs
    with.
    """
    device_type: str
    label: str                 # "22.04 LTS"
    group: Optional[str] = None  # "Ubuntu" - versions are grouped by it in the picker


@dataclass(frozen=True)
class Target:
    """One entry of the target picker: what can be audited/hardened, how it is reached, which device
    types and versions it covers, and the words it is found by.
    """
    id: str
    label: str
    description: str
    category: str
    family: str
    icon: str                  # app.core.asset_icons key
    monogram: str              # two letters drawn on the icon
    connects_via: str
    device_type: Optional[str] = None
    versions: Tuple[TargetVersion, ...] = ()
    modes: Tuple[str, ...] = MODES
    keywords: Tuple[str, ...] = field(default_factory=tuple)
    # Which assets it offers: SCOPES. "virtual" targets offer only virtual machines, and are listed
    # apart from the same OS on physical hardware.
    scope: str = "any"

    @property
    def device_types(self) -> Tuple[str, ...]:
        return tuple(v.device_type for v in self.versions) or (self.device_type,)


def _versions(group: Optional[str], *pairs) -> Tuple[TargetVersion, ...]:
    return tuple(TargetVersion(dt, label, group) for dt, label in pairs)


# The OS releases, declared once: the physical and the virtual target of an operating system cover
# exactly the same ones, because the benchmark is the operating system's, not the hardware's.
_WINDOWS_VERSIONS = _versions(None, ("windows-2008r2", "2008 R2"),
                              ("windows-2012", "2012"), ("windows-2012r2", "2012 R2"),
                              ("windows-2016", "2016"), ("windows-2019", "2019"),
                              ("windows-2022", "2022"), ("windows-2025", "2025"))

_LINUX_VERSIONS = (
    _versions("Ubuntu", ("linux-ubuntu-26", "26.04 LTS"), ("linux-ubuntu-24", "24.04 LTS"),
              ("linux-ubuntu-22", "22.04 LTS"), ("linux-ubuntu-20", "20.04 LTS"))
    + _versions("Red Hat", ("linux-redhat-10", "10"), ("linux-redhat-9", "9"), ("linux-redhat-8", "8"))
    + _versions("Rocky Linux", ("linux-rocky-10", "10"), ("linux-rocky-9", "9"), ("linux-rocky-8", "8"))
    + _versions("Oracle Linux", ("linux-oracle-9", "9"), ("linux-oracle-8", "8"))
    + _versions("AlmaLinux", ("linux-almalinux-9", "9"), ("linux-almalinux-8", "8"))
    + _versions("Debian", ("linux-debian-12", "12"), ("linux-debian-11", "11"))
)


TARGETS: Tuple[Target, ...] = (
    Target("cisco", "Cisco IOS", "Routers & switches", "network", "cisco", "router", "CS", "SSH",
           device_type="cisco", keywords=("router", "switch", "ios", "ios-xe", "catalyst")),
    Target("nxos", "Cisco NX-OS", "Nexus switches · CIS", "network", "nxos", "switch", "NX", "SSH",
           device_type="nxos", keywords=("nexus", "nx-os", "nxos", "switch", "cisco", "vpc", "aci")),
    Target("iosxr", "Cisco IOS XR", "Service provider routers · CIS", "network", "iosxr", "router", "XR", "SSH",
           device_type="iosxr", keywords=("ios xr", "iosxr", "cisco", "router", "service provider", "asr", "ncs")),
    Target("junos", "Juniper Junos", "Routers & switches · CIS", "network", "junos", "router", "JU", "SSH",
           device_type="junos", keywords=("juniper", "junos", "srx", "mx", "ex", "qfx", "router", "switch")),
    Target("panos", "Palo Alto PAN-OS", "Next-generation firewall · CIS", "network", "panos", "firewall", "PA",
           "SSH", device_type="panos",
           keywords=("palo alto", "pan-os", "panos", "pa-", "ngfw", "firewall")),
    Target("bigip", "F5 BIG-IP", "Application delivery · CIS", "network", "bigip", "firewall", "F5", "SSH",
           device_type="bigip", keywords=("f5", "big-ip", "bigip", "ltm", "asm", "load balancer", "waf")),
    Target("pfsense", "pfSense", "Firewall · CIS", "network", "pfsense", "firewall", "PF", "SSH",
           device_type="pfsense",
           keywords=("pfsense", "netgate", "freebsd firewall", "firewall")),
    Target("gaia", "Check Point Gaia", "Firewall management OS · CIS", "network", "gaia", "firewall", "CP",
           "SSH", device_type="gaia",
           keywords=("check point", "checkpoint", "gaia", "r81", "r80", "firewall")),
    Target("huawei", "Huawei VRP", "Routers & switches · CIS", "network", "huawei", "router", "HW", "SSH",
           device_type="huawei", keywords=("huawei", "vrp", "s5700", "ar", "ne", "switch", "router")),
    Target("h3c", "H3C Comware", "Routers & switches · CIS", "network", "h3c", "router", "H3", "SSH",
           device_type="h3c", keywords=("h3c", "comware", "s5130", "switch", "router")),
    Target("mikrotik", "MikroTik RouterOS", "Routers · CIS", "network", "mikrotik", "router", "MT", "SSH",
           device_type="mikrotik", keywords=("mikrotik", "routeros", "routerboard", "ccr", "chr", "router")),
    Target("fortinet", "FortiGate", "Firewall", "network", "fortinet", "firewall", "FG", "SSH",
           device_type="fortinet", keywords=("fortinet", "fortios", "firewall", "vdom")),
    Target("sophos", "Sophos Firewall", "Firewall · Sophos guidance", "network", "sophos", "firewall", "SO", "HTTPS API",
           device_type="sophos", keywords=("sophos", "sfos", "xgs", "xg firewall", "firewall", "utm")),
    Target("windows", "Windows Server", "Operating system", "servers", "windows", "windows", "WS", "WinRM",
           versions=_WINDOWS_VERSIONS,
           keywords=("microsoft", "os")),
    Target("linux", "Linux", "Ubuntu · Red Hat · Rocky · Oracle · Debian · AlmaLinux", "servers", "linux", "linux",
           "LX", "SSH",
           versions=_LINUX_VERSIONS,
           keywords=("ubuntu", "red hat", "rhel", "rocky", "alma", "oracle linux", "debian", "os")),
    # A guest operating system: the same benchmark as the OS on physical hardware, offered apart so a
    # virtual machine is found as one - the asset list is narrowed to virtual machines, and the asset's
    # host stays in the report.
    Target("vm-windows", "Windows virtual machine",
           "Guest on a hypervisor · CIS Windows Server benchmark", "virtual", "windows", "windows", "WV", "WinRM",
           versions=_WINDOWS_VERSIONS, scope="virtual",
           keywords=("vm", "virtual machine", "guest", "vdi", "hyper-v", "esxi", "vcenter")),
    Target("vm-linux", "Linux virtual machine",
           "Guest on a hypervisor · CIS Linux benchmark", "virtual", "linux", "linux", "LV", "SSH",
           versions=_LINUX_VERSIONS, scope="virtual",
           keywords=("vm", "virtual machine", "guest", "vdi", "hyper-v", "esxi", "vcenter")),
    Target("mssql", "SQL Server", "Microsoft database", "databases", "mssql", "database", "MS", "SQL Server login",
           versions=_versions(None, ("mssql-2016", "2016"), ("mssql-2017", "2017"),
                              ("mssql-2019", "2019"), ("mssql-2022", "2022"),
                              ("mssql-2025", "2025")),
           keywords=("mssql", "microsoft", "sql")),
    Target("mongodb", "MongoDB", "Document database", "databases", "mongodb", "database", "MG",
           "SSH + MongoDB login", device_type="mongodb", keywords=("mongo", "nosql")),
    Target("mysql", "MySQL 8", "Open-source database · CIS", "databases", "mysql", "database", "MY",
           "SSH + MySQL login", device_type="mysql", keywords=("mysql", "sql", "oracle", "database", "innodb")),
    Target("oracle", "Oracle Database", "Enterprise database · CIS", "databases", "oracle", "database", "OR",
           "SSH + sqlplus", device_type="oracle",
           keywords=("oracle", "oracle db", "sqlplus", "database", "tns")),
    Target("mariadb", "MariaDB", "Open-source database · CIS", "databases", "mariadb", "database", "MD",
           "SSH + MariaDB login", device_type="mariadb",
           keywords=("mariadb", "mysql", "sql", "database")),
    Target("postgresql", "PostgreSQL", "Open-source database · CIS", "databases", "postgresql", "database", "PG",
           "SSH + PostgreSQL login", device_type="postgresql",
           keywords=("postgres", "postgresql", "pgsql", "database")),
    Target("redis", "Redis", "In-memory data store · CIS", "databases", "redis", "database", "RD",
           "SSH + Redis login", device_type="redis",
           keywords=("redis", "valkey", "cache", "key-value", "in-memory")),
    Target("apache", "Apache", "HTTP server", "web", "apache", "web", "AP", "SSH",
           device_type="apache", keywords=("httpd", "web server")),
    Target("tomcat", "Apache Tomcat", "Java application server · CIS 7 / 8 / 9 / 10 / 10.1",
           "web", "tomcat", "web", "TC", "SSH", device_type="tomcat",
           keywords=("tomcat", "catalina", "servlet container", "jsp", "java application server")),
    Target("nginx", "NGINX", "Web server and reverse proxy · CIS", "web", "nginx", "web", "NX", "SSH",
           device_type="nginx", keywords=("nginx", "reverse proxy", "load balancer", "web server", "openresty")),
    Target("exchange", "Microsoft Exchange Server", "Mail server · CIS", "servers", "exchange", "directory", "EX", "WinRM",
           device_type="exchange",
           keywords=("exchange", "mail server", "smtp", "owa", "activesync", "microsoft")),
    Target("sharepoint", "Microsoft SharePoint Server", "Collaboration platform · CIS", "servers",
           "sharepoint", "directory", "SP", "WinRM", device_type="sharepoint",
           keywords=("sharepoint", "share point", "sp2016", "sp2019", "collaboration", "microsoft")),
    Target("iis", "IIS", "Microsoft web server", "web", "iis", "web", "IS", "WinRM",
           device_type="iis", keywords=("iis", "internet information services", "asp.net", "web server", "microsoft")),
    Target("docker", "Docker", "Container host · CIS", "platforms", "docker", "container", "DK", "SSH",
           device_type="docker", keywords=("docker", "container", "containers", "moby", "engine")),
    Target("kubernetes", "Kubernetes", "Cluster node · CIS", "platforms", "kubernetes", "cluster", "K8", "SSH",
           device_type="kubernetes", keywords=("kubernetes", "k8s", "kubeadm", "kubelet", "cluster", "control plane")),
    Target("vcenter", "VMware vCenter", "Management appliance · CIS", "platforms", "vcenter", "hypervisor", "VC", "SSH",
           device_type="vcenter", keywords=("vcenter", "vcsa", "vsphere", "vmware", "appliance")),
    Target("esxi", "VMware ESXi", "Hypervisor host · CIS", "platforms", "esxi", "hypervisor", "EX", "SSH",
           device_type="esxi", keywords=("esxi", "vmware", "vsphere", "hypervisor", "esxcli", "virtualization")),
    Target("active_directory", "Active Directory", "Domain controllers", "services", "active_directory",
           "directory", "AD", "WinRM", device_type="active_directory",
           keywords=("ad", "ad ds", "domain controller", "dc", "kerberos", "ldap", "microsoft")),
    Target("dns_server", "Windows DNS Server", "DNS role · DISA STIG", "services", "dns_server",
           "dns", "DN", "WinRM", device_type="dns_server",
           keywords=("dns", "name server", "zone", "dnssec", "stig", "microsoft")),
    Target("dhcp_server", "Windows DHCP Server", "DHCP role · Microsoft guidance", "services", "dhcp_server",
           "dhcp", "DH", "WinRM", device_type="dhcp_server",
           keywords=("dhcp", "scope", "lease", "ip address", "microsoft")),
)

ALL_DEVICE_TYPES = frozenset(dt for t in TARGETS for dt in t.device_types)


def targets_for(mode: str) -> Tuple[Target, ...]:
    return tuple(t for t in TARGETS if mode in t.modes)


def target_for_device_type(device_type: str) -> Optional[Target]:
    """The catalog entry that covers a device type, or None. The operating system's own entry rather
    than the virtual-machine one that shares its device types."""
    for t in TARGETS:
        if t.scope == "any" and device_type in t.device_types:
            return t
    return None
