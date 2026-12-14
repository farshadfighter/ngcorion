"""
Reading the virtual machines from a vCenter or a standalone ESXi host.

One collector covers both, because both speak the same vSphere SOAP API; they
differ only in what sits under the root folder (a vCenter has datacenters and
clusters above the hosts, an ESXi host has itself and its machines).

Three rules shape this module:

* SOAP, not REST. vCenter's REST API changes between releases and is absent on
  some versions; the SOAP API this uses is the one every release from 6.5 to 9
  answers the same way.
* Paginated. A site can have thousands of virtual machines, and one
  RetrievePropertiesEx for all of them would hold them all in memory at once;
  `PAGE_SIZE` objects are read at a time and the next page is asked for by token.
* Read-only. Nothing here creates, changes or deletes anything on the server.
"""
import hashlib
import logging
import socket
import ssl
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Objects per RetrievePropertiesEx call. Large enough that a thousand machines
# are a handful of round trips, small enough that the response stays modest.
PAGE_SIZE = 1000

CONNECT_TIMEOUT_SECONDS = 30


class VmwareError(Exception):
    """A connection or read failed, with a sentence an operator can act on."""


class CertificateChanged(VmwareError):
    """The server presented a different certificate than the one accepted before."""


@dataclass
class VmInfo:
    """One virtual machine, as read from the server."""
    moid: str
    name: str
    bios_uuid: Optional[str] = None
    instance_uuid: Optional[str] = None
    power_state: Optional[str] = None
    connection_state: Optional[str] = None
    guest_os: Optional[str] = None
    guest_hostname: Optional[str] = None
    primary_ip: Optional[str] = None
    ips: List[str] = field(default_factory=list)
    macs: List[str] = field(default_factory=list)
    host_moid: Optional[str] = None
    host_name: Optional[str] = None
    cluster: Optional[str] = None
    # Where it sits in the inventory tree: "Datacenter/vm/Production/Web". Two
    # machines with the same name in different folders are told apart by this,
    # and it is what an operator filters the approval queue by.
    folder_path: Optional[str] = None
    datacenter: Optional[str] = None
    num_cpu: Optional[int] = None
    memory_mb: Optional[int] = None
    # Storage the machine has committed, in bytes, and whether its VMware Tools
    # is talking to the host. Both are part of "what this machine is" on the
    # approval screen, and both are one property each on the same read.
    disk_committed_bytes: Optional[int] = None
    tools_status: Optional[str] = None
    host_version: Optional[str] = None
    change_version: Optional[str] = None

    @property
    def mac_address(self) -> Optional[str]:
        return self.macs[0] if self.macs else None


@dataclass
class HostInfo:
    """One ESXi host: the physical server a virtual machine runs on."""
    moid: str
    name: str
    ips: List[str] = field(default_factory=list)
    hardware_uuid: Optional[str] = None
    cluster: Optional[str] = None
    version: Optional[str] = None
    build: Optional[str] = None


@dataclass
class Inventory:
    vms: List[VmInfo]
    hosts: List[HostInfo]
    templates_skipped: int = 0
    product: Optional[str] = None
    version: Optional[str] = None


def fingerprint_of(der: Optional[bytes]) -> Optional[str]:
    """The SHA-256 of a certificate, in the same form ssh_host_keys shows keys."""
    return hashlib.sha256(der).hexdigest() if der else None


def split_address(address: str, port: int) -> Tuple[str, int]:
    """Separate a port typed into the address field from the host.

    "10.0.0.5:443" in the address is a common slip, and the port has its own
    field. pyVmomi tolerates it, but the certificate probe below did not: it
    looked up a host literally named "10.0.0.5:443", found nothing, and skipped
    trust-on-first-use without saying so.
    """
    host = (address or "").strip()
    if host.count(":") == 1:
        name, _, tail = host.partition(":")
        if name and tail.isdigit() and 0 < int(tail) <= 65535:
            return name, int(tail)
    return host, int(port or 443)


def probe_fingerprint(host: str, port: int, timeout: int = CONNECT_TIMEOUT_SECONDS) -> Optional[str]:
    """The certificate the server presents, without validating it.

    Used only to notice a replaced certificate: the first one seen is stored on
    the connection, and a later, different one stops the sync until an operator
    confirms. Returns None when the server cannot be reached that way; the
    connection itself then reports the real error.
    """
    host, port = split_address(host, port)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return fingerprint_of(tls.getpeercert(binary_form=True))
    except (OSError, ssl.SSLError) as exc:
        logger.debug("[VMware] certificate probe of %s:%s failed: %s", host, port, exc)
        return None


def _ssl_context(verify: bool) -> ssl.SSLContext:
    """TLS 1.2 at the least: vSphere 6.5 U3 and later all offer it, and an older
    host that offers only TLS 1.0 is reported as such rather than quietly
    lowering the bar."""
    if verify:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def connect(connection, password: str):
    """Open a session and return (service instance, content).

    The caller must call `disconnect(service_instance)` when done - one session
    per connection for a whole sync, never one per virtual machine.
    """
    from pyVim.connect import SmartConnect

    address, port = split_address(connection.address, int(connection.port or 443))
    if not address:
        raise VmwareError("The connection has no address")

    observed = probe_fingerprint(address, port)
    if observed and connection.tls_fingerprint and observed != connection.tls_fingerprint:
        raise CertificateChanged(
            f"The TLS certificate of {address}:{port} changed (accepted "
            f"{connection.tls_fingerprint}, presented {observed}). If it was replaced "
            f"on purpose, confirm the new certificate on the connection and sync again.")
    if observed and not connection.tls_fingerprint:
        # Written by the caller when it saves the sync; kept here so the new
        # value travels back with the connection object in one place.
        connection.tls_fingerprint = observed
        logger.warning("[VMware] %s:%s: accepted certificate %s on first use - verify this "
                       "fingerprint on the server", address, port, observed)

    try:
        si = SmartConnect(host=address, port=port, user=connection.username,
                          pwd=password, sslContext=_ssl_context(bool(connection.verify_tls)))
    except Exception as exc:  # pyVmomi raises socket, ssl and vim faults alike
        raise VmwareError(_explain(exc, address, port)) from exc

    try:
        content = si.RetrieveContent()
    except Exception as exc:
        disconnect(si)
        raise VmwareError(_explain(exc, address, port)) from exc
    return si, content


def disconnect(si) -> None:
    """End the session. Errors are swallowed: the session is going away anyway."""
    if si is None:
        return
    try:
        si.Disconnect()
    except Exception:  # noqa: BLE001
        pass


def _explain(exc: Exception, address: str, port: int) -> str:
    """Turn the common failures into a sentence the operator can act on."""
    text = str(exc) or type(exc).__name__
    lowered = text.lower()
    if "incorrect user name" in lowered or "cannot complete login" in lowered \
            or "invalidlogin" in lowered:
        return (f"{address}:{port} refused the user name or password. A vCenter usually "
                f"wants the user as user@domain (e.g. svc-ngcorion@vsphere.local).")
    if "certificate" in lowered or "ssl" in lowered:
        return (f"TLS to {address}:{port} failed: {text}. If the certificate is self-signed, "
                f"turn off \"verify the certificate\" on this connection.")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return f"{address}:{port} did not answer within {CONNECT_TIMEOUT_SECONDS} seconds"
    if isinstance(exc, OSError) and "refused" in lowered:
        return f"Nothing is listening on {address}:{port}"
    return f"{address}:{port}: {text}"


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

_VM_PATHS = [
    "name",
    "config.uuid",
    "config.instanceUuid",
    "config.template",
    "config.guestFullName",
    "config.hardware.numCPU",
    "config.hardware.memoryMB",
    "config.changeVersion",
    "runtime.powerState",
    "runtime.connectionState",
    "runtime.host",
    "guest.hostName",
    "guest.ipAddress",
    "guest.net",
    "guest.toolsRunningStatus",
    "summary.storage.committed",
    "parent",
]

_HOST_PATHS = ["name", "config.network.vnic", "config.product.version",
               "config.product.build", "summary.hardware.uuid", "parent"]

_CLUSTER_PATHS = ["name"]

# The folder tree above the machines. Read once for the whole inventory, so
# working out a hundred machines' paths costs no extra round trips.
_FOLDER_PATHS = ["name", "parent"]
_DATACENTER_PATHS = ["name", "parent"]


def _retrieve(content, obj_type, paths, view=None) -> list:
    """Every object of `obj_type` under `view` (the whole root when None), a page
    at a time."""
    from pyVmomi import vim, vmodl

    if view is None:
        view = content.viewManager.CreateContainerView(content.rootFolder, [obj_type], True)
    try:
        prop_spec = vmodl.query.PropertyCollector.PropertySpec(
            all=False, type=obj_type, pathSet=paths)
        traversal = vmodl.query.PropertyCollector.TraversalSpec(
            name="view", type=vim.view.ContainerView, path="view", skip=False)
        obj_spec = vmodl.query.PropertyCollector.ObjectSpec(
            obj=view, skip=True, selectSet=[traversal])
        filter_spec = vmodl.query.PropertyCollector.FilterSpec(
            objectSet=[obj_spec], propSet=[prop_spec])

        collector = content.propertyCollector
        page = collector.RetrievePropertiesEx(
            specSet=[filter_spec],
            options=vmodl.query.PropertyCollector.RetrieveOptions(maxObjects=PAGE_SIZE))
        objects = []
        while page is not None:
            objects.extend(page.objects or [])
            if not getattr(page, "token", None):
                break
            page = collector.ContinueRetrievePropertiesEx(token=page.token)
        return objects
    finally:
        try:
            view.Destroy()
        except Exception:  # noqa: BLE001
            pass


def _values(obj) -> Dict[str, object]:
    """`{'runtime.host': value, ...}` for one retrieved object.

    The key is the path that was asked for, in full: a page asked for
    "config.hardware.numCPU" answers under that name, not under a "config"
    object with a hardware inside. Reading `values["config"]` here is what made
    every machine come back with nothing but its name.
    """
    return {prop.name: prop.val for prop in (obj.propSet or [])}


def _at(values: Dict[str, object], path: str):
    """One property by its dotted path, or None when the server left it out.

    A powered-off machine answers `guest` with nulls, an unmanaged one has no
    `guest.net` at all, and a property can be missing for a version reason;
    every reader treats "not there" the same as "empty".
    """
    return values.get(path)


def _text(value) -> Optional[str]:
    value = getattr(value, "text", value)
    return None if value in (None, "") else str(value)


def _folder_tables(content) -> Tuple[Dict[str, Tuple[str, Optional[str]]], Dict[str, str]]:
    """The folder tree as two lookups: moid -> (name, parent moid) for folders,
    and moid -> name for datacenters.

    Read once for the whole inventory. Walking it per machine afterwards is dict
    lookups, not round trips - which matters at a thousand machines.
    """
    from pyVmomi import vim

    folders: Dict[str, Tuple[str, Optional[str]]] = {}
    for obj in _retrieve(content, vim.Folder, _FOLDER_PATHS):
        values = _values(obj)
        moid = getattr(obj.obj, "_moId", None)
        if moid:
            folders[moid] = (_text(values.get("name")) or moid,
                             getattr(values.get("parent"), "_moId", None))

    datacenters: Dict[str, str] = {}
    for obj in _retrieve(content, vim.Datacenter, _DATACENTER_PATHS):
        values = _values(obj)
        moid = getattr(obj.obj, "_moId", None)
        if moid:
            datacenters[moid] = _text(values.get("name")) or moid
    return folders, datacenters


def _folder_path(folder_moid: Optional[str], folders, datacenters) -> Tuple[Optional[str], Optional[str]]:
    """(datacenter, path) for the folder a machine sits in.

    `path` is "Datacenter/vm/Production/Web" - the same shape vCenter's own
    inventory tree shows, so a folder an operator knows by that name is found by
    the same words here. Returns (None, None) when the chain is not a folder
    tree at all (a standalone ESXi answers differently).
    """
    if not folder_moid:
        return None, None
    names: List[str] = []
    current = folder_moid
    datacenter: Optional[str] = None
    # A tree cannot be deeper than this; the bound stops a cycle in a broken
    # answer from looping forever.
    for _ in range(32):
        if current in folders:
            name, parent = folders[current]
            names.append(name)
            current = parent
            continue
        if current in datacenters:
            datacenter = datacenters[current]
            break
        break
    if not names:
        return datacenter, None
    names.reverse()
    path = "/".join(([datacenter] if datacenter else []) + names)
    return datacenter, path


def collect(content, include_templates: bool = False) -> Inventory:
    """Read every virtual machine and host. Raises VmwareError on a read failure."""
    from pyVmomi import vim

    try:
        clusters = {}
        for obj in _retrieve(content, vim.ClusterComputeResource, _CLUSTER_PATHS):
            values = _values(obj)
            clusters[getattr(obj.obj, "_moId", None)] = _text(values.get("name"))

        folders, datacenters = _folder_tables(content)

        hosts: Dict[str, HostInfo] = {}
        for obj in _retrieve(content, vim.HostSystem, _HOST_PATHS):
            values = _values(obj)
            moid = getattr(obj.obj, "_moId", None)
            if not moid:
                continue
            nics = _at(values, "config.network.vnic") or []
            ips = []
            for nic in nics:
                ip = _text(getattr(getattr(nic, "spec", None), "ip", None))
                if ip:
                    ips.append(ip)
            parent = _at(values, "parent")
            hosts[moid] = HostInfo(
                moid=moid,
                name=_text(_at(values, "name")) or moid,
                ips=ips,
                hardware_uuid=_text(_at(values, "summary.hardware.uuid")),
                cluster=clusters.get(getattr(parent, "_moId", None)),
                version=_text(_at(values, "config.product.version")),
                build=_text(_at(values, "config.product.build")),
            )

        vms: List[VmInfo] = []
        templates = 0
        for obj in _retrieve(content, vim.VirtualMachine, _VM_PATHS):
            values = _values(obj)
            if _at(values, "config.template") and not include_templates:
                templates += 1
                continue
            moid = getattr(obj.obj, "_moId", None)
            if not moid:
                continue

            runtime_host = _at(values, "runtime.host")
            host_moid = getattr(runtime_host, "_moId", None)
            host = hosts.get(host_moid)

            ips, macs = [], []
            for nic in (_at(values, "guest.net") or []):
                mac = _text(getattr(nic, "macAddress", None))
                if mac:
                    macs.append(mac)
                for ip in (getattr(nic, "ipAddress", None) or []):
                    ip = _text(ip)
                    if ip and ip not in ips:
                        ips.append(ip)
            primary = _text(_at(values, "guest.ipAddress"))
            if primary and primary not in ips:
                ips.insert(0, primary)
            elif not primary and ips:
                primary = ips[0]

            datacenter, folder_path = _folder_path(
                getattr(_at(values, "parent"), "_moId", None), folders, datacenters)

            vms.append(VmInfo(
                moid=moid,
                name=_text(_at(values, "name")) or moid,
                folder_path=folder_path,
                datacenter=datacenter,
                bios_uuid=_text(_at(values, "config.uuid")),
                instance_uuid=_text(_at(values, "config.instanceUuid")),
                power_state=_text(_at(values, "runtime.powerState")),
                connection_state=_text(_at(values, "runtime.connectionState")),
                guest_os=_text(_at(values, "config.guestFullName")),
                guest_hostname=_text(_at(values, "guest.hostName")),
                primary_ip=primary,
                ips=ips,
                macs=macs,
                host_moid=host_moid,
                host_name=host.name if host else None,
                cluster=host.cluster if host else None,
                num_cpu=_at(values, "config.hardware.numCPU"),
                memory_mb=_at(values, "config.hardware.memoryMB"),
                disk_committed_bytes=_at(values, "summary.storage.committed"),
                tools_status=_text(_at(values, "guest.toolsRunningStatus")),
                host_version=host.version if host else None,
                change_version=_text(_at(values, "config.changeVersion")),
            ))
    except VmwareError:
        raise
    except Exception as exc:  # noqa: BLE001 - a vim fault mid-read
        raise VmwareError(f"Reading the inventory stopped: {exc}") from exc

    about = getattr(content, "about", None)
    return Inventory(
        vms=vms,
        hosts=list(hosts.values()),
        templates_skipped=templates,
        product=_text(getattr(about, "fullName", None)) or _text(getattr(about, "name", None)),
        version=_text(getattr(about, "version", None)),
    )


def read(connection, password: str) -> Tuple[Inventory, Optional[str]]:
    """Connect, read everything, disconnect. Returns (inventory, observed certificate)."""
    si, content = connect(connection, password)
    try:
        inventory = collect(content)
        observed = connection.tls_fingerprint
        return inventory, observed
    finally:
        disconnect(si)


def probe(connection, password: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Sign in and read only what the server says about itself: (product, version,
    certificate). What "test connection" needs, without reading a thousand
    virtual machines to prove the password works."""
    si, content = connect(connection, password)
    try:
        about = getattr(content, "about", None)
        return (_text(getattr(about, "fullName", None)) or _text(getattr(about, "name", None)),
                _text(getattr(about, "version", None)),
                connection.tls_fingerprint)
    finally:
        disconnect(si)
