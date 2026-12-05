"""Every benchmark module, for the places that list device families
(main.py routers, Harden All, scheduling, reports, logs)."""

from typing import Dict, List, Optional

from .spec import ModuleSpec


def specs() -> List[ModuleSpec]:
    """Every benchmark module's spec, in menu order. Imported lazily so this module can be imported
    anywhere without circular imports.
    """
    from app.modules.active_directory.spec import SPEC as active_directory
    from app.modules.dhcp_server.spec import SPEC as dhcp_server
    from app.modules.dns_server.spec import SPEC as dns_server
    from app.modules.docker.spec import SPEC as docker
    from app.modules.iis.spec import SPEC as iis
    from app.modules.kubernetes.spec import SPEC as kubernetes
    from app.modules.mysql.spec import SPEC as mysql
    from app.modules.mariadb.spec import SPEC as mariadb
    from app.modules.oracle.spec import SPEC as oracle
    from app.modules.postgresql.spec import SPEC as postgresql
    from app.modules.redis.spec import SPEC as redis
    from app.modules.esxi.spec import SPEC as esxi
    from app.modules.nginx.spec import SPEC as nginx
    from app.modules.nxos.spec import SPEC as nxos
    from app.modules.iosxr.spec import SPEC as iosxr
    from app.modules.junos.spec import SPEC as junos
    from app.modules.panos.spec import SPEC as panos
    from app.modules.bigip.spec import SPEC as bigip
    from app.modules.gaia.spec import SPEC as gaia
    from app.modules.huawei.spec import SPEC as huawei
    from app.modules.h3c.spec import SPEC as h3c
    from app.modules.mikrotik.spec import SPEC as mikrotik
    from app.modules.exchange.spec import SPEC as exchange
    from app.modules.sharepoint.spec import SPEC as sharepoint
    from app.modules.vcenter.spec import SPEC as vcenter
    from app.modules.sophos.spec import SPEC as sophos
    from app.modules.pfsense.spec import SPEC as pfsense
    return [active_directory, dns_server, dhcp_server, iis, docker, kubernetes, mysql, mariadb, postgresql,
            redis, oracle, nxos, iosxr, junos, panos, bigip, gaia, huawei, h3c, mikrotik,
            exchange, sharepoint, vcenter, esxi, nginx, sophos, pfsense]


def spec_map() -> Dict[str, ModuleSpec]:
    return {s.key: s for s in specs()}


def spec_for(key: str) -> Optional[ModuleSpec]:
    return spec_map().get(key)


def keys() -> List[str]:
    return [s.key for s in specs()]
