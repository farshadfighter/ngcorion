"""
Apache Tomcat Module

CIS compliance auditing and hardening for Apache Tomcat 7, 8, 9, 10 and 10.1.
The benchmark edition is chosen from the version the host reports.
"""
from .audit import router as audit_router
from .audit import TomcatAuditService
from .hardening import router as hardening_router
from .hardening import TomcatHardeningService

__all__ = [
    "audit_router",
    "TomcatAuditService",
    "hardening_router",
    "TomcatHardeningService",
]
