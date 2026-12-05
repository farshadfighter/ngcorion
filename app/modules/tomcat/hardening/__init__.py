"""
Apache Tomcat Hardening Module

Remediation of failed Tomcat CIS checks: an automatic fix or an explicit
manual procedure for every control of every edition.
"""
from .router import router
from .service import TomcatHardeningService
from .ssh_executor import (
    TomcatSSHExecutor,
    TomcatHardeningBatchExecutor,
    TomcatHardeningExecutionResult,
    TOMCAT_BACKUP_PATHS,
)
from .command_templates import (
    TOMCAT_HARDENING_TEMPLATES,
    AUTO_CHECK_IDS,
    MANUAL_CHECK_IDS,
    SUPPORTED_CHECK_IDS,
    TomcatHardeningTemplate,
    get_tomcat_hardening_template,
    get_tomcat_template_commands,
    get_tomcat_verify_commands,
    has_template,
)
from .parameter_metadata import (
    TOMCAT_CHECK_PARAMETER_MAP,
    aggregate_tomcat_parameters_for_checks,
    categorize_tomcat_checks_by_fixability,
    get_all_supported_checks,
    get_parameter_form_data,
    get_tomcat_auto_fix_preview,
    get_tomcat_check_defaults,
    get_tomcat_parameters_for_check,
    is_tomcat_check_auto_fixable,
)

__all__ = [
    "router",
    "TomcatHardeningService",
    "TomcatSSHExecutor",
    "TomcatHardeningBatchExecutor",
    "TomcatHardeningExecutionResult",
    "TOMCAT_BACKUP_PATHS",
    "TOMCAT_HARDENING_TEMPLATES",
    "AUTO_CHECK_IDS",
    "MANUAL_CHECK_IDS",
    "SUPPORTED_CHECK_IDS",
    "TomcatHardeningTemplate",
    "get_tomcat_hardening_template",
    "get_tomcat_template_commands",
    "get_tomcat_verify_commands",
    "has_template",
    "TOMCAT_CHECK_PARAMETER_MAP",
    "aggregate_tomcat_parameters_for_checks",
    "categorize_tomcat_checks_by_fixability",
    "get_all_supported_checks",
    "get_parameter_form_data",
    "get_tomcat_auto_fix_preview",
    "get_tomcat_check_defaults",
    "get_tomcat_parameters_for_check",
    "is_tomcat_check_auto_fixable",
]
