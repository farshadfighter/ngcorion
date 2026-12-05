"""
Apache Tomcat Hardening Parameter Metadata

Tomcat fixes take no user parameters: the CIS document gives one recommended
value per setting, and the template writes exactly that.  This module still
answers the same questions the Hardening screens ask of every family - which
checks can be fixed automatically, which are manual, and what the form should
show - so the shared UI works unchanged.
"""

from typing import Any, Dict, List

from .command_templates import (
    AUTO_CHECK_IDS,
    MANUAL_CHECK_IDS,
    SUPPORTED_CHECK_IDS,
    get_tomcat_hardening_template,
)

# Every supported check, with the parameters it needs (none).
TOMCAT_CHECK_PARAMETER_MAP: Dict[str, List[str]] = {
    check_id: [] for check_id in AUTO_CHECK_IDS
}


def get_tomcat_parameters_for_check(check_number: str) -> List[Any]:
    return []


def is_tomcat_check_auto_fixable(check_number: str) -> bool:
    return check_number in AUTO_CHECK_IDS


def get_tomcat_check_defaults(check_number: str) -> Dict[str, str]:
    return {}


def categorize_tomcat_checks_by_fixability(check_numbers: List[str]) -> Dict[str, List[str]]:
    auto_fixable, manual, not_supported = [], [], []
    for check_number in check_numbers:
        if check_number in AUTO_CHECK_IDS:
            auto_fixable.append(check_number)
        elif check_number in MANUAL_CHECK_IDS:
            manual.append(check_number)
        else:
            not_supported.append(check_number)
    return {
        "auto_fixable": auto_fixable,
        "needs_params": [],
        "manual": manual,
        "not_supported": not_supported,
    }


def aggregate_tomcat_parameters_for_checks(check_numbers: List[str]) -> Dict[str, Dict[str, Any]]:
    return {}


def get_tomcat_auto_fix_preview(check_numbers: List[str]) -> List[Dict[str, Any]]:
    preview = []
    for check_number in check_numbers:
        if check_number not in AUTO_CHECK_IDS:
            continue
        template = get_tomcat_hardening_template(check_number)
        preview.append({
            "check_number": check_number,
            "defaults": {},
            "has_defaults": False,
            "description": template.description if template else None,
        })
    return preview


def get_all_supported_checks() -> List[str]:
    return list(SUPPORTED_CHECK_IDS)


def get_parameter_form_data(check_numbers: List[str]) -> Dict[str, Any]:
    categorized = categorize_tomcat_checks_by_fixability(check_numbers)
    return {
        "total_failed": len(check_numbers),
        "categorized_checks": categorized,
        "parameters": {},
        "auto_fixable_count": len(categorized["auto_fixable"]),
        "needs_params_count": 0,
        "manual_count": len(categorized["manual"]),
        "not_supported_count": len(categorized["not_supported"]),
    }
