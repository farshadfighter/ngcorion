"""Assets record the services they provide, and the audit/hardening pickers list them
under each one instead of guessing it from free text."""
import importlib
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.asset_services import (
    SERVICE_TARGET_IDS, normalize_services, service_choices, service_groups, service_target,
)
from app.core.database import engine
from app.core.target_catalog import TARGETS
from app.models import User, UserRole
from app.models.asset_types import AssetType
from app.modules.assets.schemas import AssetCreate, AssetResponse, AssetUpdate
from app.modules.assets.service import AssetService
from app.utils.device_classification import (
    FAMILIES, asset_families, family_matches, infer_device_family, provided_families,
)

targets_router = importlib.import_module("app.modules.targets.router")
assets_router = importlib.import_module("app.modules.assets.router_with_auth")


class _Asset:
    """A bare object the classification functions can read, with no database behind it."""

    def __init__(self, name="host", os_name=None, model=None, manufacturer=None,
                 type_name=None, provided_services=None):
        self.asset_name = name
        self.os_name = os_name
        self.model = model
        self.manufacturer = manufacturer
        self.asset_type = type("T", (), {"type_name": type_name})() if type_name else None
        self.provided_services = provided_services


class TestServiceList:
    def test_every_service_is_a_real_target(self):
        ids = {t.id for t in TARGETS}
        assert set(SERVICE_TARGET_IDS) <= ids

    def test_every_service_is_a_known_family(self):
        # A recorded service is used as a device family downstream, so it must be one.
        for service in SERVICE_TARGET_IDS:
            assert service in FAMILIES, service
            assert service_target(service).family == service, service

    def test_choices_cover_every_service_with_a_label(self):
        choices = service_choices()
        assert [c["id"] for c in choices] == list(SERVICE_TARGET_IDS)
        for choice in choices:
            assert choice["label"] and choice["monogram"] and choice["icon"]
            assert choice["group"] in {g["id"] for g in service_groups()}

    def test_an_appliance_is_not_a_service(self):
        # A firewall is the asset, not something running on it.
        assert service_target("fortinet") is None
        assert service_target("cisco") is None


class TestNormalize:
    def test_cleans_case_duplicates_and_blanks(self):
        assert normalize_services(["IIS", " dns_server ", "iis", "", None]) == ["iis", "dns_server"]

    def test_none_and_empty_mean_no_service(self):
        assert normalize_services(None) == []
        assert normalize_services([]) == []

    def test_a_single_string_is_accepted(self):
        assert normalize_services("iis") == ["iis"]

    def test_an_unknown_service_is_refused(self):
        with pytest.raises(ValueError):
            normalize_services(["iis", "not-a-service"])


class TestClassification:
    def test_recorded_service_puts_the_asset_under_that_target(self):
        asset = _Asset(name="SRV-DC01", os_name="Windows Server 2022", provided_services=["dns_server"])
        provided = provided_families(asset)
        assert family_matches("windows", "dns_server", provided)
        # Recorded services are authoritative: the operator did not say it runs IIS.
        assert not family_matches("windows", "iis", provided)

    def test_a_host_still_appears_under_its_operating_system(self):
        asset = _Asset(name="SRV-DC01", os_name="Windows Server 2022", provided_services=["dns_server"])
        provided = provided_families(asset)
        assert family_matches("windows", "windows", provided)
        # Its operating system's own target still lists it; another one does not.
        assert not family_matches("windows", "linux", provided)

    def test_one_asset_can_provide_several_services(self):
        asset = _Asset(name="SRV-DC01", os_name="Windows Server 2022",
                       provided_services=["active_directory", "dns_server", "dhcp_server"])
        assert asset_families(asset) >= {"active_directory", "dns_server", "dhcp_server", "windows"}
        for service in ("active_directory", "dns_server", "dhcp_server"):
            assert family_matches("windows", service, provided_families(asset))

    def test_a_linux_platform_keeps_the_linux_target(self):
        asset = _Asset(name="K8S-01", os_name="Ubuntu 24.04", provided_services=["kubernetes"])
        assert family_matches("linux", "kubernetes", provided_families(asset))
        assert family_matches("linux", "linux", provided_families(asset))

    def test_an_asset_without_recorded_services_still_uses_the_heuristic(self):
        asset = _Asset(name="WEB01", os_name="Windows Server 2022")
        assert provided_families(asset) == set()
        assert infer_device_family(asset) == "windows"
        assert family_matches("windows", "iis", provided_families(asset))

    def test_the_old_two_argument_call_is_unchanged(self):
        # Nothing else in the codebase may need to know about services.
        assert family_matches("windows", "iis")
        assert not family_matches("linux", "iis")


class TestSchemas:
    def test_create_accepts_services(self):
        data = AssetCreate(asset_name="SRV01", asset_type_id=1, provided_services=["iis", "iis", "DNS_SERVER"])
        assert data.provided_services == ["iis", "dns_server"]

    def test_create_refuses_an_unknown_service(self):
        with pytest.raises(ValidationError):
            AssetCreate(asset_name="SRV01", asset_type_id=1, provided_services=["fortinet"])

    def test_create_without_services_is_empty(self):
        assert AssetCreate(asset_name="SRV01", asset_type_id=1).provided_services == []

    def test_update_distinguishes_absent_from_empty(self):
        assert AssetUpdate(asset_name="SRV01").provided_services is None
        assert AssetUpdate(provided_services=[]).provided_services == []
        assert AssetUpdate(provided_services=["iis"]).provided_services == ["iis"]

    def test_update_refuses_an_unknown_service(self):
        with pytest.raises(ValidationError):
            AssetUpdate(provided_services=["fortinet"])

    def test_a_stored_id_this_release_no_longer_knows_is_dropped_not_fatal(self):
        # Reading an asset must survive a service removed from the catalog later.
        from app.modules.assets.schemas import _clean_services
        assert _clean_services(["iis", "retired_service"], strict=False) == ["iis"]
        assert _clean_services(None, strict=False) == []


# ── Database-backed tests ────────────────────────────────────────────────────

@pytest.fixture
def db():
    connection = engine.connect()
    trans = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    yield session
    session.close()
    trans.rollback()
    connection.close()


@pytest.fixture
def admin(db):
    user = User(username="services-admin", email="services@example.com", hashed_password="x",
                role=UserRole.ADMIN, is_active=True)
    db.add(user)
    db.flush()
    return user


@pytest.fixture
def server_type(db):
    t = AssetType(type_name="Services Test Server", category="Infrastructure")
    db.add(t)
    db.flush()
    return t


def _make_asset(db, admin, server_type, name="svc-01", services=None, os_name="Windows Server 2022"):
    return AssetService.create_asset(db, {
        "asset_name": name, "asset_type_id": server_type.id, "user_id": admin.id,
        "os_name": os_name, "provided_services": services or [],
    })


class TestStorage:
    def test_services_are_stored_and_returned(self, db, admin, server_type):
        asset = _make_asset(db, admin, server_type, services=["iis", "dns_server"])
        db.refresh(asset)
        assert asset.provided_services == ["iis", "dns_server"]
        response = AssetResponse.model_validate(asset)
        assert response.provided_services == ["iis", "dns_server"]

    def test_an_asset_with_no_services_reads_as_an_empty_list(self, db, admin, server_type):
        asset = _make_asset(db, admin, server_type)
        db.refresh(asset)
        assert AssetResponse.model_validate(asset).provided_services == []

    def test_update_replaces_the_list(self, db, admin, server_type):
        asset = _make_asset(db, admin, server_type, services=["iis"])
        AssetService.update_asset(db, asset.id, {"provided_services": ["active_directory", "dns_server"]})
        db.refresh(asset)
        assert asset.provided_services == ["active_directory", "dns_server"]

    def test_update_with_an_empty_list_clears_them(self, db, admin, server_type):
        asset = _make_asset(db, admin, server_type, services=["iis"])
        AssetService.update_asset(db, asset.id, {"provided_services": []})
        db.refresh(asset)
        assert asset.provided_services == []

    def test_the_change_is_recorded_in_the_history(self, db, admin, server_type):
        asset = _make_asset(db, admin, server_type, services=["iis"])
        _, changes = AssetService.update_asset(db, asset.id, {"provided_services": ["dns_server"]})
        entry = next(c for c in changes if c["field"] == "provided_services")
        assert entry["old"] == "IIS"
        assert entry["new"] == "Windows DNS Server"


class TestPickers:
    def test_the_asset_list_filters_by_recorded_service(self, db, admin, server_type):
        _make_asset(db, admin, server_type, name="svc-dns-01", services=["dns_server"])
        _make_asset(db, admin, server_type, name="svc-web-01", services=["iis"])

        def names(device_type):
            rows = assets_router.get_assets(page=None, page_size=None, device_type=device_type,
                                            virtual=None, current_user=admin, db=db)
            return {a.asset_name for a in rows}

        assert "svc-dns-01" in names("dns_server")
        assert "svc-web-01" not in names("dns_server")
        assert "svc-web-01" in names("iis")
        assert "svc-dns-01" not in names("iis")
        # The machine is still a Windows Server.
        assert {"svc-dns-01", "svc-web-01"} <= names("windows")

    def test_the_catalog_counts_a_service_and_its_host(self, db, admin, server_type):
        before = targets_router.get_catalog(mode="audit", current_user=admin, db=db)
        _make_asset(db, admin, server_type, name="svc-iis-01", services=["iis"])
        after = targets_router.get_catalog(mode="audit", current_user=admin, db=db)

        target = lambda c, i: next(x for x in c.targets if x.id == i)  # noqa: E731
        assert target(after, "iis").asset_count == target(before, "iis").asset_count + 1
        assert target(after, "windows").asset_count == target(before, "windows").asset_count + 1
        assert target(after, "dns_server").asset_count == target(before, "dns_server").asset_count

    def test_one_asset_counts_once_per_target(self, db, admin, server_type):
        before = targets_router.get_catalog(mode="audit", current_user=admin, db=db)
        _make_asset(db, admin, server_type, name="svc-multi-01",
                    services=["active_directory", "dns_server", "dhcp_server"])
        after = targets_router.get_catalog(mode="audit", current_user=admin, db=db)

        target = lambda c, i: next(x for x in c.targets if x.id == i)  # noqa: E731
        for service in ("active_directory", "dns_server", "dhcp_server"):
            assert target(after, service).asset_count == target(before, service).asset_count + 1
        assert target(after, "windows").asset_count == target(before, "windows").asset_count + 1


class TestServiceEndpoint:
    def test_lists_every_service(self, db, admin):
        catalog = targets_router.get_services(current_user=admin, db=db)
        assert [s.id for s in catalog.services] == list(SERVICE_TARGET_IDS)
        assert {g.id for g in catalog.groups} == {s.group for s in catalog.services}

    def test_needs_the_asset_list_permission(self, db, admin):
        from fastapi import HTTPException
        admin.role = UserRole.USER
        with pytest.raises(HTTPException) as exc:
            targets_router.get_services(current_user=admin, db=db)
        assert exc.value.status_code == 403
