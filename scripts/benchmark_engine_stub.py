"""Import the benchmark engine without the runtime dependencies installed.

Why this exists
---------------
The hardening coverage of 27 benchmark families is a property of the code, but the
code imports sqlalchemy, pydantic and fastapi at module load. A machine without
those installed (a bare CI runner, a build container) can therefore not answer
"which controls still have no fix?" without a full dependency install.

This module fakes only what the benchmark specs touch, so the engine itself
(rules, templates, spec, registry) is the real code. It is a development and
reporting aid: application code must never import it.

Anything served by the fallback finder is recorded in FAKED, so a module that
starts importing something new is visible rather than silently inert.
"""
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class _Any:
    """Absorbs any attribute or call: APIRouter(), Depends(x), status.HTTP_200_OK."""

    def __init__(self, *a, **k):
        pass

    def __call__(self, *a, **k):
        return _Any()

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _Any()

    def __mro_entries__(self, bases):
        return (object,)

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return False


class _DummyModule(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _Any()


def _mod(name, **attrs):
    module = _DummyModule(name)
    module.__dict__.update(attrs)
    sys.modules[name] = module
    return module


# ── sqlalchemy ────────────────────────────────────────────────────────────────
class _Type:
    """A column type: callable (String(200)) and usable bare (Text)."""

    def __init__(self, *a, **k):
        pass

    def __call__(self, *a, **k):
        return self


def _column(*a, **k):
    return None


class _Base:
    metadata = types.SimpleNamespace()
    __table__ = types.SimpleNamespace()

    def __init__(self, **kw):
        for key, value in kw.items():
            setattr(self, key, value)


sa = _mod(
    "sqlalchemy",
    Column=_column, Integer=_Type(), String=_Type(), Text=_Type(), DateTime=_Type(),
    ForeignKey=_Type(), Boolean=_Type(), Float=_Type(), JSON=_Type(), Enum=_Type(),
    UniqueConstraint=_Type(), Index=_Type(),
    create_engine=lambda *a, **k: types.SimpleNamespace(),
    text=lambda *a, **k: None, func=types.SimpleNamespace(),
    select=lambda *a, **k: None, or_=None, and_=None, case=None, literal=None,
    inspect=None, MetaData=lambda *a, **k: types.SimpleNamespace(),
    event=_Any(), DDL=_Any(), DDLIf=_Any(),
)
sa.orm = _mod("sqlalchemy.orm", declarative_base=lambda: _Base,
              relationship=lambda *a, **k: None, Session=object,
              sessionmaker=lambda **k: (lambda *a, **k: None),
              joinedload=None, selectinload=None, Mapped=object, mapped_column=_column)
sa.exc = _mod("sqlalchemy.exc", SQLAlchemyError=Exception, IntegrityError=Exception,
              NoResultFound=Exception)
sa.dialects = _mod("sqlalchemy.dialects")
sa.dialects.postgresql = _mod("sqlalchemy.dialects.postgresql", JSONB=object, insert=None)
sa.pool = _mod("sqlalchemy.pool", NullPool=object, QueuePool=object)
_mod("sqlalchemy.ext")
sa.ext = sys.modules["sqlalchemy.ext"]
sa.ext.declarative = _mod("sqlalchemy.ext.declarative", declarative_base=lambda: _Base)


# ── pydantic ──────────────────────────────────────────────────────────────────
class _Factory:
    """A field whose default is built per instance (`Field(default_factory=dict)`)."""

    def __init__(self, factory):
        self.factory = factory

    def __call__(self):
        return self.factory()


class _BaseModel:
    def __init__(self, **data):
        for name in getattr(type(self), "_fields", []):
            if name in data:
                value = data[name]
            else:
                value = getattr(type(self), name, None)
                # A default_factory is called per instance, as pydantic does: one
                # shared dict would leak between models.
                if isinstance(value, _Factory):
                    value = value()
            setattr(self, name, value)
        for key, value in data.items():
            setattr(self, key, value)

    def __init_subclass__(cls, **kw):
        super().__init_subclass__(**kw)
        cls._fields = [k for k in getattr(cls, "__annotations__", {}) if not k.startswith("_")]

    def model_dump(self, **kw):
        return {f: getattr(self, f, None) for f in getattr(self, "_fields", [])}

    dict = model_dump


def _field(default=None, default_factory=None, **kw):
    if default_factory is not None:
        return _Factory(default_factory)
    return default if default is not None else kw.get("default")


_mod("pydantic", BaseModel=_BaseModel, Field=_field,
     validator=lambda *a, **k: (lambda f: f), root_validator=lambda *a, **k: (lambda f: f),
     SecretStr=str, ValidationError=Exception,
     field_validator=lambda *a, **k: (lambda f: f), ConfigDict=lambda **k: {})


class _Settings:
    def __init__(self, **kw):
        for key, value in kw.items():
            setattr(self, key, value)

    def __getattr__(self, name):
        return ""


_mod("pydantic_settings", BaseSettings=_Settings)


# ── the rest of the import chain ──────────────────────────────────────────────
FAKED = []


class _Fallback:
    """Last-resort finder: a missing third-party module becomes an inert stand-in.

    The standard library is left alone. A module that is absent from it is absent
    for a reason - `msvcrt` only exists on Windows, and a fabricated one makes
    `subprocess` believe it is running there - so only names outside
    `sys.stdlib_module_names` are faked.
    """

    def find_spec(self, fullname, path=None, target=None):
        if fullname in sys.modules:
            return None
        if fullname.split(".")[0] in sys.stdlib_module_names:
            return None
        import importlib.machinery
        # A dependency that is installed is the real one: faking it would make a
        # test pass on a stand-in rather than on the code (PyYAML is the one that
        # matters - the Kubernetes and network rules parse YAML).
        if importlib.machinery.PathFinder.find_spec(fullname, path) is not None:
            return None
        FAKED.append(fullname)
        return importlib.machinery.ModuleSpec(fullname, self)

    def create_module(self, spec):
        module = _DummyModule(spec.name)
        module.__path__ = []
        return module

    def exec_module(self, module):
        pass


sys.meta_path.append(_Fallback())

_mod("app.core.database", Base=_Base, engine=types.SimpleNamespace(),
     SessionLocal=lambda *a, **k: None, get_db=lambda: None)
_mod("app.core.config", settings=_Settings(DATABASE_URL="sqlite://", DB_POOL_SIZE=5,
                                           DB_MAX_OVERFLOW=5))

# ── app.models: the real audit module, inert stand-ins for the rest ───────────
# The package __init__ imports every model, which needs a full ORM. Register the
# package with its real search path and import only what the specs need.
_models = _mod("app.models")
_models.__path__ = [os.path.join(ROOT, "app", "models")]
_models.__getattr__ = lambda name: type(name, (), {})

import app.models.audit as _audit  # noqa: E402  (real DeviceType / CheckStatus)

DeviceType = _audit.DeviceType
CheckStatus = _audit.CheckStatus


def specs():
    """The registered benchmark families, in menu order."""
    from app.modules.benchmark.registry import specs as _specs
    return _specs()
