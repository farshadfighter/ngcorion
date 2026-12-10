"""Run the project's tests where pytest is not installed.

This container has no project dependencies, so `pytest` cannot import the app.
This runner installs a small stand-in for the parts of pytest the tests use
(`raises`, `fixture`, `mark.parametrize`, `skip`), loads the benchmark engine
through `benchmark_engine_stub`, and runs the test functions itself.

It is a convenience for measuring and checking work in this environment, not a
replacement for pytest: it does not implement fixtures with scopes, plugins,
conftest.py or assertion rewriting. Run it on a file or a directory:

    python3 -I scripts/run_tests.py tests/test_redis_config_file.py
    python3 -I scripts/run_tests.py tests
"""

import importlib.util
import inspect
import os
import pathlib
import re
import site
import sys
import tempfile
import traceback
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ── the pytest surface the tests use ─────────────────────────────────────

class _Raises:
    def __init__(self, expected, match=None):
        self.expected = expected
        self.match = match

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            raise AssertionError(f"DID NOT RAISE {self.expected}")
        if not issubclass(exc_type, self.expected):
            return False
        if self.match and not re.search(self.match, str(exc)):
            raise AssertionError(f"{str(exc)!r} does not match {self.match!r}")
        return True


class _Skipped(Exception):
    pass


def _parametrize(argnames, argvalues, ids=None):
    names = [n.strip() for n in argnames.split(",")]

    def decorate(fn):
        fn._parametrize = (names, list(argvalues))
        return fn

    return decorate


def _skip(reason=""):
    raise _Skipped(reason)


def _fixture(*args, **kwargs):
    if args and callable(args[0]):
        return args[0]
    return lambda fn: fn


def _skipif(condition, reason=""):
    def decorate(fn):
        if condition:
            fn._skipif = reason or "skipped"
        return fn

    return decorate


def _install_pytest():
    module = types.ModuleType("pytest")
    module.raises = _Raises
    module.fixture = _fixture
    module.skip = _skip
    module.mark = types.SimpleNamespace(parametrize=_parametrize, skipif=_skipif,
                                        skip=_parametrize)
    module.Skipped = _Skipped
    sys.modules["pytest"] = module


# ── running ──────────────────────────────────────────────────────────────

def _cases(fn):
    """The argument sets to call a test with: one per parametrize row."""
    spec = getattr(fn, "_parametrize", None)
    if spec is None:
        return [{}]
    names, rows = spec
    out = []
    for row in rows:
        if len(names) == 1:
            row = (row,)
        out.append(dict(zip(names, row)))
    return out


_MISSING = object()


class _MonkeyPatch:
    """The parts of pytest's monkeypatch the tests use: environment and attributes, undone after."""

    def __init__(self):
        self._undo = []

    def setenv(self, name, value):
        old = os.environ.get(name, _MISSING)
        self._undo.append(lambda: (os.environ.__setitem__(name, old) if old is not _MISSING
                                   else os.environ.pop(name, None)))
        os.environ[name] = str(value)

    def delenv(self, name, raising=True):
        old = os.environ.get(name, _MISSING)
        if old is _MISSING and raising:
            raise KeyError(name)
        self._undo.append(lambda: os.environ.__setitem__(name, old))
        os.environ.pop(name, None)

    def setattr(self, target, name, value=_MISSING, raising=True):
        if isinstance(target, str):
            module, _, attr = target.rpartition(".")
            target = __import__(module, fromlist=[attr])
            if value is _MISSING:
                value, name = name, attr
        old = getattr(target, name, _MISSING)
        if old is _MISSING and raising:
            raise AttributeError(name)
        self._undo.append(lambda: (setattr(target, name, old) if old is not _MISSING else delattr(target, name)))
        setattr(target, name, value)

    def delattr(self, target, name, raising=True):
        old = getattr(target, name, _MISSING)
        if old is _MISSING and raising:
            raise AttributeError(name)
        self._undo.append(lambda: setattr(target, name, old))
        delattr(target, name)

    def undo(self):
        for undo in reversed(self._undo):
            undo()
        self._undo.clear()


def _arguments(fn, given):
    """Fill in tmp_path; a fixture this runner cannot provide skips the test."""
    out = dict(given)
    names = list(inspect.signature(fn).parameters)
    if names and names[0] == "self":      # a method of a Test class, called with its instance
        names = names[1:]
    for name in names:
        if name in out:
            continue
        if name == "tmp_path":
            out[name] = pathlib.Path(tempfile.mkdtemp(prefix="ngcorion-test-"))
        elif name == "monkeypatch":
            out[name] = _MonkeyPatch()
        else:
            raise _Skipped(f"no value for fixture {name!r}")
    return out


def _collect(module):
    """Module-level test functions and the methods of Test* classes, as pytest finds them."""
    for attr, obj in sorted(vars(module).items()):
        if attr.startswith("test_") and inspect.isfunction(obj):
            yield attr, obj, None
        elif attr.startswith("Test") and inspect.isclass(obj) and obj.__module__ == module.__name__:
            try:
                instance = obj()
            except Exception:  # noqa: BLE001 - a class that will not build is reported once
                yield attr, obj, None
                continue
            class_skip = getattr(obj, "_skipif", None)
            for name, fn in sorted(vars(obj).items()):
                if name.startswith("test_") and callable(fn):
                    if class_skip and not getattr(fn, "_skipif", None):
                        fn._skipif = class_skip      # pytest skips a marked class whole
                    yield f"{attr}.{name}", fn, instance


def _run_file(path):
    name = "test_" + pathlib.Path(path).stem
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa: BLE001 - a module that will not import is a result
        return 0, 1, 0, [(path, "<import>", traceback.format_exc())]
    passed = failed = skipped = 0
    failures = []
    for label, fn, instance in _collect(module):
        for given in _cases(fn):
            name = label
            if given:
                name += "[" + ",".join(str(v) for v in given.values()) + "]"
            if getattr(fn, "_skipif", None):
                skipped += 1
                continue
            args = {}
            try:
                args = _arguments(fn, given)
                if instance is not None:
                    fn(instance, **args)
                else:
                    fn(**args)
                passed += 1
            except _Skipped:
                skipped += 1
            except Exception:  # noqa: BLE001 - a failing test is the result
                failed += 1
                failures.append((path, name, traceback.format_exc()))
            finally:
                for value in args.values():
                    if isinstance(value, _MonkeyPatch):
                        value.undo()
    return passed, failed, skipped, failures


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    _install_pytest()
    # -I hides the per-user site-packages; a dependency installed there (PyYAML, for
    # the rules that parse YAML) is still the one the tests should exercise.
    for extra in (site.getusersitepackages(), *site.getsitepackages()):
        if os.path.isdir(extra) and extra not in sys.path:
            sys.path.append(extra)
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import benchmark_engine_stub  # noqa: F401 - fakes the app's dependencies
    sys.path.insert(0, ROOT)

    files = []
    for target in argv:
        path = pathlib.Path(target)
        if path.is_dir():
            files.extend(sorted(str(p) for p in path.glob("test_*.py")))
        else:
            files.append(str(path))

    total_pass = total_fail = total_skip = 0
    all_failures = []
    for path in files:
        passed, failed, skipped, failures = _run_file(path)
        total_pass += passed
        total_fail += failed
        total_skip += skipped
        all_failures.extend(failures)
        state = "ok" if not failed else "FAILED"
        print(f"{path}: {passed} passed, {failed} failed, {skipped} skipped [{state}]")

    for path, label, text in all_failures:
        print(f"\n=== {path}::{label}\n{text}")
    print(f"\n{total_pass} passed, {total_fail} failed, {total_skip} skipped")
    return 1 if total_fail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
