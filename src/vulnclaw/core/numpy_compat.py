# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""numpy 兼容桩：Python 3.13+/Windows 防止 import numpy 触发段错误（ACCESS_VIOLATION）。

必须在任何 vulnclaw 导入之前安装，因此被根 scan.py 薄壳最先调用。
仅依赖标准库（os/sys/platform/types/importlib.util），不触发 numpy。
"""
from __future__ import annotations

import os
import sys

def install_numpy_compat_stub_if_needed() -> None:
    import platform as _platform
    enable_ml = os.getenv("VULNCLAW_ENABLE_ML", "0").strip() in ("1", "true", "True", "yes")
    disable_stub = os.getenv("VULNCLAW_DISABLE_NUMPY_STUB", "0").strip() in ("1", "true", "True", "yes")
    if enable_ml or disable_stub:
        return
    high_risk = (
        sys.platform.startswith("win")
        and _platform.python_implementation() == "CPython"
        and sys.version_info >= (3, 13)
    )
    if not high_risk:
        return
    if "numpy" in sys.modules:
        return

    class _StubAttr:
        """任意链属性访问都返回自身，调用返回 None。
        这样 `numpy.float32`, `numpy.array([1,2]).reshape(3,1)` 都不会 AttributeError，
        只会静默得到 None / 伪对象。VULNCLAW 的 ML 分支本身已被短路，
        第三方"import numpy 但运行时其实不用"的场景就会被兜住。"""
        __slots__ = ("_name",)

        def __init__(self, name: str = "stub"):
            object.__setattr__(self, "_name", name)

        def __repr__(self):
            return f"<NumpyStub {self._name}>"

        def __getattr__(self, item):  # type: ignore[override]
            if item in ("__path__", "__spec__", "__loader__"):
                raise AttributeError(item)
            return _StubAttr(f"{self._name}.{item}")

        def __setattr__(self, key, value):  # type: ignore[override]
            return None

        def __call__(self, *args, **kwargs):  # type: ignore[override]
            return _StubAttr(f"{self._name}()")

        def __iter__(self):
            return iter(())

        def __bool__(self):  # pragma: no cover
            return False

        def __eq__(self, other):  # type: ignore[override]
            return other is self

        def __hash__(self):
            return hash(self._name)

        # ---------- container / numeric dunder ----------
        def __getitem__(self, item):
            return _StubAttr(f"{self._name}[{item!r}]")

        def __setitem__(self, key, value):
            return None

        def __delitem__(self, key):
            return None

        def __len__(self):
            return 0

        def __contains__(self, item):
            return False

        # ---------- numeric dunder ----------
        def __add__(self, other): return _StubAttr(f"{self._name}+")
        def __radd__(self, other): return _StubAttr(f"+{self._name}")
        def __sub__(self, other): return _StubAttr(f"{self._name}-")
        def __rsub__(self, other): return _StubAttr(f"-{self._name}")
        def __mul__(self, other): return _StubAttr(f"{self._name}*")
        def __rmul__(self, other): return _StubAttr(f"*{self._name}")
        def __truediv__(self, other): return _StubAttr(f"{self._name}/")
        def __floordiv__(self, other): return _StubAttr(f"{self._name}//")
        def __mod__(self, other): return _StubAttr(f"{self._name}%")
        def __pow__(self, other, modulo=None): return _StubAttr(f"{self._name}**")
        def __neg__(self): return _StubAttr(f"-{self._name}")
        def __pos__(self): return self
        def __abs__(self): return self
        def __lt__(self, other): return False
        def __le__(self, other): return False
        def __gt__(self, other): return False
        def __ge__(self, other): return False
        def __ne__(self, other):  # type: ignore[override]
            return other is not self
        def __and__(self, other): return False
        def __or__(self, other): return False
        def __invert__(self): return False
        def __float__(self): return 0.0
        def __int__(self): return 0
        def __complex__(self): return 0j
        def __index__(self): return 0
        def __round__(self, ndigits=None): return 0
        def __trunc__(self): return 0
        def __floor__(self): return 0
        def __ceil__(self): return 0
        def flatten(self, *a, **k):
            return self

        def tolist(self, *a, **k):
            return []

        def reshape(self, *a, **k):
            return self

        def astype(self, *a, **k):
            return self

        def copy(self, *a, **k):
            return self

        @property
        def shape(self):
            return (0,)

        @property
        def dtype(self):
            return type("dtype", (), {})()

        @property
        def ndim(self):
            return 1

        @property
        def size(self):
            return 0

        @property
        def T(self):
            return self

    import types as _types
    _stub_mod = _types.ModuleType("numpy")
    _stub_obj = _StubAttr("numpy")
    _stub_mod.__name__ = "numpy"
    # Pretend to be a valid numpy version number (pydantic-settings parses __version__, an error will be reported with -stub)
    _stub_mod.__version__ = "1.26.99"
    _stub_mod.__file__ = None
    _stub_mod.__path__ = []
    _stub_mod.__spec__ = None
    _stub_mod.__dict__.update(
        {
            "ndarray": type("ndarray", (), {}),
            "dtype": type("dtype", (), {}),
            "float32": "float32", "float64": "float64",
            "int8": "int8", "int16": "int16", "int32": "int32", "int64": "int64",
            "uint8": "uint8", "uint16": "uint16", "uint32": "uint32", "uint64": "uint64",
            "bool_": bool, "str_": str,
            "Inf": float("inf"), "inf": float("inf"),
            "NaN": float("nan"), "nan": float("nan"),
            "NINF": float("-inf"), "PINF": float("inf"),
            "pi": 3.141592653589793, "e": 2.718281828459045,
            "array": lambda *a, **k: None,
            "asarray": lambda *a, **k: None,
            "zeros": lambda *a, **k: None,
            "ones": lambda *a, **k: None,
            "empty": lambda *a, **k: None,
            "arange": lambda *a, **k: [],
            "linspace": lambda *a, **k: [],
            "concatenate": lambda *a, **k: None,
            "stack": lambda *a, **k: None,
            "reshape": lambda *a, **k: None,
            "sum": lambda *a, **k: 0,
            "mean": lambda *a, **k: 0,
            "exp": lambda *a, **k: 1,
            "log": lambda *a, **k: 0,
            "log10": lambda *a, **k: 0,
            "exp2": lambda *a, **k: 1,
            "sqrt": lambda *a, **k: 0,
            "nextafter": lambda *a, **k: a[0] if a else 0,
            "__stub_installed": True,
        }
    )

    def _stub_mod_getattr(name):  # type: ignore[override]
        return _stub_obj

    _stub_mod.__getattr__ = _stub_mod_getattr  # type: ignore[assignment]
    sys.modules["numpy"] = _stub_mod

    # ================================================================
    # Reason: The dependency chain of sklearn 1.3.x is scikit-learn → scipy.sparse
    # Will cause VULNCLAW to fail to start.
    # ================================================================
    def _install_pkg_stub(pkg_name: str) -> None:
        if pkg_name in sys.modules:
            return
        mod = _types.ModuleType(pkg_name)
        mod.__name__ = pkg_name
        mod.__version__ = "0.0.0-stub"
        mod.__file__ = None
        mod.__path__ = []
        mod.__spec__ = None
        so = _StubAttr(pkg_name)
        def _g(_name, _so=so):  # type: ignore[override]
            return _so
        mod.__getattr__ = _g  # type: ignore[assignment]
        sys.modules[pkg_name] = mod
        common_subs = ()
        if pkg_name == "scipy":
            common_subs = (
                "scipy.sparse", "scipy.linalg", "scipy.stats",
                "scipy.special", "scipy.optimize", "scipy.integrate",
                "scipy.signal", "scipy.interpolate", "scipy.ndimage",
                "scipy.cluster", "scipy.spatial", "scipy.fft",
                "scipy.io", "scipy.sparse.linalg",
            )
        elif pkg_name == "sklearn":
            common_subs = (
                "sklearn.linear_model", "sklearn.feature_extraction",
                "sklearn.feature_extraction.text",
                "sklearn.ensemble", "sklearn.tree", "sklearn.svm",
                "sklearn.neighbors", "sklearn.naive_bayes",
                "sklearn.model_selection", "sklearn.metrics",
                "sklearn.preprocessing", "sklearn.decomposition",
                "sklearn.pipeline", "sklearn.datasets",
                "sklearn.utils", "sklearn.utils._param_validation",
                "sklearn.base", "sklearn.exceptions", "sklearn.calibration",
                "sklearn.compose", "sklearn.covariance", "sklearn.cross_decomposition",
                "sklearn.discriminant_analysis", "sklearn.feature_selection",
                "sklearn.gaussian_process", "sklearn.inspection",
                "sklearn.isotonic", "sklearn.kernel_approximation",
                "sklearn.kernel_ridge", "sklearn.manifold",
                "sklearn.mixture", "sklearn.multiclass", "sklearn.multioutput",
                "sklearn.neural_network", "sklearn.quadratic_discriminant_analysis",
                "sklearn.random_projection", "sklearn.semi_supervised",
            )
        for sub_name in common_subs:
            if sub_name in sys.modules:
                continue
            sub = _types.ModuleType(sub_name)
            sub.__name__ = sub_name
            sub.__file__ = None
            sub.__path__ = []
            sub.__spec__ = None
            sub.__getattr__ = _g  # type: ignore[assignment]
            sys.modules[sub_name] = sub

    # Order: Install scipy first (sklearn import scipy), then install sklearn
    _install_pkg_stub("scipy")
    _install_pkg_stub("sklearn")

    class _BlockerFinder:
        @classmethod
        def _is_target(cls, name: str) -> bool:
            return (
                name == "numpy"
                or name.startswith("numpy.")
                or name == "scipy"
                or name.startswith("scipy.")
                or name == "sklearn"
                or name.startswith("sklearn.")
            )

        @classmethod
        def find_spec(cls, name, path=None, target=None):  # type: ignore[override]
            if not cls._is_target(name):
                return None
            if name in sys.modules:
                return None
            sub = _types.ModuleType(name)
            sub.__name__ = name
            sub.__file__ = None
            sub.__path__ = []
            sub.__spec__ = None
            so = _StubAttr(name)
            def _g(_name, _so=so): return _so  # type: ignore[override]
            sub.__getattr__ = _g  # type: ignore[assignment]
            sys.modules[name] = sub
            import importlib.util as _ilu
            return _ilu.spec_from_loader(name, _NullLoader(), is_package=True)

    class _NullLoader:
        def create_module(self, spec):  # type: ignore[override]
            return sys.modules.get(spec.name)

        def exec_module(self, module):  # type: ignore[override]
            return None

    sys.meta_path.insert(0, _BlockerFinder)  # type: ignore[arg-type]

    # Note: No need to create a real sklearn stub, as numpy=stub is already included, during sklearn initialization
    # import numpy safely fetches our stub without blowing up. For import sklearn, if there are errors later

    try:
        pass  # type: ignore
    except Exception:  # noqa: BLE001 - T15: Error-tolerant path, single-point exceptions must not interrupt the main process
        pass

