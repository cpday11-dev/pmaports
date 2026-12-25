# SPDX-License-Identifier: GPL-2.0-or-later
"""
Automatic AT-backend plugin hook for upstream lpa-gtk on Coolpad CPDAY11.

Upstream lpa-gtk 0.4 only probes MBIM/QMI/QMI_QRTR eSIM backends. On MediaTek
MT6789 (mtk_ccci), removable eUICCs in Slot 1 and Slot 2 are exposed via
mtk-euicc-atd at /run/mtk-euicc/sim1 and /run/mtk-euicc/sim2 using lpac's
native 'at' APDU driver.

This lightweight import hook activates only when 'lpa_gtk.esim' is imported,
with zero overhead for all other Python processes.
"""

from importlib.abc import Loader, MetaPathFinder
from importlib.util import find_spec
import os
import sys

RUN_DIR = "/run/mtk-euicc"


def _patch_lpa_gtk_esim(mod) -> None:
    if getattr(mod, "_cpday11_at_patched", False):
        return
    mod._cpday11_at_patched = True

    orig_get_backends = mod.ESimBackend.get_operational_backends

    class AtLpacBackend(mod.LpacBackend):
        """lpac AT APDU backend over /run/mtk-euicc/sim<slot>."""

        def __init__(self, slot: int, device_path: str):
            super().__init__(slot, mod.ESimBackend.Type.MBIM)
            self._at_device = device_path

        def _LpacBackend__get_lpac_env(self) -> dict[str, str]:
            env = os.environ.copy()
            env.setdefault("LPAC_APDU", "at")
            env.setdefault("LPAC_APDU_AT_DEVICE", self._at_device)
            return env

    @staticmethod
    def _get_operational_backends():
        if os.getenv("LPA_GTK_BACKEND") == "dummy":
            return orig_get_backends()

        backends = []
        for slot in (1, 2):
            dev = os.path.join(RUN_DIR, f"sim{slot}")
            if not os.path.exists(dev):
                continue
            try:
                backend = AtLpacBackend(slot, dev)
                if backend.is_operational():
                    backends.append(backend)
            except Exception:
                continue
        if backends:
            return backends
        return orig_get_backends()

    mod.AtLpacBackend = AtLpacBackend
    mod.ESimBackend.get_operational_backends = _get_operational_backends


class _LpaGtkPatchLoader(Loader):
    def __init__(self, orig_loader):
        self._orig = orig_loader

    def create_module(self, spec):
        if hasattr(self._orig, "create_module"):
            return self._orig.create_module(spec)
        return None

    def exec_module(self, module):
        self._orig.exec_module(module)
        _patch_lpa_gtk_esim(module)


class _LpaGtkPatchFinder(MetaPathFinder):
    _in_find = False

    def find_spec(self, fullname, path, target=None):
        if fullname != "lpa_gtk.esim" or self._in_find:
            return None
        self._in_find = True
        try:
            spec = find_spec(fullname)
            if spec and spec.loader:
                spec.loader = _LpaGtkPatchLoader(spec.loader)
            return spec
        finally:
            self._in_find = False


def install() -> None:
    if not any(isinstance(f, _LpaGtkPatchFinder) for f in sys.meta_path):
        sys.meta_path.insert(0, _LpaGtkPatchFinder())
    if "lpa_gtk.esim" in sys.modules:
        _patch_lpa_gtk_esim(sys.modules["lpa_gtk.esim"])


install()
