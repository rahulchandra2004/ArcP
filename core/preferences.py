"""
Persistent User Preferences Manager for ArcP.
Stores lightweight UX toggles via Qt NativeFormat (Windows Registry) without temp files.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Any, Dict, Optional

from PyQt6.QtCore import QSettings


def _running_under_pytest() -> bool:
    """Return True when executing inside a pytest test session."""
    return bool(os.environ.get("PYTEST_CURRENT_TEST") or "pytest" in sys.modules)


def _coerce_bool(value: Any, default: bool) -> bool:
    """Safely convert QSettings variants/strings to Python bool."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "on"):
        return True
    if text in ("false", "0", "no", "off"):
        return False
    return default


@dataclass
class PreferencesState:
    """Resolved ArcP user preference values."""
    shake_to_summon: bool = True
    auto_open_inspector: bool = True
    pinned_mode: Optional[str] = None


class ArcPPreferences:
    """
    Manages persistent user preferences for ArcP tray & HUD behavior.
    Falls back to volatile RAM state inside pytest so unit tests stay isolated.
    """

    KEY_SHAKE = "ux/shake_to_summon"
    KEY_INSPECTOR = "ux/auto_open_inspector"
    KEY_PINNED_MODE = "ux/pinned_mode"

    def __init__(
        self,
        settings: Optional[QSettings] = None,
        persist: Optional[bool] = None,
    ) -> None:
        self._persist = (not _running_under_pytest()) if persist is None else persist
        self._settings: Optional[QSettings] = settings
        if self._settings is None and self._persist:
            self._settings = QSettings(
                QSettings.Format.NativeFormat,
                QSettings.Scope.UserScope,
                "ArcP",
                "ArcP",
            )
        self._memory_store: Dict[str, Any] = {}
        self.state = self.load()

    def _read_raw(self, key: str, default: Any = None) -> Any:
        if self._settings is not None:
            return self._settings.value(key, default)
        return self._memory_store.get(key, default)

    def _write_raw(self, key: str, value: Any) -> None:
        if self._settings is not None:
            if value is None:
                self._settings.remove(key)
            else:
                self._settings.setValue(key, value)
            self._settings.sync()
        else:
            if value is None:
                self._memory_store.pop(key, None)
            else:
                self._memory_store[key] = value

    def load(self) -> PreferencesState:
        """Load persisted preferences or initialize defaults."""
        shake = _coerce_bool(self._read_raw(self.KEY_SHAKE, True), True)
        inspector = _coerce_bool(self._read_raw(self.KEY_INSPECTOR, True), True)
        pinned_raw = self._read_raw(self.KEY_PINNED_MODE, "")
        pinned = str(pinned_raw).strip() if pinned_raw else ""
        return PreferencesState(
            shake_to_summon=shake,
            auto_open_inspector=inspector,
            pinned_mode=pinned or None,
        )

    @property
    def shake_to_summon(self) -> bool:
        return self.state.shake_to_summon

    @property
    def auto_open_inspector(self) -> bool:
        return self.state.auto_open_inspector

    @property
    def pinned_mode(self) -> Optional[str]:
        return self.state.pinned_mode

    def set_shake_to_summon(self, enabled: bool) -> None:
        """Update and persist the Shake-to-Summon cursor gesture preference."""
        self.state.shake_to_summon = bool(enabled)
        self._write_raw(self.KEY_SHAKE, self.state.shake_to_summon)

    def set_auto_open_inspector(self, enabled: bool) -> None:
        """Update and persist auto-opening of the Inspector Drawer."""
        self.state.auto_open_inspector = bool(enabled)
        self._write_raw(self.KEY_INSPECTOR, self.state.auto_open_inspector)

    def set_pinned_mode(self, mode_value: Optional[str]) -> None:
        """Persist pinned mode value or None for Auto-Detect."""
        clean = str(mode_value).strip() if mode_value else None
        self.state.pinned_mode = clean or None
        self._write_raw(self.KEY_PINNED_MODE, clean or "")

    def reset_defaults(self) -> PreferencesState:
        """Restore all preferences to factory defaults."""
        if self._settings is not None:
            self._settings.remove("ux")
            self._settings.sync()
        self._memory_store.clear()
        self.state = PreferencesState()
        return self.state
