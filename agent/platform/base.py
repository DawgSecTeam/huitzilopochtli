"""Platform abstraction contract. See architecture.md §9.3."""
from abc import ABC, abstractmethod


class PlatformContext(ABC):
    """Cached per-run, produced once by agent.platform.detect.detect() and
    passed into every Check.collect() call."""

    @abstractmethod
    def service_active(self, name: str) -> bool: ...

    @abstractmethod
    def service_enabled(self, name: str) -> bool: ...

    def service_state(self, name: str) -> tuple[bool, bool]:
        """Return (active, enabled) for `name`."""
        return (self.service_active(name), self.service_enabled(name))

    @abstractmethod
    def package_installed(self, name: str) -> tuple:
        """Returns (installed: bool, version: str | None)."""
        ...
