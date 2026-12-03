"""Unit-test defaults that keep the suite offline and deterministic.

The engine grows pools through ``engine.provision_queue.DEFAULT_QUEUE``: a
background worker that talks to the workshop portal over HTTP. Tests must
never take that path -- they patch ``engine.workshop`` and assert on the calls
synchronously -- so every unit test gets a queue that dispatches in-process and
reports nothing outstanding. Tests that exercise the real queue construct
their own ``ProvisionQueue`` with a fake portal.
"""
import pytest

from engine import provision_queue, workshop


class DirectQueue:
    """The provision queue, minus the thread: call, record, nothing pending."""

    def __init__(self):
        self.grows = []
        self.creates = []
        #: VMs a created pool was asked for and has not visibly landed yet --
        #: the fake portal never reports landings, so this stands in for the
        #: real queue's in-flight count and keeps a fresh pool from asking for
        #: its own ``vm_count`` a second time.
        self._pending = {}

    def budget(self) -> int:
        return provision_queue.max_in_flight()

    def grow(self, comp_id, base, password, pool_code, count):
        self.grows.append((comp_id, pool_code, int(count)))
        try:
            provision_queue._WorkshopPortal().grow(base, password, pool_code,
                                                   count)
        except workshop.WorkshopError as exc:
            # The real queue absorbs a busy portal and retries on its own tick;
            # callers never see it. Emulating that here keeps the engine's own
            # retry path testable without the thread.
            if "already running" not in str(exc).lower():
                raise

    def create(self, comp_id, base, password, slug, spec, pool_name):
        self.creates.append((comp_id, slug, pool_name))
        code = provision_queue._WorkshopPortal().create(
            base, password, slug, spec, pool_name)
        self._pending[(comp_id, code)] = int(spec.get("vm_count") or 2)
        return code

    def outstanding(self, comp_id, pool_code=None) -> int:
        return int(self._pending.get((comp_id, pool_code), 0))

    def pending_vms(self) -> int:
        return 0

    def queued(self) -> int:
        return 0


@pytest.fixture(autouse=True)
def direct_provision_queue(monkeypatch):
    queue = DirectQueue()
    monkeypatch.setattr(provision_queue, "DEFAULT_QUEUE", queue)
    return queue
