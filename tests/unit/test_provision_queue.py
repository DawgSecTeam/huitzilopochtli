"""The global provision queue: one VM budget, strict FIFO, no lost work.

The portal runs one provision job at a time and clones up to ten VMs inside
it, so the engine's only useful lever is *how much it asks for at once*. These
tests pin the account: never more than the budget in flight, always in the
order the requests were made, and a pool that fails cannot wedge the ones
behind it.
"""
import threading
import time

import pytest

from engine import provision_queue, workshop


class FakePortal:
    """Pools whose clones land ``land_after`` snapshots after they are asked for."""

    def __init__(self, land_after: int = 1, hand_made=None):
        self.totals = dict(hand_made or {})
        self.pending = {}
        self.snapshots = 0
        self.grows = []
        self.creates = []
        self.max_unlanded = 0
        self.fail_grow = {}
        self.land_after = land_after

    # -- the three calls the queue makes ---------------------------------
    def grow(self, base, password, code, count):
        self.grows.append((code, count))
        error = self.fail_grow.get(code)
        if error is not None:
            raise error
        at = self.snapshots + self.land_after
        self.pending.setdefault(code, []).extend([at] * count)
        unlanded = sum(len(v) for v in self.pending.values())
        self.max_unlanded = max(self.max_unlanded, unlanded)

    def create(self, base, password, slug, spec, pool_name):
        self.creates.append((slug, pool_name, int(spec.get("vm_count") or 2)))
        code = f"P{len(self.creates)}"
        self.totals.setdefault(code, 0)
        at = self.snapshots + self.land_after
        self.pending.setdefault(code, []).extend(
            [at] * int(spec.get("vm_count") or 2))
        return code

    def total(self, base, password, code):
        self.snapshots += 1
        if code not in self.totals:
            return None
        landed = [at for at in self.pending.get(code, []) if at <= self.snapshots]
        self.totals[code] += len(landed)
        self.pending[code] = [at for at in self.pending.get(code, [])
                              if at > self.snapshots]
        return self.totals[code]


@pytest.fixture
def make_queue():
    queues = []

    def factory(portal, budget=20):
        queue = provision_queue.ProvisionQueue(
            portal, budget=budget, poll_interval=0.01, landing_timeout=10.0)
        queues.append(queue)
        return queue

    yield factory
    for queue in queues:
        queue.close()


def _wait(request, timeout=10.0):
    assert request.done.wait(timeout), "the request never completed"


def test_never_more_than_the_budget_in_flight(make_queue):
    """Budget 20, three competitions asking for 8 each: the third waits."""
    portal = FakePortal(land_after=2, hand_made={"A": 0, "B": 0, "C": 0})
    queue = make_queue(portal, budget=20)

    requests = [queue.grow("comp", "http://p", "pw", code, 8)
                for code in ("A", "B", "C")]
    for request in requests:
        _wait(request)

    assert portal.max_unlanded <= 20
    assert sum(count for _code, count in portal.grows) == 24


def test_requests_are_served_in_the_order_they_were_made(make_queue):
    """Strict FIFO, not fair-share: the budget goes to whoever asked first."""
    portal = FakePortal(land_after=2, hand_made={"A": 0, "B": 0})
    queue = make_queue(portal, budget=4)

    first = queue.grow("comp-a", "http://p", "pw", "A", 4)
    second = queue.grow("comp-b", "http://p", "pw", "B", 4)
    _wait(first)
    _wait(second)

    assert [code for code, _count in portal.grows] == ["A", "B"]


def test_two_clicks_are_two_requests_in_order(make_queue):
    """Press "pre-deploy 2" twice: the second pair is its own request, served
    after anything that was queued in between -- never merged with the first."""
    portal = FakePortal(land_after=2, hand_made={"A": 0, "B": 0})
    queue = make_queue(portal, budget=2)

    first = queue.grow("comp-a", "http://p", "pw", "A", 2)
    other = queue.grow("comp-b", "http://p", "pw", "B", 2)
    second = queue.grow("comp-a", "http://p", "pw", "A", 2)
    for request in (first, other, second):
        _wait(request)

    assert [(code, count) for code, count in portal.grows] == [
        ("A", 2), ("B", 2), ("A", 2)]


def test_a_created_pool_occupies_the_budget_until_its_boxes_land(make_queue):
    """Creating a pool clones its whole vm_count, so it is a provisioning
    request like any other -- not a free rider on the budget."""
    # Slow enough that the creation is certainly still landing when the next
    # request arrives, so the budget (not luck) is what holds it back.
    portal = FakePortal(land_after=30, hand_made={"B": 0})
    queue = make_queue(portal, budget=3)

    code = queue.create("comp", "http://p", "pw", "slug", {"vm_count": 3}, "n1")
    assert code == "P1"
    # The creation is on the books as three boxes until they land.
    assert queue.outstanding("comp", code) == 3

    grown = queue.grow("other", "http://p", "pw", "B", 3)
    time.sleep(0.05)
    assert not grown.done.is_set(), "the budget is spent by the creation"
    _wait(grown)
    assert portal.max_unlanded <= 3


def test_a_pool_that_fails_does_not_wedge_the_queue(make_queue):
    portal = FakePortal(land_after=1, hand_made={"A": 0, "B": 0})
    portal.fail_grow["A"] = workshop.WorkshopError("the portal hates this pool")
    queue = make_queue(portal, budget=20)

    broken = queue.grow("comp-a", "http://p", "pw", "A", 2)
    healthy = queue.grow("comp-b", "http://p", "pw", "B", 2)
    _wait(broken)
    _wait(healthy)

    assert "hates this pool" in (broken.error or "")
    assert healthy.error is None


def test_a_pool_that_vanished_is_dropped_quietly(make_queue):
    """A competition that ends mid-queue leaves nothing to fill; the request
    is finished (not failed) and the queue moves on."""
    portal = FakePortal(land_after=1, hand_made={"B": 0})
    queue = make_queue(portal, budget=20)

    gone = queue.grow("comp-gone", "http://p", "pw", "GONE", 2)
    after = queue.grow("comp", "http://p", "pw", "B", 2)
    _wait(gone)
    _wait(after)

    assert gone.error is None
    assert after.error is None


def test_outstanding_drives_the_deficit_so_nobody_asks_twice(make_queue):
    portal = FakePortal(land_after=3, hand_made={"A": 0})
    queue = make_queue(portal, budget=20)

    request = queue.grow("comp", "http://p", "pw", "A", 5)
    deadline = time.time() + 5
    while queue.pending_vms() != 5 and time.time() < deadline:
        time.sleep(0.01)
    assert queue.outstanding("comp", "A") == 5
    # Dispatched, so the request itself is done -- but the boxes are still on
    # the budget until they land, and the deficit stays covered meanwhile.
    _wait(request)
    assert queue.outstanding("comp", "A") == 5
    while queue.outstanding("comp", "A") and time.time() < deadline:
        time.sleep(0.01)
    assert queue.outstanding("comp", "A") == 0
    assert portal.grows == [("A", 5)]


def test_the_budget_is_configurable(monkeypatch):
    monkeypatch.setenv("HUITZILOPOCHTLI_MAX_DEPLOY_VMS", "7")
    assert provision_queue.max_in_flight() == 7
    monkeypatch.delenv("HUITZILOPOCHTLI_MAX_DEPLOY_VMS")
    assert provision_queue.max_in_flight() == 20
    monkeypatch.setenv("HUITZILOPOCHTLI_MAX_DEPLOY_VMS", "not a number")
    assert provision_queue.max_in_flight() == 20


def test_create_waits_for_available_budget(make_queue):
    """Creating a pool reserves its VMs before calling the portal.

    Without that reservation a saturated queue can accept a new pool whose
    clones push the global number in flight beyond the configured ceiling.
    """
    portal = FakePortal(land_after=30, hand_made={"A": 0})
    # Keep the first request on the budget until the second has completed; a
    # fast fake portal otherwise lets the budget drain before the assertion.
    portal.total = lambda base, password, code: portal.totals.get(code)
    queue = make_queue(portal, budget=2)

    queued = queue.grow("comp-a", "http://p", "pw", "A", 2)
    deadline = time.time() + 2
    while queue.pending_vms() != 2 and time.time() < deadline:
        time.sleep(0.01)
    assert queue.pending_vms() == 2

    caller = []
    errors = []

    def create_pool():
        try:
            caller.append(queue.create("comp-b", "http://p", "pw", "slug",
                                       {"vm_count": 2}, "new", timeout=2.0))
        except Exception as exc:  # capture the caller's result for assertions
            errors.append(exc)

    thread = threading.Thread(target=create_pool)
    thread.start()
    deadline = time.time() + 1
    while queue.queued() != 1 and time.time() < deadline:
        time.sleep(0.01)
    assert queue.queued() == 1
    assert not portal.creates, "a saturated budget must block pool creation"

    # Release exactly the first request while the caller is still waiting.
    portal.totals["A"] = 2
    portal.pending["A"] = []
    thread.join(3)
    assert not thread.is_alive(), "the queued create did not finish"
    assert errors == []
    assert caller == ["P1"]
    assert queue.pending_vms() == 2, "the late create must reserve its VMs"
    assert portal.creates == [("slug", "new", 2)]

    deadline = time.time() + 2
    assert portal.creates == [("slug", "new", 2)]
    assert queue.pending_vms() <= 2


def test_create_larger_than_the_budget_is_rejected(make_queue):
    """An oversized request cannot wait forever for a slot it can never fit in."""
    portal = FakePortal()
    queue = make_queue(portal, budget=2)

    with pytest.raises(provision_queue.ProvisionError, match="budget"):
        queue.create("comp", "http://p", "pw", "slug",
                     {"vm_count": 3}, "new", timeout=2.0)
    assert portal.creates == []
    assert queue.pending_vms() == 0


def test_busy_create_is_retried_without_failing_the_request(make_queue):
    """A portal job owned by another operator is transient, not a hard failure."""
    portal = FakePortal()
    original_create = portal.create
    attempts = []

    def busy_once(*args):
        attempts.append(args)
        if len(attempts) == 1:
            raise workshop.WorkshopError("A provision job is already running.")
        return original_create(*args)

    portal.create = busy_once
    queue = make_queue(portal)
    code = queue.create("comp", "http://portal", "pw", "slug",
                        {"vm_count": 1}, "pool", timeout=2.0)

    assert code == "P1"
    assert len(attempts) == 2
