"""One global ceiling on how many VMs the engine asks the portal to deploy.

The portal runs a *single* provision job at a time -- a second request is
refused with "A provision job is already running" -- so the engine's own
concurrency was never the limit; the portal's job was. What the engine lacked
was an account of what it had already asked for: pre-deploy, autowarm and a
first claim could each fire a growth call for the same pool, the portal took
one and refused the rest, and the refusal surfaced as a failure in the log.

This module owns that account:

* at most ``MAX_IN_FLIGHT`` VMs are requested-and-not-yet-ready, across every
  pool and every competition (``HUITZILOPOCHTLI_MAX_DEPLOY_VMS``, default 20);
* requests are served strictly in the order they were made. Pressing
  "pre-deploy 2" twice is two requests, and the second is dispatched after
  anything queued in between;
* only one portal provision call is outstanding at a time, which is what makes
  "already running" impossible to provoke from the engine;
* nothing is persisted, and nothing is shown. This is a scheduler, not state:
  after a restart the queue is empty and every live competition's deficit
  re-enters it on the next tick (the pre-deploy loop and
  ``engine/warmer.py:autowarm_tick`` both derive what they need from the
  portal's live counts), so a restart delays work but never loses it.

A request is *finished* once its boxes have been handed to the portal, not
once they are ready -- otherwise one slow pool would hold every request behind
it. The boxes stay on the budget until they land, which is tracked separately
from the request that asked for them.

Landing is counted from a pool's own ``total``: the portal adds one entry per
finished clone, and a player claiming a box cannot make a clone look landed
that is not.
"""
import os
import threading
import time
from typing import Optional

from engine import workshop

#: Default ceiling on VMs requested-but-not-ready across the whole engine.
MAX_IN_FLIGHT_DEFAULT = 20

#: How often an in-flight pool re-reads its counts. The portal clones up to ten
#: at a time, so a couple of seconds of extra latency here is noise next to a
#: clone's own 30-90 s.
POLL_INTERVAL_S = 3.0

#: Boxes that never land are released rather than allowed to hold the budget
#: (and with it every later request) forever.
LANDING_TIMEOUT_S = 1200.0


def max_in_flight() -> int:
    """The global VM budget (env: HUITZILOPOCHTLI_MAX_DEPLOY_VMS)."""
    try:
        return max(1, int(os.environ.get("HUITZILOPOCHTLI_MAX_DEPLOY_VMS",
                                         MAX_IN_FLIGHT_DEFAULT)))
    except (TypeError, ValueError):
        return MAX_IN_FLIGHT_DEFAULT


class ProvisionError(Exception):
    """A queued provision the portal refused for a reason retrying won't fix."""


class _Request:
    """One ask: "grow this pool by ``count``" (or create it)."""

    def __init__(self, kind: str, comp_id: str, base: str, password: str,
                 pool_code: Optional[str], count: int,
                 *, slug: str = "", spec: Optional[dict] = None,
                 pool_name: Optional[str] = None):
        self.kind = kind              # "grow" | "create"
        self.comp_id = comp_id
        self.base = base
        self.password = password
        self.pool_code = pool_code
        self.count = count
        self.slug = slug
        self.spec = spec
        self.pool_name = pool_name
        self.dispatched = 0
        self.base_total: Optional[int] = None
        self.result: Optional[str] = None      # pool code, for "create"
        self.error: Optional[str] = None
        self.started_at = time.time()
        self.done = threading.Event()
        self.ready = threading.Event()         # "create" answered


class _Fill:
    """Boxes asked for on one pool and not yet visible in its totals."""

    def __init__(self, base: str, password: str, pool_code: str,
                 baseline: int, requested: int):
        self.base = base
        self.password = password
        self.pool_code = pool_code
        self.baseline = baseline   # the pool's ``total`` before we asked
        self.requested = requested
        self.landed = 0
        self.started_at = time.time()

    def outstanding(self) -> int:
        return max(0, self.requested - self.landed)


class _WorkshopPortal:
    """The portal calls the queue makes, isolated so tests can fake them."""

    def grow(self, base: str, password: str, pool_code: str, count: int) -> None:
        workshop.provision_more(base, password, pool_code, count)

    def create(self, base: str, password: str, slug: str, spec: dict,
               pool_name: Optional[str]) -> str:
        return workshop.provision_pool(base, password, slug, spec,
                                       pool_name=pool_name)["pool_code"]

    def total(self, base: str, password: str, pool_code: str) -> Optional[int]:
        snap = workshop.pool_snapshot(base, password, pool_code)
        if snap is None:
            return None
        return int(snap.get("total") or 0)


class ProvisionQueue:
    """FIFO of pool-growth requests behind one global VM budget."""

    def __init__(self, portal=None, *, budget=None,
                 poll_interval: float = POLL_INTERVAL_S,
                 landing_timeout: float = LANDING_TIMEOUT_S):
        self._portal = portal or _WorkshopPortal()
        self._budget = budget
        self._poll_interval = poll_interval
        self._landing_timeout = landing_timeout
        self._requests: list = []
        self._fills: dict = {}
        self._in_flight = 0
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._thread: Optional[threading.Thread] = None
        self._closed = False

    # -- public API ---------------------------------------------------------

    def budget(self) -> int:
        return self._budget if self._budget is not None else max_in_flight()

    def grow(self, comp_id: str, base: str, password: str, pool_code: str,
             count: int) -> _Request:
        """Queue "add ``count`` boxes" to an existing pool. Never blocks."""
        request = _Request("grow", comp_id, base, password, pool_code, int(count))
        self._submit(request)
        return request

    def create(self, comp_id: str, base: str, password: str, slug: str,
               spec: dict, pool_name: Optional[str],
               timeout: float = 60.0) -> str:
        """Provision a new pool, returning its code once the portal accepts it.

        Blocking on purpose: the caller needs the code to pin the pool, and the
        portal answers the POST immediately. The clones land in the background
        and stay on the budget until they do."""
        count = int(spec.get("vm_count") or 2)
        if count > self.budget():
            raise ProvisionError(
                f"pool creation of {count} box(es) exceeds the global VM "
                f"budget of {self.budget()}")
        request = _Request("create", comp_id, base, password, None, count,
                           slug=slug, spec=spec, pool_name=pool_name)
        self._submit(request)
        if not request.ready.wait(timeout):
            raise ProvisionError("the portal did not accept the pool "
                                 "creation in time")
        if request.error:
            raise workshop.WorkshopError(request.error)
        return request.result

    def outstanding(self, comp_id: str, pool_code: Optional[str] = None) -> int:
        """VMs already asked for and not yet ready -- what a caller must not
        ask for twice."""
        with self._lock:
            return sum(fill.outstanding() for fill in self._fills.values()
                       if pool_code is None or fill.pool_code == pool_code)

    def pending_vms(self) -> int:
        """VMs requested-but-not-ready right now (the number the budget caps)."""
        with self._lock:
            return self._in_flight

    def queued(self) -> int:
        """How many requests are still waiting to be dispatched."""
        with self._lock:
            return sum(1 for request in self._requests
                       if not request.done.is_set())

    def close(self) -> None:
        """Stop the worker (tests; a service restart ends the process anyway)."""
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def reset_for_tests(self) -> None:
        self.close()
        with self._lock:
            self._requests.clear()
            self._fills.clear()
            self._in_flight = 0
            self._closed = False
            self._thread = None

    # -- internals ---------------------------------------------------------

    def _submit(self, request: _Request) -> None:
        with self._cv:
            self._requests.append(request)
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run, name="provision-queue", daemon=True)
                self._thread.start()
            self._cv.notify_all()

    def _head(self) -> Optional[_Request]:
        for request in self._requests:
            if not request.done.is_set():
                return request
        return None

    def _run(self) -> None:
        while True:
            with self._lock:
                if self._closed:
                    return
                request = self._head()
            try:
                self._release_landings()
                if request is not None:
                    self._advance(request)
            except Exception as exc:  # noqa: BLE001 — one bad pool must not
                # wedge the requests behind it; the caller sees the error.
                self._fail(request, str(exc)[:300])
            with self._cv:
                if not self._closed:
                    self._cv.wait(self._poll_interval)

    def _release_landings(self) -> None:
        for code, fill in list(self._fills.items()):
            total = self._portal.total(fill.base, fill.password, code)
            with self._lock:
                if total is None:
                    # The pool is gone (competition ended, admin deleted it):
                    # nothing left to fill, so give the budget back.
                    self._in_flight -= fill.outstanding()
                    self._fills.pop(code, None)
                else:
                    landed = min(fill.requested, max(0, total - fill.baseline))
                    if landed > fill.landed:
                        self._in_flight -= landed - fill.landed
                        fill.landed = landed
                    if fill.landed >= fill.requested:
                        self._fills.pop(code, None)
                    elif (time.time() - fill.started_at
                          > self._landing_timeout):
                        print(f"provision queue: giving up on "
                              f"{fill.outstanding()} box(es) in {code} after "
                              f"{int(time.time() - fill.started_at)}s",
                              flush=True)
                        self._in_flight -= fill.outstanding()
                        self._fills.pop(code, None)
                if self._in_flight < 0:
                    self._in_flight = 0

    def _track(self, request: _Request, pool_code: str, count: int,
               baseline: int) -> None:
        fill = self._fills.get(pool_code)
        if fill is None:
            fill = self._fills[pool_code] = _Fill(
                request.base, request.password, pool_code, baseline, count)
        else:
            fill.requested += count
            if baseline < fill.baseline:
                fill.baseline = baseline
        self._in_flight += count

    def _finish(self, request: _Request) -> None:
        request.done.set()
        with self._lock:
            if request in self._requests:
                self._requests.remove(request)

    def _fail(self, request: Optional[_Request], message: str) -> None:
        if request is None:
            print(f"provision queue: {message}", flush=True)
            return
        request.error = message
        request.ready.set()
        self._finish(request)
        print(f"competition {request.comp_id}: provision of "
              f"{request.count} box(es) failed: {message}", flush=True)

    def _advance(self, request: _Request) -> None:
        if request.kind == "create" and request.pool_code is None:
            with self._lock:
                if self._in_flight + request.count > self.budget():
                    return
            try:
                code = self._portal.create(request.base, request.password,
                                           request.slug, request.spec,
                                           request.pool_name)
            except workshop.WorkshopError as exc:
                if "already running" in str(exc).lower():
                    # The portal can still be finishing another operator's job.
                    # Leave the create request queued and retry on the next tick
                    # instead of failing the competition's first claim.
                    return
                raise
            request.pool_code = code
            request.result = code
            with self._lock:
                # A pool the engine just created holds nothing yet, so every
                # box the portal adds is one of ours. The request is done as
                # soon as the portal owns the pool: the clones are the budget's
                # business now, not the queue's.
                self._track(request, code, request.count, 0)
                request.dispatched = request.count
            self._finish(request)
            request.ready.set()
            return

        total = self._portal.total(request.base, request.password,
                                   request.pool_code)
        if total is None:
            # A pool the portal no longer lists has nothing left to fill.
            self._finish(request)
            return
        if request.base_total is None:
            request.base_total = total

        while request.dispatched < request.count:
            with self._lock:
                free = self.budget() - self._in_flight
                if free <= 0:
                    return
                slice_count = min(request.count - request.dispatched, free)
                self._track(request, request.pool_code, slice_count,
                            request.base_total)
                request.dispatched += slice_count
            try:
                self._portal.grow(request.base, request.password,
                                  request.pool_code, slice_count)
            except workshop.WorkshopError as exc:
                with self._lock:
                    request.dispatched -= slice_count
                    fill = self._fills.get(request.pool_code)
                    if fill is not None:
                        fill.requested -= slice_count
                        self._in_flight -= slice_count
                        if fill.requested <= fill.landed:
                            self._fills.pop(request.pool_code, None)
                    if self._in_flight < 0:
                        self._in_flight = 0
                if "already running" in str(exc).lower():
                    # Another operator clicking in the portal UI can hold the
                    # one job slot this queue also uses: give the dispatch back
                    # and try again on the next tick.
                    return
                raise
        self._finish(request)


DEFAULT_QUEUE = ProvisionQueue()
