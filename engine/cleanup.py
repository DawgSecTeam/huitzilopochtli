#!/usr/bin/env python3
"""Operator teardown for a competition's workshop pool (the fallback for an
interrupted End path): ``python3 -m engine.cleanup --slug <slug> [--dry-run]``
or ``--all-ended``. Clones are matched by exact pool code or the anchored
``<pool name>-<digits>`` student id -- never a slug prefix (ending ``demo``
must not destroy ``demo-2``).
"""
import argparse
import json
import os
import sys

from engine import claims
from engine.store import Store

DEFAULT_DB = "/var/lib/huitzilopochtli/engine.db"


def _has_any_pool_pin(store: Store, comp) -> bool:
    return store.has_pool_cleanup(comp.id)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slug", help="competition slug to tear down")
    ap.add_argument("--all-ended", action="store_true",
                    help="every ended competition that still holds a pool pin")
    ap.add_argument("--db", default=os.environ.get(
        "HUITZILOPOCHTLI_DB_PATH", DEFAULT_DB))
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if not args.slug and not args.all_ended:
        ap.error("give --slug <slug> or --all-ended")

    store = Store(args.db)
    if args.slug:
        comp = store.get_competition_by_slug(args.slug)
        if comp is None:
            print(json.dumps({"ok": False,
                              "error": f"no competition {args.slug!r}"}))
            return 1
        if args.dry_run:
            pools = store.list_competition_pools(comp.id)
            print(json.dumps({
                "ok": True, "dry_run": True, "slug": comp.slug,
                "status": comp.status, "pool": comp.workshop_pool_code,
                "pool_name": claims.pool_name_for(comp),
                "pools": [{"scenario": n, "pool": c, "pool_name": nm}
                          for n, c, nm in pools] if len(pools) > 1 else [],
                "players": [p.display_name for p in store.list_players(comp.id)],
            }))
            return 0
        if comp.status != "ended":
            print(json.dumps({"ok": False, "error": "end this competition before cleaning up"}))
            return 1
        stats = claims.cleanup_pool(store, comp)
        ok = not stats["destroy_pending"]
        print(json.dumps({"ok": ok, "slug": comp.slug, **stats}))
        return 0 if ok else 1
    targets = [c for c in store.list_competitions()
               if c.status == "ended" and _has_any_pool_pin(store, c)]
    if not targets:
        print(json.dumps({"ok": True, "competitions": [],
                          "note": "nothing to clean"}))
        return 0
    if args.dry_run:
        print(json.dumps({
            "ok": True, "dry_run": True,
            "competitions": [
                {"slug": c.slug, "status": c.status,
                 "pool": c.workshop_pool_code,
                 "pool_name": claims.pool_name_for(c),
                 "players": [p.display_name for p in store.list_players(c.id)]}
                for c in targets],
        }))
        return 0
    results = []
    for comp in targets:
        stats = claims.cleanup_pool(store, comp)
        results.append({"slug": comp.slug, **stats})
    ok = all(not r.get("destroy_pending") for r in results)
    print(json.dumps({"ok": ok, "competitions": results}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
