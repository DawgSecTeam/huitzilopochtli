"""Server-rendered HTML for the public competition site and admin console.
Package layout: core (theme/format/components/layout/static), public, player,
admin, styleguide. Everything is re-exported here so ``web.foo`` keeps working."""
from engine.web import core as _core
from engine.web import public as _public, player as _player
from engine.web import admin as _admin, styleguide as _styleguide

for _m in (_core, _public, _player, _admin, _styleguide):
    globals().update({k: v for k, v in vars(_m).items() if not k.startswith("__")})
