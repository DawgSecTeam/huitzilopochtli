"""HTTP route mixins for engine.server.Handler."""
from engine.routes.admin import AdminRoutesMixin
from engine.routes.api import ApiRoutesMixin
from engine.routes.public import PublicRoutesMixin

__all__ = ["AdminRoutesMixin", "ApiRoutesMixin", "PublicRoutesMixin"]
