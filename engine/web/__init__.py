"""Pages and shared assets used by engine routes."""
from engine.web.admin import (
    admin_audit_page as admin_audit_page,
    ADMIN_COMP_TABS as ADMIN_COMP_TABS,
    admin_competition_page as admin_competition_page,
    admin_dashboard_page as admin_dashboard_page,
    admin_new_competition_page as admin_new_competition_page,
    login_page as login_page,
)
from engine.web.core import (
    _contrast_ratio as _contrast_ratio,
    _fmt_duration as _fmt_duration,
    _readable_text as _readable_text,
    _score_cell as _score_cell,
    callout as callout,
    CSS as CSS,
    empty_state as empty_state,
    error_page as error_page,
    extract_fragment as extract_fragment,
    JS as JS,
    layout as layout,
    sanitize_accent as sanitize_accent,
    stat as stat,
    static_asset as static_asset,
    static_url as static_url,
    tabs as tabs,
    THEME_INIT as THEME_INIT,
)
from engine.web.player import (
    home_competition_page as home_competition_page,
    JOIN_ICON_NAME as JOIN_ICON_NAME,
    player_boxes_panel as player_boxes_panel,
)
from engine.web.public import (
    competition_page as competition_page,
    display_page as display_page,
    index_page as index_page,
    join_form_page as join_form_page,
    team_join_page as team_join_page,
)
from engine.web.styleguide import styleguide_page as styleguide_page
