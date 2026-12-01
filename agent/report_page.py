"""Shared presentation layer for the huitz HTML pages (report + README).

Plain .py (no data files) so the zipapp bundles free and stays stdlib-only.
Shell primitives live in common/html_shell.py and are re-exported here for
compatibility with existing callers and tests."""
import json

from common.html_shell import (  # noqa: F401
    ACCENT_RE,
    _FAVICON,
    _INK,
    _PAPER,
    _STYLE,
    _mix,
    _readable_on_paper,
    _rel_lum,
    accent_css,
    masthead_html,
    page_shell,
)


def countdown_script(target_epoch_s: float, render_epoch_s: float,
                     element_id: str = "countdown",
                     done_text: str = "00:00 \u2014 checking\u2026",
                     show_hours: bool = False) -> str:
    """Inline dependency-free JS counting down to target_epoch_s.

    The deadline is baked at render time — the file outlives the render and
    re-runs on reload, so the page-load clock must not anchor it; element_id
    allows two independent clocks, show_hours formats H:MM:SS."""
    # Clamp at 0: a stale file reads 00:00 at load, never a negative countdown.
    remaining_int = max(0, int(target_epoch_s - render_epoch_s))
    render_ms = int(render_epoch_s * 1000)
    el_id_js = json.dumps(str(element_id))
    done_js = json.dumps(str(done_text))
    if show_hours:
        format_js = (
            "var h=Math.floor(rem/3600), m=Math.floor((rem%3600)/60), s=rem%60;"
            "text=(h>0? h+':'+pad(m) : pad(m))+':'+pad(s);"
        )
    else:
        format_js = "var m=Math.floor(rem/60), s=rem%60; text=pad(m)+':'+pad(s);"
    return f"""
<script>
(function(){{
  var el=document.getElementById({el_id_js});
  if(!el) return;
  var endMs={render_ms}+{remaining_int}*1000;
  function pad(n){{return n<10?'0'+n:''+n;}}
  function tick(){{
    var rem=Math.max(0, Math.floor((endMs-Date.now())/1000));
    var text;
    if(rem<=0){{ el.textContent={done_js}; return; }}
    {format_js}
    el.textContent=text;
  }}
  tick();
  setInterval(tick,1000);
}})();
</script>
"""


def tabs_script() -> str:
    """Progressive-enhancement tabs: click + arrow/Home/End keyboard support.

    The static HTML is already correct (first panel visible, rest hidden);
    the script only switches which one shows."""
    return """
<script>
(function(){
  var root=document.querySelector('[data-tabs]');
  if(!root) return;
  var tabs=Array.prototype.slice.call(root.querySelectorAll('[role=tab]'));
  if(!tabs.length) return;
  var key='huitz-tab:'+location.pathname;
  function select(tab, save){
    tabs.forEach(function(t){
      var on=(t===tab);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.tabIndex=on ? 0 : -1;
      var panel=document.getElementById(t.getAttribute('aria-controls'));
      if(panel) panel.hidden=!on;
    });
    if(save && tab.id){
      try{ sessionStorage.setItem(key, tab.id); }catch(e){}
    }
  }
  try{
    var saved=sessionStorage.getItem(key);
    if(saved){
      var match=tabs.filter(function(t){ return t.id===saved; })[0];
      if(match) select(match, false);
    }
  }catch(e){}
  tabs.forEach(function(tab){
    tab.addEventListener('click', function(){ select(tab, true); });
    tab.addEventListener('keydown', function(e){
      var i=tabs.indexOf(tab), n;
      if(e.key==='ArrowRight') n=(i+1)%tabs.length;
      else if(e.key==='ArrowLeft') n=(i-1+tabs.length)%tabs.length;
      else if(e.key==='Home') n=0;
      else if(e.key==='End') n=tabs.length-1;
      else return;
      e.preventDefault();
      tabs[n].focus();
      select(tabs[n], true);
    });
  });
})();
</script>
"""
