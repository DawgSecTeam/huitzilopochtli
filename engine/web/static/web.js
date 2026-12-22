
(function(){
'use strict';
function $all(s,r){return Array.prototype.slice.call((r||document).querySelectorAll(s));}
var tbtn=document.getElementById('theme-toggle');
var themeMedia=window.matchMedia?window.matchMedia('(prefers-color-scheme: light)'):null;
function themePreference(){
  var p=document.documentElement.getAttribute('data-theme-preference');
  if(p==='light'||p==='dark'||p==='system')return p;
  try{
    var saved=localStorage.getItem('huitz-theme');
    if(saved==='light'||saved==='dark'||saved==='system')return saved;
  }catch(e){}
  return 'system';
}
function nextTheme(p){
  if(p==='system')return 'light';
  if(p==='light')return 'dark';
  return 'system';
}
function themeLabel(p){return 'Switch to '+nextTheme(p)+' theme';}
function resolvedTheme(p){
  if(p!=='system')return p;
  return themeMedia&&themeMedia.matches?'light':'dark';
}
function setThemeMeta(t){
  var m=document.querySelector('meta[name=theme-color]');
  if(m)m.setAttribute('content',t==='light'?'#f7f1e3':'#141413');
}
function applyTheme(p,persist){
  var r=document.documentElement,t=resolvedTheme(p);
  r.setAttribute('data-theme-preference',p);
  r.setAttribute('data-theme',t);
  if(persist){try{localStorage.setItem('huitz-theme',p);}catch(e){}}
  if(tbtn){
    tbtn.setAttribute('aria-pressed',p==='system'?'mixed':p==='dark'?'true':'false');
    tbtn.setAttribute('title',themeLabel(p));
    tbtn.setAttribute('aria-label',themeLabel(p));
  }
  setThemeMeta(t);
}
if(tbtn){
  applyTheme(themePreference(),false);
  tbtn.addEventListener('click',function(){
    applyTheme(nextTheme(themePreference()),true);
  });
  if(themeMedia){
    var followSystem=function(){
      if(themePreference()==='system')applyTheme('system',false);
    };
    if(themeMedia.addEventListener)themeMedia.addEventListener('change',followSystem);
    else if(themeMedia.addListener)themeMedia.addListener(followSystem);
  }
}
/* Status dots: tap toggles the tooltip (touch has no hover), and dots near the
   viewport top flip the tooltip below themselves. */
document.addEventListener('click',function(ev){
  var d=ev.target.closest?ev.target.closest('.sdot'):null;
  if(d){d.classList.toggle('show');}
});
document.addEventListener('mouseover',function(ev){
  var d=ev.target.closest?ev.target.closest('.sdot'):null;
  if(d){d.classList.toggle('below',d.getBoundingClientRect().top<64);}
});
document.addEventListener('focusin',function(ev){
  var d=ev.target.closest?ev.target.closest('.sdot'):null;
  if(d){d.classList.toggle('below',d.getBoundingClientRect().top<64);}
});
/* [data-confirm] forms: one shared modal instead of per-form inline handlers.
   The message arrives as plain text (textContent), never as HTML. */
var modal=null,modalMsg=null,modalOk=null,modalCancel=null,modalForm=null,modalReturn=null;
function closeModal(ok){
  if(!modal)return;
  modal.remove();modal=null;modalMsg=null;modalOk=null;modalCancel=null;
  if(modalReturn){modalReturn.focus();modalReturn=null;}
  if(ok&&modalForm){modalForm._confirmed=true;modalForm.requestSubmit?modalForm.requestSubmit():modalForm.submit();}
  modalForm=null;
}
document.addEventListener('keydown',function(ev){
  if(!modal)return;
  if(ev.key==='Escape'){ev.preventDefault();closeModal(false);return;}
  if(ev.key==='Tab'){
    ev.preventDefault();
    if(document.activeElement===modalCancel){modalOk.focus();}
    else{modalCancel.focus();}
  }
});
document.addEventListener('submit',function(ev){
  var f=ev.target;
  if(!f||!f.getAttribute)return;
  var msg=f.getAttribute('data-confirm');
  if(!msg||f._confirmed)return;
  ev.preventDefault();
  if(!modal){
    modal=document.createElement('div');
    modal.className='modal-back';
    modal.innerHTML='<div class="modal" role="alertdialog" aria-modal="true" aria-label="Confirm action" aria-describedby="confirm-modal-msg"><p id="confirm-modal-msg" class="modal-msg"></p><div class="modal-actions"><button type="button" class="btn" data-mc="cancel">Cancel</button><button type="button" class="btn danger" data-mc="ok">Confirm</button></div></div>';
    document.body.appendChild(modal);
    modalMsg=modal.querySelector('.modal-msg');
    modalOk=modal.querySelector('[data-mc=ok]');
    modalCancel=modal.querySelector('[data-mc=cancel]');
    modalOk.addEventListener('click',function(){closeModal(true);});
    modalCancel.addEventListener('click',function(){closeModal(false);});
    modal.addEventListener('click',function(ev){if(ev.target===modal)closeModal(false);});
  }
  modalMsg.textContent=msg;
  modalForm=f;
  modalReturn=document.activeElement;
  modal.hidden=false;
  modalCancel.focus();
},true);
/* Per-row action menus ([data-menu-btn] + .menu): one open at a time, close
   on outside click or Esc. Positioned fixed against the trigger rect so
   overflow-x:auto on .table-wrap never clips the dropdown. */
var openMenu=null,openMenuBtn=null;
function positionMenu(b,m){
  var r=b.getBoundingClientRect();
  if(r.bottom<=0||r.top>=window.innerHeight){closeMenus();return;}
  m.style.position='fixed';
  m.style.right='auto';
  m.style.bottom='auto';
  var mw=m.offsetWidth||208, mh=m.offsetHeight||120;
  var left=Math.max(8,Math.min(r.right-mw,window.innerWidth-mw-8));
  var top=r.bottom+4;
  if(top+mh>window.innerHeight-8&&r.top-mh-4>=8){
    top=r.top-mh-4;
  }
  m.style.left=left+'px';
  m.style.top=Math.max(8,Math.min(top,window.innerHeight-mh-8))+'px';
}
function closeMenus(){
  if(!openMenu)return;
  openMenu.hidden=true;
  openMenu.style.position='';openMenu.style.left='';openMenu.style.top='';
  openMenu.style.right='';openMenu.style.bottom='';
  openMenuBtn.setAttribute('aria-expanded','false');
  openMenu=null;openMenuBtn=null;
}
document.addEventListener('click',function(ev){
  var b=ev.target.closest?ev.target.closest('[data-menu-btn]'):null;
  if(b){
    var wrap=b.closest('.menu-wrap'), m=wrap&&wrap.querySelector('.menu');
    var wasOpen=!!(m&&!m.hidden);
    closeMenus();
    if(m&&!wasOpen){
      m.hidden=false;
      b.setAttribute('aria-expanded','true');
      openMenu=m;openMenuBtn=b;
      positionMenu(b,m);
    }
    return;
  }
  if(!(ev.target.closest&&ev.target.closest('.menu')))closeMenus();
});
document.addEventListener('keydown',function(ev){
  if(ev.key==='Escape'&&openMenu&&!ev.defaultPrevented){
    var trigger=openMenuBtn;
    closeMenus();
    trigger.focus({preventScroll:true});
  }
});
window.addEventListener('resize',function(){if(openMenu)positionMenu(openMenuBtn,openMenu);});
window.addEventListener('scroll',function(ev){
  if(openMenu&&ev.target!==openMenu)positionMenu(openMenuBtn,openMenu);
},true);
function flash(btn,label){
  var lbl=btn.querySelector('span');if(!lbl)return;
  var old=lbl.textContent;lbl.textContent=label||'Copied';btn.classList.add('copied');
  setTimeout(function(){lbl.textContent=old;btn.classList.remove('copied');},1400);
}
document.addEventListener('click',function(ev){
  var btn=ev.target.closest?ev.target.closest('[data-copy]'):null;
  if(!btn)return;
  var val=btn.getAttribute('data-copy');
  if(val.charAt(0)==='/'){val=new URL(val,location.origin).href;}
  function done(){flash(btn);}
  function fallbackCopy(){
    var ta=document.createElement('textarea');ta.value=val;
    ta.style.position='fixed';ta.style.opacity='0';
    document.body.appendChild(ta);ta.select();
    try{document.execCommand('copy');done();}catch(e){}
    document.body.removeChild(ta);
  }
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(val).then(done,fallbackCopy);
  }else{
    fallbackCopy();
  }
});
/* [data-shot] paints the closest .board section onto a canvas and puts the
   PNG on the clipboard (download fallback where ClipboardItem is missing).
   Hand-rolled renderer: the engine ships no third-party JS, so the table is
   redrawn element by element from the live DOM, including backgrounds,
   borders, status dots, and text with its computed font and colors. */
function shotOpaque(color){return !!color&&color!=='transparent'&&color!=='rgba(0, 0, 0, 0)';}
function shotFont(cs){
  return cs.fontStyle+' '+cs.fontWeight+' '+cs.fontSize+' '+cs.fontFamily;
}
function shotTransform(text,tf){
  if(tf==='uppercase')return text.toUpperCase();
  if(tf==='lowercase')return text.toLowerCase();
  if(tf==='capitalize')return text.replace(/\b\w/g,function(c){return c.toUpperCase();});
  return text;
}
function shotDrawText(node,ctx){
  var text=node.nodeValue||'';
  if(!text.trim())return;
  var parent=node.parentElement;if(!parent)return;
  var cs=getComputedStyle(parent);
  if(cs.visibility!=='visible')return;
  ctx.font=shotFont(cs);
  ctx.fillStyle=cs.color;
  ctx.textBaseline='middle';
  ctx.textAlign='left';
  if('letterSpacing' in ctx){ctx.letterSpacing=cs.letterSpacing||'0px';}
  text=shotTransform(text,cs.textTransform);
  var r=document.createRange();
  var curTop=null,curStart=0,curRect=null;
  function flush(i,rect){
    if(rect&&i>curStart){
      var piece=text.slice(curStart,i);
      if(piece.trim())ctx.fillText(piece,rect.left,rect.top+rect.height/2);
    }
  }
  for(var i=0;i<text.length;i++){
    r.setStart(node,i);r.setEnd(node,i+1);
    var rects=r.getClientRects();
    var hit=null,j;
    for(j=0;j<rects.length;j++){if(rects[j].width>0||rects[j].height>0){hit=rects[j];break;}}
    if(!hit)continue;
    if(curTop===null){curTop=hit.top;curStart=i;curRect=hit;}
    else if(Math.abs(hit.top-curTop)>2){flush(i,curRect);curTop=hit.top;curStart=i;curRect=hit;}
  }
  if(curTop!==null)flush(text.length,curRect);
}
function shotSkip(el){
  var tag=el.tagName;
  return tag==='BUTTON'||tag==='INPUT'||tag==='SELECT'||tag==='TEXTAREA'||tag==='SVG'
    ||tag==='SCRIPT'||tag==='STYLE'||tag==='NOSCRIPT';
}
function shotClipDot(ctx,rect,style){
  ctx.beginPath();
  var shape=style.getPropertyValue('corner-top-left-shape');
  if(shape==='squircle'||shape==='superellipse(2)'){
    // CSS squircle follows |x|^4 + |y|^4 = 1 at a 50% corner radius.
    var halfWidth=rect.width/2,halfHeight=rect.height/2;
    for(var i=0;i<48;i++){
      var angle=i*Math.PI/24;
      var x=Math.cos(angle),y=Math.sin(angle);
      var scale=Math.pow(x*x*x*x+y*y*y*y,-.25);
      ctx.lineTo(rect.left+halfWidth*(1+x*scale),rect.top+halfHeight*(1+y*scale));
    }
  }else{
    var radius=parseFloat(style.borderTopLeftRadius);
    if(style.borderTopLeftRadius.endsWith('%'))radius*=rect.width/100;
    ctx.moveTo(rect.left+radius,rect.top);
    ctx.arcTo(rect.right,rect.top,rect.right,rect.bottom,radius);
    ctx.arcTo(rect.right,rect.bottom,rect.left,rect.bottom,radius);
    ctx.arcTo(rect.left,rect.bottom,rect.left,rect.top,radius);
    ctx.arcTo(rect.left,rect.top,rect.right,rect.top,radius);
  }
  ctx.closePath();
  ctx.clip();
}
function paintShots(el,ctx,rootRect){
  var cs=getComputedStyle(el);
  if(shotSkip(el))return;
  if(cs.visibility!=='visible'||cs.display==='none')return;
  var rect=el.getBoundingClientRect();
  if(rect.bottom<rootRect.top||rect.top>rootRect.bottom)return;
  var isDot=el.matches('.sdot,.svcs .dot');
  var bg=cs.backgroundColor;
  if(isDot){
    if(el.classList.contains('sdot')){
      cs=getComputedStyle(el,'::before');
      bg=cs.backgroundColor;
    }
    ctx.save();
    shotClipDot(ctx,rect,cs);
  }
  if(shotOpaque(bg)){
    ctx.fillStyle=bg;
    ctx.fillRect(rect.left,rect.top,rect.width,rect.height);
  }
  ['Top','Bottom','Left','Right'].forEach(function(side){
    var w=parseFloat(cs['border'+side+'Width'])||0;
    var stl=cs['border'+side+'Style'];
    if(!w||stl==='none'||stl==='hidden')return;
    if(!shotOpaque(cs['border'+side+'Color']))return;
    ctx.fillStyle=cs['border'+side+'Color'];
    if(side==='Top'||side==='Bottom'){
      ctx.fillRect(rect.left,side==='Top'?rect.top:rect.bottom-w,rect.width,w);
    }else{
      ctx.fillRect(side==='Left'?rect.left:rect.right-w,rect.top,w,rect.height);
    }
  });
  if(isDot)ctx.restore();
}
function shotWalk(el,ctx,rootRect){
  paintShots(el,ctx,rootRect);
  Array.prototype.slice.call(el.childNodes).forEach(function(child){
    if(child.nodeType===3){
      shotDrawText(child,ctx);
    }else if(child.nodeType===1&&!shotSkip(child)){
      shotWalk(child,ctx,rootRect);
    }
  });
}
function shotRootRect(section){
  /* The table hangs wider than the section via the wrap's negative margins:
     grow the capture to cover it, but only while it is not scrolled. */
  var rect=section.getBoundingClientRect();
  var out={left:rect.left,right:rect.right,top:rect.top,bottom:rect.bottom};
  $all('.table-wrap',section).forEach(function(wr){
    if(wr.scrollWidth>wr.clientWidth+1)return;
    var r=wr.getBoundingClientRect();
    if(r.left<out.left)out.left=r.left;
    if(r.right>out.right)out.right=r.right;
  });
  out.width=out.right-out.left;
  out.height=out.bottom-out.top;
  return out;
}
function shotFlashLater(btn,label){return function(){flash(btn,label);};}
document.addEventListener('click',function(ev){
  var btn=ev.target.closest?ev.target.closest('[data-shot]'):null;
  if(!btn||btn._busy)return;
  var section=btn.closest('.board');
  if(!section)return;
  var rect=shotRootRect(section);
  if(rect.width<2||rect.height<2)return;
  btn._busy=true;
  var dpr=Math.min(2,window.devicePixelRatio||1);
  var canvas=document.createElement('canvas');
  canvas.width=Math.ceil(rect.width*dpr);
  canvas.height=Math.ceil(rect.height*dpr);
  var ctx=canvas.getContext('2d');
  ctx.scale(dpr,dpr);
  ctx.translate(-rect.left,-rect.top);
  var bodyBg=getComputedStyle(document.body).backgroundColor;
  ctx.fillStyle=shotOpaque(bodyBg)?bodyBg:'#ffffff';
  ctx.fillRect(rect.left,rect.top,rect.width,rect.height);
  shotWalk(section,ctx,rect);
  var done=shotFlashLater(btn,'Saved');
  var fail=shotFlashLater(btn,'Failed');
  function download(){
    canvas.toBlob(function(blob){
      if(!blob){fail();return;}
      var url=URL.createObjectURL(blob);
      var a=document.createElement('a');
      a.href=url;a.download='leaderboard.png';
      document.body.appendChild(a);a.click();
      setTimeout(function(){document.body.removeChild(a);URL.revokeObjectURL(url);},0);
      done();
    },'image/png');
  }
  if(navigator.clipboard&&window.ClipboardItem&&navigator.clipboard.write){
    var payload=new Promise(function(res){canvas.toBlob(res,'image/png');});
    var item=null;
    try{item=new ClipboardItem({'image/png':payload});}catch(e){item=null;}
    if(item!==null){
      navigator.clipboard.write([item]).then(done,download);
    }else{
      /* Older engines reject a promise payload; hand them the blob once ready. */
      payload.then(function(blob){
        if(!blob){fail();return;}
        try{navigator.clipboard.write([new ClipboardItem({'image/png':blob})]).then(done,download);}
        catch(e2){download();}
      });
    }
  }else{download();}
  setTimeout(function(){btn._busy=false;},300);
});
/* Click anywhere on a competition row (delegated, so polling can swap rows);
   links and buttons inside keep their own behavior. */
document.addEventListener('click',function(ev){
  var row=ev.target.closest?ev.target.closest('tr[data-href]'):null;
  if(row&&!ev.target.closest('a,button,.sdot,.menu')){
    location.href=row.getAttribute('data-href');
  }
});
function pad(n){return (n<10?'0':'')+n;}
function fmtDur(s){
  s=Math.max(0,Math.floor(s));
  var h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sec=s%60;
  return h>0?h+':'+pad(m)+':'+pad(sec):m+':'+pad(sec);
}
function armCountdowns(){
  $all('[data-remaining]').forEach(function(el){
    if(el._dl===undefined){
      var r=parseFloat(el.getAttribute('data-remaining'));
      el._dl=isFinite(r)?Date.now()/1000+r:null;
    }
  });
}
function tickCountdowns(){
  $all('[data-remaining]').forEach(function(el){
    if(!el._dl)return;
    var s=el._dl-Date.now()/1000;
    if(s<=0){el.textContent=el.getAttribute('data-final')||'0:00';el._dl=null;}
    else{el.textContent=fmtDur(s);}
  });
}
armCountdowns();tickCountdowns();setInterval(tickCountdowns,1000);
document.addEventListener('click',function(ev){
  var panel=ev.target.closest&&ev.target.closest('[data-poll],[data-live]');
  if(panel){panel._touchedAt=Date.now();}
},true);
var pollFails=0,pollBanner=null;
function pollFail(){
  pollFails++;
  if(pollFails>=2&&!pollBanner){
    pollBanner=document.createElement('div');
    pollBanner.className='poll-err';
    pollBanner.setAttribute('role','status');
    pollBanner.textContent='Connection lost. Retrying…';
    document.body.appendChild(pollBanner);
  }
  if(pollBanner)pollBanner.hidden=false;
}
function pollOk(){
  pollFails=0;
  if(pollBanner)pollBanner.hidden=true;
}
function claimPanelBusy(node){
  return node.id==='player-boxes'&&node.querySelector('[aria-busy=true]');
}
function refreshNode(node){
  if(node._refreshing||claimPanelBusy(node)){return;}
  node._refreshing=true;
  node._lastRefresh=Date.now();
  var boxPanel=node.id==='player-boxes';
  var url=new URL(node.getAttribute('data-fragment-url')||location.href,location.href);
  url.searchParams.set('frag',node.id);
  return fetch(url,{credentials:'same-origin'}).then(function(r){
    if((r.status===403||r.status===404)&&(boxPanel||node.id==='run')){
      location.assign('/');
      return '';
    }
    if(!r.ok){throw 0;}return r.text();
  }).then(function(text){
    pollOk();
    var doc=new DOMParser().parseFromString(text,'text/html');
    var fresh=doc.getElementById(node.id);
    if(!fresh||modal||claimPanelBusy(node)){return;}
    var active=document.activeElement;
    if(!boxPanel&&node.contains(active)){return;}
    if(!boxPanel){
      var stamp='updated '+new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'});
      $all('[data-live-ind]').forEach(function(el){el.textContent=stamp;});
    }
    fresh._lastRefresh=node._lastRefresh;
    fresh._renderedHTML=fresh.outerHTML;
    if(fresh._renderedHTML!==(node._renderedHTML||node.outerHTML)){
      var detailsState=new Map();
      $all('[data-poll-details]',node).forEach(function(el){
        detailsState.set(el.getAttribute('data-poll-details'),el.open);
      });
      $all('[data-poll-details]',fresh).forEach(function(el){
        var key=el.getAttribute('data-poll-details');
        if(detailsState.has(key))el.open=detailsState.get(key);
      });
      if(openMenu&&node.contains(openMenu))closeMenus();
      var restoreFocus=boxPanel&&node.contains(active);
      node.replaceWith(fresh);
      if(restoreFocus){
        (document.getElementById(active.id)||fresh).focus({preventScroll:true});
      }
      armCountdowns();
    }
  }).catch(pollFail).finally(function(){node._refreshing=false;});
}
function refreshNodes(selector, dueOnly){
  /* Keep the form attached while a confirm dialog refers to it. */
  if(document.hidden||modal){return;}
  return Promise.all($all(selector).map(function(node){
    if(!node.id){return;}
    if(dueOnly&&Date.now()-(node._lastRefresh||0)<Number(node.getAttribute('data-poll'))){return;}
    if(node.id!=='player-boxes'&&
       (node.contains(document.activeElement)||Date.now()-(node._touchedAt||0)<8000)){return;}
    return refreshNode(node);
  }));
}
function schedulePoll(){
  var rates=$all('[data-poll]').map(function(node){
    return parseInt(node.getAttribute('data-poll'),10)||0;
  }).filter(function(v){return v>=2000;});
  if(rates.length){
    setTimeout(function(){
      Promise.resolve(refreshNodes('[data-poll]',true)).then(schedulePoll);
    },Math.min.apply(null,rates));
  }
}
schedulePoll();
/* Server-Sent Events for live score updates: the backend pushes a 'score'
   notification whenever a check-in or competition change occurs, and the
   client fetches only the updated fragment. */
var liveNodes=$all('[data-live]');
if(liveNodes.length&&typeof EventSource!=='undefined'){
  (function(){
    var comp=liveNodes[0].getAttribute('data-comp')||'';
    var esUrl='/api/events'+(comp?'?comp='+encodeURIComponent(comp):'');
    var es=new EventSource(esUrl);
    var pendingRefresh=false;
    es.addEventListener('open',function(){refreshNodes('[data-live]');});
    es.addEventListener('score',function(){
      if(document.hidden){pendingRefresh=true;return;}
      refreshNodes('[data-live]');
    });
    document.addEventListener('visibilitychange',function(){
      if(!document.hidden&&pendingRefresh){
        pendingRefresh=false;
        refreshNodes('[data-live]');
      }
    });
    window.addEventListener('beforeunload',function(){es.close();});
  })();
}
var boxPanel=document.getElementById('player-boxes');
if(boxPanel){
  boxPanel._renderedHTML=boxPanel.outerHTML;
  document.addEventListener('visibilitychange',function(){
    var panel=document.querySelector('#player-boxes[data-poll]');
    if(panel&&!document.hidden&&!modal){refreshNode(panel);}
  });
  document.addEventListener('submit',function(ev){
    var form=ev.target;
    if(ev.defaultPrevented||!form.matches('[data-claim-form]')){return;}
    ev.preventDefault();
    var panel=form.closest('#player-boxes');
    if(claimPanelBusy(panel)){return;}
    var button=form.querySelector('button');
    var label=button.textContent;
    var feedback=document.getElementById('claim-feedback');
    var body=new URLSearchParams(new FormData(form));
    form.setAttribute('aria-busy','true');
    button.disabled=true;
    button.textContent='Requesting VM…';
    feedback.hidden=true;
    fetch(form.action,{method:'POST',headers:{Accept:'application/json'},body:body})
      .then(function(response){return response.json();})
      .then(function(result){
        if(!result.ok){throw new Error(result.error||'Could not request a VM.');}
      }).catch(function(error){
        feedback.textContent=error.message||'Could not request a VM.';
        feedback.hidden=false;
      }).finally(function(){
        form.removeAttribute('aria-busy');
        form._confirmed=false;
        button.disabled=false;
        button.textContent=label;
        refreshNode(panel);
      });
  });
}
})();
