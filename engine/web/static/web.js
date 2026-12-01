
(function(){
'use strict';
function $all(s,r){return Array.prototype.slice.call((r||document).querySelectorAll(s));}
var tbtn=document.getElementById('theme-toggle');
function themeLabel(t){return t==='dark'?'Switch to light theme':'Switch to dark theme';}
function setThemeMeta(t){
  var m=document.querySelector('meta[name=theme-color]');
  if(m)m.setAttribute('content',t==='light'?'#f7f1e3':'#141413');
}
if(tbtn){
  tbtn.addEventListener('click',function(){
    var r=document.documentElement;
    var next=r.getAttribute('data-theme')==='light'?'dark':'light';
    r.setAttribute('data-theme',next);
    try{localStorage.setItem('huitz-theme',next);}catch(e){}
    tbtn.setAttribute('aria-pressed',next==='dark'?'true':'false');
    tbtn.setAttribute('title',themeLabel(next));
    tbtn.setAttribute('aria-label',themeLabel(next));
    setThemeMeta(next);
  });
  var curTheme=document.documentElement.getAttribute('data-theme')==='dark'?'dark':'light';
  tbtn.setAttribute('aria-pressed',curTheme==='dark'?'true':'false');
  tbtn.setAttribute('title',themeLabel(curTheme));
  tbtn.setAttribute('aria-label',themeLabel(curTheme));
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
  m.style.top=top+'px';
}
function closeMenus(){
  $all('.menu').forEach(function(m){
    m.hidden=true;
    m.style.position='';m.style.left='';m.style.top='';m.style.right='';m.style.bottom='';
  });
  $all('[data-menu-btn]').forEach(function(b){b.setAttribute('aria-expanded','false');});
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
  if(ev.key==='Escape')closeMenus();
});
window.addEventListener('resize',function(){if(openMenu)closeMenus();});
window.addEventListener('scroll',function(){if(openMenu)closeMenus();},true);
function flash(btn,label){
  var lbl=btn.querySelector('span');if(!lbl)return;
  var old=lbl.textContent;lbl.textContent=label||'Copied';btn.classList.add('copied');
  setTimeout(function(){lbl.textContent=old;btn.classList.remove('copied');},1400);
}
document.addEventListener('click',function(ev){
  var btn=ev.target.closest?ev.target.closest('[data-copy]'):null;
  if(!btn)return;
  var val=btn.getAttribute('data-copy');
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
   redrawn element by element from the live DOM — backgrounds, borders, round
   status dots, and per-line text with its computed font and colors. */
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
function paintShots(el,ctx,rootRect){
  var cs=getComputedStyle(el);
  if(shotSkip(el))return;
  if(cs.visibility!=='visible'||cs.display==='none')return;
  var rect=el.getBoundingClientRect();
  if(rect.bottom<rootRect.top||rect.top>rootRect.bottom)return;
  var small=Math.min(rect.width,rect.height);
  var radius=parseFloat(cs.borderTopLeftRadius)||0;
  var bg=cs.backgroundColor;
  if(!shotOpaque(bg)&&el.classList&&el.classList.contains('sdot')){
    var pcs=getComputedStyle(el,'::before');
    if(pcs&&shotOpaque(pcs.backgroundColor)){bg=pcs.backgroundColor;}
  }
  if(shotOpaque(bg)){
    ctx.fillStyle=bg;
    if(radius>0&&radius>=small/2&&small<=14){
      /* A status dot: fill the circle it declares, never a square. */
      ctx.save();
      ctx.beginPath();
      ctx.arc(rect.left+rect.width/2,rect.top+rect.height/2,small/2,0,Math.PI*2);
      ctx.clip();
      ctx.fillRect(rect.left,rect.top,rect.width,rect.height);
      ctx.restore();
    }else{
      ctx.fillRect(rect.left,rect.top,rect.width,rect.height);
    }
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
  if(row&&!ev.target.closest('a,button,.sdot')){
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
var lastTouch=0;
document.addEventListener('click',function(ev){
  if(ev.target.closest&&ev.target.closest('[data-poll]')){lastTouch=Date.now();}
},true);
var pollFails=0,pollBanner=null;
function pollFail(){
  pollFails++;
  if(pollFails>=2&&!pollBanner){
    pollBanner=document.createElement('div');
    pollBanner.className='poll-err';
    pollBanner.setAttribute('role','status');
    pollBanner.textContent='Connection lost — retrying…';
    document.body.appendChild(pollBanner);
  }
  if(pollBanner)pollBanner.hidden=false;
}
function pollOk(){
  pollFails=0;
  if(pollBanner)pollBanner.hidden=true;
}
function poll(){
  if(document.hidden){return;}
  /* A confirm dialog holds a reference to the form it is about to submit, and
     the swap below replaces whole rows wholesale. Redrawing the table while
     the dialog is up would leave that form detached from the document, and
     the second click would submit nothing at all. */
  if(modal){return;}
  var ae=document.activeElement;
  if(ae&&ae.closest&&ae.closest('[data-poll]')){return;}
  if(Date.now()-lastTouch<8000){return;}
  $all('[data-poll]').forEach(function(node){
    if(!node.id){return;}
    /* Ask for just this node (?frag=<id>): the server answers with the
       fragment alone, so a poll costs a few hundred bytes, not the page. */
    var base=location.href.split('#')[0];
    var url=base+(base.indexOf('?')>=0?'&':'?')+
            'frag='+encodeURIComponent(node.id);
    fetch(url,{credentials:'same-origin'}).then(function(r){
      if(!r.ok){throw 0;}return r.text();
    }).then(function(text){
      pollOk();
      var stamp='updated '+new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'});
      $all('[data-live-ind]').forEach(function(el){el.textContent=stamp;});
      var doc=new DOMParser().parseFromString(text,'text/html');
      var fresh=doc.getElementById(node.id);
      if(fresh&&fresh.outerHTML!==node.outerHTML){
        node.replaceWith(fresh);armCountdowns();
      }
    }).catch(pollFail);
  });
}
var rates=$all('[data-poll]').map(function(n){
  return parseInt(n.getAttribute('data-poll'),10)||0;
}).filter(function(v){return v>=2000;});
if(rates.length){setInterval(poll,Math.min.apply(null,rates));}
/* Join-success claim polling: #vm-poll carries the player id and the claim
   state at render time; reload when the box binds or any of it changes. */
var vmp=document.getElementById('vm-poll');
if(vmp){
  (function(){
    var pid=vmp.getAttribute('data-pid')||'';
    var startUrl=vmp.getAttribute('data-url')||'';
    var startErr=vmp.getAttribute('data-err')||'';
    var startCodeExp=parseFloat(vmp.getAttribute('data-code-exp')||'0');
    var startBoxes=vmp.getAttribute('data-boxes')||'';
    var polls=0,errs=0;
    function showNote(msg){
      vmp.hidden=false;
      vmp.className='muted small';
      vmp.textContent=msg;
    }
    var t=setInterval(function(){
      if(++polls>200){
        clearInterval(t);
        showNote('Still waiting — reload this page to check again.');
        return;
      }
      fetch('/api/public/join/'+encodeURIComponent(pid)+'/status').then(function(r){
        if(!r.ok)throw 0;
        return r.json();
      }).then(function(d){
        errs=0;
        if(!d)return;
        if(d.box_bound){location.reload();return;}
        var boxesSig=d.boxes?JSON.stringify(d.boxes.map(function(b){
          return [b.scenario_name,!!b.bound,b.claim_url||'',b.error||''];
        })):'';
        if((d.claim_url||'')!==startUrl||(d.claim_error||'')!==startErr||
           (d.code_expires_at||0)!==startCodeExp||
           (startBoxes&&boxesSig!==startBoxes)){location.reload();}
      }).catch(function(){
        if(++errs>=3){
          showNote('Having trouble reaching the server — retrying…');
        }
      });
    },3000);
  })();
}
})();
