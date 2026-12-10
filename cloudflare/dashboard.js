let state={},tab='application_log',paused=false,busy=false;
const el=id=>document.getElementById(id);
const node=(tag,text,cls)=>{const n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;return n;};
const local=v=>v?new Date(v).toLocaleString():'Not checked';
function fields(parent,items){const dl=node('dl','');for(const [k,v] of items){const row=node('div','');row.append(node('dt',k),node('dd',v??'—'));dl.append(row);}parent.append(dl);}
function renderStatus(){
 el('summary').textContent='Version '+state.version;
 el('mode').textContent=state.mode==='staging'?'Staging':'Production';el('mode').className='pill '+(state.mode==='staging'?'warn':'good');
 el('staging').hidden=state.mode!=='staging';
 const r=el('records');r.replaceChildren();
 if(!state.ddns_enabled)r.append(node('p','Disabled','muted'));
 else if(!state.records.length)r.append(node('p','Waiting for first check','muted'));
 for(const x of state.records){const card=node('div','','record');card.append(node('strong',x.hostname),node('p',x.public_ip||'Unknown IP','big'),node('span',x.status,x.status==='failed'?'bad':'good'));fields(card,[['Zone',x.zone],['Record type',x.type==='A'?'A (IPv4)':'AAAA (IPv6)'],['Last checked',local(x.checked)]]);r.append(card);}
 const c=el('cert'),v=state.certificate||{},a=state.acme||{};c.replaceChildren();
 if(!state.acme_enabled)c.append(node('p','Disabled','muted'));
 if(v.days_remaining!==undefined)c.append(node('div',v.days_remaining+' days remaining','big '+(v.days_remaining<14?'warn':'good')));
 else c.append(node('p',v.status||'No certificate yet','muted'));
 fields(c,[['Expires',v.expires?local(v.expires):'—'],['Algorithm',v.algorithm==='ECDSA secp384r1'?'ECDSA P-384':v.algorithm],['Key size',v.bits?v.bits+' bits':'—'],['Last checked',local(a.checked)],['Check status',a.status||'Waiting']]);
 const ready=state.mode==='production'&&Boolean(v.expires)&&v.days_remaining>=0;
 el('install-paths').hidden=!ready;
 el('install-note').textContent=state.mode==='staging'?'Staging certificates are not trusted. Switch to production and issue a certificate before configuring HTTPS.':ready?'Copy these paths into Home Assistant Settings → System → Network → SSL/TLS.':'No valid production certificate detected yet.';
 if(ready){el('cert-path').value='/ssl/cloudflare/production/fullchain.pem';el('key-path').value='/ssl/cloudflare/production/privkey.pem';}
 el('dns').disabled=!state.ddns_enabled;el('acme').disabled=!state.acme_enabled;
}
let detail='standard';
const logKey=()=>tab==='acme_log'&&detail==='detailed'?'acme_detailed':tab;
function renderLog(){
 el('detailcontrols').hidden=tab!=='acme_log';
 const isSystem=tab==='runtime';el('log').hidden=isSystem;el('system').hidden=!isSystem;el('followlabel').hidden=isSystem;el('wraplabel').hidden=isSystem;
 el('logtitle').textContent={application_log:'Application log',acme_log:"Let's Encrypt log",runtime:'System information'}[tab];
 document.querySelectorAll('[data-tab]').forEach(b=>b.setAttribute('aria-selected',String(b.dataset.tab===tab)));
 if(isSystem){el('system').replaceChildren();fields(el('system'),Object.entries(state.runtime||{}));return;}
 const log=el('log'),old=log.scrollTop,left=log.scrollLeft;log.replaceChildren();
 for(const line of (state[logKey()]||'No log available yet.').split('\n')){
  const match=line.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:[,.]\d+)?)(?:\s+|:)(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL)(?:\s+|:)(.*)$/);
  const entry=node('span','','log-entry');
  if(match){
   const [,stamp,level,rest]=match;
   const acme=tab==='acme_log'?rest.match(/^([\w.]+):(.*)$/):null;
   entry.append(node('span',stamp,'log-time'),document.createTextNode('\n'),node('span',level+' ','log-level log-'+level.toLowerCase()));
   if(acme){entry.append(node('span',acme[1]+': ','log-source'),node('span',acme[2]));}
   else entry.append(node('span',rest));
  }else entry.append(node('span',line));
  log.append(entry,document.createTextNode('\n'+(match?'\n':'')));
 }
 log.scrollTop=el('follow').checked?log.scrollHeight:old;log.scrollLeft=left;
}
async function refresh(force=false){if(busy)return;busy=true;try{const r=await fetch('./status',{cache:'no-store'});if(!r.ok)throw Error(r.status);const next=await r.json();if(paused&&!force){next.application_log=state.application_log;next.acme_log=state.acme_log;next.acme_detailed=state.acme_detailed;}state=next;renderStatus();if(!paused||force||tab==='runtime')renderLog();el('refreshstate').textContent=paused?'Logs paused':'Auto refresh · 5s';}catch(e){el('message').textContent='Status unavailable: '+e;}finally{busy=false;}}
async function check(path,button){button.disabled=true;el('message').textContent='Submitting check…';try{const r=await fetch('./'+path,{method:'POST',headers:{'X-Check-Token':state.nonce}});el('message').textContent=r.ok?'Check queued. Watch status for results.':'Check unavailable';}catch(e){el('message').textContent='Request failed';}finally{button.disabled=false;}}
document.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;renderLog();});
el('dns').onclick=()=>check('dns-check',el('dns'));el('acme').onclick=()=>check('acme-check',el('acme'));
el('pause').onclick=()=>{paused=!paused;el('pause').textContent=paused?'Resume':'Pause';el('refreshstate').textContent=paused?'Logs paused':'Auto refresh · 5s';if(!paused)refresh(true);};
el('refresh').onclick=()=>refresh(true);
el('copy').onclick=async()=>{try{await navigator.clipboard.writeText(typeof state[logKey()]==='string'?state[logKey()]:JSON.stringify(state[logKey()],null,2));el('message').textContent='Copied';}catch(e){el('message').textContent='Clipboard unavailable; select and copy the text manually.';}};
el('wrap').onchange=()=>{el('log').classList.toggle('wrap',el('wrap').checked);};
document.querySelectorAll('[data-detail]').forEach(b=>b.onclick=()=>{detail=b.dataset.detail;document.querySelectorAll('[data-detail]').forEach(x=>x.setAttribute('aria-pressed',String(x.dataset.detail===detail)));renderLog();});
async function copyPath(id){
 const input=el(id);
 try{await navigator.clipboard.writeText(input.value);el('install-feedback').textContent='Path copied.';}
 catch(e){input.focus();input.select();el('install-feedback').textContent='Clipboard unavailable; copy the selected path manually.';}
}
el('copy-cert').onclick=()=>copyPath('cert-path');
el('copy-key').onclick=()=>copyPath('key-path');
refresh();setInterval(refresh,5000);
