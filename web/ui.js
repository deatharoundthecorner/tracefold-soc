'use strict';
const $=id=>document.getElementById(id);
const s={space:'work',alerts:[],rules:{},id:null,scope:'active',queuePage:0,page:0,logs:false,dirty:false,overviewSeq:0,caseSeq:0,eventSeq:0};
function el(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;}
function btn(text,fn,cls){const b=el('button',text,cls);b.onclick=fn;return b;}
function toast(msg){$('feedback').textContent=msg;clearTimeout(toast.t);toast.t=setTimeout(()=>$('feedback').textContent='',6000);}
function discard(){return !s.dirty||window.confirm('Discard unsaved review changes?');}
async function api(path,params={},body,ctype='application/json'){
  const url=new URL('/api/'+path,location.origin);url.search=new URLSearchParams({space:s.space,...params});
  const r=await fetch(url,{method:body===undefined?'GET':'POST',headers:{'X-Tracefold':'workspace','Content-Type':ctype},body});
  const data=await r.json();if(!r.ok)throw Error(data.error||'Request failed.');return data;
}
function safe(fn){return async(...args)=>{try{await fn(...args);}catch(e){toast(e.message);}};}
function time(stamp){return stamp.replace('T',' ').replace(/\.\d+Z$/,'').replace(/\+00:00$/,'');}
function empty(title,text,action){const box=el('div',undefined,'empty empty-state');box.append(el('h3',title),el('p',text));if(action)box.append(action);return box;}
function block(title){const b=el('section',undefined,'block');b.append(el('h3',title));return b;}
function eventTable(rows){
  const wrap=el('div',undefined,'scroll'),t=el('table'),head=t.createTHead().insertRow();
  for(const h of ['Time (UTC)','Account / host','Source IP','Outcome','Source record'])head.append(el('th',h));
  const body=t.createTBody();
  for(const e of rows){
    const r=body.insertRow(),account=el('td'),ref=el('td');
    account.append(el('span',e.account),el('div',e.host,'source-ref'));
    ref.append(el('span',e.ref,'id'),el('div',e.source,'source-ref'));
    if(e.audit_id){
      ref.append(el('div',e.audit_id+' · logon '+(e.logon||'unknown'),'source-ref'));
      const fields=Object.entries(JSON.parse(e.context||'{}'));
      if(fields.length){
        const details=el('details');details.append(el('summary','Windows fields'));
        for(const [k,v] of fields)details.append(el('div',k+' · '+v,'source-ref'));
        ref.append(details);
      }
    }
    r.append(el('td',time(e.stamp),'time'),account,el('td',e.ip||'Unavailable','ip'),el('td',e.outcome,e.outcome==='failure'?'fail':'success'),ref);
  }
  wrap.append(t);return wrap;
}
function showCollector(c,demo){
  $('sourceTitle').textContent=demo?'Evidence source':'Windows collector';
  const state=demo?'Demo':c.state;
  $('sourceState').textContent=state==='Off'?'Offline':state;
  $('collector').dataset.state=state;
  $('sourceMessage').textContent=demo?'Synthetic sign-ins for practicing investigations.':c.message;
  $('coverage').hidden=demo||!c.coverage;$('coverage').textContent=c.coverage;
  const format=stamp=>stamp?time(stamp)+' UTC':'—';
  $('pollTimes').replaceChildren();
  if(!demo&&c.enabled){
    for(const [name,stamp] of [['Last attempt',c.lastPoll],['Last success',c.lastSuccess]]){
      const line=el('div');line.append(el('span',name),el('strong',format(stamp)));$('pollTimes').append(line);
    }
  }
  $('diagnostic').hidden=demo||!c.detail;$('raw').textContent=demo?'':c.detail;
  $('retry').hidden=demo||state!=='Error';
}
function showActivity(bins){
  const box=$('activity');
  if(!bins.length){
    box.replaceChildren(empty('No sign-in activity yet','Collect or import events to see the timeline.'));return;
  }
  const ns='http://www.w3.org/2000/svg';
  function svg(tag,attrs){const node=document.createElementNS(ns,tag);for(const [k,v] of Object.entries(attrs))node.setAttribute(k,v);return node;}
  function utc(t){return new Date(t*1000).toISOString().slice(11,16);}
  const peak=Math.max(1,...bins.map(b=>b.success+b.failure));
  const max=peak<=4?peak:Math.ceil(peak/4)*4;
  const graph=svg('svg',{viewBox:'0 0 600 98',role:'img','aria-label':'Sign-ins per ten minutes, latest two hours of evidence'});
  const summary=el('ul',undefined,'sr');
  for(const y of [10,46,82])graph.append(svg('line',{x1:30,y1:y,x2:597,y2:y,class:'guide'}));
  for(const [v,y] of [[max,13],[0,84]]){
    const label=svg('text',{x:1,y,class:'axis'});label.textContent=v;graph.append(label);
  }
  bins.forEach((b,i)=>{
    const total=b.success+b.failure;const label=utc(b.start)+' UTC · '+b.success+' successful, '+b.failure+' failed';
    summary.append(el('li',label));
    const g=svg('g',{}),tip=svg('title',{});tip.textContent=label;g.append(tip);
    let y=82;
    for(const name of ['success','failure']){
      const h=72*b[name]/max;y-=h;
      if(h)g.append(svg('rect',{x:35+i*47,y,width:28,height:h,rx:2,class:'bar-'+name}));
    }
    graph.append(g);
  });
  const dates=el('div',undefined,'axisdates'),first=new Date(bins[0].start*1000).toISOString().slice(0,10);
  dates.append(el('span',first+' · '+utc(bins[0].start)),el('span','10 min bins'),el('span',utc(bins.at(-1).start+600)+' UTC'));
  box.replaceChildren(graph,dates,summary);
}
async function overview(refreshCase=false){
  const seq=++s.overviewSeq,space=s.space;
  const data=await api('overview');
  if(seq!==s.overviewSeq||space!==s.space)return;
  s.alerts=data.alerts;s.rules=data.rules;
  $('total').textContent=data.counts.events.toLocaleString();$('failed').textContent=data.counts.failures.toLocaleString();
  $('open').textContent=s.alerts.filter(a=>a.active&&a.status==='Open').length;
  $('invest').textContent=s.alerts.filter(a=>a.active&&a.status==='Investigating').length;
  showCollector(data.collector,space==='demo');
  showActivity(data.activity);
  $('upload').disabled=space==='demo';
  if(!s.dirty)await queue(refreshCase);else paintCards();
  if(s.logs)await events();
}
function visible(){
  return s.alerts.filter(a=>s.scope==='prior'?!a.active:a.active&&(s.scope==='active'||a.status===s.scope));
}
function paintCards(){
  const list=visible(),size=18;s.queuePage=Math.min(Math.max(s.queuePage,0),Math.max(0,Math.ceil(list.length/size)-1));
  const buttons=list.slice(s.queuePage*size,(s.queuePage+1)*size).map(a=>{
    const rule=s.rules[a.rule],b=btn('',safe(async()=>{if(!discard())return;s.dirty=false;s.id=a.id;paintCards();await detail();}),'card');
    b.setAttribute('aria-current',String(s.id===a.id));
    const h=el('div',undefined,'cardtop');h.append(el('span',rule[1],'badge '+rule[1]),el('span',a.status,'id'));
    b.append(h,el('strong',rule[0]),el('div',a.host+' · '+(a.ip||'local sign-in'),'meta'));return b;
  });
  $('cards').replaceChildren(...(buttons.length?buttons:[el('p','No alerts in this queue.','empty')]));
  $('queuePager').hidden=list.length<=size;$('qpage').textContent=(s.queuePage+1)+' / '+Math.max(1,Math.ceil(list.length/size));
  $('qprev').disabled=s.queuePage===0;$('qnext').disabled=(s.queuePage+1)*size>=list.length;
}
async function queue(force=false){
  const list=visible(),old=s.id;
  if(!list.some(a=>a.id===s.id))s.id=list[0]?.id||null;
  paintCards();
  if(!s.id){
    ++s.caseSeq;
    const none=s.space==='work'&&$('total').textContent==='0';
    $('detail').replaceChildren(none?empty('Start with real evidence','Import a Windows Security XML export or launch the Windows collector. To see how triage works first, open the synthetic workspace.',btn('Open synthetic demo',safe(()=>changeSpace('demo')))):empty('No alert selected','Inspect the event explorer or change the queue filter.'));
  } else if(force||old!==s.id)await detail();
}
async function detail(){
  const id=s.id,space=s.space,seq=++s.caseSeq;
  $('detail').replaceChildren(el('p','Loading evidence…','empty'));
  const c=await api('case',{id});if(id!==s.id||space!==s.space||seq!==s.caseSeq)return;
  const top=el('div',undefined,'detailhead'),meta=el('div',undefined,'meta');
  meta.append(el('span',c.severity,'badge '+c.severity),el('span','TF-'+id.slice(0,10),'id'),el('span',c.active?c.status:'Superseded'));
  top.append(meta,el('h2',c.title),el('p',c.threshold));
  const ev=block('Trigger evidence');ev.append(eventTable(c.evidence));
  const review=block('Analyst decision');review.append(el('p',c.next));
  const form=el('div',undefined,'review'),status=el('select'),note=el('textarea',undefined,'note');
  status.id='status';for(const st of ['Open','Investigating','Closed · benign','Closed · escalated'])status.append(el('option',st));
  status.value=c.status;note.id='note';note.maxLength=4000;note.rows=3;note.value=c.note;
  note.placeholder='What did you verify, and what should happen next?';
  const statusLabel=el('label','Disposition');statusLabel.htmlFor='status';const noteLabel=el('label','Investigation note');noteLabel.htmlFor='note';
  const save=btn('Save decision',safe(async()=>{
    save.disabled=true;
    try{await api('review',{id},JSON.stringify({status:status.value,note:note.value,version:c.version}));
      if(s.id!==id||s.space!==space)return;
      s.dirty=false;await overview(true);toast('Decision saved to the case history.');
    }finally{save.disabled=false;}
  }),'primary');
  const dirty=()=>{s.dirty=status.value!==c.status||note.value!==c.note;save.disabled=!s.dirty;};
  save.disabled=true;note.oninput=dirty;status.onchange=dirty;
  const actions=el('div',undefined,'actions');
  actions.append(save,btn('Export saved case',safe(async()=>{
    if(s.dirty){toast('Save your edits before exporting.');return;}
    const data=await api('case',{id}),a=el('a');
    const url=URL.createObjectURL(new Blob([JSON.stringify({application:'Tracefold SOC',exportedAt:new Date().toISOString(),...data},null,2)],{type:'application/json'}));
    a.href=url;a.download='Tracefold-'+id.slice(0,10)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  })));
  form.append(statusLabel,status,noteLabel,note,actions);review.append(form);
  const history=block('Decision history');
  if(!c.history.length)history.append(el('p','No decisions recorded.'));
  for(const h of c.history.slice().reverse()){
    const item=el('div',undefined,'historyitem');item.append(el('strong',h.status),el('div',time(h.at)+' UTC · revision '+h.version,'source-ref'),el('p',h.note));history.append(item);
  }
  $('detail').replaceChildren(top,ev,review,history);
}
async function events(){
  const seq=++s.eventSeq,space=s.space;
  const d=await api('events',{q:$('search').value,page:s.page});
  if(seq!==s.eventSeq||space!==s.space)return;
  s.page=d.page;$('rows').replaceChildren(d.rows.length?eventTable(d.rows):empty('No matching events','Try another search or import a log.'));
  $('page').textContent=d.count+' events · Page '+(s.page+1)+' of '+Math.max(1,Math.ceil(d.count/50));
  $('prev').disabled=!s.page;$('next').disabled=(s.page+1)*50>=d.count;
}
async function changeSpace(space){
  if(!discard()){$('space').value=s.space;return;}
  s.dirty=false;s.space=space;$('space').value=space;s.id=null;s.page=0;s.scope='active';s.queuePage=0;$('search').value='';$('filter').value='active';
  await overview(true);
}
function switchTab(logs){
  s.logs=logs;$('queue').hidden=logs;$('logs').hidden=!logs;$('alertTab').setAttribute('aria-pressed',String(!logs));$('logTab').setAttribute('aria-pressed',String(logs));
  if(logs)safe(events)();
}
$('space').onchange=safe(()=>changeSpace($('space').value));
$('refresh').onclick=safe(async()=>{await overview(!s.dirty);toast('Workspace refreshed.');});
$('upload').onclick=()=>{$('file').value='';$('importResult').textContent='';$('importer').showModal();};
$('retry').onclick=safe(async()=>{
  $('retry').disabled=true;
  try{
    await api('retry',{},'{}');toast('Collection retry requested.');
    setTimeout(safe(()=>overview()),1200);
  }finally{setTimeout(()=>{$('retry').disabled=false;},1800);}
});
$('dismiss').onclick=()=>$('importer').close();
$('submitFile').onclick=async()=>{
  const f=$('file').files[0];if(!f){$('importResult').textContent='Choose a file first.';return;}
  if(f.size>4194304){$('importResult').textContent='File exceeds 4 MiB.';return;}
  $('submitFile').disabled=true;
  try{
    const d=await api('import',{name:f.name,kind:/\.xml$/i.test(f.name)?'xml':'jsonl'},f,'application/octet-stream');
    $('importResult').textContent=d.added+' added · '+d.duplicates+' duplicates · '+d.ignored+' unrelated · '+d.skipped+' invalid. '+d.warnings.join('\n');
    await overview();
  }catch(e){$('importResult').textContent=e.message;}finally{$('submitFile').disabled=false;}
};
$('filter').onchange=safe(async()=>{if(!discard()){$('filter').value=s.scope;return;}s.dirty=false;s.scope=$('filter').value;s.queuePage=0;await queue(true);});
$('qprev').onclick=()=>{s.queuePage--;paintCards();};$('qnext').onclick=()=>{s.queuePage++;paintCards();};
$('alertTab').onclick=()=>switchTab(false);$('logTab').onclick=()=>switchTab(true);
$('search').oninput=()=>{s.page=0;clearTimeout(events.t);events.t=setTimeout(safe(events),180);};
$('prev').onclick=safe(()=>{s.page--;return events();});$('next').onclick=safe(()=>{s.page++;return events();});
window.addEventListener('beforeunload',e=>{if(s.dirty){e.preventDefault();e.returnValue='';}});
safe(()=>overview(true))();setInterval(safe(()=>{if(!document.hidden&&!$('importer').open)return overview();}),15000);
