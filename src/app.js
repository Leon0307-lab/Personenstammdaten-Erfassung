'use strict';
const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtD=d=>/^\d{4}-\d\d-\d\d$/.test(d||'')?d.split('-').reverse().join('.'):(d||'');
const fmtT=t=>new Date(t).toLocaleString('de-DE',{dateStyle:'medium',timeStyle:'short'});
function toast(m,err){const t=$('#toast');t.textContent=m;t.className=err?'err':'';t.style.display='block';clearTimeout(toast.h);toast.h=setTimeout(()=>t.style.display='none',err?6000:3000)}

/* ---------- Felder ---------- */
// [Schlüssel, Bezeichnung, Typ/Optionen, Pflicht]
const GROUPS=[
 ['Personalien',[['anrede','Anrede',['','Frau','Herr','Divers']],['titel','Titel'],['name','Name','text',1],['vorname','Vorname(n)','text',1],['geburtsname','Geburtsname'],['gebdat','Geburtsdatum','date',1],['gebort','Geburtsort'],['staat','Staatsangehörigkeit'],['geschlecht','Geschlecht',['','weiblich','männlich','divers']],['familienstand','Familienstand',['','ledig','verheiratet','eingetr. Partnerschaft','geschieden','verwitwet']],['groesse','Größe (cm)','number'],['augen','Augenfarbe'],['beruf','Beruf']]],
 ['Anschrift und Kontakt',[['strasse','Straße','text',1],['hausnr','Hausnummer','text',1],['plz','PLZ','text',1],['ort','Wohnort','text',1],['land','Land'],['telefon','Telefon','tel'],['mobil','Mobil','tel'],['email','E-Mail','email'],['notname','Notfallkontakt'],['nottel','Notfall-Telefon','tel']]],
 ['Ausweisdokument',[['ausweisart','Ausweisart',['','Personalausweis','Reisepass','Aufenthaltstitel','Führerschein','Sonstiges']],['ausweisnr','Ausweis-ID / Nummer','text',1],['behoerde','Ausstellende Behörde'],['ausgestellt','Ausgestellt am','date'],['gueltig','Gültig bis','date'],['bemerkung','Bemerkung (max. 120 Zeichen)']]]
];
const FIELDS=GROUPS.flatMap(g=>g[1]);
const FNAMES=['Daumen','Zeigefinger','Mittelfinger','Ringfinger','Kleiner Finger'];
const FINGERS=['R','L'].flatMap(h=>FNAMES.map((n,i)=>[h+(i+1),(h==='R'?'Rechts: ':'Links: ')+n]));
const METHODS=['Farbpad direkt auf den Ausdruck','Farbpad, abfotografiert/eingescannt','Fingerabdruckscanner (Bilddatei)'];

/* ---------- Speicher (IndexedDB) ---------- */
let db;
const req=r=>new Promise((ok,no)=>{r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
async function openDB(){const r=indexedDB.open('psd-erfassung',1);r.onupgradeneeded=()=>{r.result.createObjectStore('users',{keyPath:'empNo'});r.result.createObjectStore('records',{keyPath:'id'});r.result.createObjectStore('meta')};db=await req(r)}
const store=(n,m='readonly')=>db.transaction(n,m).objectStore(n);
const dbAll=n=>req(store(n).getAll()), dbGet=(n,k)=>req(store(n).get(k));
function done(tx){return new Promise((ok,no)=>{tx.oncomplete=()=>ok();tx.onerror=tx.onabort=()=>no(tx.error)})}
async function dbPut(n,v,k){const tx=db.transaction(n,'readwrite');k===undefined?tx.objectStore(n).put(v):tx.objectStore(n).put(v,k);await done(tx)}

/* ---------- Verschlüsselung ---------- */
const te=new TextEncoder(), td=new TextDecoder();
const b64=u=>{let s='';u=new Uint8Array(u);for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode(...u.subarray(i,i+32768));return btoa(s)};
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const ITER=600000;
async function pinKey(pin,salt){const base=await crypto.subtle.importKey('raw',te.encode(pin),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(key,bytes){const iv=crypto.getRandomValues(new Uint8Array(12));return{iv:b64(iv),ct:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,bytes))}}
const unseal=(key,o)=>crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(o.iv)},key,unb64(o.ct));
const enc=obj=>seal(S.key,te.encode(JSON.stringify(obj)));
const dec=async o=>JSON.parse(td.decode(await unseal(S.key,o)));
const importDK=raw=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
async function sha256(s){return[...new Uint8Array(await crypto.subtle.digest('SHA-256',te.encode(s)))].map(b=>b.toString(16).padStart(2,'0')).join('')}

const S={user:null,key:null,raw:null,tab:'erfassen',form:null,dirty:false,search:''};
const emptyForm=()=>({pid:null,data:{land:'Deutschland'},photo:'',sig1:'',sig2:'',handL:'',handR:'',fingers:{},method:METHODS[0],fnote:'',consent:false,imgDate:''});

async function makeUser(empNo,pin,profile){
 const salt=crypto.getRandomValues(new Uint8Array(16)),k=await pinKey(pin,salt);
 await dbPut('users',{empNo,salt:b64(salt),wrapped:await seal(k,S.raw),profile:await enc(profile)});
}
async function checkPin(empNo,pin){
 const u=await dbGet('users',empNo); if(!u)return null;
 try{return{u,raw:new Uint8Array(await unseal(await pinKey(pin,unb64(u.salt)),u.wrapped))}}catch{return null}
}
let fails=0,blockedUntil=0;
async function verify(empNo,pin){
 if(Date.now()<blockedUntil){toast('Zu viele Fehlversuche. Bitte kurz warten.',true);return null}
 const r=await checkPin(empNo,pin);
 if(r){fails=0;return r}
 if(++fails>=5){blockedUntil=Date.now()+60000;fails=0}
 toast('Mitarbeiternummer oder PIN falsch.',true);return null;
}
const pinInput=(id,label)=>`<label>${label}<input id="${id}" type="password" inputmode="numeric" maxlength="6" pattern="\\d{6}" autocomplete="off" required></label>`;
const validPin=p=>/^\d{6}$/.test(p);

/* ---------- Anmeldung ---------- */
async function showLogin(){
 const first=(await dbAll('users')).length===0;
 $('#app').innerHTML=`<form class="login"><img src="${LOGO}" alt="Avdija IT & Digitalservice">
 <h1>${first?'Ersten Erfasser anlegen':'Anmeldung'}</h1>
 <label>Mitarbeiternummer<input id="lno" required autocomplete="off"></label>
 ${first?'<label>Name<input id="ln" required></label><label>Vorname<input id="lv" required></label>':''}
 ${pinInput('lp','PIN (6 Ziffern)')}${first?pinInput('lp2','PIN wiederholen'):''}
 <button class="btn primary">${first?'Anlegen und starten':'Anmelden'}</button>
 ${first?'<p class="hint">Ohne PIN sind die Daten nicht wiederherstellbar. Es gibt keine Zurücksetzen-Funktion. Lege später einen zweiten Erfasser als Reserve an.</p><p><button type="button" class="btn small" id="imp">Sicherung einspielen</button></p>':''}</form>`;
 if(first)$('#imp').onclick=importBackup;
 $('form').onsubmit=async e=>{e.preventDefault();
  const no=$('#lno').value.trim(),pin=$('#lp').value;
  if(first){
   if(!validPin(pin))return toast('Die PIN muss genau 6 Ziffern haben.',true);
   if(pin!==$('#lp2').value)return toast('Die PINs stimmen nicht überein.',true);
   S.raw=crypto.getRandomValues(new Uint8Array(32));S.key=await importDK(S.raw);
   await makeUser(no,pin,{name:$('#ln').value.trim(),vorname:$('#lv').value.trim()});
  }
  const r=await verify(no,pin); if(!r)return;
  S.raw=r.raw;S.key=await importDK(r.raw);S.user={empNo:no,...await dec(r.u.profile)};
  S.form=emptyForm();S.tab=S.user.signature?'erfassen':'profil';render();
  if(!S.user.signature)toast('Bitte zuerst dein Profil ausfüllen und unterschreiben.');
 };
}
function logout(force){
 if(!force&&S.dirty&&!confirm('Nicht gespeicherte Eingaben gehen verloren. Abmelden?'))return;
 location.reload();
}

/* Sperre nach 10 Minuten Inaktivität, Eingaben bleiben erhalten */
let last=Date.now();
['pointerdown','keydown'].forEach(ev=>addEventListener(ev,()=>last=Date.now(),true));
setInterval(()=>{if(S.user&&Date.now()-last>600000&&!$('#lock')){
 closePreview();$('#mx')?.click();
 $('#app').style.visibility='hidden';
 $('#modal').innerHTML=`<form class="box" id="lock"><h1>Gesperrt</h1>${pinInput('kp','PIN von '+esc(S.user.empNo))}<button class="btn primary">Entsperren</button> <button type="button" class="btn" id="kout">Abmelden</button></form>`;
 $('#kout').onclick=()=>logout();
 $('#lock').onsubmit=async e=>{e.preventDefault();if(await verify(S.user.empNo,$('#kp').value)){$('#modal').innerHTML='';$('#app').style.visibility='';last=Date.now()}};
}},5000);
addEventListener('beforeunload',e=>{if(S.dirty){e.preventDefault();e.returnValue=''}});

/* ---------- Oberfläche ---------- */
const TABS=[['erfassen','Personendaten'],['bio','Unterschrift & Abdrücke'],['akten','Akten & Reports'],['profil','Mein Profil'],['system','System']];
function render(){
 $('#app').innerHTML=`<header><img src="${LOGO}" alt="Avdija IT & Digitalservice">
 <nav>${TABS.map(([k,l])=>`<button class="tab ${S.tab===k?'on':''}" data-tab="${k}">${l}</button>`).join('')}</nav>
 <div class="who">${esc(S.user.vorname)} ${esc(S.user.name)} · Nr. ${esc(S.user.empNo)}<br><button class="btn small" id="out">Abmelden</button></div></header>
 <main><div class="panel" id="view"></div></main>`;
 $$('[data-tab]').forEach(b=>b.onclick=()=>{S.tab=b.dataset.tab;render()});
 $('#out').onclick=()=>logout();
 ({erfassen:viewData,bio:viewBio,akten:viewFiles,profil:viewProfile,system:viewSystem})[S.tab]($('#view'));
}
const formTitle=()=>S.form.pid?`Daten aktualisieren: ${esc(S.form.pid)}`:'Neue Person erfassen';
const formActions=()=>`<div class="actions"><button class="btn primary" id="save">Speichern und mit PIN bestätigen</button><button class="btn" id="clear">Maske leeren</button><span class="hint">* Pflichtfeld</span></div>`;
function bindActions(){
 $('#save').onclick=save;
 $('#clear').onclick=()=>{if(S.dirty&&!confirm('Alle Eingaben verwerfen?'))return;S.form=emptyForm();S.dirty=false;S.tab='erfassen';render()};
}
function inputFor([k,l,t='text',m],val){
 const lab=l+(m?' *':'');
 if(Array.isArray(t))return`<label>${lab}<select data-f="${k}">${t.map(o=>`<option ${o===val?'selected':''}>${o}</option>`).join('')}</select></label>`;
 return`<label>${lab}<input data-f="${k}" type="${t}" value="${esc(val)}" maxlength="${k==='bemerkung'?120:60}" autocomplete="off"></label>`;
}
function dropHTML(key,label,val){return`<div class="drop"><b>${label}</b><div class="view">${val?`<img src="${esc(val)}" alt="">`:'kein Bild'}</div>
 <label class="btn small" style="display:inline-block">Foto/Datei<input type="file" accept="image/*" data-img="${key}" hidden></label>
 ${val?`<button class="btn small danger" data-del="${key}">Löschen</button>`:''}</div>`}
const getImg=k=>k.startsWith('F:')?S.form.fingers[k.slice(2)]||'':S.form[k];
const setImg=(k,v)=>{k.startsWith('F:')?S.form.fingers[k.slice(2)]=v:S.form[k]=v;S.dirty=true;if(v)S.form.imgDate=new Date().toISOString()};
function readImage(file,max=1000){return new Promise((ok,no)=>{
 const url=URL.createObjectURL(file),i=new Image();
 i.onload=()=>{const f=Math.min(1,max/Math.max(i.width,i.height)),c=document.createElement('canvas');c.width=Math.round(i.width*f);c.height=Math.round(i.height*f);
  const x=c.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);x.drawImage(i,0,0,c.width,c.height);URL.revokeObjectURL(url);ok(c.toDataURL('image/jpeg',.85))};
 i.onerror=()=>{URL.revokeObjectURL(url);no()};i.src=url})}
function bindDrops(){
 $$('[data-img]').forEach(inp=>inp.onchange=async()=>{if(!inp.files[0])return;try{setImg(inp.dataset.img,await readImage(inp.files[0]));render()}catch{toast('Format nicht lesbar. Bitte JPG, PNG oder BMP verwenden.',true)}});
 $$('[data-del]').forEach(b=>b.onclick=()=>{setImg(b.dataset.del,'');render()});
}
function signaturePad(canvas,value,onChange){
 canvas.width=800;canvas.height=200;const x=canvas.getContext('2d');
 x.lineWidth=3;x.lineCap=x.lineJoin='round';x.strokeStyle='#0b1f5c';
 if(value){const i=new Image();i.onload=()=>x.drawImage(i,0,0);i.src=value}
 let down=false;
 const pos=e=>{const r=canvas.getBoundingClientRect();return[(e.clientX-r.left)*800/r.width,(e.clientY-r.top)*200/r.height]};
 canvas.onpointerdown=e=>{down=true;canvas.setPointerCapture(e.pointerId);x.beginPath();x.moveTo(...pos(e))};
 canvas.onpointermove=e=>{if(down){x.lineTo(...pos(e));x.stroke()}};
 canvas.onpointerup=canvas.onpointercancel=()=>{if(down){down=false;onChange(canvas.toDataURL('image/png'))}};
 return()=>{x.clearRect(0,0,800,200);onChange('')};
}

function viewData(v){
 const f=S.form;
 v.innerHTML=`<h1>${formTitle()}</h1>`+GROUPS.map(([t,fs])=>`<h2>${t}</h2><div class="grid">${fs.map(x=>inputFor(x,f.data[x[0]]||'')).join('')}</div>`).join('')
 +`<h2>Lichtbild</h2><div class="drops">${dropHTML('photo','Passfoto',f.photo)}</div>`+formActions();
 $$('[data-f]',v).forEach(el=>el.oninput=()=>{f.data[el.dataset.f]=el.value;S.dirty=true});
 bindDrops();bindActions();
}
function viewBio(v){
 const f=S.form;
 v.innerHTML=`<h1>${formTitle()}</h1>
 <h2>Einwilligung</h2><label class="check"><input type="checkbox" id="consent" ${f.consent?'checked':''}> Die Person wurde über Zweck, Speicherung und Löschung informiert und willigt ausdrücklich in die Erfassung von Unterschrift, Hand- und Fingerabdrücken ein (Art. 9 Abs. 2 a DSGVO). *</label>
 <h2>Unterschriftsprobe 1 *</h2><canvas class="pad" id="s1"></canvas><button class="btn small" id="c1">Neu</button>
 <h2>Unterschriftsprobe 2</h2><canvas class="pad" id="s2"></canvas><button class="btn small" id="c2">Neu</button>
 <h2>Handabdrücke (Foto)</h2><div class="drops two">${dropHTML('handL','Linke Hand',f.handL)}${dropHTML('handR','Rechte Hand',f.handR)}</div>
 <h2>Fingerabdrücke</h2><div class="grid"><label>Verfahren<select id="method">${METHODS.map(m=>`<option ${m===f.method?'selected':''}>${m}</option>`).join('')}</select></label>
 <label>Hinweis (z. B. Finger verletzt/fehlt)<input id="fnote" maxlength="80" value="${esc(f.fnote)}"></label></div>
 <p class="hint">Scanner: Bild in der Scanner-Software speichern (PNG/JPG/BMP) und beim jeweiligen Finger auswählen. Farbpad direkt: Felder leer lassen und auf das ausgedruckte Blatt drücken.</p>
 ${['R','L'].map(h=>`<p><b>${h==='R'?'Rechte':'Linke'} Hand</b></p><div class="drops five">${FNAMES.map((n,i)=>dropHTML('F:'+h+(i+1),n,f.fingers[h+(i+1)]||'')).join('')}</div>`).join('')}`+formActions();
 $('#consent').onchange=e=>{f.consent=e.target.checked;S.dirty=true};
 const set=k=>d=>{f[k]=d;S.dirty=true};
 $('#c1').onclick=signaturePad($('#s1'),f.sig1,set('sig1'));
 $('#c2').onclick=signaturePad($('#s2'),f.sig2,set('sig2'));
 $('#method').onchange=e=>{f.method=e.target.value;S.dirty=true};
 $('#fnote').oninput=e=>{f.fnote=e.target.value;S.dirty=true};
 bindDrops();bindActions();
}

/* ---------- Speichern ---------- */
function askPin(title,text){return new Promise(res=>{
 $('#modal').innerHTML=`<form class="box"><h1>${title}</h1><p>${text}</p>${pinInput('mp','Deine PIN')}<button class="btn primary">Bestätigen</button> <button type="button" class="btn" id="mx">Abbrechen</button></form>`;
 $('#mp').focus();
 const close=v=>{$('#modal').innerHTML='';res(v)};
 $('#mx').onclick=()=>close(false);
 $('#modal form').onsubmit=async e=>{e.preventDefault();if(await verify(S.user.empNo,$('#mp').value))close(true)};
})}
async function heads(){const all=await dbAll('records');return Promise.all(all.map(async r=>({id:r.id,...await dec(r.head)})))}
async function loadRecord(id){return dec((await dbGet('records',id)).body)}
async function nextNumber(){
 const year=new Date().getFullYear();
 return new Promise((ok,no)=>{const tx=db.transaction('meta','readwrite'),s=tx.objectStore('meta'),g=s.get('seq'+year);let n;
  g.onsuccess=()=>{n=(g.result||0)+1;s.put(n,'seq'+year)};
  tx.oncomplete=()=>ok(`P-${year}-${String(n).padStart(4,'0')}`);tx.onerror=()=>no(tx.error)});
}
let saving=false;
async function save(){
 if(saving)return;
 const f=S.form;
 const missing=FIELDS.filter(x=>x[3]&&!(f.data[x[0]]||'').trim()).map(x=>x[1]);
 if(!f.consent)missing.push('Einwilligung');
 if(!f.sig1)missing.push('Unterschriftsprobe 1');
 if(missing.length)return toast('Es fehlt: '+missing.join(', '),true);
 if(!S.user.signature){S.tab='profil';render();return toast('Bitte zuerst in „Mein Profil“ deine Unterschrift hinterlegen.',true)}
 saving=true;
 try{
  if(!await askPin('Erfassung unterzeichnen','Mit der PIN bestätigst du die Richtigkeit. Deine hinterlegte Unterschrift kommt auf das Protokoll.'))return;
  const prev=f.pid?(await heads()).filter(h=>h.pid===f.pid).sort((a,b)=>b.version-a.version)[0]:null;
  const old=prev?await loadRecord(prev.id):null;
  const pid=f.pid||await nextNumber(),version=prev?prev.version+1:1,id=`${pid}-V${String(version).padStart(2,'0')}`;
  const changes=[];
  if(old){
   FIELDS.forEach(([k,l,t])=>{const a=old.data[k]||'',b=f.data[k]||'';if(a!==b)changes.push([l,t==='date'?fmtD(a):a,t==='date'?fmtD(b):b])});
   [['photo','Passfoto'],['handL','Handabdruck links'],['handR','Handabdruck rechts']].forEach(([k,l])=>{if(old[k]!==f[k])changes.push([l,old[k]?'vorhanden':'–',f[k]?'neu':'entfernt'])});
   FINGERS.forEach(([k,l])=>{const a=old.fingers[k]||'',b=f.fingers[k]||'';if(a!==b)changes.push([l,a?'vorhanden':'–',b?'neu':'entfernt'])});
  }
  const {signature,...prof}=S.user;
  const rec={id,pid,version,at:new Date().toISOString(),data:{...f.data},photo:f.photo,sig1:f.sig1,sig2:f.sig2,handL:f.handL,handR:f.handR,fingers:{...f.fingers},method:f.method,fnote:f.fnote,imgDate:f.imgDate,consent:true,erfasser:{...prof,signature},changes};
  rec.hash=await sha256(JSON.stringify(rec));
  const row={id,head:await enc({pid,version,at:rec.at,name:rec.data.name,vorname:rec.data.vorname,gebdat:rec.data.gebdat,by:S.user.empNo}),body:await enc(rec)};
  const tx=db.transaction('records','readwrite');tx.objectStore('records').add(row);await done(tx);
  S.dirty=false;S.form=emptyForm();S.tab='akten';S.search=pid;render();toast('Gespeichert: '+id);
 }catch(e){console.error(e);toast('Speichern fehlgeschlagen: '+(e&&e.message||e),true)}
 finally{saving=false}
}

/* ---------- Akten ---------- */
async function viewFiles(v){
 v.innerHTML=`<h1>Akten & Reports</h1><label>Suchen (Name, Vorname, Personennummer oder Barcode scannen)<input id="q" value="${esc(S.search)}"></label><div id="list">Lade …</div>`;
 const all=await heads();
 const draw=()=>{
  const q=S.search.trim().toLowerCase().replace(/-v\d+$/,'');
  const persons={};all.forEach(h=>(persons[h.pid]??=[]).push(h));
  const html=Object.values(persons).map(l=>l.sort((a,b)=>b.version-a.version))
   .filter(l=>!q||`${l[0].pid} ${l[0].name} ${l[0].vorname} ${l[0].name}`.toLowerCase().includes(q))
   .sort((a,b)=>b[0].at.localeCompare(a[0].at))
   .map(l=>`<h2>${esc(l[0].name)}, ${esc(l[0].vorname)} · geb. ${fmtD(l[0].gebdat)} · ${esc(l[0].pid)}</h2>
    <button class="btn primary small" data-upd="${esc(l[0].id)}">Daten aktualisieren</button> <button class="btn danger small" data-rm="${esc(l[0].pid)}">Person löschen</button>
    <div style="overflow-x:auto"><table><tr><th>Stand</th><th>Erfasst am</th><th>Erfasser</th><th>Reports</th></tr>${l.map((h,i)=>`<tr><td>V${h.version}${i?'':' (aktuell)'}</td><td>${fmtT(h.at)}</td><td>${esc(h.by)}</td>
    <td><button class="btn small" data-sheet="${esc(h.id)}">Datenblatt</button> <button class="btn small" data-prot="${esc(h.id)}">Erfassungsprotokoll</button></td></tr>`).join('')}</table></div>`).join('');
  $('#list').innerHTML=html||'<p class="hint">Keine Akten gefunden.</p>';
  $$('[data-sheet]').forEach(b=>b.onclick=async()=>preview(sheet(await loadRecord(b.dataset.sheet)),'Datenblatt_'+b.dataset.sheet));
  $$('[data-prot]').forEach(b=>b.onclick=async()=>preview(protocol(await loadRecord(b.dataset.prot)),'Protokoll_'+b.dataset.prot));
  $$('[data-upd]').forEach(b=>b.onclick=async()=>{
   if(S.dirty&&!confirm('Nicht gespeicherte Eingaben verwerfen?'))return;
   const r=await loadRecord(b.dataset.upd);
   S.form={...emptyForm(),pid:r.pid,data:{...r.data},photo:r.photo,handL:r.handL,handR:r.handR,fingers:{...r.fingers},method:r.method,fnote:r.fnote,imgDate:r.imgDate};
   S.dirty=false;S.tab='erfassen';render();toast('Daten übernommen. Einwilligung und Unterschrift bitte neu erfassen.');
  });
  $$('[data-rm]').forEach(b=>b.onclick=async()=>{
   const pid=b.dataset.rm;
   if(!await askPin('Person endgültig löschen',`Alle Stände von ${esc(pid)} werden unwiderruflich gelöscht.`))return;
   const tx=db.transaction('records','readwrite');all.filter(h=>h.pid===pid).forEach(h=>tx.objectStore('records').delete(h.id));await done(tx);
   if(S.form.pid===pid){S.form=emptyForm();S.dirty=false}
   render();toast('Gelöscht.');
  });
 };
 $('#q').oninput=e=>{S.search=e.target.value;draw()};
 draw();
}

/* ---------- Profil & System ---------- */
const PROFILE=[['name','Name'],['vorname','Vorname'],['email','E-Mail','email'],['telefon','Telefon','tel'],['funktion','Funktion / Abteilung'],['firma','Firma'],['anschrift','Anschrift']];
function viewProfile(v){
 let sig=S.user.signature||'';
 v.innerHTML=`<h1>Mein Profil (Erfasser)</h1><div class="grid"><label>Mitarbeiternummer<input value="${esc(S.user.empNo)}" disabled></label>
 ${PROFILE.map(([k,l,t='text'])=>`<label>${l}<input data-p="${k}" type="${t}" maxlength="70" value="${esc(S.user[k]||(k==='firma'?'Avdija IT & Digitalservice':''))}"></label>`).join('')}</div>
 <h2>Meine Unterschrift</h2><canvas class="pad" id="ps"></canvas><button class="btn small" id="pc">Neu</button>
 <div class="actions"><button class="btn primary" id="psave">Profil speichern</button></div>
 <h2>PIN ändern</h2><form id="pinf" class="grid">${pinInput('o','Alte PIN')}${pinInput('n','Neue PIN')}${pinInput('n2','Neue PIN wiederholen')}<div><button class="btn">PIN ändern</button></div></form>`;
 $('#pc').onclick=signaturePad($('#ps'),sig,d=>sig=d);
 const profileOf=u=>{const{empNo,...p}=u;return p};
 $('#psave').onclick=async()=>{
  $$('[data-p]').forEach(i=>S.user[i.dataset.p]=i.value.trim());S.user.signature=sig;
  const u=await dbGet('users',S.user.empNo);u.profile=await enc(profileOf(S.user));await dbPut('users',u);
  render();toast('Profil gespeichert.');
 };
 $('#pinf').onsubmit=async e=>{e.preventDefault();
  const n=$('#n').value;
  if(!validPin(n)||n!==$('#n2').value)return toast('Neue PIN: 6 Ziffern, beide Eingaben gleich.',true);
  if(!await verify(S.user.empNo,$('#o').value))return;
  await makeUser(S.user.empNo,n,profileOf(S.user));e.target.reset();toast('PIN geändert.');
 };
}
function viewSystem(v){
 v.innerHTML=`<h1>System</h1><h2>Datensicherung</h2><p>Alle Daten liegen nur in diesem Browser auf diesem Gerät. Wird der Browserspeicher gelöscht, sind sie weg.</p>
 <button class="btn primary" id="exp">Sicherung herunterladen (verschlüsselt)</button> <button class="btn danger" id="imp">Sicherung einspielen</button>
 <h2>Weiteren Erfasser anlegen</h2><form id="nu" class="grid"><label>Mitarbeiternummer<input id="uno" required></label><label>Name<input id="un" required></label><label>Vorname<input id="uv" required></label>${pinInput('up','Start-PIN')}<div><button class="btn">Anlegen</button></div></form>
 <p class="hint">Jeder angelegte Erfasser kann alle Akten lesen und löschen.</p>`;
 $('#exp').onclick=async()=>{
  const keys=await req(store('meta').getAllKeys()),vals=await dbAll('meta');
  const blob=new Blob([JSON.stringify({app:'psd',users:await dbAll('users'),records:await dbAll('records'),meta:keys.map((k,i)=>[k,vals[i]])})],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`Sicherung_${new Date().toISOString().slice(0,10)}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
 };
 $('#imp').onclick=importBackup;
 $('#nu').onsubmit=async e=>{e.preventDefault();
  const no=$('#uno').value.trim(),pin=$('#up').value;
  if(!validPin(pin))return toast('Die PIN muss genau 6 Ziffern haben.',true);
  if(await dbGet('users',no))return toast('Diese Mitarbeiternummer gibt es schon.',true);
  await makeUser(no,pin,{name:$('#un').value.trim(),vorname:$('#uv').value.trim()});e.target.reset();toast('Erfasser angelegt.');
 };
}
function importBackup(){
 const i=document.createElement('input');i.type='file';i.accept='.json';
 i.onchange=async()=>{
  try{
   const d=JSON.parse(await i.files[0].text());
   if(d.app!=='psd'||!d.users?.length||!Array.isArray(d.records)||!Array.isArray(d.meta))throw 0;
   if(!confirm('Alle Daten in diesem Browser werden durch die Sicherung ersetzt. Fortfahren?'))return;
   const tx=db.transaction(['users','records','meta'],'readwrite');
   ['users','records','meta'].forEach(n=>tx.objectStore(n).clear());
   d.users.forEach(u=>tx.objectStore('users').put(u));d.records.forEach(r=>tx.objectStore('records').put(r));d.meta.forEach(([k,v])=>tx.objectStore('meta').put(v,k));
   await done(tx);S.dirty=false;location.reload();
  }catch{toast('Keine gültige Sicherungsdatei.',true)}
 };
 i.click();
}

/* ---------- Barcode Code 128 (Zeichensatz B) ---------- */
const C128='212222 222122 222221 121223 121322 131222 122213 122312 132212 221213 221312 231212 112232 122132 122231 113222 123122 123221 223211 221132 221231 213212 223112 312131 311222 321122 321221 312212 322112 322211 212123 212321 232121 111323 131123 131321 112313 132113 132311 211313 231113 231311 112133 112331 132131 113123 113321 133121 313121 211331 231131 213113 213311 213131 311123 311321 331121 312113 312311 332111 314111 221411 431111 111224 111422 121124 121421 141122 141221 112214 112412 122114 122411 142112 142211 241211 221114 413111 241112 134111 111242 121142 121241 114212 124112 124211 411212 421112 421211 212141 214121 412121 111143 111341 131141 114113 114311 411113 411311 113141 114131 311141 411131 211412 211214 211232 2331112'.split(' ');
function barcode(text){
 const codes=[104,...[...text].map(c=>c.charCodeAt(0)-32)];
 codes.push(codes.reduce((s,c,i)=>s+c*(i||1),0)%103,106);
 let x=10,bars='';
 codes.forEach(c=>[...C128[c]].forEach((w,i)=>{if(i%2===0)bars+=`<rect x="${x}" width="${w}" height="40"/>`;x+=+w}));
 return`<svg viewBox="0 0 ${x+10} 40" preserveAspectRatio="none" shape-rendering="crispEdges" data-codes="${codes.join(',')}">${bars}</svg>`;
}

/* ---------- Reports ---------- */
const pageHead=(r,title)=>`<div class="ph"><img src="${LOGO}" alt=""><div class="t"><b>${title}</b><span>Stand V${r.version} vom ${fmtT(r.at)}<br>VERTRAULICH – personenbezogene Daten</span></div><div class="bc">${barcode(r.id)}${esc(r.id)}</div></div>`;
const pageFoot=r=>`<div class="pf"><span>Avdija IT & Digitalservice</span><span>Prüfsumme ${r.hash.slice(0,16)}</span><span>${esc(r.id)}</span></div>`;
const val=(r,k)=>{const f=FIELDS.find(x=>x[0]===k);return f[2]==='date'?fmtD(r.data[k]):r.data[k]||''};
const cell=(label,v,cls='')=>`<div class="cell ${cls}"><small>${label}</small><span class="${String(v).length>34?'long':String(v).length>24?'mid':''}">${esc(v)}</span></div>`;
const cells=(r,keys,wide={})=>keys.map(k=>cell(FIELDS.find(x=>x[0]===k)[1].replace(/ \(max.*/,''),val(r,k),wide[k]||'')).join('');
const frame=(label,img)=>`<div class="fr"><i>${label}</i><div>${img?`<img src="${esc(img)}" alt="">`:''}</div></div>`;
function sheet(r){
 return`<div class="page">${pageHead(r,'Personenstammdatenblatt')}
 <div class="sh">PERSONALIEN</div><div class="top"><div class="cells">${cells(r,GROUPS[0][1].map(x=>x[0]),{beruf:'span3'})}</div><div class="photo">${r.photo?`<img src="${esc(r.photo)}" alt="">`:'Lichtbild'}</div></div>
 <div class="sh">ANSCHRIFT UND KONTAKT</div><div class="cells c4">${cells(r,['strasse','hausnr','plz','ort','land','telefon','mobil','email','notname','nottel'],{strasse:'span2',email:'span2'})}</div>
 <div class="sh">AUSWEISDOKUMENT</div><div class="cells c4">${cells(r,GROUPS[2][1].map(x=>x[0]),{behoerde:'span2',bemerkung:'span2'})}</div>
 <div class="sh">HANDABDRÜCKE</div><div class="hands">${frame('Linke Hand',r.handL)}${frame('Rechte Hand',r.handR)}</div>
 <div class="sh">FINGERABDRÜCKE · ${esc(r.method)}${r.fnote?' · '+esc(r.fnote):''}</div>
 ${['R','L'].map(h=>`<div class="fingers">${FNAMES.map((n,i)=>frame((h==='R'?'R · ':'L · ')+n,r.fingers[h+(i+1)])).join('')}</div>`).join('')}
 <div class="sh">UNTERSCHRIFTSPROBE</div><div class="consent">Ich bestätige die Richtigkeit meiner Angaben und willige in die Erfassung und Speicherung meiner Unterschrift sowie meiner Hand- und Fingerabdrücke ein. Die Einwilligung kann ich jederzeit für die Zukunft widerrufen.</div>
 <div class="sigs">${frame('Unterschrift 1 (digital erfasst)',r.sig1)}${frame('Unterschrift 2',r.sig2)}</div>
 ${pageFoot(r)}</div>`;
}
function protocol(r){
 const e=r.erfasser,n=FINGERS.filter(([k])=>r.fingers[k]).length,yn=v=>v?'erfasst':'nicht erfasst';
 const table=rows=>`<table>${rows.map(([a,b])=>`<tr><th style="width:55mm">${a}</th><td>${esc(b)}</td></tr>`).join('')}</table>`;
 const cut=s=>String(s||'–').slice(0,45);
 const max=12;
 return`<div class="page">${pageHead(r,'Erfassungsprotokoll')}
 <div class="sh">VORGANG</div>${table([['Personennummer',r.pid],['Person',`${r.data.name}, ${r.data.vorname}, geb. ${fmtD(r.data.gebdat)}`],['Art der Erfassung',r.version===1?'Ersterfassung':'Aktualisierung (Stand V'+r.version+')'],['Zeitpunkt',fmtT(r.at)]])}
 <div class="sh">ERFASSER</div>${table([['Name, Vorname',`${e.name}, ${e.vorname}`],['Mitarbeiternummer',e.empNo],['Funktion / Abteilung',e.funktion],['Firma',e.firma],['Anschrift',e.anschrift],['E-Mail',e.email],['Telefon',e.telefon]])}
 <div class="sh">UMFANG</div>${table([['Passfoto',yn(r.photo)],['Unterschriftsproben',r.sig2?'2':'1'],['Handabdrücke links / rechts',`${yn(r.handL)} / ${yn(r.handR)}`],['Fingerabdrücke digital',`${n} von 10`],['Verfahren',r.method],['Hinweis',r.fnote||'–'],['Letzte Bildaufnahme',r.imgDate?fmtT(r.imgDate):'–'],['Einwilligung','durch Erfasser als erteilt bestätigt']])}
 <div class="sh">ÄNDERUNGEN ZUM VORHERIGEN STAND</div>${r.version===1?'<div>Ersterfassung, kein früherer Stand.</div>':r.changes.length?`<table><tr><th>Feld</th><th>vorher</th><th>neu</th></tr>${r.changes.slice(0,max).map(c=>`<tr><td>${esc(c[0])}</td><td>${esc(cut(c[1]))}</td><td>${esc(cut(c[2]))}</td></tr>`).join('')}</table>${r.changes.length>max?`<div>… und ${r.changes.length-max} weitere: ${esc(r.changes.slice(max).map(c=>c[0]).join(', ').slice(0,200))}</div>`:''}`:'<div>Keine Änderungen, Daten bestätigt.</div>'}
 <div class="sh">PRÜFSUMME (SHA-256)</div><div class="hash">${esc(r.hash)}</div>
 <div style="margin-top:auto"><div class="sigs">${frame('Erfasser · mit PIN bestätigt am '+fmtT(r.at),e.signature)}${frame('Erfasste Person',r.sig1)}</div></div>
 <div class="pf" style="margin-top:2mm"><span>Avdija IT & Digitalservice</span><span>Die PIN wird nicht gedruckt und nicht im Klartext gespeichert.</span><span>${esc(r.id)}</span></div></div>`;
}
let oldTitle=document.title;
function preview(html,title){$('#print').innerHTML=html;document.body.classList.add('preview');document.title=title;scrollTo(0,0)}
function closePreview(){document.body.classList.remove('preview');$('#print').innerHTML='';document.title=oldTitle}
$('#doPrint').onclick=()=>print();
$('#closePrint').onclick=closePreview;

(async()=>{
 if(!window.crypto?.subtle||!window.indexedDB){$('#app').innerHTML='<p style="padding:20px">Dieser Browser unterstützt die Verschlüsselung nicht. Bitte aktuelles Chrome, Edge oder Firefox verwenden.</p>';return}
 try{await openDB();await showLogin()}catch(e){$('#app').innerHTML='<p style="padding:20px">Speicher nicht verfügbar (privates Fenster?).</p>'}
})();
