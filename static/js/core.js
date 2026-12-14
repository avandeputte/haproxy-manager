// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
"use strict";
import { t } from "./i18n.js";
import { state } from "./state.js";
/* What to do when the server says the session is gone. auth.js registers
   showLogin here; importing it directly would make core and auth depend on
   each other, and core is the module everything else builds on. */
let onUnauthorised = () => {};
export function setUnauthorisedHandler(fn){ onUnauthorised = fn; }
/* And when it says this account no longer administers anything: somebody who
   was an administrator when the page was drawn and is not one now. auth.js
   registers the way to the account page. */
let onOwnAccountOnly = () => {};
export function setOwnAccountHandler(fn){ onOwnAccountOnly = fn; }

/* ---- plumbing ---- */
export const $=s=>document.querySelector(s);

/* A page renders asynchronously: it awaits the server, then paints. If the
   person navigated away during that await, the late paint would land on the
   new page and wipe it -- and a page that re-renders itself (Save, a refresh
   tick) would stack a second timer on top of the one already running. Call
   this at the top of such a render: it clears any pending page timer and
   returns a check for "is my page still the one on screen", to call after
   each await before touching the DOM. */
export function pageGuard(){
  if(state.pageTimer){clearTimeout(state.pageTimer);state.pageTimer=null;}
  const at=location.hash;
  return ()=>location.hash===at;
}
export const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
/* The session cookie is set by /api/login and travels automatically. */
export async function api(path,method="GET",body){
  const r=await fetch("/api/"+path,{method,headers:{"Content-Type":"application/json"},
    body:body!==undefined?JSON.stringify(body):undefined});
  const data=await r.json().catch(()=>({}));
  /* The server speaks English. The fixed phrases it answers with -- "no such
     user", "the password is not correct" -- are in the dictionaries too, so
     they reach the reader in their own language; a message assembled around a
     value falls through as it was sent. */
  if(data&&typeof data==="object"&&!Array.isArray(data))
    ["error","note","message"].forEach(k=>{if(typeof data[k]==="string"&&data[k])data[k]=t(data[k]);});
  if(r.status===401&&!data.totp_required){onUnauthorised();throw new Error(data.error||t("Your session has expired -- sign in again."));}
  if(r.status===403&&data.own_account_only)onOwnAccountOnly();
  if(!r.ok){
    const e=new Error(data.error||("HTTP "+r.status));
    e.totp_required=!!data.totp_required;    /* the login dialog asks for the code */
    throw e;
  }
  return data;
}
export function download(path){                       // let the browser save the response
  const a=document.createElement("a");a.href="/api/"+path;a.download="";
  document.body.appendChild(a);a.click();a.remove();
}
export const lists={};                     // cache: "haproxy/servers" -> [...]
/* A page asks for its reference lists all at once, and two cards on one page
   may ask for the same list: while a read of a list is in flight, another ask
   for it joins that read rather than starting a second one. */
const reading={};
export async function list(path,fresh){
  if(!fresh&&lists[path])return lists[path];
  if(!reading[path])
    reading[path]=api(path).then(v=>{lists[path]=v;return v;}).finally(()=>{delete reading[path];});
  return reading[path];
}
export function nameOf(path,id){const it=(lists[path]||[]).find(x=>x.id===id);return it?it.name:"?";}

/* ---- modal ---- */
export function openDlg(title,bodyEl,buttons){
  $("#dlgtitle").textContent=title;
  const b=$("#dlgbody");b.innerHTML="";b.appendChild(bodyEl);
  const f=$("#dlgfoot");f.innerHTML="";
  (buttons||[]).forEach(x=>f.appendChild(x));
  $("#ovl").classList.add("show");
}
export function closeDlg(){$("#ovl").classList.remove("show");}
$("#dlgclose").onclick=closeDlg;   // the markup cannot call into a module
$("#ovl").addEventListener("click",e=>{if(e.target.id==="ovl")closeDlg();});
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeDlg();});
/* "custom" is any ACME server of your own, by its directory URL: acme2certifier
   in front of Active Directory Certificate Services, step-ca, Vault. */
export const CA_CHOICES=["letsencrypt","letsencrypt_test","zerossl","google","google_test","sslcom","actalis","custom",
  {value:"adcs",label:"Active Directory Certificate Services"}];
/* The CAs that take no External Account Binding: Let's Encrypt has none, and
   AD CS is not reached over ACME at all. Their EAB rows are not shown, and
   what was left in them is not sent. */
export const CA_NO_EAB=["letsencrypt","letsencrypt_test","adcs"];
/* The fields an account for Active Directory Certificate Services has: in the
   account editor as they are, in the wizard with acc_ in front. Here rather
   than with the wizard because the entities and the certificates page import
   each other, and a const read across that cycle is not yet initialized. */
export const ADCS_FIELDS=[
 {k:"adcs_method",l:"Enrollment",t:"select",d:"msicpr",
  o:[{value:"msicpr",label:"MS-ICPR -- the RPC interface certreq uses; needs only the Certification Authority role"},
     {value:"certsrv",label:"Web enrollment -- the CA's /certsrv pages"}]},
 {k:"adcs_host",l:"CA server",t:"text",h:"The server running the certification authority, such as ca01.corp.example.lan. For web enrollment, the server with the /certsrv pages."},
 {k:"adcs_ca_name",l:"CA name",t:"text",h:"The certification authority's name as certutil shows it, such as Corp Issuing CA"},
 {k:"adcs_template",l:"Certificate template",t:"text",d:"WebServer",h:"A template the service account may enroll in, and that issues without a CA manager's approval"},
 {k:"adcs_auth",l:"Authentication",t:"select",o:["kerberos","ntlm","basic"],d:"kerberos",h:"Kerberos for MS-ICPR, as Microsoft recommends; web enrollment takes NTLM or basic"},
 {k:"adcs_domain",l:"Active Directory domain",t:"text",h:"Such as corp.example.lan. Kerberos needs it."},
 {k:"adcs_dc",l:"Domain controller",t:"text",h:"Optional. A domain controller's name or address, when the domain's name does not resolve to one from this node"},
 {k:"adcs_user",l:"Service account",t:"text",h:"A user allowed to enroll in the template, such as svc-acme"},
 {k:"adcs_password",l:"Password",t:"password"},
 {k:"adcs_extra",l:"Extra acme2certifier settings",t:"textarea",
  h:"Advanced. Any acme2certifier setting the fields above do not cover, as lines of its acme_srv.cfg with their section headers -- for example [CAhandler] timeout: 30, or [Challenge] dns_server_list: [\"10.0.0.53\"]. These are laid over the generated configuration, so a setting here replaces the one the fields produce. Show the configuration to see the result."},
];

export function btn(label,cls,fn){const b=document.createElement("button");b.className="btn "+(cls||"");b.textContent=label;b.onclick=fn;return b;}
export function showText(title,text){const p=document.createElement("pre");p.textContent=text;openDlg(title,p,[btn(t("Close"),"",closeDlg)]);}

/* ---- timestamps ---- */
/* The server speaks UTC, always -- every timestamp it sends is
   datetime.now(timezone.utc) and carries its +00:00. What a person wants to
   read is their own clock: "the certificate renewed at 03:12" should mean
   three in the morning where they are sitting, not in Greenwich. So every
   absolute timestamp is converted here, in the browser, which is the only
   place that knows the reader's timezone. */
export function localTime(iso){
  const s=String(iso??"");
  if(!s)return "";
  /* A timestamp with no timezone on it is the server forgetting to say UTC,
     not the server speaking local time -- it has no idea where the reader is.
     Read it as the UTC it is rather than misparsing it as local. */
  const d=new Date(/T\d\d:\d\d(:\d\d)?(\.\d+)?$/.test(s)?s+"Z":s);
  if(isNaN(d))return s;                  /* not a date: show what was sent */
  const p=n=>String(n).padStart(2,"0");
  return d.getFullYear()+"-"+p(d.getMonth()+1)+"-"+p(d.getDate())+" "+
         p(d.getHours())+":"+p(d.getMinutes())+":"+p(d.getSeconds());
}

/* The PROXY protocol on a Real Server: off, or the version the server
   expects -- on the Real Server form, and on the publish form, which sets it
   on every server behind the service. The keywords are what haproxy.cfg says,
   shown in the server list as they are. */
export const PROXY_OPTIONS=[{value:"",label:"Off"},
  {value:"v1",label:"Version 1 (text)"},{value:"v2",label:"Version 2 (binary)"}];
export const PROXY_KEYWORD={v1:"send-proxy",v2:"send-proxy-v2"};

/* health check kinds, shared by the wizard and the Health Monitors page --
   English here, translated by whoever shows them */
export const HEALTH_LABEL={
  none:"none -- always considered up",
  tcp:"ping (TCP connect to the port)",
  http:"HTTP request",
  ssl:"TLS handshake",
  pgsql:"PostgreSQL login",
  mysql:"MariaDB / MySQL login",
};

/* ---- form rendering ---- */
/* An open dialog owns the fields it shows. Page forms and dialog forms use the
   same f_<key> ids, and document.getElementById returns whichever comes first
   in the document -- which is the page, not the dialog on top of it. */
export function fieldEl(k){
  const ovl=$("#ovl");
  if(ovl&&ovl.classList.contains("show")){
    const inDlg=$("#dlg").querySelector('[data-field="'+k+'"]');
    if(inDlg)return inDlg;
  }
  return document.querySelector('#content [data-field="'+k+'"]')||document.getElementById("f_"+k);
}
/* Choose an option by marking it, not by assigning to the select's value.
   Both work in a browser; only this one works everywhere, and it is also the
   thing that actually happens -- a select has no value of its own, it has an
   option that is selected. */
export function selectOption(sel,value){
  const want=String(value==null?"":value);
  let found=false;
  [...(sel.options||[])].forEach(o=>{
    const hit=String(o.value)===want;
    o.selected=hit;
    if(hit)found=true;
  });
  if(!found&&sel.options&&sel.options.length)sel.options[0].selected=true;
  return found;
}

export function fieldRow(f,val){
  const lab=document.createElement("label");lab.className="fl";lab.textContent=t(f.l);lab.htmlFor="f_"+f.k;
  const cell=document.createElement("div");
  let inp;
  if(f.t==="bool"){
    const wrap=document.createElement("div");wrap.className="ckbox";
    inp=document.createElement("input");inp.type="checkbox";inp.id="f_"+f.k;inp.dataset.field=f.k;
    inp.checked=val!==undefined?!!val:!!f.d;
    wrap.appendChild(inp);cell.appendChild(wrap);
  }else if(f.t==="select"){
    inp=document.createElement("select");inp.id="f_"+f.k;inp.dataset.field=f.k;
    /* options are plain strings, or {value,label} for things with an id. A
       plain string is a value HAProxy understands -- http, roundrobin -- and
       is shown as it is; a label is words, and is translated. */
    const opts=(typeof f.o==="function"?f.o():f.o)||[];
    const valOf=o=>(o&&typeof o==="object")?o.value:o;
    opts.forEach(o=>{
      const op=document.createElement("option");
      op.value=valOf(o);
      op.textContent=(o&&typeof o==="object")?(o.label!=null?t(o.label):o.value):o;
      inp.appendChild(op);
    });
    selectOption(inp,val??f.d??(opts.length?valOf(opts[0]):""));
    cell.appendChild(inp);
  }else if(f.t==="ref"){
    inp=document.createElement("select");inp.id="f_"+f.k;inp.dataset.field=f.k;
    const none=document.createElement("option");none.value="";none.textContent=t("(none)");inp.appendChild(none);
    /* a reference list that failed to load is an empty choice, not a broken form */
    (Array.isArray(lists[f.ref])?lists[f.ref]:[]).forEach(it=>{const op=document.createElement("option");op.value=it.id;op.textContent=it.name;inp.appendChild(op);});
    selectOption(inp,val||"");cell.appendChild(inp);
  }else if(f.t==="refmulti"){
    inp=document.createElement("div");inp.className="cklist";inp.id="f_"+f.k;inp.dataset.field=f.k;inp.dataset.refmulti="1";
    /* a field may offer part of a list: the rules a pool can hold are not the routing ones */
    const items=(Array.isArray(lists[f.ref])?lists[f.ref]:[]).filter(it=>!f.filter||f.filter(it));
    if(!items.length){
      /* nothing to pick: say where one is made, and let the link go there */
      const d=document.createElement("div");d.className="none";
      d.appendChild(document.createTextNode(t("Nothing defined yet.")+" "));
      const a=document.createElement("a");a.href="#/"+f.ref;a.textContent=t("Create one");
      a.addEventListener("click",()=>closeDlg());
      d.appendChild(a);inp.appendChild(d);
    }
    items.forEach(it=>{
      const l=document.createElement("label");
      const c=document.createElement("input");c.type="checkbox";c.value=it.id;
      c.checked=(val||[]).includes(it.id);
      if(it.type)l.dataset.kind=it.type;
      l.appendChild(c);l.appendChild(document.createTextNode(it.name));
      /* a name alone says little: a rule's action, a page's codes, a list's networks */
      const what=f.describe?f.describe(it):"";
      if(what){const sub=document.createElement("span");sub.className="sub";sub.style.marginLeft="8px";sub.textContent=what;l.appendChild(sub);}
      inp.appendChild(l);
    });
    cell.appendChild(inp);
  }else if(f.t==="combo"){
    /* a list to pick from that still accepts anything typed */
    inp=document.createElement("input");inp.type="text";inp.id="f_"+f.k;inp.dataset.field=f.k;inp.value=val??"";
    inp.autocomplete="off";inp.setAttribute("list","dl_"+f.k);
    const dl=document.createElement("datalist");dl.id="dl_"+f.k;
    (typeof f.o==="function"?f.o():(f.o||[])).forEach(o=>{
      const op=document.createElement("option");
      op.value=(o&&o.value!==undefined)?o.value:o;
      if(o&&o.label)op.label=o.label;
      dl.appendChild(op);
    });
    cell.appendChild(inp);cell.appendChild(dl);
  }else if(f.t==="textarea"){
    inp=document.createElement("textarea");inp.id="f_"+f.k;inp.dataset.field=f.k;inp.value=val??"";cell.appendChild(inp);
  }else{
    inp=document.createElement("input");inp.type=f.t==="password"?"password":(f.t==="number"?"number":"text");
    inp.id="f_"+f.k;inp.dataset.field=f.k;inp.value=val??(f.d??"");
    if(f.t==="password")inp.autocomplete="new-password";
    cell.appendChild(inp);
    /* Secrets you have to move to another machine need to be readable. */
    if(f.t==="password"&&f.reveal){
      const bar=document.createElement("div");bar.style.marginTop="7px";
      const note=document.createElement("span");note.className="sub";note.style.marginLeft="8px";
      const toggle=btn(t("Show"),"sm",()=>{
        const hidden=inp.type==="password";
        inp.type=hidden?"text":"password";
        toggle.textContent=hidden?t("Hide"):t("Show");
      });
      bar.appendChild(toggle);
      bar.appendChild(document.createTextNode(" "));
      bar.appendChild(btn(t("Copy"),"sm",async()=>{
        if(!inp.value){note.textContent=t("nothing to copy");return;}
        try{
          await navigator.clipboard.writeText(inp.value);
          note.textContent=t("copied");
        }catch(e){
          // clipboard access needs a secure context; fall back to selecting it
          const was=inp.type;inp.type="text";inp.focus();inp.select();
          note.textContent=t("selected -- press {key}+C",{key:navigator.platform.indexOf("Mac")>=0?"Cmd":"Ctrl"});
          if(was==="password")toggle.textContent=t("Hide");
        }
        setTimeout(()=>{note.textContent="";},4000);
      }));
      if(f.generate){
        bar.appendChild(document.createTextNode(" "));
        bar.appendChild(btn(t("Generate"),"sm",()=>{
          const a=new Uint8Array(24);crypto.getRandomValues(a);
          inp.value=[...a].map(x=>x.toString(16).padStart(2,"0")).join("");
          inp.type="text";toggle.textContent=t("Hide");
          inp.dispatchEvent(new Event("input"));
        }));
      }
      // The node still checks the SAVED key, so an edited field is a trap:
      // copy it to another node and that node will present the wrong value.
      const saved=inp.value;
      const warn=document.createElement("div");warn.className="hint";
      warn.style.cssText="margin-top:6px;color:var(--drift)";
      inp.addEventListener("input",()=>{
        warn.textContent=inp.value!==saved
          ? t("This key has not been saved yet. Press Save before copying it to another node -- "+
              "until then this node still expects the previous key.")
          : "";
      });
      cell.appendChild(warn);
      bar.appendChild(note);
      cell.appendChild(bar);
    }
  }
  if(f.h){const h=document.createElement("div");h.className="hint";h.textContent=t(f.h);cell.appendChild(h);}
  return [lab,cell];
}
/* haproxy -c says what is wrong after two lines of notices about itself.
   The alerts first, the notices gone, everything else after. */
export function trimHaproxy(text){
  const lines=String(text||"").split("\n");
  const alerts=lines.filter(l=>/\[(ALERT|WARNING)\]/.test(l));
  const rest=lines.filter(l=>!/\[(ALERT|WARNING|NOTICE)\]/.test(l));
  return (alerts.length?alerts.join("\n")+"\n\n":"")+rest.join("\n").replace(/\n{3,}/g,"\n\n").trim();
}
export function readForm(fields){
  const out={};
  fields.forEach(f=>{
    const el=fieldEl(f.k);
    if(f.t==="bool")out[f.k]=el.checked;
    else if(f.t==="refmulti")out[f.k]=[...el.querySelectorAll("input:checked")].map(c=>c.value);
    else if(f.t==="number")out[f.k]=el.value===""?"":Number(el.value);
    else out[f.k]=el.value;
  });
  return out;
}

/* ============================ sortable tables ============================ */
/* Every table in the app is built from HTML, so rather than teach each page to
   sort, tables are upgraded after they are rendered: click a heading to sort by
   it, click again to reverse. The comparison is separated from the DOM work so
   it can be tested on its own. */

/* What a cell is worth when sorting. Numbers sort as numbers even when they
   carry a unit ("1.2 GB", "12/s", "3 days"), because a table of sizes sorted
   as text is worse than not sorting at all. Empty and "—" sort last. */
export function sortValue(text){
  const txt=String(text==null?"":text).trim();
  if(!txt||txt==="—"||txt==="-")return {empty:true};
  const m=txt.match(/^([<>]?\s*-?\d[\d\s,]*\.?\d*)\s*([a-zA-Z%/]*)/);
  if(m){
    const n=parseFloat(m[1].replace(/[\s,<>]/g,""));
    if(!isNaN(n)){
      const unit=(m[2]||"").toLowerCase();
      const scale={b:1,kb:1e3,mb:1e6,gb:1e9,tb:1e12,
                   ms:1e-3,s:1,sec:1,secs:1,m:60,min:60,mins:60,
                   h:3600,hour:3600,hours:3600,
                   d:86400,day:86400,days:86400}[unit];
      return {num:scale?n*scale:n};
    }
  }
  return {text:txt.toLowerCase()};
}

export function compareValues(a,b){
  const x=sortValue(a), y=sortValue(b);
  if(x.empty&&y.empty)return 0;
  if(x.empty)return 1;               /* blanks always at the bottom */
  if(y.empty)return -1;
  if("num" in x&&"num" in y)return x.num-y.num;
  if("num" in x)return -1;           /* numbers before words */
  if("num" in y)return 1;
  return x.text.localeCompare(y.text,undefined,{numeric:true});
}

/* rows: [{key:[cell text,...], el}] -- returns them in the wanted order */
export function sortRows(rows,index,dir){
  const out=rows.slice();
  out.sort((r1,r2)=>{
    const a=r1.key[index], b=r2.key[index];
    const ea=sortValue(a).empty, eb=sortValue(b).empty;
    /* Blank stays at the bottom whichever way the column is sorted: reversing
       the order should not fill the top of the table with nothing. */
    if(ea||eb)return ea&&eb?0:(ea?1:-1);
    return compareValues(a,b)*(dir==="desc"?-1:1);
  });
  return out;
}

/* Remembered per table so a refresh (statistics, logs) does not undo a sort. */
const sorted={};
function tableKey(t){
  const hs=[...t.querySelectorAll("thead th")].map(h=>h.textContent.trim()).join("|");
  return (location.hash||"#/")+"::"+hs;
}

function applySort(t,index,dir){
  const body=t.querySelector("tbody");
  if(!body)return;
  const rows=[...body.querySelectorAll(":scope > tr")].map(tr=>({
    key:[...tr.children].map(td=>td.textContent), el:tr,
  }));
  /* A trailing row that spans the table is a total, not data: leave it last. */
  const data=rows.filter(r=>r.el.children.length>1&&!r.el.querySelector("[colspan]"));
  const rest=rows.filter(r=>!data.includes(r));
  sortRows(data,index,dir).forEach(r=>body.appendChild(r.el));
  rest.forEach(r=>body.appendChild(r.el));
  [...t.querySelectorAll("thead th")].forEach((h,i)=>{
    h.classList.remove("sorted-asc","sorted-desc");
    if(i===index)h.classList.add(dir==="desc"?"sorted-desc":"sorted-asc");
  });
}

export function makeSortable(t){
  if(t.dataset.sortable)return;
  const heads=[...t.querySelectorAll("thead th")];
  if(heads.length<2||!t.querySelector("tbody"))return;
  t.dataset.sortable="1";
  const key=tableKey(t);
  heads.forEach((h,i)=>{
    if(!h.textContent.trim())return;          /* the actions column */
    h.classList.add("sortable");
    h.addEventListener("click",()=>{
      const cur=sorted[key];
      const dir=cur&&cur.index===i&&cur.dir==="asc"?"desc":"asc";
      sorted[key]={index:i,dir};
      applySort(t,i,dir);
    });
  });
  const remembered=sorted[key];
  if(remembered)applySort(t,remembered.index,remembered.dir);
}

/* Every cell carries the name of its column.
   A table of five columns has nowhere to go on a phone: it either overflows the
   screen or squeezes each column to a few characters. On a narrow screen the
   stylesheet lays each row out as a block instead, one line per field, and a
   value with no label in front of it is unreadable -- so the label each cell
   would have had at the top of its column is written onto the cell here, once,
   where the table is already being walked. Nothing changes on a wide screen:
   the attribute is only ever drawn by a media query. */
export function labelCells(t){
  const heads=[...t.querySelectorAll("thead th")].map(h=>h.textContent.trim());
  if(!heads.length)return;
  t.querySelectorAll("tbody tr").forEach(tr=>{
    [...tr.children].forEach((td,i)=>{
      /* A cell spanning the table is a note or a total, not a field. */
      if(td.getAttribute&&td.getAttribute("colspan"))return;
      const label=heads[i]||"";
      if(label&&td.dataset.label!==label)td.dataset.label=label;
      /* The actions column has no heading; marked so it can be laid out as a
         row of buttons rather than as a nameless field. */
      if(!label&&!td.dataset.actions)td.dataset.actions="1";
    });
  });
}

/* A box a table can be wider than.
   Between a phone and a desktop there is a width where a table of eight
   columns still will not fit but laying every row out as a block wastes the
   room there is. There the table scrolls sideways inside its own card --
   which is only possible if something around it can scroll, so it is put
   there. */
export function scrollWrap(t){
  const p=t.parentNode;
  if(!p||(p.classList&&p.classList.contains("tscroll")))return;
  const box=document.createElement("div");
  box.className="tscroll";
  p.insertBefore(box,t);
  box.appendChild(t);
}

export function enhanceTables(root){
  (root||document).querySelectorAll("table").forEach(t=>{
    makeSortable(t);
    /* The log is a fixed three-column stream, already sized for a narrow
       screen and read as a stream rather than as fields. */
    if(t.closest(".logview"))return;
    labelCells(t);
    scrollWrap(t);
  });
}
