// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
/* The application shell: the sidebar, routing, the header status and Apply.
 *
 * The page renderers are handed in by main.js rather than imported here. That
 * is what keeps the graph acyclic: pages import the shell for route() and
 * refreshStatus(), and only main.js knows what all the pages are.
 */
import { $, api, btn, esc, showText, trimHaproxy } from "./core.js";
import { t } from "./i18n.js";
import { state } from "./state.js";

let pages = {};        /* "p:" pages, keyed by name */
let render = {};       /* the generic renderers, and the entity definitions */

/* main.js hands these over at start-up. Importing them here instead would put
   the shell in a cycle with every page, and a cycle is how the first attempt
   at this broke: core.js exports $ as a const, so whichever module evaluated
   first hit its temporal dead zone. */
export function setPages(map){ pages = map; }
export function setRenderers(r){ render = r; }

/* English here; the labels are translated where they are drawn. The group
   labels double as the key the collapsed state is remembered under, which is
   why that stays in English whatever the page speaks. */
export const NAV=[
 ["","Overview",null],
 ["p:services","Services"],
 ["p:stats","Statistics"],
 ["p:logs","Logs"],
 ["p:cluster","Cluster"],
 ["acme/certificates","Certificates"],
 ["grp","ADVANCED · HAPROXY","collapse"],
 ["haproxy/frontends","Public Services"],
 ["haproxy/backends","Backend Pools"],
 ["haproxy/servers","Real Servers"],
 ["haproxy/rules","Rules"],
 ["haproxy/conditions","Conditions"],
 ["haproxy/errorpages","Error Pages"],
 ["haproxy/healthchecks","Health Monitors"],
 ["s:haproxy-settings","Settings"],
 /* Who gets in: the people a service may ask to sign in (not accounts for
    this UI), the networks it lets through or keeps out, and CrowdSec. */
 ["grp","ACCESS","collapse"],
 ["access/users","Users"],
 ["access/groups","Groups"],
 ["p:sso","Single sign-on"],
 ["haproxy/addresslists","Address Lists"],
 ["p:crowdsec","CrowdSec"],
 ["p:cloudflare","Cloudflare"],
 /* Settings last: everything here is something you set once and revisit
    rarely, unlike the pages above that you watch. */
 ["grp","SETTINGS","collapse"],
 ["p:acme","ACME Settings"],
 ["p:webui","Web UI access"],
 ["p:mcp","MCP server"],
 ["p:watchdog","Watchdog"],
 ["p:notify","Notifications"],
 ["p:backup","Backup & Export"],
 ["p:history","History"],
 ["p:updates","Updates"],
];
/* pages with a hand-written renderer (neither CRUD nor a settings form) */
export function openGroups(){
  try{return JSON.parse(localStorage.getItem("ham_nav_open")||"[]");}catch(e){return [];}
}
export function setGroupOpen(label,on){
  const cur=openGroups().filter(x=>x!==label);
  if(on)cur.push(label);
  try{localStorage.setItem("ham_nav_open",JSON.stringify(cur));}catch(e){}
}
export function toggleGroup(head,on){
  const body=head.nextElementSibling;
  const open=on!==undefined?on:head.getAttribute("aria-expanded")!=="true";
  head.setAttribute("aria-expanded",open?"true":"false");
  body.hidden=!open;
  setGroupOpen(head.dataset.group,open);
}
export function buildNav(){
  const n=$("#navlinks");
  const remembered=openGroups();
  let bucket=null;                       // where following items go
  NAV.forEach(([key,label])=>{
    if(key==="grp"){
      /* every group collapses; the third element of its entry only says so */
      const head=document.createElement("button");
      head.className="grp";head.type="button";head.dataset.group=label;
      head.innerHTML='<span class=caret>&#9656;</span><span>'+esc(t(label))+"</span><span class=count></span>";
      const body=document.createElement("div");body.className="grp-body";
      head.setAttribute("aria-expanded","false");body.hidden=true;
      head.onclick=()=>toggleGroup(head);
      n.appendChild(head);n.appendChild(body);
      bucket=body;
      if(remembered.includes(label))toggleGroup(head,true);
      return;
    }
    const a=document.createElement("a");a.className="item";a.href="#/"+key;a.textContent=t(label);a.dataset.key=key;
    (bucket||n).appendChild(a);
    if(bucket){
      /* the count badge is decoration; do not take the whole menu down for it */
      const head=bucket.previousElementSibling;
      const c=head&&head.querySelector(".count");
      if(c)c.textContent=bucket.querySelectorAll("a").length;
    }
  });
}
/* ---- the menu on a narrow screen ----
   There it is a drawer over the page rather than a column beside it: a menu of
   twenty entries stacked above the content means scrolling past all of it to
   reach anything, and the page you navigated to starts below the fold. */
export function setNavOpen(on){
  const want=on===undefined?!document.body.classList.contains("navopen"):!!on;
  document.body.classList.toggle("navopen",want);
  const b=$("#navtoggle");
  if(b)b.setAttribute("aria-expanded",want?"true":"false");
}
export function wireNav(){
  const b=$("#navtoggle");
  if(b)b.addEventListener("click",()=>setNavOpen());
  const scrim=$("#scrim");
  if(scrim)scrim.addEventListener("click",()=>setNavOpen(false));
  /* A menu that stays open over the page it just navigated to is a menu in the
     way, so anything that routes closes it. */
  document.addEventListener("keydown",e=>{if(e.key==="Escape")setNavOpen(false);});
}

/* One page is drawn at a time.
   Every renderer empties #content and then waits for what it needs before
   filling it again, so two renders that overlap both empty it and both fill
   it -- the page ends up with two of everything. Renders are therefore run one
   after another, and one that has already been overtaken is dropped rather
   than drawn and immediately replaced. */
let drawing=Promise.resolve(), asked=0;
export function route(){
  const mine=++asked;
  drawing=drawing.then(()=>mine===asked?draw():undefined,()=>{});
  return drawing;
}

async function draw(){
  if(state.pageTimer){clearTimeout(state.pageTimer);state.pageTimer=null;}
  setNavOpen(false);
  /* Somebody on the user list who does not administer the cluster has one
     page, whatever the address bar says: their own account. */
  if(ownAccountOnly()){
    $("#pagetitle").textContent=t("Your account");
    try{await render.own();}
    catch(e){$("#content").innerHTML='<div class="card"><div class="bd">'+esc(e.message)+"</div></div>";}
    return;
  }
  const key=location.hash.replace(/^#\//,"");
  document.querySelectorAll("#nav a.item").forEach(a=>{
    const on=a.dataset.key===key;
    a.classList.toggle("on",on);
    // a deep link into a collapsed group should not leave it hidden
    if(on){
      const body=a.closest(".grp-body");
      if(body&&body.hidden)toggleGroup(body.previousElementSibling,true);
    }
  });
  /* a page reached by link rather than from the menu -- Conditions, from
     Rules -- is titled by what it is, not as the Overview */
  const entry=NAV.find(x=>x[0]===key)||(render.entities[key]?[key,render.entities[key].title]:NAV[0]);
  $("#pagetitle").textContent=t(entry[1]);
  try{
    if(key.startsWith("s:"))await render.settings(key.slice(2));
    else if(key.startsWith("p:"))await pages[key.slice(2)]();
    else if(render.entities[key])await render.entity(key);
    else await render.overview();
  }catch(e){
    $("#content").innerHTML='<div class="card"><div class="bd">'+esc(e.message)+"</div></div>";
  }
}
export async function refreshStatus(){
  try{
    const st=await api("status?brief=1");
    $("#brandhost").textContent=st.hostname+(st.version?" · v"+st.version:"");
    const ns=$("#nodestrip");ns.innerHTML="";
    const role=document.createElement("span");
    role.className="chip role-"+st.role;role.textContent=t(st.role).toUpperCase()+(st.vip_held.length?" · "+st.vip_held[0]:"");
    ns.appendChild(role);
    if(st.dirty){const d=document.createElement("span");d.className="chip drift";d.textContent=t("unapplied changes");ns.appendChild(d);}
    if(st.update_available){
      const u=document.createElement("a");u.className="chip drift";u.href="#/p:updates";
      u.style.textDecoration="none";u.textContent=t("v{version} available",{version:st.latest_version});
      ns.appendChild(u);
    }
    renderBanner(st);
    $("#applybtn").classList.toggle("warn",st.dirty);
    $("#applybtn").classList.toggle("pri",!st.dirty);
  }catch(e){/* not fatal */}
}
export async function doApply(){
  const b=$("#applybtn");b.disabled=true;b.textContent=t("Applying...");
  try{
    const r=await api("apply","POST",{});
    const warn=r.warnings||[];
    let text="";
    if(!r.ok)text+=t("FAILED: {error}",{error:r.error||""})+"\n\n";
    else if(warn.length)text+=t("HAProxy was applied, but something else needs attention:")+"\n\n";
    else text+=t("Applied.")+"\n\n";
    if(warn.length)text+=warn.map(w=>"!! "+w).join("\n\n")+"\n\n";
    text+=(r.steps||[]).map(s=>"* "+s).join("\n")+
      "\n\n--- "+t("haproxy -c output")+" ---\n"+(r.haproxy_check||t("(none)"))+
      (r.keepalived_check?"\n\n--- "+t("keepalived -t output")+" ---\n"+r.keepalived_check:"");
    showText(!r.ok?t("Apply failed"):warn.length?t("Applied with problems"):t("Configuration applied"),trimHaproxy(text));
  }catch(e){showText(t("Apply failed"),e.message);}
  b.disabled=false;b.textContent=t("Apply");
  refreshStatus();
  if(!location.hash||location.hash==="#/")route();
}


export function renderBanner(st){
  const b=$("#banner");
  state.readOnly=!!(st&&st.read_only);
  const unlocked=!!(st&&st.edit_override);
  if(!state.readOnly&&!unlocked){b.innerHTML="";return;}
  b.innerHTML="";
  const box=document.createElement("div");box.className="ro";
  const txt=document.createElement("div");
  txt.innerHTML=state.readOnly
    ? "<b>"+t("Read-only: this node is passive")+"</b>"+esc(st.read_only_reason||"")
    : "<b>"+t("Editing is unlocked on this passive node")+"</b>"+
      t("Another node holds the virtual IP. "+
        "Anything changed here will be overwritten the next time that node pushes, so make the "+
        "change there once it is reachable again.");
  box.appendChild(txt);
  const act=state.readOnly
    ? btn(t("Edit here anyway"),"sm",async()=>{
        if(!confirm(t("Allow editing the shared configuration on this passive node?\n\n"+
                      "Use this when no node holds the virtual IP, or when you are deliberately "+
                      "working here. Whatever you change must still be pushed to the others, and "+
                      "the active node's copy will overwrite this one if it pushes first.\n\n"+
                      "This lasts for this sign-in only: logging out or back in locks it again.")))return;
        try{await api("unlock","POST",{on:true});refreshStatus();route();}
        catch(e){alert(e.message);}
      })
    : btn(t("Lock again"),"sm",async()=>{
        try{await api("unlock","POST",{on:false});refreshStatus();route();}
        catch(e){alert(e.message);}
      });
  act.style.marginLeft="auto";act.style.whiteSpace="nowrap";
  box.appendChild(act);b.appendChild(box);
}

/* Signed in, and not an administrator: whoami says so with admin:false. Only
   that -- a whoami that does not say is the node's own administrator's. */
export function ownAccountOnly(){
  return !!(state.who&&state.who.authenticated&&state.who.admin===false);
}

export function boot(){
  /* The menu, Apply and the node strip are for whoever runs the cluster. The
     class is set here, at every sign-in, so signing in as somebody else on
     the same page puts them back. */
  document.body.classList.toggle("ownonly",ownAccountOnly());
  if(ownAccountOnly()){
    if(state.ticker){clearInterval(state.ticker);state.ticker=null;}
    route();
    return;
  }
  route();refreshStatus();
  /* The id is kept so signing out (or a session expiring) can stop it: a
     ticker left running against a dead session throws a 401 at the login
     screen every ten seconds. */
  if(!state.ticker)state.ticker=setInterval(refreshStatus,10000);
}
