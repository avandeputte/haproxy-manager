// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
import { $, api, pageGuard, esc } from "../core.js";
import { t } from "../i18n.js";
import { trafficSpark } from "../sparkline.js";
import { state } from "../state.js";

/* ---- live statistics ---- */
export const ST_PILL={UP:"up",OPEN:"up",DOWN:"down",MAINT:"warn",DRAIN:"warn",NOLB:"warn"};
export function statusPill(v){
  const head=String(v||"").split(" ")[0].replace(/^\d+\//,"");   // "UP 2/3" -> "UP"
  const cls=ST_PILL[head]||"off";
  return '<span class="pill '+cls+'">'+esc(v||"—")+"</span>";
}
export function num(v){const n=Number(v);return isNaN(n)?(v||"0"):n.toLocaleString();}
export function bytes(v){
  let n=Number(v)||0;const u=["B","kB","MB","GB","TB"];let i=0;
  while(n>=1024&&i<u.length-1){n/=1024;i++;}
  return (i?n.toFixed(1):n)+" "+u[i];
}
export function since(sec){
  let n=Number(sec);if(isNaN(n)||n<0)return "—";
  if(n<60)return n+"s";if(n<3600)return Math.floor(n/60)+"m";
  if(n<86400)return Math.floor(n/3600)+"h";return Math.floor(n/86400)+"d";
}
/* The page refreshes every five seconds, and rebuilding it wholesale made it
   blink: emptying the container removes everything on screen for the moment it
   takes to build the replacement, and takes the table sorting and any text
   selection with it. So each card is built as a string, compared with what is
   already there, and only written when it has actually changed -- which on a
   quiet proxy is almost never. What each card holds is remembered here rather
   than on the element: as an attribute it was serialised into the document a
   second time, and re-read through the DOM every five seconds. */
const painted=new WeakMap();
function paint(cards){
  const c=$("#content");
  const have={};
  [...c.children].forEach(el=>{
    if(el.dataset.card)have[el.dataset.card]=el; else el.remove();
  });
  let previous=null;
  cards.forEach(({key,html})=>{
    let el=have[key];
    if(!el){
      el=document.createElement("div");el.className="card";el.dataset.card=key;
      c.insertBefore(el,previous?previous.nextSibling:c.firstChild);
    }
    if(painted.get(el)!==html){
      el.innerHTML=html;
      painted.set(el,html);
    }
    delete have[key];
    previous=el;
  });
  Object.values(have).forEach(el=>el.remove());   /* pools that have gone */
}

/* The history changes once a minute; the live figures every five seconds.
   Re-fetching it on every refresh would be five times the work for one
   twelfth of the news. */
let historyAt=0, historyHtml="";

export async function renderStats(){
  const c=$("#content");
  const fresh=pageGuard();
  let st;
  try{st=await api("stats");}
  catch(e){if(fresh())c.innerHTML='<div class="card"><div class="bd">'+esc(e.message)+"</div></div>";return;}
  if(!fresh())return;   // navigated away while the stats were loading
  if(!st.ok){
    c.innerHTML='<div class="card"><div class=hd><h2>'+t("Statistics")+'</h2></div><div class="bd"><p class=hint>'+esc(st.error)+"</p></div></div>";
    return;
  }

  if(Date.now()-historyAt>60000){
    historyAt=Date.now();
    try{
      /* about a point a pixel; the counts in the table come from the
         server's totals, which are worked out from every minute */
      const h=await api("traffic?series=req,e5&points=220");
      if(!fresh())return;   // navigated away while the history loaded
      historyHtml=(h.at||[]).length>1?historyCard(h):"";
    }catch(e){/* history is a nicety; the live figures are the page */}
  }

  const cards=[];
  if(historyHtml)cards.push({key:"traffic",html:historyHtml});
  const th=keys=>"<thead><tr>"+keys.map(k=>"<th>"+t(k)+"</th>").join("")+"</tr></thead>";
  cards.push({key:"listeners",html:'<div class=hd><h2>'+t("Listeners")+'</h2><div class=sp></div><span class=hint>'+t("refreshes every 5s")+'</span></div>'+
    (st.frontends.length?"<table>"+th(["Name","Status","Sessions","Rate","In","Out","Denied","Errors"])+"<tbody>"+
      st.frontends.map(f=>"<tr><td class=mono>"+esc(f.proxy)+"</td><td>"+statusPill(f.status)+"</td>"+
        "<td>"+num(f.scur)+" <span class=sub>"+t("max {max}, total {total}",{max:num(f.smax),total:num(f.stot)})+"</span></td>"+
        "<td>"+num(f.rate)+"/s <span class=sub>"+t("max {max}",{max:num(f.rate_max)})+"</span></td>"+
        "<td>"+bytes(f.bin)+"</td><td>"+bytes(f.bout)+"</td>"+
        "<td>"+num(f.dreq)+"</td><td>"+num(f.ereq)+"</td></tr>").join("")+"</tbody></table>"
     :'<div class=empty>'+t("No listeners are running. Publish a service and press Apply.")+'</div>')});

  st.backends.forEach(be=>{
    const allUp=be.servers_total&&be.servers_up===be.servers_total;
    cards.push({key:"be:"+be.proxy,html:'<div class=hd><h2>'+esc(be.proxy)+'</h2><div class=sp></div>'+
        statusPill(be.status)+' <span class="pill '+(be.servers_total?(allUp?"up":be.servers_up?"warn":"down"):"off")+'">'+
        t("{up}/{total} up",{up:be.servers_up,total:be.servers_total})+"</span></div>"+
      "<table>"+th(["Server","Status","Role","Sessions","Queue","In","Out","Last check","Flaps","Downtime"])+"<tbody>"+
      (be.servers.length?be.servers.map(s=>"<tr>"+
        "<td class=mono>"+esc(s.name)+(s.addr?"<div class=sub>"+esc(s.addr)+"</div>":"")+"</td>"+
        "<td>"+statusPill(s.status)+"<div class=sub>"+t("for {since}",{since:since(s.lastchg)})+"</div></td>"+
        "<td>"+(s.bck==="1"?t("backup"):t("active"))+"<div class=sub>"+t("weight {weight}",{weight:esc(s.weight||"")})+"</div></td>"+
        "<td>"+num(s.scur)+" <span class=sub>"+t("max {max}, total {total}",{max:num(s.smax),total:num(s.stot)})+"</span></td>"+
        "<td>"+num(s.qcur)+"</td><td>"+bytes(s.bin)+"</td><td>"+bytes(s.bout)+"</td>"+
        "<td>"+esc(s.check_status||"—")+(s.check_code?" <span class=sub>"+esc(s.check_code)+"</span>":"")+
          (s.check_duration?"<div class=sub>"+esc(s.check_duration)+" ms</div>":"")+"</td>"+
        "<td>"+t("{n} fail",{n:num(s.chkfail)})+" <span class=sub>"+t("{n} down",{n:num(s.chkdown)})+"</span></td>"+
        "<td>"+since(s.downtime)+"</td></tr>").join("")
        :'<tr><td colspan=10 class=sub style="padding:14px 12px">'+t("This pool has no servers.")+'</td></tr>')+
      "<tr><td class=mono><b>"+t("total")+"</b></td><td>"+statusPill(be.status)+"</td><td>"+esc(be.algo||"")+"</td>"+
        "<td>"+num(be.scur)+" <span class=sub>"+t("total {total}",{total:num(be.stot)})+"</span></td><td>"+num(be.qcur)+"</td>"+
        "<td>"+bytes(be.bin)+"</td><td>"+bytes(be.bout)+"</td><td>—</td>"+
        "<td>"+t("{n} conn err",{n:num(be.econ)})+"</td><td>"+since(be.downtime)+"</td></tr>"+
      "</tbody></table>"});
  });

  paint(cards);
  state.pageTimer=setTimeout(()=>{if(location.hash==="#/p:stats")renderStats();},5000);
}


/* ---- what happened, a minute at a time ---- */
/* Returns markup rather than an element, like every other card here, so the
   page can tell whether anything has changed by comparing strings. */
function historyCard(h){
  /* Busiest first: a page of flat lines with the interesting one at the
     bottom is a page nobody reads to the bottom of. */
  const rows=Object.keys(h.series||{}).map(name=>{
    const s=h.series[name], tot=(h.totals||{})[name]||{};
    const sum=a=>(a||[]).reduce((x,y)=>x+y,0);
    return {name:name, s:s, tot:tot,
            req:tot.req!=null?tot.req:sum(s.req),
            err:tot.e5!=null?tot.e5:sum(s.e5)};
  }).filter(r=>r.req||r.err).sort((a,b)=>b.req-a.req);
  const head='<div class=hd><h2>'+t("Traffic")+'</h2><div class=sp></div>'+
    "<span class=hint>"+t("{span} of history, one point a minute",{span:esc(h.span)})+"</span></div>";
  if(!rows.length)
    return head+'<div class="bd"><p class=hint>'+t("Nothing has been served yet in the recorded window.")+"</p></div>";
  return head+'<div class="bd"><table><thead><tr><th>'+t("Pool")+'</th><th>'+t("Traffic")+'</th>'+
    "<th>"+t("Requests")+"</th><th>"+t("Server errors")+"</th><th>"+t("Busiest minute")+"</th></tr></thead><tbody>"+
    rows.map(r=>{
      const peak=Math.max(0,...(r.s.req||[]));
      return "<tr><td class=mono>"+esc(r.name.replace(/^b[ek]_/,""))+"</td>"+
        "<td>"+trafficSpark(r.s,{width:220,height:28,totals:r.tot})+"</td>"+
        "<td>"+num(r.req)+"</td>"+
        "<td>"+(r.err?'<span style="color:var(--down)">'+num(r.err)+"</span>":"0")+"</td>"+
        "<td>"+num(peak)+" <span class=sub>"+t("req/min")+"</span></td></tr>";
    }).join("")+"</tbody></table>"+
    '<div class=hint style="padding:8px 16px">'+
    t("Collected on this node only, and only while it is running &mdash; a gap in the line "+
      "is a gap in the recording, not in the traffic.")+"</div></div>";
}
