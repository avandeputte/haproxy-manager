// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
import { $, api, btn, esc, pageGuard } from "../core.js";

import { t, tn } from "../i18n.js";
import { fmtTime } from "../pages/certificates.js";
import { state } from "../state.js";

/* ---- version and updates ---- */
export async function renderUpdates(){
  const c=$("#content");
  const fresh=pageGuard();
  const v=await api("version");
  if(!fresh())return;   // navigated away while loading
  c.innerHTML="";
  const card=document.createElement("div");card.className="card";
  card.innerHTML='<div class=hd><h2>'+t("Version")+'</h2></div>';
  const bd=document.createElement("div");bd.className="bd";
  bd.innerHTML='<div class=grid style="margin-bottom:16px">'+
    '<div class=stat><div class=k>'+t("Installed")+'</div><div class=v>'+esc(v.version)+
      (v.this_is_beta?' <span class="pill warn">'+t("beta")+'</span>':"")+"</div></div>"+
    '<div class=stat><div class=k>'+t("Published")+'</div><div class=v>'+esc(v.latest||"—")+
      (v.latest_is_beta?' <span class="pill warn">'+t("beta")+'</span>':"")+"</div>"+
      /* what that version brings, to read before taking it: the release's own page */
      (v.latest&&v.latest_notes?'<div class=hint><a href="'+esc(v.latest_notes)+'" target=_blank rel=noopener>'+
        t("Release notes")+"</a></div>":"")+"</div>"+
    '<div class=stat><div class=k>'+t("Status")+'</div><div class="v" style="font-size:13px">'+
      (v.available?'<span class="pill warn">'+t("update available")+'</span>'
                  :v.latest?'<span class="pill up">'+t("up to date")+'</span>':'<span class="pill off">'+t("not checked yet")+'</span>')+"</div></div>"+
    '<div class=stat><div class=k>'+t("Last checked")+'</div><div class="v" style="font-size:13px">'+
      (v.checked?fmtTime(v.checked):t("never"))+"</div></div></div>"+
    '<p class=hint>'+(v.beta
      ?t("Checked once a day against <span class=mono>{repo}</span> ({ref}, and {beta} for betas).",{repo:esc(v.repo),ref:esc(v.ref),beta:esc(v.beta_ref)})
      :t("Checked once a day against <span class=mono>{repo}</span> ({ref}).",{repo:esc(v.repo),ref:esc(v.ref)}))+
    (v.error?" "+t("Last check failed: {error}",{error:esc(v.error)}):"")+"</p>";
  const row=document.createElement("div");row.style.marginTop="14px";
  const msg=document.createElement("div");msg.className="hint";msg.style.marginTop="12px";msg.id="update_msg";
  /* Betas: the same version file on the beta branch, read only once asked
     for. The choice is the cluster's, so the server makes it on the node
     holding the virtual IP whichever node this page is open on, and says
     where. Changing the answer checks again at once, so the page never shows
     an update that has just been declined, or hides one just asked for. */
  const chan=document.createElement("label");chan.style.cssText="display:block;margin-bottom:10px";
  const beta=document.createElement("input");beta.type="checkbox";beta.id="f_update_beta";beta.checked=!!v.beta;
  chan.appendChild(beta);
  chan.appendChild(document.createTextNode(" "+t("Also offer beta versions")));
  const bh=document.createElement("div");bh.className="hint";
  bh.textContent=t("A beta is published to try a change out before it becomes a release. It can still "+
    "change, and a node on a beta takes the release when it comes. Updating the other nodes "+
    "from here moves them to the same version, beta or not.")+
    (v.peers?" "+t("In a cluster the choice is shared: every node offers the same versions."):"");
  chan.appendChild(bh);
  beta.addEventListener("change",async()=>{
    beta.disabled=true;msg.textContent=t("Checking...");
    try{
      const want=beta.checked;
      const r=await api("version/beta","PUT",{beta:want});
      await api("version/check","POST",{});
      await renderUpdates();
      /* the page was drawn again: say on the new one where the choice went */
      const note=document.getElementById("update_msg");
      if(note&&r&&r.made_on)
        note.textContent=t("Set on {node}, which holds the virtual IP.",{node:r.made_on})+
          (r.here?"":" "+t("This node takes it with the next sync."));
    }catch(e){msg.textContent=e.message;beta.checked=!beta.checked;beta.disabled=false;}
  });
  row.appendChild(chan);
  /* Updating a cluster one node at a time means visiting each one and waiting.
     Offered only when there is somewhere to send it. */
  let alsoPeers=null;
  if(v.peers){
    const lbl=document.createElement("label");
    lbl.style.cssText="display:block;margin-bottom:10px";
    alsoPeers=document.createElement("input");alsoPeers.type="checkbox";
    alsoPeers.checked=true;alsoPeers.id="f_update_peers";
    lbl.appendChild(alsoPeers);
    lbl.appendChild(document.createTextNode(" "+tn(v.peers,"Update the other {n} node as well","Update the other {n} nodes as well")));
    const h=document.createElement("div");h.className="hint";
    h.textContent=t("They are told first, while this node is still running to tell them, "+
      "and each restarts when its own update finishes. The Cluster page shows the "+
      "version every node ends up on.");
    lbl.appendChild(h);
    row.appendChild(lbl);
  }
  row.appendChild(btn(t("Check now"),"",async()=>{
    msg.textContent=t("Checking...");
    try{await api("version/check","POST",{});await renderUpdates();}
    catch(e){msg.textContent=e.message;}
  }));
  row.appendChild(document.createTextNode(" "));
  const up=btn(v.available?t("Update to {version}",{version:v.latest}):t("Update"),"pri",async()=>{
    const peers=!!(alsoPeers&&alsoPeers.checked);
    const to=v.latest||t("the published version");
    if(!confirm((peers?t("Update haproxy-manager from {from} to {to} on this node and the other {n}?",{from:v.version,to:to,n:v.peers})
                      :t("Update haproxy-manager from {from} to {to}?",{from:v.version,to:to}))+"\n\n"+
                t("The installer runs on each node and that node's service restarts when it "+
                  "finishes. Your configuration, certificates and login are kept. HAProxy keeps "+
                  "serving traffic throughout.")))return;
    up.disabled=true;msg.textContent=t("Starting the updater...");
    try{
      const r=await api("update","POST",{peers:peers});
      msg.textContent=r.note||t("Update started.");
      /* A node that did not take it is named: it stays on the old version, and
         nothing retries it, so it has to be visible. */
      const failed=(r.nodes||[]).filter(x=>!x.ok);
      if(failed.length){
        const w=document.createElement("div");w.className="err";w.style.marginTop="8px";
        w.innerHTML=t("Not started on {nodes}. Those nodes stay on {version}.",
          {nodes:failed.map(x=>"<b>"+esc(x.name)+"</b>: "+esc(x.error||"")).join("; "),version:esc(v.version)});
        msg.appendChild(w);
      }
      watchUpdate(msg);
    }catch(e){msg.textContent=e.message;up.disabled=false;}
  });
  if(!v.can_update||!v.available)up.disabled=true;
  row.appendChild(up);
  if(!v.can_update){
    const w=document.createElement("div");w.className="hint";w.style.marginTop="10px";
    w.textContent=t("One-click update is not available here: {reason}",{reason:v.cannot_update_reason});
    row.appendChild(w);
  }else if(v.install_kind==="deb"||v.install_kind==="rpm"){
    /* a package node takes releases: there is no branch to install from */
    const w=document.createElement("div");w.className="hint";w.style.marginTop="10px";
    w.textContent=t("This node was installed from a package, so an update installs the release's package and keeps the package manager in step. A version pushed ahead of its release cannot be installed here until the release is cut.");
    row.appendChild(w);
  }
  bd.appendChild(row);bd.appendChild(msg);card.appendChild(bd);c.appendChild(card);

  const logCard=document.createElement("div");logCard.className="card";
  logCard.innerHTML='<div class=hd><h2>'+t("Update log")+'</h2></div>';
  const lb=document.createElement("div");lb.className="bd";
  const pre=document.createElement("pre");pre.id="updlog";pre.textContent=t("(nothing yet)");
  lb.appendChild(pre);logCard.appendChild(lb);c.appendChild(logCard);
  try{const l=await api("update/log");if(l.log)pre.textContent=l.log;if(l.running)watchUpdate(msg);}catch(e){}
}
/* Poll the log while the updater runs; the service restarts underneath us. */
let watching=false;
export function watchUpdate(msg){
  if(watching)return;   // one poll loop, however many times this is called
  watching=true;
  const tick=async()=>{
    // Stop polling once the person leaves the Updates page: the tick used to
    // re-arm state.pageTimer after navigation had cleared it, so the loop ran
    // on from every other page until the update ended.
    if(location.hash!=="#/p:updates"){watching=false;return;}
    let alive=true;
    try{
      const l=await api("update/log");
      const pre=document.getElementById("updlog");
      if(pre&&l.log)pre.textContent=l.log;
      if(!l.running){
        alive=false;
        msg.innerHTML=t("Update finished &mdash; now running <b>{version}</b>. Reload the page.",{version:esc(l.version)});
      }
    }catch(e){msg.textContent=t("Service is restarting...");}   // expected mid-update
    if(alive){state.pageTimer=setTimeout(tick,3000);}else{watching=false;}
  };
  state.pageTimer=setTimeout(tick,3000);
}
