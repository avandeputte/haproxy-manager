// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
import { $, HEALTH_LABEL, PROXY_OPTIONS, api, btn, closeDlg, esc, fieldEl, fieldRow, list, openDlg, readForm, selectOption, showText, trimHaproxy } from "../core.js";
import { describeList, describePage, describeRule } from "../entities.js";
import { t } from "../i18n.js";
import { refreshStatus, route } from "../shell.js";
import { CERT_STATUS } from "../pages/certificates.js";
import { state } from "../state.js";
import { sparkCaption, trafficSpark } from "../sparkline.js";

/* ---- services (the simple view) ----
   The form is long, so it is laid out in sections under headings. A section
   that is optional opens with one checkbox and shows its settings only once
   that is ticked; an unticked section means what it says -- no check, no
   limit, no sign-in -- whatever the hidden fields still hold. The checkboxes
   are not stored: whether a section is on is read off what it holds. */
export const WIZ_SECTIONS=[
 {title:"Service",fields:[
  {k:"action",l:"What it does",t:"select",d:"forward",o:[{value:"forward",label:"forward to servers"},{value:"redirect",label:"redirect to another address"}],
   h:"A redirect has no servers: every request is answered with a redirect to the address below."},
  {k:"url",l:"Public URLs",t:"textarea",
   h:"One per line. Several names are alternatives that all reach the same servers, e.g. "+
     "https://app.example.com and https://www.example.com. Ports may differ: "+
     "https://app.example.com:3456 beside it adds a listener on 3456, and every name answers on every port. "+
     "A path like /api is allowed on a single URL, and tcp://0.0.0.0:3306 forwards a raw TCP port."},
  {k:"target",l:"Forward to",t:"text",
   h:"e.g. http://192.168.1.100:1781. Several (comma separated) are load balanced, and each may be named: galera1=192.168.1.81:3306"},
  /* how the servers are spoken to: beside where they are named */
  {k:"proxy_protocol",l:"PROXY protocol",t:"select",o:PROXY_OPTIONS,d:"",
   h:"Tells the servers the visitor's real address, the way X-Forwarded-For does for HTTP, "+
     "and also works for tcp:// services. Set on every server behind this service. Only turn it on "+
     "when the servers are set up to expect it (nginx proxy_protocol, Postfix, Dovecot, Traefik...): "+
     "a server that is not refuses every connection."},
  {k:"server_http2",l:"HTTP/2 to the servers",t:"bool",
   h:"For gRPC, which needs HTTP/2 all the way to the server. HAProxy speaks HTTP/1.1 to a server unless this is ticked, whatever visitors speak to it. To an https:// server HTTP/2 is offered and the server chooses; to an http:// server it is HTTP/2 only, so tick it only for a server that expects that. Set on every server behind this service. With CrowdSec AppSec on, the bodies of gRPC requests to such a service are not inspected: a stream has no end to wait for."},
  /* TLS to https:// servers, set on every server behind the service; a
     server given its own value on Real Servers keeps it until these change */
  {k:"ssl_verify",l:"Verify server certificate",t:"bool",
   h:"For https:// servers: check the certificate they present, against the CA certificate below or the node's own trust store. Set on every server behind this service."},
  {k:"sni",l:"Server name for TLS",t:"text",
   h:"For https:// servers: the name they expect in the TLS handshake (SNI), usually the name on their certificate -- sent with the traffic and the health checks, and the name the certificate is verified against. Set on every server behind this service; a server that needs a name of its own gets it on Real Servers."},
  {k:"ca_file",l:"CA certificate",t:"text",
   h:"With Verify server certificate: the path, on every node, of the PEM bundle that signed the servers' certificate. Empty means the node's own trust store."},
  {k:"server_extra",l:"Extra server arguments",t:"text",
   h:"Advanced. Added to every server's line as typed, for keywords no field covers -- for example \"maxconn 100 slowstart 30s\". One line."},
  {k:"redirect_to",l:"Redirect to",t:"text",h:"e.g. https://new.example.com"},
  {k:"redirect_code",l:"Redirect code",t:"select",d:301,o:[{value:301,label:"301 moved permanently"},{value:302,label:"302 found"},{value:307,label:"307 temporary, same method"},{value:308,label:"308 permanent, same method"}]},
  {k:"redirect_keep_path",l:"Keep the path",t:"bool",d:true,h:"/a?b here arrives as /a?b there; off sends every request to the address as given."},
  {k:"name",l:"Name",t:"text",h:"Optional -- derived from the host name or port when left empty"},
  {k:"apply",l:"Apply immediately",t:"bool",d:true,h:"Write haproxy.cfg and reload once the objects are created"},
 ]},
 /* HTTPS only: a raw TCP port has no host name to certify. */
 {title:"Certificate",http:true,fields:[
  {k:"cert_mode",l:"Certificate",t:"select",d:"auto",
   o:["auto","new","none"],
   h:"\"auto\" reuses an existing certificate that already covers this host -- including a wildcard -- and only requests a new one when nothing does."},
  {k:"account",l:"ACME account",t:"ref",ref:"acme/accounts",h:"For a new certificate; only needed when you have more than one"},
  {k:"challenge",l:"Challenge type",t:"ref",ref:"acme/challenges"},
  {k:"http_redirect",l:"Redirect HTTP to HTTPS",t:"bool",d:true,h:"Also listens on port 80 and sends visitors to HTTPS"},
  {k:"hsts",l:"Send HSTS",t:"bool",h:"Strict-Transport-Security: browsers that have been here come back over HTTPS for two years without trying HTTP first. Only turn it on once HTTPS works for good."},
  {k:"hsts_subdomains",l:"HSTS for subdomains too",t:"bool",h:"Adds includeSubDomains: every name under this one must then work over HTTPS."},
 ]},
 {title:"Health check",toggle:"health_enabled",forward:true,fields:[
  {k:"health_enabled",l:"Check the servers' health",t:"bool",d:true,
   h:"A server that fails the check is taken out of rotation and put back when it answers again. Without a check every server is always considered up."},
  {k:"health",l:"Check type",t:"select",d:"http",o:["tcp","http","ssl","pgsql","mysql"],
   h:"How HAProxy decides a server is alive."},
  {k:"health_interval",l:"Check every",t:"text",d:"2s",h:"e.g. 2s, 10s"},
  {k:"health_uri",l:"Request path",t:"text",d:"/",h:"For the HTTP check, e.g. /health"},
  {k:"health_status",l:"Expected status",t:"text",d:"200",h:"For the HTTP check. Leave empty to accept any 2xx/3xx."},
  {k:"health_method",l:"Request method",t:"select",d:"GET",o:["GET","HEAD","OPTIONS","POST"]},
  {k:"health_version",l:"HTTP version",t:"select",d:"",o:["","HTTP/1.1","HTTP/2"],
   h:"Leave empty unless the checked service needs one -- Patroni's REST API wants HTTP/2"},
  {k:"health_host",l:"Host header",t:"text",h:"Sent with the check request, e.g. localhost"},
  {k:"health_user",l:"Database user",t:"text",h:"For the database checks. Only the login handshake runs -- no password is sent -- so an unprivileged account is enough."},
  {k:"check_port",l:"Check port",t:"text",
   h:"Optional. Check a different port from the one traffic uses -- e.g. route to PostgreSQL on 5432 while checking Patroni's HTTP API on 8008."},
  {k:"log_health_checks",l:"Log health check changes",t:"bool",h:"option log-health-checks -- records every up/down transition"},
  {k:"notify_mode",l:"Alert when",t:"select",d:"servers",o:["servers","outage","off"],
   h:"What losing a server means here. For a pool where only one server is meant to pass -- a Patroni leader, a primary with standbys -- the rest failing is normal running, so alert only when no server is left."},
 ]},
 {title:"Balancing and timeouts",forward:true,fields:[
  {k:"balance",l:"Load balancing",t:"select",d:"roundrobin",o:["roundrobin","leastconn","source","static-rr","uri"],
   h:"source keeps a client on one server by IP; the default for tcp:// services"},
  {k:"persistence",l:"Stickiness",t:"select",d:"none",o:["none","source","cookie"],
   h:"source = a stick table on the client IP (works for TCP). cookie = HTTP only."},
  {k:"cookie_name",l:"Cookie name",t:"text",h:"For cookie stickiness: the cookie HAProxy sets to remember the server. SRVID unless given."},
  {k:"stick_type",l:"Stick table type",t:"select",d:"ip",o:["ip","ipv6"],h:"ip stores IPv4 addresses; ipv6 also holds IPv4-mapped ones"},
  {k:"stick_size",l:"Stick table size",t:"text",d:"50k"},
  {k:"stick_expire",l:"Stick table expiry",t:"text",d:"30m"},
  {k:"timeout_connect",l:"Connect timeout",t:"text",h:"Optional, for this pool only, e.g. 5s"},
  {k:"timeout_server",l:"Server timeout",t:"text",h:"Optional, for this pool only, e.g. 30s. Long-lived connections such as databases usually need more than the default. On a tcp:// service it is also how long a connection may sit idle, in either direction."},
  {k:"timeout_check",l:"Check timeout",t:"text",h:"Optional: how long a health check may take to answer, e.g. 5s. The connect timeout unless given."},
 ]},
 {title:"Allowed networks",toggle:"allow_enabled",fields:[
  {k:"allow_enabled",l:"Only allow certain networks",t:"bool",
   h:"Requests from anywhere else are refused. Works for tcp:// services too."},
  {k:"allow_src",l:"Networks",t:"textarea",h:"One address or CIDR per line, e.g. 192.168.0.0/16"},
  {k:"allow_lists",l:"Address lists",t:"refmulti",ref:"haproxy/addresslists",describe:describeList,
   h:"Named lists from Access > Address Lists, counted with the networks above. Edit a list once and every service that names it follows."},
 ]},
 {title:"Rate limiting",toggle:"rate_enabled",fields:[
  {k:"rate_enabled",l:"Enable rate limiting",t:"bool",
   h:"A client address that asks too often is refused until it slows down -- HTTP answers 429, TCP drops the connection. Counted in the pool's stick table."},
  {k:"rate_limit",l:"Requests per client",t:"number",
   h:"How many requests one client address may make in the window below, e.g. 100"},
  {k:"rate_window",l:"Rate window (seconds)",t:"number",d:10,h:"The sliding window the requests are counted over, e.g. 10"},
 ]},
 /* Basic authentication is part of HTTP; a raw TCP port has nowhere to carry it. */
 {title:"Sign-in",toggle:"auth_enabled",http:true,fields:[
  {k:"auth_enabled",l:"Require a sign-in",t:"bool",
   h:"Ask visitors for a user name and password before letting them through. HAProxy checks it, so an unauthenticated request never reaches the servers. Manage the accounts under Sign-in."},
  {k:"auth_groups",l:"Allowed groups",t:"refmulti",ref:"access/groups",
   h:"Leave nothing ticked to admit any user"},
  {k:"auth_realm",l:"Sign-in prompt",t:"text",
   h:"What the browser shows above its password box. Defaults to the service name."},
  {k:"auth_exempt",l:"Skip the sign-in from",t:"textarea",
   h:"Optional. Networks trusted without a password -- typically the LAN, e.g. 192.168.1.0/24. Everyone else is asked to sign in."},
  {k:"auth_exempt_lists",l:"Skip the sign-in from these lists",t:"refmulti",ref:"haproxy/addresslists",describe:describeList,
   h:"Address lists trusted without a password, beside the networks above"},
 ]},
 {title:"Single sign-on (OIDC)",toggle:"oauth_enabled",http:true,fields:[
  {k:"oauth_enabled",l:"Require single sign-on (OIDC)",t:"bool",
   h:"Send visitors to the identity provider before letting them through. HAProxy verifies the session and this service's allow-list on every request. Configure the provider under Access > Single sign-on."},
  {k:"oauth_allow",l:"Allowed identities",t:"textarea",
   h:"One per line: an email, a whole domain as @example.com, or * for anyone the provider signs in."},
  {k:"oauth_forward",l:"Pass the signed-in email to the servers",t:"bool",
   h:"Sets X-Auth-Request-Email and Remote-User on forwarded requests, so apps that trust a "+
     "proxy identity (Grafana auth-proxy and friends) sign the visitor in themselves. Any copy "+
     "of these headers a client sends is stripped on every service, so the value is always this "+
     "proxy's word. Only safe while the app is reachable through the proxy alone."},
 ]},
 /* Reached through Cloudflare's tunnel instead of -- or as well as -- this
    node's own ports, with Cloudflare Access deciding who gets that far. */
 {title:"Cloudflare",toggle:"cf_enabled",http:true,fields:[
  {k:"cf_enabled",l:"Publish through Cloudflare",t:"bool",
   h:"Visitors reach this service through your Cloudflare Tunnel: Apply adds the route, the DNS record and, when asked for below, the Access application. Needs no open port and no certificate here -- publish the service as http:// and Cloudflare serves it over HTTPS. Connect Cloudflare first, under Access > Cloudflare."},
  {k:"cf_access",l:"Who may reach it",t:"select",o:["public","allow"],d:"public",
   h:"With a sign-in, Cloudflare Access asks every visitor to sign in before the request reaches this node, and lets in only the identities listed below."},
  {k:"cf_allow",l:"Allowed identities",t:"textarea",
   h:"For the sign-in. One per line: an email, a whole domain as @example.com, or * for anyone your Cloudflare identity provider signs in."},
  {k:"cf_countries",l:"Only from these countries",t:"text",
   h:"Two-letter country codes, such as US or US CA GB. Visitors through Cloudflare from anywhere else are blocked by Cloudflare's Firewall before they reach the tunnel. Empty for everywhere. Needs Zone WAF: Edit on the API token, and Through Cloudflare only to cover this node's own ports too."},
  {k:"cf_only",l:"Through Cloudflare only",t:"bool",
   h:"Refuse every request that did not come through the tunnel, so nobody on the LAN or on this node's own ports gets round the sign-in. Leave off to keep the service reachable directly as well."},
 ]},
 /* Last: what a service picks for itself from the Advanced pages. The pages
    that stand for every service apply without being picked; HTTP only, as
    the answer is a page. Rules picked here are acted on inside the service's
    pool, so they reach this service alone; routing rules belong on the
    listener, where the rule wizard puts them, and are not offered. */
 {title:"Error pages",http:true,fields:[
  {k:"error_pages",l:"Error pages",t:"refmulti",ref:"haproxy/errorpages",describe:describePage,
   h:"Pages for this service alone, over the ones that stand for every service. HTTP services only."},
 ]},
 {title:"Rules",fields:[
  {k:"rules",l:"Rules",t:"refmulti",ref:"haproxy/rules",filter:r=>r.type!=="use_backend",describe:describeRule,
   h:"Rules for this service alone: deny, headers, redirects, raw lines, with their conditions. Routing rules belong on the listener and are not offered."},
 ]},
];
/* every field, in the order it is shown -- what the form reads and sends */
export const WIZ_FIELDS=WIZ_SECTIONS.flatMap(sec=>sec.fields);
/* What most services never need, shown by the form's Advanced switch: whole
   sections, and rows within the ones that stay. A hidden row is still read
   and sent as it stands, so hiding never clears anything; and the switch is
   on by itself for a service that has any of it set, so nothing in effect is
   out of sight. */
export const ADV_SECTIONS=new Set(["Balancing and timeouts","Rate limiting","Error pages","Rules"]);
export const ADV_FIELDS=new Set(["proxy_protocol","server_http2","ssl_verify","sni","ca_file","server_extra",
  "hsts","hsts_subdomains","health_interval","health_method","health_version","health_host","health_user",
  "log_health_checks"].concat(WIZ_SECTIONS.filter(s=>ADV_SECTIONS.has(s.title)).flatMap(s=>s.fields.map(f=>f.k))));
/* whether a prefilled value is anything other than the field's default */
export function advancedInUse(values){
  if(!values)return false;
  return WIZ_FIELDS.some(f=>{
    if(!ADV_FIELDS.has(f.k))return false;
    const v=values[f.k];
    if(v===undefined||v===null||v==="")return false;
    if(Array.isArray(v))return v.length>0;
    if(f.t==="bool")return !!v;
    return String(v)!==String(f.d===undefined?"":f.d);
  });
}
const ADV_STORE="ham_wizard_advanced";
function advancedWanted(){try{return localStorage.getItem(ADV_STORE)==="1";}catch(e){return false;}}
function rememberAdvanced(on){try{localStorage.setItem(ADV_STORE,on?"1":"0");}catch(e){}}
/* the checkboxes that only stand for a section being on or off */
export const CF_ACCESS_LABEL={public:"anyone -- no sign-in",allow:"a Cloudflare Access sign-in, for the identities below"};
const SECTION_ONLY=["health_enabled","allow_enabled","rate_enabled"];
/* which of the health_* rows make sense for each check kind */
export const HEALTH_SHOWS={none:[],tcp:["health_interval"],ssl:["health_interval"],
  http:["health_interval","health_uri","health_status","health_method","health_version","health_host"],
  pgsql:["health_interval","health_user"],mysql:["health_interval","health_user"]};
export const CERT_MODE_LABEL={auto:"auto -- reuse one that covers this host",
                       new:"always request a new certificate",
                       none:"no certificate"};
export const NOTIFY_MODE_LABEL={servers:"a server is lost",
                       outage:"no server is left -- some servers down is normal here",
                       off:"never -- this service looks after itself"};

/* Tell the user which certificate a host will end up using, before they commit. */
export async function updateCertNote(note){
  /* the first URL: the note is about the name a certificate is asked for,
     and the others are alternatives on the same service */
  const raw=((fieldEl("url")||{}).value||"").split("\n").map(s=>s.trim()).filter(Boolean)[0]||"";
  const mode=(fieldEl("cert_mode")||{}).value||"auto";
  let host="";
  try{host=new URL(raw.includes("://")?raw:"https://"+raw).hostname;}catch(e){}
  if(!host||!raw.trim().toLowerCase().startsWith("https")){note.innerHTML="";return;}
  if(mode==="none"){note.innerHTML='<span class=sub>'+t("No certificate will be attached -- the listener still needs one to start TLS.")+'</span>';return;}
  if(mode==="new"){note.innerHTML='<span class=sub>'+t("A new certificate will be requested for {host}.",{host:esc(host)})+"</span>";return;}
  note.innerHTML='<span class=sub>'+t("Checking for an existing certificate...")+'</span>';
  try{
    const r=await api("acme/cover?host="+encodeURIComponent(host));
    if(r.covered){
      const cls=CERT_STATUS[r.status]?CERT_STATUS[r.status][0]:"off";
      note.innerHTML='<span class="pill '+cls+'">'+esc(r.how==="wildcard"?t("wildcard match"):t("exact match"))+"</span> "+
        t("Will reuse <b>{name}</b> <span class=mono>({domains})</span>",{name:esc(r.name),domains:esc(r.domains.join(", "))})+
        (r.days_left!==null&&r.days_left!==undefined?" &mdash; "+t("expires in {n} days",{n:esc(r.days_left)}):"")+
        ". "+t("No new certificate will be requested.");
    }else{
      note.innerHTML='<span class=sub>'+
        t("No existing certificate covers {host} &mdash; a new one will be requested. Tip: a wildcard "+
          "certificate for <span class=mono>*.{parent}</span> would cover every subdomain at once.",
          {host:esc(host),parent:esc(host.split('.').slice(1).join('.'))})+"</span>";
    }
  }catch(e){note.innerHTML='<span class=sub>'+esc(e.message)+"</span>";}
}

let recipes=null;                      /* fetched once, then reused */
export async function loadRecipes(){
  if(recipes)return recipes;
  try{recipes=(await api("recipes")).recipes||[];}catch(e){recipes=[];}
  return recipes;
}

export function openWizard(prefill){
  if(prefill){
    /* What is being edited says which optional sections are on: a service
       with a limit has rate limiting on, one whose check is "none" has the
       check off. Nothing asked the caller to say so. */
    prefill=Object.assign({},prefill);
    if(prefill.health_enabled===undefined)
      prefill.health_enabled=prefill.health===undefined||(!!prefill.health&&prefill.health!=="none");
    if(prefill.health==="none")prefill.health="http";   // the checkbox carries "none"
    if(prefill.allow_enabled===undefined)prefill.allow_enabled=!!String(prefill.allow_src||"").trim()||!!(prefill.allow_lists||[]).length;
    if(prefill.rate_enabled===undefined)
      prefill.rate_enabled=prefill.rate_limit!==undefined&&prefill.rate_limit!==null&&String(prefill.rate_limit).trim()!=="";
  }
  const wrap=document.createElement("div");

  /* A recipe fills in everything except the name to publish and the servers
     behind it. Only offered for a new service: applying one to an existing
     service would quietly rewrite settings that are already in use. */
  let picker=null;
  if(!prefill){
    picker=document.createElement("div");
    picker.className="bd";
    picker.style.cssText="border:1px solid var(--hair);border-radius:6px;padding:10px 12px;margin-bottom:14px";
    picker.innerHTML='<div class=fl style="margin-bottom:6px">'+t("Start from a recipe")+'</div>';
    const sel=document.createElement("select");sel.id="f_recipe";
    sel.innerHTML='<option value="">'+t("Nothing — fill it in myself")+'</option>';
    const note=document.createElement("div");note.className="hint";note.style.marginTop="8px";
    note.textContent=t("Well-known services come with the right ports, checks and timeouts already set.");
    picker.appendChild(sel);picker.appendChild(note);
    loadRecipes().then(list=>{
      const byCat={};
      list.forEach(r=>{(byCat[r.category]=byCat[r.category]||[]).push(r);});
      Object.keys(byCat).forEach(cat=>{
        const g=document.createElement("optgroup");g.label=cat;
        byCat[cat].forEach(r=>{
          const o=document.createElement("option");o.value=r.id;o.textContent=r.name;g.appendChild(o);
        });
        sel.appendChild(g);
      });
      sel.onchange=()=>{
        const r=list.find(x=>x.id===sel.value);
        if(!r){note.textContent=t("Well-known services come with the right ports, checks and timeouts already set.");return;}
        note.innerHTML="<b>"+esc(r.summary)+"</b><br>"+esc(r.notes);
        Object.keys(r.fields).forEach(k=>{
          const cell=(rows[k]||[])[1];
          const el=cell&&cell.querySelector("input,select,textarea");
          if(!el)return;
          if(k==="health"){   // "none" is the section's checkbox, not an option
            const tg=rows.health_enabled[1].querySelector("input");
            tg.checked=r.fields.health!=="none";
            if(tg.checked)el.value=r.fields.health;
            return;
          }
          if(el.type==="checkbox")el.checked=!!r.fields[k];
          else el.value=r.fields[k];
        });
        /* a recipe that sets what the switch hides turns it on: what it set
           should be seen */
        if(advancedInUse(r.fields))advBox.checked=true;
        syncRows();
      };
    });
    wrap.appendChild(picker);
  }

  /* The switch: most services are a name, an address and a check. The rest is
     here when wanted, remembered per browser, and on by itself for a service
     that uses any of it. */
  const advWrap=document.createElement("div");advWrap.className="advsw";
  advWrap.style.cssText="margin:0 0 12px";
  const advLab=document.createElement("label");advLab.style.cssText="display:flex;gap:8px;align-items:center;cursor:pointer";
  const advBox=document.createElement("input");advBox.type="checkbox";advBox.id="f_advanced";
  advBox.checked=advancedInUse(prefill)||advancedWanted();
  advLab.appendChild(advBox);advLab.appendChild(document.createTextNode(t("Advanced settings")));
  const advHint=document.createElement("div");advHint.className="hint";
  advHint.textContent=t("Balancing, timeouts, rate limiting, how the servers are spoken to, HSTS, error pages and rules. Hidden settings keep their values.");
  advWrap.appendChild(advLab);advWrap.appendChild(advHint);
  advBox.onchange=()=>{rememberAdvanced(advBox.checked);syncRows();};
  wrap.appendChild(advWrap);

  const frm=document.createElement("div");frm.className="frm";
  const rows={},heads={};
  /* which certificate the first name will get: said first thing under the
     Certificate heading, so it does not read as part of the row above it */
  const note=document.createElement("div");note.className="hint";note.style.margin="0 0 4px";
  const noteRow=document.createElement("div");noteRow.appendChild(note);
  const noteCells=[document.createElement("div"),noteRow];
  WIZ_SECTIONS.forEach(sec=>{
    const h=document.createElement("div");h.className="fsec";h.textContent=t(sec.title);
    heads[sec.title]=h;frm.appendChild(h);
    if(sec.title==="Certificate"){rows.cert_note=noteCells;noteCells.forEach(el=>frm.appendChild(el));}
    sec.fields.forEach(f=>{
      const cells=fieldRow(f,prefill?prefill[f.k]:undefined);
      rows[f.k]=cells;
      cells.forEach(el=>frm.appendChild(el));
    });
  });
  wrap.appendChild(frm);
  // friendlier labels than the raw option values
  const sel=frm.querySelector("#f_cert_mode");
  if(sel)[...sel.options].forEach(o=>{o.textContent=t(CERT_MODE_LABEL[o.value]||o.value);});
  const hsel=frm.querySelector("#f_health");
  if(hsel)[...hsel.options].forEach(o=>{o.textContent=t(HEALTH_LABEL[o.value]||o.value);});
  const nsel=frm.querySelector("#f_notify_mode");
  if(nsel)[...nsel.options].forEach(o=>{o.textContent=t(NOTIFY_MODE_LABEL[o.value]||o.value);});
  const csel=frm.querySelector("#f_cf_access");
  if(csel)[...csel.options].forEach(o=>{o.textContent=t(CF_ACCESS_LABEL[o.value]||o.value);});
  const setRow=(k,on)=>{(rows[k]||[]).forEach(el=>{el.style.display=on?"":"none";});};
  const val=k=>((fieldEl(k)||{}).value||"");
  const on=k=>!!(fieldEl(k)||{}).checked;
  /* a select's value, read off the marked option where .value is not there */
  const chosen=sel=>sel?(sel.value!==undefined?sel.value:(([...sel.options].find(o=>o.selected)||{}).value||"")):"";
  const syncRows=()=>{
    /* tcp:// forwards a raw port: no host name, so no certificate and no
       redirect, and nowhere to carry a sign-in. Those sections go, heading
       and all, rather than being offered and refused. */
    const isTcp=val("url").trim().toLowerCase().startsWith("tcp");
    const redirecting=!isTcp&&chosen(fieldEl("action"))==="redirect";
    WIZ_SECTIONS.forEach(sec=>{
      const shown=!(sec.http&&isTcp)&&!(sec.forward&&redirecting);
      heads[sec.title].style.display=shown?"":"none";
      const open=shown&&(!sec.toggle||on(sec.toggle));
      sec.fields.forEach(f=>setRow(f.k,f.k===sec.toggle?shown:open));
      if(sec.title==="Certificate")setRow("cert_note",shown);
    });
    // and within an open section, the rows that follow from a choice in it
    const show=on("health_enabled")?(HEALTH_SHOWS[chosen(hsel)||"none"]||[]):[];
    ["health_interval","health_uri","health_status","health_user","health_method",
     "health_version","health_host"].forEach(k=>setRow(k,show.includes(k)));
    ["stick_type","stick_size","stick_expire"].forEach(k=>setRow(k,val("persistence")==="source"));
    /* forward or redirect: the target, or where to and how */
    setRow("action",!isTcp);
    setRow("target",!redirecting);
    setRow("proxy_protocol",!redirecting);
    setRow("server_http2",!redirecting&&!isTcp);
    ["ssl_verify","sni","server_extra"].forEach(k=>setRow(k,!redirecting));
    setRow("ca_file",!redirecting&&on("ssl_verify"));
    ["redirect_to","redirect_code","redirect_keep_path"].forEach(k=>setRow(k,redirecting));
    setRow("hsts_subdomains",!isTcp&&on("hsts"));
    setRow("cookie_name",val("persistence")==="cookie");
    /* with the Advanced switch off, the sections and rows it stands for go,
       whatever the rules above decided; their values are read all the same */
    if(!on("advanced")){
      WIZ_SECTIONS.forEach(sec=>{if(ADV_SECTIONS.has(sec.title))heads[sec.title].style.display="none";});
      ADV_FIELDS.forEach(k=>setRow(k,false));
    }
    /* a raw TCP port has no HTTP for a rule to act on */
    const box=fieldEl("rules");
    if(box)[...box.querySelectorAll("label")].forEach(l=>{
      const http=/^(http_|redirect_)/.test(l.dataset.kind||"");
      l.style.display=(isTcp&&http)?"none":"";
      if(isTcp&&http){const c=l.querySelector("input");if(c){c.checked=false;c.removeAttribute("checked");}}
    });


    /* A raw TCP port cannot answer an HTTP check -- unless the check is aimed at
       a different port, which is exactly how Patroni is fronted: traffic to
       PostgreSQL on 5432, the check to its REST API on 8008. */
    if(isTcp&&!val("check_port").trim()&&chosen(hsel)==="http")selectOption(hsel,"tcp");
  };
  const out=document.createElement("div");out.style.marginTop="16px";wrap.appendChild(out);
  const err=document.createElement("div");err.className="err";

  const read=()=>{
    const d=readForm(WIZ_FIELDS);
    /* an unticked section is off, whatever its hidden fields still say */
    if(!d.health_enabled)d.health="none";
    if(d.action==="redirect"&&!String(d.url||"").trim().toLowerCase().startsWith("tcp")){
      d.redirect={to:d.redirect_to,code:Number(d.redirect_code)||301,keep_path:!!d.redirect_keep_path};
      d.target="";
    }
    ["action","redirect_to","redirect_code","redirect_keep_path"].forEach(k=>delete d[k]);
    if(!d.hsts)d.hsts_subdomains=false;
    if(!d.allow_enabled){d.allow_src="";d.allow_lists=[];}
    if(!d.rate_enabled)d.rate_limit="";
    SECTION_ONLY.forEach(k=>delete d[k]);
    d.certificate=d.cert_mode!=="none";        // "none" attaches nothing
    d.new_certificate=d.cert_mode==="new";     // otherwise reuse whatever covers the host
    if(prefill&&prefill.certificate_id&&d.cert_mode==="auto")d.certificate_id=prefill.certificate_id;
    if(prefill&&prefill.service_id)d.service_id=prefill.service_id;   // edit, not publish anew
    d.health={type:d.health,interval:d.health_interval,uri:d.health_uri,
              status:d.health_status,user:d.health_user,method:d.health_method,
              version:d.health_version,host:d.health_host};
    d.auth={enabled:d.auth_enabled,groups:d.auth_groups,realm:d.auth_realm,
            exempt:d.auth_exempt,exempt_lists:d.auth_exempt_lists};
    d.oauth={enabled:d.oauth_enabled,allow:d.oauth_allow,forward:d.oauth_forward};
    d.cloudflare={enabled:!!d.cf_enabled,access:d.cf_access||"public",allow:d.cf_allow||"",only:!!d.cf_only,countries:d.cf_countries||""};
    ["cert_mode","health_interval","health_uri","health_status","health_user",
     "health_method","health_version","health_host",
     "auth_enabled","auth_groups","auth_realm","auth_exempt","auth_exempt_lists",
     "oauth_enabled","oauth_allow","oauth_forward",
     "cf_enabled","cf_access","cf_allow","cf_only","cf_countries"].forEach(k=>delete d[k]);
    return d;   // balance / persistence / stick_* / check_port / log_health_checks pass straight through
  };
  const show=(r,saved)=>{
    out.innerHTML="";
    const box=document.createElement("div");box.className="card";box.style.margin="0";
    box.innerHTML='<div class=hd><h2>'+(saved?t("Saved"):t("What this will create"))+'</h2></div>';
    const bd=document.createElement("div");bd.className="bd";
    const v=r.validation;
    bd.innerHTML='<div class=mono style="margin-bottom:10px">'+esc(r.public)+" &rarr; "+esc(r.target)+"</div>"+
      (v?'<div style="margin-bottom:10px"><span class="pill '+(v.ok?"up":"down")+'">'+(v.ok?t("HAProxy accepts it"):t("HAProxy refuses it"))+"</span>"+
         (v.ok?"":"<pre class=mono style='white-space:pre-wrap;margin-top:8px'>"+esc(trimHaproxy(v.message||""))+"</pre>")+"</div>":"")+
      "<table><tbody>"+r.actions.map(a=>"<tr><td style='width:90px'><span class='pill "+
        (a.action==="created"?"up":a.action==="updated"?"warn":"off")+"'>"+esc(t(a.action))+"</span></td><td>"+
        esc(a.type)+"</td><td class=mono>"+esc(a.name)+"</td></tr>").join("")+"</tbody></table>"+
      (r.warnings||[]).map(w=>'<div class=hint style="margin-top:10px">! '+esc(w)+"</div>").join("");
    bd.appendChild(btn(t("Show the generated haproxy.cfg"),"sm",()=>showText(t("haproxy.cfg (preview)"),r.preview)));
    if(saved&&r.applied)bd.appendChild(document.createTextNode(" "+(r.applied.ok?t("Applied."):t("Apply FAILED: {error}",{error:r.applied.error||""}))));
    box.appendChild(bd);out.appendChild(box);
  };

  const preview=btn(t("Preview"),"",async()=>{
    err.textContent="";
    try{show(await api("wizard/publish","POST",Object.assign(read(),{dry_run:true})),false);}
    catch(e){err.textContent=e.message;}
  });
  const create=btn(t("Publish"),"pri",async()=>{
    err.textContent="";create.disabled=true;
    try{
      const r=await api("wizard/publish","POST",read());
      show(r,true);
      create.disabled=true;preview.disabled=true;closeBtn.textContent=t("Done");
      await route();refreshStatus();
    }catch(e){err.textContent=e.message;create.disabled=false;}
  });
  const closeBtn=btn(t("Close"),"",closeDlg);
  openDlg(prefill?t("Edit service"):t("Publish a service"),wrap,[err,closeBtn,preview,create]);

  /* Only now are these fields in the document, and only elements that are in
     it can be found by id or usefully listened to. Wiring the form while it
     was still being built left every one of these listeners on nothing: the
     rows that should appear and disappear as the URL changes stayed as they
     were first drawn. */
  if(hsel)hsel.addEventListener("change",syncRows);
  ["url","persistence","auth_enabled","oauth_enabled","cf_enabled","action","hsts",...SECTION_ONLY].forEach(k=>{
    const el=fieldEl(k);
    if(el){el.addEventListener("change",syncRows);el.addEventListener("input",syncRows);
           el.addEventListener("blur",syncRows);}
  });
  ["url","cert_mode"].forEach(k=>{
    const el=fieldEl(k);
    if(el){el.addEventListener("change",()=>updateCertNote(note));
           el.addEventListener("blur",()=>updateCertNote(note));}
  });
  syncRows();
  updateCertNote(note);
}

export async function renderServices(){
  const c=$("#content");c.innerHTML="";
  c.appendChild(await servicesCard());
}

/* The services table, shared by the Services page and the Overview. */
export async function servicesCard(){
  /* The history is a separate read and a failure to get it must not take the
     page with it: a sparkline is the least important thing on it. */
  const [svcs,traffic,probes]=await Promise.all([
    api("services"),
    /* the two lines the sparklines draw, about a point a pixel: the whole
       day for every pool was 4.5 MB at 180 services */
    api("traffic?series=req,e5&points=110").catch(()=>({at:[],series:{}})),
    /* the last round of URL probes; their absence must not cost the page */
    api("probes").catch(()=>({results:[]})),
    list("acme/accounts",true),list("acme/challenges",true),
    /* the wizard's group and address-list pickers read this cache */
    list("access/groups",true),list("haproxy/addresslists",true),list("haproxy/errorpages",true),
    list("haproxy/rules",true),list("haproxy/conditions",true)]);
  /* keyed by URL, kept only when something is wrong: a page dotted with green
     "fine" pills says less than one red pill on the row that is not */
  const probeBad={};
  (probes.results||[]).forEach(p=>{if(p.state!=="ok")probeBad[p.url]=p;});
  const card=document.createElement("div");card.className="card";
  const hd=document.createElement("div");hd.className="hd";
  hd.innerHTML="<h2>"+t("Services")+"</h2><div class=sp></div>";
  if(!state.readOnly)hd.appendChild(btn(t("Publish a service"),"pri sm",()=>openWizard()));
  card.appendChild(hd);
  const bd=document.createElement("div");
  if(!svcs.length){
    bd.innerHTML='<div class=empty>'+t("Nothing published yet.")+'<br><br>'+
      t("\"Publish a service\" maps a public URL such as <span class=mono>https://app.example.com</span> to a server "+
        "such as <span class=mono>http://192.168.1.100:1781</span> and creates everything HAProxy needs for it.")+'</div>';
  }else{
    const tbl=document.createElement("table");
    tbl.innerHTML="<thead><tr><th>"+t("Public URL")+"</th><th>"+t("Forwards to")+"</th><th>"+t("Traffic")+"</th>"+
      "<th>"+t("Certificate")+"</th><th></th></tr></thead>";
    const tb=document.createElement("tbody");
    svcs.forEach(s=>{
      const tr=document.createElement("tr");
      const auth=s.auth||{};
      tr.innerHTML="<td>"+(s.urls||[s.url]).map(u=>"<span class=mono>"+esc(u)+"</span>"+
          (probeBad[u]?' <span class="pill '+(probeBad[u].state==="down"?"down":"warn")+
            '" title="'+esc(probeBad[u].note)+'">'+
            (probeBad[u].state==="down"?t("not answering"):t("certificate"))+"</span>":"")).join("<br>")+
          (s.managed==="web-ui"?'<div class=sub>'+t("this node's own web UI &mdash; managed under "+
             "Settings &rsaquo; Web UI access, and never synced to the other nodes")+'</div>':"")+
          /* Whether a visitor is asked to sign in belongs beside the address:
             it is part of what this URL does, not a detail of the pool. */
          (auth.enabled?'<div class=sub>'+t("sign-in required &mdash; {who}",{who:
             ((auth.group_names||[]).length?esc(auth.group_names.join(", ")):t("any user"))})+
             (auth.exempt||(auth.exempt_list_names||[]).length?", "+t("except from {networks}",{networks:
               esc(auth.exempt.split("\n").filter(Boolean).concat(auth.exempt_list_names||[]).join(", "))}):"")+"</div>":"")+
          ((s.oauth||{}).enabled?'<div class=sub>'+t("sign-in via SSO &mdash; {who}",{who:
             esc(((s.oauth||{}).allow||[]).map(a=>a==="*"?t("anyone the provider signs in"):a).join(", "))})+"</div>":"")+
          ((s.cloudflare||{}).enabled?'<div class=sub>'+
             ((s.cloudflare.access==="allow")
               ?t("through Cloudflare &mdash; sign-in for {who}",{who:
                  esc((s.cloudflare.allow||"").split("\n").filter(Boolean).map(a=>a==="*"?t("anyone the provider signs in"):a).join(", "))})
               :t("through Cloudflare &mdash; no sign-in"))+
             (s.cloudflare.countries?", "+t("from {countries} only",{countries:esc(s.cloudflare.countries)}):"")+
             (s.cloudflare.only?", "+t("and only through it"):"")+"</div>":"")+
          (s.allow_src||(s.allow_list_names||[]).length?'<div class=sub>'+t("only from {networks}",{networks:
             esc(s.allow_src.split("\n").filter(Boolean).concat(s.allow_list_names||[]).join(", "))})+"</div>":"")+
          (s.rate_limit?'<div class=sub>'+(s.scheme==="tcp"
             ?t("at most {n} connections per {s} s per client",{n:esc(s.rate_limit),s:esc(s.rate_window||10)})
             :t("at most {n} requests per {s} s per client",{n:esc(s.rate_limit),s:esc(s.rate_window||10)}))+"</div>":"")+
          ((s.error_page_names||[]).length?'<div class=sub>'+t("error pages {names}",{names:esc(s.error_page_names.join(", "))})+"</div>":"")+
          ((s.rule_names||[]).length?'<div class=sub>'+t("rules {names}",{names:esc(s.rule_names.join(", "))})+"</div>":"")+
          (s.maintenance?'<div><span class="pill warn">'+t("paused &mdash; answering 503")+'</span></div>':"")+
          (s.enabled?"":"<div class=sub>"+t("disabled")+"</div>")+"</td>"+
        "<td class=mono>"+(s.redirect?t("redirects to {to}",{to:esc(s.redirect.to)})+"<div class=sub>"+esc(s.redirect.code)+(s.redirect.keep_path?" \u00b7 "+t("path kept"):"")+"</div>"
           :s.targets.length?s.targets.map(esc).join("<br>"):"<span class=sub>"+t("no server")+"</span>")+
          "<div class=sub>"+t("pool {name}",{name:esc(s.pool||"—")})+"</div></td>"+
        /* Requests a minute over the last day, with server errors over them.
           Answers "when did this start", which the live figures cannot. */
        "<td>"+trafficSpark((traffic.series||{})["be_"+(s.pool||"")],
                            {width:110,height:22,totals:(traffic.totals||{})["be_"+(s.pool||"")]})+
          (traffic.at&&traffic.at.length?'<div class=sub>'+esc(sparkCaption(traffic.at))+"</div>":"")+
        "</td>"+
        /* just which certificate serves it; its state lives on the Certificates page */
        "<td>"+(s.certificate
                 ? esc(s.certificate)+(s.certificate_match==="wildcard"?" <span class=sub>"+t("(wildcard)")+"</span>":"")
                 : '<span class=sub>&mdash;</span>')+"</td>";
      const act=document.createElement("td");act.style.textAlign="right";act.style.whiteSpace="nowrap";
      if(!state.readOnly&&s.managed!=="web-ui"){
      act.appendChild(btn(t("Edit"),"sm",()=>openWizard({
        service_id:s.id,
        url:(s.urls||[s.url]).join("\n"),
        target:s.targets.map(t=>s.scheme==="tcp"?t.replace(/^tcp:\/\//,""):t).join(", "),
        name:s.pool||"",
        balance:s.balance,persistence:s.persistence,stick_type:s.stick_type,
        stick_size:s.stick_size,stick_expire:s.stick_expire,
        log_health_checks:s.log_health_checks,check_port:s.check_port,
        proxy_protocol:s.proxy_protocol,server_http2:s.server_http2,
        ssl_verify:s.ssl_verify,sni:s.sni,ca_file:s.ca_file,server_extra:s.server_extra,
        cookie_name:s.cookie_name,timeout_check:s.timeout_check,
        notify_mode:s.notify_mode,
        health:(s.health||{}).type,health_interval:(s.health||{}).interval,
        health_uri:(s.health||{}).uri,health_status:(s.health||{}).status,
        health_user:(s.health||{}).user,health_method:(s.health||{}).method,
        health_version:(s.health||{}).version,health_host:(s.health||{}).host,
        timeout_connect:s.timeout_connect,timeout_server:s.timeout_server,
        auth_enabled:(s.auth||{}).enabled,auth_groups:(s.auth||{}).groups,
        auth_realm:(s.auth||{}).realm,auth_exempt:(s.auth||{}).exempt,
        auth_exempt_lists:(s.auth||{}).exempt_lists,
        oauth_enabled:(s.oauth||{}).enabled,
        oauth_allow:((s.oauth||{}).allow||[]).join("\n"),
        oauth_forward:(s.oauth||{}).forward,
        cf_enabled:(s.cloudflare||{}).enabled,cf_access:(s.cloudflare||{}).access,
        cf_allow:(s.cloudflare||{}).allow,cf_only:(s.cloudflare||{}).only,
        cf_countries:(s.cloudflare||{}).countries,
        allow_src:s.allow_src,allow_lists:s.allow_lists,
        error_pages:s.error_pages,rules:s.rules,
        hsts:s.hsts,hsts_subdomains:s.hsts_subdomains,
        /* as it stands, not the default: an edit must not turn it back on */
        http_redirect:!!s.http_redirect,
        action:s.redirect?"redirect":"forward",
        redirect_to:(s.redirect||{}).to,redirect_code:(s.redirect||{}).code,
        redirect_keep_path:s.redirect?s.redirect.keep_path:true,
        rate_limit:s.rate_limit,rate_window:s.rate_window,
        certificate_id:s.certificate_id,
      })));
      act.appendChild(document.createTextNode(" "));
      act.appendChild(btn(s.maintenance?t("Resume"):t("Pause"),"sm"+(s.maintenance?" warn":""),async()=>{
        if(!s.maintenance&&!confirm(t("Pause {url}?\n\nEvery request is answered with a clean "+
            "503 until it is resumed. The servers and their health checks are untouched.",{url:s.url})))return;
        try{
          await api("services/"+s.id+"/maintenance","POST",{on:!s.maintenance});
          await route();refreshStatus();
        }catch(e){alert(e.message);}
      }));
      act.appendChild(document.createTextNode(" "));
      act.appendChild(btn(t("Delete"),"sm dngr",async()=>{
        if(!confirm(t("Remove {url}?\n\nThe rule, its conditions, the backend pool and its servers are deleted "+
                      "when nothing else uses them. Certificates and the listening service are kept.",{url:s.url})))return;
        try{
          const r=await api("services/"+s.id,"DELETE");
          showText(t("Removed {url}",{url:s.url}),(r.removed||[]).map(x=>"- "+x.type+" "+x.name).join("\n")+"\n\n"+r.note);
          await route();refreshStatus();
        }catch(e){alert(e.message);}
      }));}
      tr.appendChild(act);tb.appendChild(tr);
    });
    tbl.appendChild(tb);bd.appendChild(tbl);
    const hint=document.createElement("div");hint.className="hint";hint.style.padding="10px 16px";
    hint.textContent=t("Each row is a host name routed to a backend pool. The Advanced pages expose the same objects individually.");
    bd.appendChild(hint);
  }
  card.appendChild(bd);
  return card;
}
