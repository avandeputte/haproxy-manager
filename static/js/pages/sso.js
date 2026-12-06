// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
/* Single sign-on: the OIDC provider services can send their visitors to. */
import { $, api, btn, esc, fieldRow, pageGuard, readForm } from "../core.js";
import { t } from "../i18n.js";

export async function renderSso(){
  const c=$("#content");
  const fresh=pageGuard();
  let s;
  try{s=await api("access/oauth");}
  catch(e){if(fresh())c.innerHTML='<div class="card"><div class="bd">'+esc(e.message)+"</div></div>";return;}
  if(!fresh())return;   // navigated away while loading
  c.innerHTML="";

  const card=document.createElement("div");card.className="card";
  card.innerHTML='<div class=hd><h2>'+t("Single sign-on (OIDC)")+'</h2><div class=sp></div>'+
    '<span class="pill '+(s.enabled?"up":"off")+'">'+(s.enabled?t("on"):t("off"))+"</span></div>";
  const bd=document.createElement("div");bd.className="bd";
  bd.innerHTML='<p class=hint style="margin-bottom:14px">'+
    t("Services can require a sign-in through an OpenID Connect provider -- Authentik, Keycloak, "+
      "Authelia, Pocket ID, Google, Entra. One sign-in covers every protected service: HAProxy itself "+
      "verifies the session cookie and each service's allow-list on every request, on whichever node "+
      "is active. Turn it on per service in the publish wizard.")+"</p>"+
    (s.redirect_uri?'<p class=hint style="margin-bottom:14px">'+
    t("Register this redirect URI at the provider: <span class=mono>{uri}</span>",{uri:esc(s.redirect_uri)})+"</p>":"");
  if((s.unreachable_hosts||[]).length){
    bd.innerHTML+='<p class=hint style="color:var(--down);margin-bottom:14px">'+
      t("<b>These protected services sit outside the cookie domain</b> ({domain}), so the session "+
        "cookie can never reach them and a visitor there would loop through the sign-in without end: "+
        "{hosts}. Move them under the cookie domain, or widen it.",
        {domain:esc(s.cookie_domain||""),
         hosts:"<span class=mono>"+(s.unreachable_hosts||[]).map(esc).join("</span>, <span class=mono>")+"</span>"})+"</p>";
  }
  const FIELDS=[
   {k:"enabled",l:"Enable single sign-on",t:"bool"},
   {k:"issuer",l:"Issuer URL",t:"text",
    h:"The provider's issuer, e.g. https://auth.example.net/application/o/services/ for "+
      "Authentik. Its /.well-known/openid-configuration is read from here."},
   {k:"client_id",l:"Client ID",t:"text"},
   {k:"client_secret",l:"Client secret",t:"password",
    h:s.has_client_secret?t("Leave empty to keep the stored one"):t("From the provider's client registration")},
   {k:"auth_host",l:"Sign-in host",t:"text",
    h:"A name for the sign-in itself, e.g. auth.example.com. Point its DNS at the virtual IP; "+
      "HAProxy routes it to this app. It needs a certificate on the HTTPS listener -- "+
      "a wildcard that covers it is enough."},
   {k:"cookie_domain",l:"Cookie domain",t:"text",
    h:"The domain the session covers, e.g. example.com -- every protected service and the "+
      "sign-in host must sit under it. Never a public suffix like com or co.uk: browsers "+
      "refuse such cookies outright."},
   {k:"scopes",l:"Scopes",t:"text",d:"openid email profile"},
   {k:"session_hours",l:"Session length (hours)",t:"number",d:12,
    h:"How long a sign-in lasts. There is no revocation for a single session -- "+
      "rotating the secret below is the kill switch, and it signs everyone out."},
   {k:"allow_unverified",l:"Accept unverified email claims",t:"bool",
    h:"Accept sign-ins whose provider marks the email address unverified (email_verified: "+
      "false -- Keycloak does this for admin-created users until Email verified is switched "+
      "on). Off, deliberately: the allow-lists trust the address, and on a provider where "+
      "people can edit their own email, an unverified one is just a text field anyone can "+
      "set to anyone. Prefer marking the address verified at the provider."},
  ];
  const frm=document.createElement("div");frm.className="frm";
  FIELDS.forEach(f=>fieldRow(f,s[f.k]).forEach(el=>frm.appendChild(el)));
  bd.appendChild(frm);
  const note=document.createElement("span");note.className="hint";note.style.marginLeft="10px";
  const foot=document.createElement("div");foot.style.marginTop="16px";
  foot.appendChild(btn(t("Save"),"pri",async()=>{
    note.textContent=t("saving...");
    try{
      await api("access/oauth","PUT",readForm(FIELDS));
      note.textContent=t("Saved.");
      renderSso();
    }catch(e){note.textContent=e.message;}
  }));
  foot.appendChild(document.createTextNode(" "));
  foot.appendChild(btn(t("Test"),"",async()=>{
    note.textContent=t("asking the provider...");
    try{
      const r=await api("access/oauth/test","POST",{issuer:readForm(FIELDS).issuer});
      note.textContent=r.ok?r.message:(r.error||t("failed"));
    }catch(e){note.textContent=e.message;}
  }));
  foot.appendChild(document.createTextNode(" "));
  foot.appendChild(btn(t("Rotate secret"),"dngr",async()=>{
    if(!confirm(t("Rotate the signing secret?\n\nEvery signed-in session on every service stops "+
                  "verifying immediately -- everyone signs in again. This is the kill switch "+
                  "for a leaked session.")))return;
    note.textContent=t("rotating...");
    try{
      const r=await api("access/oauth/rotate","POST",{});
      note.textContent=r.ok?t("Rotated: everyone is signed out."):(r.error||t("failed"));
    }catch(e){note.textContent=e.message;}
  }));
  foot.appendChild(note);
  bd.appendChild(foot);
  card.appendChild(bd);
  c.appendChild(card);

  /* --- how to set up the common providers --- */
  /* Every URL below is a real one, built from what is saved above: the
     reader should be able to paste, not translate placeholders. Until the
     hosts are saved, sensible guesses on the same domain stand in. */
  const dom=s.cookie_domain||(s.auth_host?s.auth_host.split(".").slice(1).join("."):"")||"example.com";
  const ah=s.auth_host||"auth."+dom;
  const ru=s.redirect_uri||"https://"+ah+"/.ham-sso/callback";
  /* Names and slugs are suggestions we make up, so a friendly constant.
     The client id is a credential -- authentik and Google generate theirs,
     so the saved one only ever stands where an admin actually chooses it:
     Authelia's client entry. */
  const nm="haproxy-manager";
  const cid=s.client_id||nm;
  const akIssuer=(s.issuer&&s.issuer.includes("/application/o/"))?s.issuer
    :"https://authentik."+dom+"/application/o/"+nm+"/";
  const aeIssuer=(s.issuer&&!s.issuer.includes("/application/o/")
                  &&s.issuer!=="https://accounts.google.com")?s.issuer
    :"https://authelia."+dom;
  const mono=t=>'<span class=mono>'+esc(t)+"</span>";
  const pre=t=>'<pre class=mono style="margin:8px 0;padding:10px;border:1px solid '+
    'var(--line,#8884);border-radius:6px;overflow-x:auto;line-height:1.5">'+esc(t)+"</pre>";
  const guide=document.createElement("div");guide.className="card";
  guide.innerHTML='<div class=hd><h2>'+t("Provider setup")+'</h2></div>';
  const gb=document.createElement("div");gb.className="bd";
  gb.innerHTML=
    '<p class=hint style="margin-bottom:12px">'+
    t("Every provider needs the same three things: a confidential OAuth2/OIDC client, the redirect "+
      "URI {uri}, and the {scopes} scopes.",{uri:mono(ru),scopes:mono("openid email profile")})+" "+
    (s.auth_host&&s.cookie_domain
      ?t("The URLs below are built from the settings above.")
      :t("The URLs below are built from the settings above -- save the sign-in host and cookie "+
         "domain first and they become exact."))+" "+t("Where to click differs:")+"</p>"+

    "<details style='margin-bottom:10px'><summary style='cursor:pointer;font-weight:600'>authentik</summary>"+
    '<ol class=hint style="margin:8px 0 0 18px;line-height:1.7">'+
    "<li>"+t("<b>Applications &rsaquo; Providers &rsaquo; Create</b>: an <b>OAuth2/OpenID Provider</b> "+
      "named {name}. Client type <b>Confidential</b>; under <b>Redirect URIs</b> add a "+
      "<b>Strict</b> entry:",{name:mono(nm)})+pre(ru)+
    t("Pick an authorization flow (implicit consent is the usual choice) and a signing key, and "+
      "copy the client ID and secret it generates into the form above.")+"</li>"+
    "<li>"+t("<b>Applications &rsaquo; Applications &rsaquo; Create</b>: an application named "+
      "{name} with slug {slug}, bound to that provider.",{name:mono(nm),slug:mono(nm)})+"</li>"+
    "<li>"+((s.issuer&&s.issuer===akIssuer)?t("Issuer URL (your saved issuer):")
      :t("Issuer URL, assuming authentik answers at {host} and the slug above:",{host:mono("authentik."+dom)}))+
    pre(akIssuer)+
    t("authentik gives every application its own issuer -- your authentik's hostname, the "+
      "application's slug, and the trailing slash all matter.")+"</li>"+
    "<li>"+t("Who may sign in at all is authentik's side (application bindings); who may reach each "+
      "service is the allow-list here. Both apply.")+"</li></ol></details>"+

    "<details style='margin-bottom:10px'><summary style='cursor:pointer;font-weight:600'>Authelia</summary>"+
    '<ol class=hint style="margin:8px 0 0 18px;line-height:1.7">'+
    "<li>"+t("Authelia 4.38 or later, with its OIDC provider enabled: {section} needs signing keys "+
      "({jwks}) -- Authelia's own documentation covers generating them.",
      {section:mono("identity_providers.oidc"),jwks:mono("jwks")})+"</li>"+
    "<li>"+t("Generate the client secret pair: {command}. The <b>plain</b> half goes in the form "+
      "above; the <b>digest</b> goes in Authelia's configuration, in this client entry:",
      {command:mono("authelia crypto hash generate pbkdf2 --random")})+
    pre("identity_providers:\n  oidc:\n    clients:\n      - client_id: "+cid+
        "\n        client_secret: '$pbkdf2-sha512$...'   # "+t("the digest half")+
        "\n        redirect_uris:\n          - "+ru+
        "\n        scopes: [openid, email, profile]"+
        "\n        token_endpoint_auth_method: client_secret_post")+"</li>"+
    "<li>"+((s.issuer&&s.issuer===aeIssuer)?t("Issuer URL (your saved issuer):")
      :t("Issuer URL, assuming Authelia answers at {host}:",{host:mono("authelia."+dom)}))+pre(aeIssuer)+
    t("the root it is served on -- no path.")+"</li></ol></details>"+

    "<details><summary style='cursor:pointer;font-weight:600'>Google</summary>"+
    '<ol class=hint style="margin:8px 0 0 18px;line-height:1.7">'+
    "<li>"+t("In <b>console.cloud.google.com</b>: <b>APIs &amp; Services &rsaquo; OAuth consent "+
      "screen</b> first (External is fine; publish it, or list your accounts as test users), "+
      "then <b>Credentials &rsaquo; Create credentials &rsaquo; OAuth client ID</b>, type "+
      "<b>Web application</b>, name {name}.",{name:mono(nm)})+"</li>"+
    "<li>"+t("Under <b>Authorized redirect URIs</b> add:")+pre(ru)+"</li>"+
    "<li>"+t("Issuer URL, always the same for Google:")+pre("https://accounts.google.com")+"</li>"+
    "<li>"+t("Never use {star} on a service's allow-list with Google -- that is every Google "+
      "account there is. List emails, or your workspace domain as {domain}.",
      {star:mono("*"),domain:mono("@"+dom)})+"</li>"+
    "</ol></details>";
  guide.appendChild(gb);
  c.appendChild(guide);
}
