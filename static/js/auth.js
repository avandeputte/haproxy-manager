// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
import { setOwnAccountHandler, setUnauthorisedHandler } from "./core.js";
import { $, api, btn, closeDlg, esc, fieldEl, fieldRow, openDlg } from "./core.js";
import { LANGUAGES, chosenLanguage, currentLanguage, detectLanguage, rememberLanguage, resolveLanguage, t, tn } from "./i18n.js";
import { boot, ownAccountOnly } from "./shell.js";
import { maybeSetupWizard } from "./pages/setup.js";
import { state } from "./state.js";
import { applyTheme, currentTheme } from "./theme.js";

/* ---- authentication ---- */

export function showLogin(setup){
  /* Every 401 lands here, including the background status tick that keeps
     running after a session expires -- every ten seconds. Re-initialising a
     login form that is already on screen would hide the code field and wipe
     what is being typed mid-sign-in, so an already-visible form is left
     exactly as the person has it. The pollers stop either way: a login
     screen has nothing to poll, and each 401 they fetch would land here. */
  if(state.ticker){clearInterval(state.ticker);state.ticker=null;}
  if(state.pageTimer){clearTimeout(state.pageTimer);state.pageTimer=null;}
  if($("#login").classList.contains("show"))return;
  const s=setup!==undefined?setup:state.who.needs_setup;
  $("#lcodewrap").hidden=true;$("#lcode").value="";
  $("#logintitle").textContent=s?t("Create an administrator"):t("Sign in");
  $("#loginintro").textContent=s
    ? t("This node has no administrator yet. Choose the credentials you will use to sign in.")
    : t("haproxy-manager on {host}",{host:location.host});
  $("#lp2wrap").hidden=!s;
  $("#lp").autocomplete=s?"new-password":"current-password";
  $("#lbtn").textContent=s?t("Create and sign in"):t("Sign in");
  $("#lerr").textContent="";
  if(!s&&state.who.admin_username)$("#lu").value=state.who.admin_username;   // only once signed in before
  $("#login").classList.add("show");
  setTimeout(()=>{($("#lu").value?$("#lp"):$("#lu")).focus();},30);
}
export function hideLogin(){$("#login").classList.remove("show");$("#lp").value="";$("#lp2").value="";$("#lcode").value="";$("#lcodewrap").hidden=true;}
/* The QR code as SVG: dark modules on light, with the quiet zone the spec
   asks for. Drawn from a matrix the server computed -- no library, no CDN. */
function qrSvg(matrix){
  const n=matrix.length,q=4;
  let d="";
  for(let r=0;r<n;r++)for(let c=0;c<n;c++)
    if(matrix[r][c])d+="M"+(c+q)+" "+(r+q)+"h1v1h-1z";
  return '<svg viewBox="0 0 '+(n+2*q)+" "+(n+2*q)+'" width="196" height="196" '+
    'style="background:#fff;display:block" shape-rendering="crispEdges">'+
    '<path d="'+d+'" fill="#000"/></svg>';
}

/* Enrolment: scan, prove the phone holds the secret, keep the recovery codes.
   Nothing is stored until the proof: enabling 2FA against a secret that was
   never scanned locks the account, which is the one outcome worse than none. */
async function openTwoFactor(){
  let setup;
  try{setup=await api("2fa/setup","POST",{});}catch(e){alert(e.message);return;}
  const wrap=document.createElement("div");
  wrap.innerHTML='<p class=hint style="margin-bottom:12px">'+
    t("Scan this with an authenticator app (Aegis, Google Authenticator, 1Password...), then "+
      "enter the six digits it shows to prove the phone holds the secret. Nothing changes until then.")+
    "</p>"+
    '<div style="display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start">'+qrSvg(setup.matrix)+
    '<div style="min-width:200px;flex:1"><div class=fl>'+t("Or enter it by hand")+'</div>'+
    '<div class=mono style="word-break:break-all;margin:6px 0 14px">'+esc(setup.secret)+"</div>"+
    '<label class=fl for="f_totp_code">'+t("Code from the app")+'</label>'+
    '<input id="f_totp_code" data-field="totp_code" inputmode="numeric" autocomplete="one-time-code" '+
    'style="width:120px;padding:7px 9px;border:1px solid var(--hair);border-radius:4px;'+
    'background:var(--field);color:var(--ink);font:15px var(--mono);margin-top:6px">'+
    "</div></div>";
  /* The password too: a session alone must not be able to swap the second
     factor for one it holds, so the server asks for it and so does this. */
  const pw=document.createElement("div");pw.className="frm";pw.style.marginTop="14px";
  fieldRow({k:"pw_on",l:"Current password",t:"password",
            h:"Turning the second factor on changes how you sign in, so it asks for the password."},"")
    .forEach(el=>pw.appendChild(el));
  wrap.appendChild(pw);
  const err=document.createElement("div");err.className="err";
  openDlg(t("Two-factor authentication"),wrap,[err,btn(t("Cancel"),"",()=>{closeDlg();openAccount();}),
    btn(t("Verify and turn on"),"pri",async()=>{
      err.textContent="";
      try{
        const r=await api("2fa/enable","POST",{secret:setup.secret,code:fieldEl("totp_code").value,
                                               password:fieldEl("pw_on").value});
        const done=document.createElement("div");
        done.innerHTML='<p class=hint style="margin-bottom:10px">'+
          t("Two-factor authentication is on. These recovery codes each work once, in place of a "+
            "code, if the phone is gone. <b>Keep them somewhere that is not the phone</b> \u2014 "+
            "they are shown only now.")+"</p>"+
          '<pre style="user-select:all">'+r.recovery.map(esc).join("\n")+"</pre>";
        openDlg(t("Recovery codes"),done,[btn(t("I have saved them"),"pri",async()=>{
          closeDlg();await accountChanged();})]);
      }catch(e){err.textContent=e.message;}
    })]);
  setTimeout(()=>{const el=fieldEl("totp_code");if(el)el.focus();},50);
}

async function disableTwoFactor(){
  const wrap=document.createElement("div");wrap.className="frm";
  fieldRow({k:"pw_off",l:"Current password",t:"password",
            h:"Turning the second factor off changes how you sign in, so it asks for the password."},"")
    .forEach(el=>wrap.appendChild(el));
  const err=document.createElement("div");err.className="err";
  openDlg(t("Turn off two-factor authentication"),wrap,[err,
    btn(t("Cancel"),"",()=>{closeDlg();openAccount();}),
    btn(t("Turn off"),"warn",async()=>{
      try{
        await api("2fa/disable","POST",{password:fieldEl("pw_off").value});
        closeDlg();await accountChanged();openAccount();
      }catch(e){err.textContent=e.message;}
    })]);
}

/* Somebody on the user list, as opposed to the node's own administrator:
   their account is the same on every node and their name is not theirs to
   change. */
function namedUser(){return state.who.kind==="user";}

/* What somebody signs in with has just changed. For a person on the user
   list that can change what they are here -- an administrator whose password
   also opens services becomes one when the second factor goes on, and stops
   being one when it comes off -- so the page is drawn again for who they are
   now. */
async function accountChanged(){
  await refreshWho();
  if(namedUser())boot();
}

/* The one page of somebody who does not administer the cluster. It says so,
   says what they can do here, and leads to the same dialog the gear opens. */
export async function renderOwnAccount(){
  const c=$("#content");c.innerHTML="";
  const w=state.who;
  const card=document.createElement("div");card.className="card";
  card.innerHTML="<div class=hd><h2>"+t("Your account")+"</h2></div>";
  const bd=document.createElement("div");bd.className="bd";
  const note=text=>{
    const n=document.createElement("div");n.className="ownnote";n.innerHTML=text;return n;
  };
  if(w.needs_2fa){
    const n=note("<b>"+t("Turn on two-factor authentication to administer the cluster")+"</b>"+
      t("You are an administrator, and your password is also the one you type into the "+
        "services you sign in to. A password that travels that far does not open the rest of "+
        "this UI by itself: turn on two-factor authentication and it does."));
    bd.appendChild(n);
  }
  if(w.account_readonly)bd.appendChild(note(esc(t(w.account_readonly))));
  const p=document.createElement("p");p.className="hint";p.style.marginBottom="14px";
  p.innerHTML=t("Signed in as <b>{name}</b>. Here you can change your own password, email address "+
                "and second factor.",{name:esc(w.username)})+" "+
    (w.service?t("The password is the same one the services ask you for: change it here and "+
                 "they take the new one."):"");
  bd.appendChild(p);
  const tbl=document.createElement("table");
  tbl.innerHTML="<tbody>"+
    "<tr><td>"+t("Email")+"</td><td>"+(w.email?esc(w.email):"\u2014")+"</td></tr>"+
    "<tr><td>"+t("Two-factor")+'</td><td><span class="pill '+(w.totp_enabled?"up":"off")+'">'+
      (w.totp_enabled?t("on"):t("off"))+"</span></td></tr>"+
    "</tbody>";
  bd.appendChild(tbl);
  const row=document.createElement("div");row.style.marginTop="16px";
  if(w.needs_2fa){
    row.appendChild(btn(t("Set up two-factor authentication"),"pri",()=>openTwoFactor()));
    row.appendChild(document.createTextNode(" "));
  }
  row.appendChild(btn(t("Change password, email or second factor..."),w.needs_2fa?"":"pri",()=>openAccount()));
  bd.appendChild(row);
  card.appendChild(bd);c.appendChild(card);
}

/* The account dialog: the username, an email and the password, opened by the
   gear beside the name. It is reachable from every page because changing a
   password is something you do from wherever you happen to be. */
export function openAccount(){
  const named=namedUser();
  const body=document.createElement("div");body.className="frm";
  /* Two whole fields rather than one with a hint chosen inline: the
     translation check reads hints as properties, and a choice between two
     strings is not one. */
  const emailField=named
    ?{k:"email",l:"Email",t:"text",h:"Optional. Where an administrator can reach you."}
    :{k:"email",l:"Email",t:"text",h:"Optional. Offered as the default for ACME accounts and notifications."};
  const fields=[
    {k:"username",l:"Username",t:"text"},
    emailField,
    {k:"theme",l:"Appearance",t:"select",d:"system",
     o:[{value:"system",label:"system"},{value:"light",label:"light"},{value:"dark",label:"dark"}],
     h:"system follows what this machine is set to. Kept with your account, so it "+
       "follows you to another browser."},
    /* Each language in its own name, so it can be found by someone who cannot
       read the one the page is in. Automatic names what it comes to here. */
    {k:"language",l:"Language",t:"select",d:"",
     o:[{value:"",label:t("Automatic ({language})",{language:LANGUAGES[detectLanguage()]})}]
       .concat(Object.keys(LANGUAGES).map(code=>({value:code,label:LANGUAGES[code]}))),
     h:"Automatic follows the language list of this browser. Kept with your account, so it "+
       "follows you to another browser."},
    {k:"current",l:"Current password",t:"password",h:"Only needed to change the password"},
    {k:"new",l:"New password",t:"password",h:"At least 8 characters. Leave empty to keep the current one."},
    {k:"new2",l:"Repeat new password",t:"password"},
  ];
  /* The login is node-local, so this is offered rather than assumed -- but it
     is offered, because one node with a different password is usually an
     accident you find out about during a failover. Only shown when there is
     somewhere to send it. */
  const peers=named?0:(state.who.peers||0);
  /* Somebody on the user list is known by their name at the services and in
     the log; an administrator changes it, under Access > Users. */
  if(named)fields.shift();
  if(peers)fields.push({k:"propagate",l:"Apply to the other nodes",t:"bool",d:true,
    h:tn(peers,"Sends the new login, with the appearance and language, to the {n} other node. Only the stored hash travels, never the password.",
               "Sends the new login, with the appearance and language, to the {n} other nodes. Only the stored hash travels, never the password.")});
  fields.forEach(f=>fieldRow(f,f.k==="username"?(state.who.username||state.who.admin_username)
                             :f.k==="email"?(state.who.email||"")
                             :f.k==="theme"?currentTheme()
                             :f.k==="language"?(typeof state.who.language==="string"?state.who.language:chosenLanguage())
                             :f.k==="propagate"?true:"")
                 .forEach(el=>body.appendChild(el)));
  const err=document.createElement("div");err.className="err";
  const out=document.createElement("div");out.className="hint";out.style.marginTop="10px";
  /* The second factor: a state and one action, not a form. */
  const tfLab=document.createElement("label");tfLab.className="fl";tfLab.textContent=t("Two-factor");
  const tfCell=document.createElement("div");
  const on=!!state.who.totp_enabled;
  tfCell.innerHTML='<span class="pill '+(on?"up":"off")+'" style="margin-right:10px">'+
    (on?t("on"):t("off"))+"</span>";
  tfCell.appendChild(btn(on?t("Turn off..."):t("Set up..."),"sm",()=>{closeDlg();
    (on?disableTwoFactor:openTwoFactor)();}));
  const tfHint=document.createElement("div");tfHint.className="hint";
  tfHint.textContent=on
    ?(named?t("Signing in here asks for a code from your authenticator app. Lost phone: a recovery "+
              "code, or an administrator can remove the second factor.")
           :t("Signing in asks for a code from your authenticator app. Lost phone: a recovery code, "+
              "or app.py disable-2fa on the node's shell."))
    :(named?t("Ask for a six-digit code from an authenticator app at every sign-in here. "+
              "The services go on asking for the password alone.")
           :t("Ask for a six-digit code from an authenticator app at every sign-in."));
  tfCell.appendChild(tfHint);
  body.appendChild(tfLab);body.appendChild(tfCell);
  body.appendChild(out);
  /* Applied as it is chosen: an appearance you cannot see until you save is a
     guess. Choosing and then closing without saving puts it back. */
  const wasTheme=currentTheme();
  /* Wired after openDlg: fieldEl looks inside the dialog, and until openDlg
     puts this body there it finds nothing. */
  const wireTheme=()=>{
    const el=fieldEl("theme");
    if(el)el.addEventListener("change",()=>applyTheme(el.value));
  };
  openDlg(t("Account"),body,[err,btn(t("Cancel"),"",()=>{applyTheme(wasTheme);closeDlg();}),
    btn(t("Save"),"pri",async()=>{
      const val=k=>{const el=fieldEl(k);return el?el.value:"";};
      const nw=val("new");
      if(nw&&nw!==val("new2")){err.textContent=t("The two new passwords do not match.");return;}
      if(nw&&!val("current")){err.textContent=t("Enter the current password to change it.");return;}
      const box=fieldEl("propagate");
      try{
        const r=await api("password","POST",named
          ?{email:val("email").trim(),current:val("current"),new:nw,
            theme:val("theme"),language:val("language")}
          :{username:val("username").trim(),email:val("email").trim(),
            current:val("current"),new:nw,
            theme:val("theme"),language:val("language"),
            propagate:!!(box&&box.checked)});
        const failed=(r.nodes||[]).filter(n=>!n.ok);
        if(failed.length){
          /* Saved here either way: the local change is done and reporting it as
             a failure would be worse than telling you exactly which node to fix. */
          err.innerHTML=t("Saved on this node, but not on {nodes}. Those nodes keep the old login until you change it there.",
            {nodes:failed.map(n=>"<b>"+esc(n.name)+"</b>: "+esc(n.error||"")).join("; ")});
          out.textContent="";
          return;
        }
        closeDlg();await refreshWho();
        /* whether the services already take the new password, or wait for
           an administrator's next Apply */
        if(r.note)alert(r.note);
        if(ownAccountOnly())boot();
      }catch(e){err.textContent=e.message;}
    })]);
  wireTheme();
}

/* The account's language. Unlike colours, words cannot be swapped under a page
   that is already drawn, so a different one means drawing it again: a reload,
   which keeps the page you are on. Only once the choice has been remembered --
   otherwise the reload would come back in the old language and reload again,
   forever -- so a browser that stores nothing stays in its own language. */
function useLanguage(choice){
  if(resolveLanguage(choice)===currentLanguage()){rememberLanguage(choice);return;}
  if(rememberLanguage(choice))location.reload();
}

export async function refreshWho(){
  try{state.who=await api("whoami");}catch(e){/* whoami is public; ignore */}
  /* The account's choice is the real one; localStorage only carries it far
     enough to paint the first frame. */
  if(state.who.theme&&state.who.theme!==currentTheme())applyTheme(state.who.theme);
  if(state.who.authenticated&&typeof state.who.language==="string")useLanguage(state.who.language);
  const f=$("#whofoot");f.innerHTML="";
  if(state.who.authenticated){
    const d=document.createElement("div");d.className="who";
    d.innerHTML="<small>"+t("Signed in as")+"</small>"+esc(state.who.username);
    const g=document.createElement("button");g.className="lo gear";
    g.title=t("Account");g.setAttribute("aria-label",t("Account settings"));
    g.innerHTML='<svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true">'+
      '<path fill="currentColor" fill-rule="evenodd" d="M6.27 0.80 L9.73 0.80 L10.10 2.92 L10.10 2.92 L11.87 1.69 L14.31 4.13 L13.08 5.90 L13.08 5.90 L15.20 6.27 L15.20 9.73 L13.08 10.10 L13.08 10.10 L14.31 11.87 L11.87 14.31 L10.10 13.08 L10.10 13.08 L9.73 15.20 L6.27 15.20 L5.90 13.08 L5.90 13.08 L4.13 14.31 L1.69 11.87 L2.92 10.10 L2.92 10.10 L0.80 9.73 L0.80 6.27 L2.92 5.90 L2.92 5.90 L1.69 4.13 L4.13 1.69 L5.90 2.92 L5.90 2.92 Z M5.50 8.00 a2.50 2.50 0 1 0 5.00 0 a2.50 2.50 0 1 0 -5.00 0 Z"/></svg>';
    g.onclick=openAccount;
    const b=document.createElement("button");b.className="lo";b.textContent=t("Sign out");
    b.onclick=async()=>{try{await api("logout","POST",{});}catch(e){}
      state.who={authenticated:false,needs_setup:false,username:"",admin_username:state.who.admin_username};
      showLogin(false);};
    /* name and gear share a row; Sign out keeps the full width below it */
    const row=document.createElement("div");row.className="whorow";
    row.appendChild(d);row.appendChild(g);
    f.appendChild(row);f.appendChild(b);
  }else if(state.who.needs_setup){
    const d=document.createElement("div");d.className="who";
    d.innerHTML="<small>"+t("Security")+"</small>"+t("no administrator");
    f.appendChild(d);
  }
  return state.who;
}
$("#loginbox").addEventListener("submit",async e=>{
  e.preventDefault();
  const err=$("#lerr"),b=$("#lbtn"),setup=!$("#lp2wrap").hidden;
  const u=$("#lu").value.trim(),p=$("#lp").value;
  if(setup&&p!==$("#lp2").value){err.textContent=t("The two passwords do not match.");return;}
  b.disabled=true;err.textContent="";
  try{
    await api(setup?"setup":"login","POST",{username:u,password:p,code:$("#lcode").value.trim()});
    hideLogin();await refreshWho();boot();
    if(!ownAccountOnly())maybeSetupWizard();
  }catch(ex){
    /* The password was right and the account carries a second factor: not a
       failure, a second question. */
    if(ex.totp_required){
      $("#lcodewrap").hidden=false;
      err.textContent=$("#lcode").value?ex.message:"";
      setTimeout(()=>$("#lcode").focus(),30);
    }else err.textContent=ex.message;
  }
  b.disabled=false;
});

setUnauthorisedHandler(showLogin);   /* core.js calls this on any 401 */
/* And this when an administrator turns out not to be one any more -- the
   standing was taken away, or the second factor came off -- so the page they
   are looking at gives way to their own account instead of filling with
   refusals. Only on the way down: once whoami says so, nothing here asks for
   anything but the account. */
setOwnAccountHandler(async()=>{
  if(ownAccountOnly())return;
  await refreshWho();
  if(ownAccountOnly())boot();
});
