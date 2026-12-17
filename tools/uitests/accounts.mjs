// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
/* The people on the user list, from the browser's side.
 *
 * Somebody who is not an administrator must get one page -- their own
 * account -- whatever the address bar says, and a page that asks the server
 * for nothing it would refuse. The account dialog must not offer them what
 * is not theirs to change (the name) nor what does not apply (copying the
 * node's login to the other nodes). An administrator who stops being one
 * while a page is open must land on their account rather than on a page of
 * refusals. And the node's own administrator must see none of this: the
 * same shell, the same dialog, the same requests as before.
 */
let parseHTML;
for (const where of ["linkedom", process.env.LINKEDOM]) {
  if (!where) continue;
  try { ({ parseHTML } = await import(where)); break; } catch { /* try the next */ }
}
if (!parseHTML) {
  console.log("  skipped: no DOM available (npm i linkedom, or set LINKEDOM)");
  process.exit(0);
}
const REPO = process.cwd();
const { document, window } = parseHTML(`<!doctype html><html><body>
<aside id="nav"><small id="brandhost"></small><div id="navlinks"></div>
<div class="foot" id="whofoot"></div></aside>
<div id="main"><div id="topbar"><button id="navtoggle"></button><h1 id="pagetitle"></h1>
<div id="nodestrip"></div><button id="applybtn"></button></div>
<div id="banner"></div><div id="content"></div></div>
<div id="login"><form id="loginbox"><input id="lu"><input id="lp">
<div id="lp2wrap" hidden><input id="lp2"></div>
<div id="lcodewrap" hidden><input id="lcode"></div><div id="lerr"></div>
<button id="lbtn"></button><h2 id="logintitle"></h2><p id="loginintro"></p></form></div>
<div id="ovl"><div id="dlg"><div class="hd"><h3 id="dlgtitle"></h3>
<button id="dlgclose"></button></div><div class="bd" id="dlgbody"></div>
<div class="ft" id="dlgfoot"></div></div></div></body></html>`);
globalThis.document = document; globalThis.window = window;
globalThis.location = { hash: "#/", host: "node1:8080", reload(){} };
globalThis.MutationObserver = class { observe(){} };
globalThis.localStorage = { getItem: () => null, setItem(){}, removeItem(){} };
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
let ticking = 0;
globalThis.setInterval = () => { ticking++; return 17; };
globalThis.clearInterval = () => { ticking = 0; };
const alerts = [];
globalThis.alert = m => alerts.push(m);
globalThis.confirm = () => true;

const ALICE = { authenticated: true, needs_setup: false, kind: "user", admin: false,
                username: "alice", admin_username: "alice", email: "alice@example.org",
                theme: "system", language: "", totp_enabled: false, service: true,
                needs_2fa: false, account_readonly: "", peers: 0 };
const ROOT = { authenticated: true, needs_setup: false, kind: "local", admin: true,
               username: "admin", admin_username: "admin", email: "", theme: "system",
               language: "", totp_enabled: false, version: "2.7.0", hostname: "node1", peers: 2 };
const USERS = [
  { id: "u1", username: "alice", name: "alice", enabled: true, groups: ["g1"], admin: false,
    service: true, self_service: true, has_password: true, totp_enabled: false, needs_2fa: false,
    email: "alice@example.org" },
  /* as everybody was before 2.7: on the list for the services, and for nothing here */
  { id: "u0", username: "shared-kiosk", name: "shared-kiosk", enabled: true, groups: ["g1"],
    has_password: true, admin: false, service: true, self_service: false, totp_enabled: false,
    needs_2fa: false, email: "" },
  { id: "u2", username: "carol", name: "carol", enabled: true, groups: [], admin: true,
    service: false, has_password: true, totp_enabled: true, needs_2fa: false, email: "" },
  { id: "u3", username: "dave", name: "dave", enabled: true, groups: [], admin: true,
    service: true, has_password: true, totp_enabled: false, needs_2fa: true, email: "" },
];

let who = ALICE, asked = [], sent = null, refuse = new Set();
globalThis.fetch = async (u, o) => {
  const path = String(u).replace(/^\/api\//, "").split("?")[0];
  const method = (o && o.method) || "GET";
  asked.push(method + " " + path);
  if (o && o.body) sent = { path, method, body: JSON.parse(o.body) };
  const answer = (status, body) =>
    ({ ok: status < 400, status, json: async () => body, text: async () => "" });
  if (refuse.has(path))
    return answer(403, { ok: false, own_account_only: true, error: "this account does not administer" });
  const bodies = {
    whoami: who,
    status: { hostname: "node1", version: "2.7.0", role: "standalone", vip_held: [] },
    password: { ok: true, username: who.username, email: "new@example.org",
                note: who.kind === "user" ? "Saved. The services you sign in to take the new password within a few seconds." : undefined },
    "access/users": USERS, "access/groups": [{ id: "g1", name: "staff" }],
    history: { ok: true, snapshots: [
      { id: "b.json", at: "2026-12-13T10:00:00+00:00", rev: 8, by: "carol", current: true,
        summary: "access.users (1 changed)", counts: {} },
      { id: "a.json", at: "2026-12-01T10:00:00+00:00", rev: 7, by: "", current: false, counts: {} }] },
  };
  return answer(200, bodies[path] ?? {});
};

const { $, api } = await import(REPO + "/static/js/core.js");
const { refreshWho, renderOwnAccount, openAccount } = await import(REPO + "/static/js/auth.js");
const { E, renderEntity, renderSettings, openEditor } = await import(REPO + "/static/js/entities.js");
const { boot, buildNav, ownAccountOnly, route, setRenderers } = await import(REPO + "/static/js/shell.js");
const { renderHistory } = await import(REPO + "/static/js/pages/history.js");
const { state } = await import(REPO + "/static/js/state.js");

let overviews = 0;
setRenderers({ entities: E, entity: renderEntity, settings: renderSettings,
               overview: async () => { overviews++; $("#content").innerHTML = "<p>overview</p>"; },
               own: renderOwnAccount });
buildNav();

let fail = 0;
const ok = (c, m) => { console.log((c ? "  PASS  " : "  FAIL  ") + m); if (!c) fail++; };
const findButton = (root, label) =>
  [...root.querySelectorAll("button")].find(b => b.textContent === label) || null;
const text = sel => document.querySelector(sel).textContent;
const settle = async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); await route(); };

// -- somebody who is not an administrator ------------------------------------
await refreshWho(); boot(); await settle();
ok(ownAccountOnly(), "whoami saying admin:false is somebody with their own account only");
ok(document.body.classList.contains("ownonly"), "the menu, Apply and the node strip are put away");
ok(text("#pagetitle") === "Your account" && text("#content").includes("alice"),
   "their one page is their account, by name");
ok(overviews === 0, "the Overview was never drawn for them");
ok(!asked.some(a => a.endsWith(" status")) && ticking === 0,
   "and nothing polls the node for a status it would refuse to give");
ok(asked.every(a => a === "GET whoami"), "the page asked the server for nothing but who they are");
ok(text("#whofoot").includes("alice") && !!findButton(document.querySelector("#whofoot"), "Sign out"),
   "the name and Sign out are where they always are");
ok(text("#content").includes("services ask you for"),
   "somebody the services know is told the password is the same one");

location.hash = "#/access/users"; asked = [];
await route();
ok(text("#pagetitle") === "Your account" && !asked.length,
   "an address typed by hand leads to the same page, and asks the server nothing");
location.hash = "#/";

// -- an administrator who still needs a second factor -------------------------
who = { ...ALICE, username: "dave", admin_username: "dave", needs_2fa: true };
await refreshWho(); boot(); await settle();
ok(text("#content").includes("Turn on two-factor authentication to administer the cluster")
   && !!findButton(document.querySelector("#content"), "Set up two-factor authentication"),
   "an administrator whose password also opens services is told what stands between them and the rest");

// -- on a passive node ---------------------------------------------------------
who = { ...ALICE, account_readonly: "This node is passive. Your account is the same on every node and is changed on the one that holds the virtual IP -- sign in there to change it." };
await refreshWho(); boot(); await settle();
ok(text("#content").includes("This node is passive"), "a passive node says up front that the account is changed elsewhere");

// -- their account dialog -------------------------------------------------------
who = ALICE; await refreshWho(); boot(); await settle();
openAccount();
const dlg = document.querySelector("#dlgbody");
ok(!dlg.querySelector('[data-field="username"]'), "the dialog does not offer them their name to change");
ok(!dlg.querySelector('[data-field="propagate"]'), "nor to copy a login to other nodes: theirs is already on all of them");
ok(!!dlg.querySelector('[data-field="email"]') && !!dlg.querySelector('[data-field="new"]')
   && !!dlg.querySelector('[data-field="theme"]'), "it does offer the email, the password and the appearance");
ok(dlg.textContent.includes("an administrator can remove") === false
   && dlg.textContent.includes("The services go on asking for the password alone"),
   "and says plainly that a second factor guards this UI, not the services");
dlg.querySelector('[data-field="email"]').value = "new@example.org";
dlg.querySelector('[data-field="current"]').value = "old-password";
dlg.querySelector('[data-field="new"]').value = "new-password-1";
dlg.querySelector('[data-field="new2"]').value = "new-password-1";
sent = null; alerts.length = 0;
await findButton(document.querySelector("#dlgfoot"), "Save").onclick();
ok(sent && sent.path === "password" && !("username" in sent.body) && !("propagate" in sent.body)
   && sent.body.email === "new@example.org" && sent.body.new === "new-password-1",
   "saving sends what is theirs and nothing else");
ok(alerts.length === 1 && alerts[0].includes("services"),
   "and they are told when the services take the new password");
ok(document.body.classList.contains("ownonly") && text("#pagetitle") === "Your account",
   "after which they are still on their own page");

// -- the node's own administrator: as it was -------------------------------------
who = ROOT; asked = []; overviews = 0;
await refreshWho(); boot(); await settle();
ok(!ownAccountOnly() && !document.body.classList.contains("ownonly"),
   "signing in as the node's administrator on the same page brings the whole UI back");
ok(overviews > 0 && asked.some(a => a === "GET status") && ticking > 0,
   "the Overview is drawn and the status is polled, as before");
openAccount();
ok(!!dlg.querySelector('[data-field="username"]') && !!dlg.querySelector('[data-field="propagate"]'),
   "their dialog still has the username and the offer to copy the login to the other nodes");
dlg.querySelector('[data-field="username"]').value = "admin";
sent = null;
await findButton(document.querySelector("#dlgfoot"), "Save").onclick();
ok(sent && sent.body.username === "admin" && sent.body.propagate === true,
   "and still sends both");
state.who = { authenticated: true, username: "admin" };      // a whoami that says nothing of it
ok(!ownAccountOnly(), "a whoami that does not say is the administrator's, never the other way round");

// -- an administrator on the list, and the Users page ------------------------------
who = { ...ALICE, username: "carol", admin_username: "carol", admin: true, service: false,
        totp_enabled: true, version: "2.7.0", hostname: "node1" };
await refreshWho(); boot(); await settle();
ok(!ownAccountOnly() && !document.body.classList.contains("ownonly"),
   "an administrator on the user list gets the whole UI");
location.hash = "#/access/users"; await route();
const page = document.querySelector("#content");
ok(page.textContent.includes("this UI, as administrator") && page.textContent.includes("services"),
   "the Users page says what each person signs in to");
const rows = [...page.querySelectorAll("tbody tr")];
ok(rows.length === 4 && rows[3].textContent.includes("needs two-factor")
   && !rows[2].textContent.includes("needs two-factor"),
   "and marks the administrator who still needs a second factor, and only them");
ok(rows[0].textContent.includes("this UI, own account") && !rows[1].textContent.includes("this UI"),
   "somebody let in as far as their own account is marked so; somebody on the list for the services alone is not");
ok(E["access/users"].fields.some(f => f.k === "admin" && f.t === "bool")
   && E["access/users"].fields.some(f => f.k === "service" && f.t === "bool" && f.d === true)
   && E["access/users"].fields.some(f => f.k === "self_service" && f.t === "bool" && f.d === true)
   && E["access/users"].fields.some(f => f.k === "email"),
   "a user has the three standings as switches, and an email");

openEditor("access/users", USERS[0]);
const hidden = k => {
  const el = document.querySelector('#dlgbody [data-field="' + k + '"]');
  return el.parentNode.parentNode.hasAttribute("hidden");
};
ok(hidden("reset_totp"), "removing a second factor is not offered for somebody who has none");
ok(document.querySelector('#dlgbody [data-field="service"]').checked === true
   && document.querySelector('#dlgbody [data-field="admin"]').checked === false,
   "the form shows what they are now");
document.querySelector('#dlgbody [data-field="admin"]').checked = true;
sent = null;
await findButton(document.querySelector("#dlgfoot"), "Save").onclick();
ok(sent && sent.method === "PUT" && sent.path === "access/users/u1" && sent.body.admin === true
   && sent.body.service === true && sent.body.self_service === true
   && sent.body.reset_totp === false && sent.body.email === "alice@example.org",
   "saving sends the standings, and does not remove a second factor nobody asked to remove");
openEditor("access/users", USERS[1]);
ok(document.querySelector('#dlgbody [data-field="self_service"]').checked === false,
   "somebody from before 2.7 opens with Own account off: saving their form for another reason "
   + "does not let them in");
sent = null;
await findButton(document.querySelector("#dlgfoot"), "Save").onclick();
ok(sent && sent.body.self_service === false, "and that is what is sent");
openEditor("access/users", USERS[2]);
ok(!hidden("reset_totp"), "it is offered for somebody who has one");
openEditor("access/users");
ok(hidden("reset_totp") && document.querySelector('#dlgbody [data-field="service"]').checked === true
   && document.querySelector('#dlgbody [data-field="self_service"]').checked === true
   && document.querySelector('#dlgbody [data-field="admin"]').checked === false,
   "a new user starts let into services and into their own account, and is no administrator");

// -- History says who ---------------------------------------------------------------
await renderHistory();
ok(text("#content thead").includes("By") && text("#content tbody").includes("carol"),
   "History names who made each change");

// -- an administrator who stops being one, mid-page ------------------------------------
location.hash = "#/";
refuse.add("access/users");
who = { ...who, admin: false, needs_2fa: false };
let threw = false;
try { await api("access/users"); } catch (e) { threw = true; }
await settle();
ok(threw && ownAccountOnly() && document.body.classList.contains("ownonly")
   && text("#pagetitle") === "Your account",
   "refused as no longer an administrator, the page gives way to their own account");
asked = [];
try { await api("access/users"); } catch (e) { /* refused again */ }
await settle();
ok(asked.filter(a => a === "GET whoami").length === 0,
   "and a further refusal does not start that over");

console.log(fail ? `\n${fail} failed` : "\npeople on the user list get their own account, administrators the rest");
process.exit(fail ? 1 : 0);
