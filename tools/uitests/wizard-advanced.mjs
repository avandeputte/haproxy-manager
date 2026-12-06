// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
/* The publish form's Advanced switch.
 *
 * Most services are a name, an address and a check; the rest of the form is
 * there when wanted. The switch hides whole sections and rows within others,
 * remembers itself per browser, and turns itself on for a service that has
 * any of the hidden settings set, so nothing in effect is out of sight. What
 * it hides is still read and sent as it stands: hiding never clears anything.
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
<div id="ovl"><div id="dlg"><div class="hd"><h3 id="dlgtitle"></h3>
<button id="dlgclose"></button></div><div class="bd" id="dlgbody"></div>
<div class="ft" id="dlgfoot"></div></div></div>
<aside id="nav"><div class="foot" id="whofoot"></div></aside>
<div id="content"></div></body></html>`);
globalThis.document = document; globalThis.window = window;
globalThis.location = { hash: "#/p:services" };
globalThis.MutationObserver = class { observe(){} };
const store = {};
globalThis.localStorage = { getItem: k => (k in store ? store[k] : null), setItem(k, v){ store[k] = String(v); }, removeItem(k){ delete store[k]; } };
globalThis.setTimeout = (f) => { f(); return 0; };

const RECIPES = [
  { id: "plain", name: "Plain", category: "Test", summary: "", notes: "", fields: { url: "https://p.example.com" } },
  /* text fields only: linkedom's <select> has no value setter, which the
     recipe picker uses for a select, so a recipe setting one cannot be
     driven here (the recipes test covers that part) */
  { id: "tuned", name: "Tuned", category: "Test", summary: "", notes: "", fields: { url: "https://t.example.com", timeout_server: "90s" } },
];
let sent = null;
globalThis.fetch = async (u, o) => {
  const path = String(u).replace(/^\/api\//, "").split("?")[0];
  if (o && o.body) sent = JSON.parse(o.body);
  const bodies = {
    services: [], traffic: { at: [], series: {} }, probes: { results: [] },
    "access/groups": [], "acme/accounts": [], "acme/challenges": [], "haproxy/errorpages": [], "haproxy/rules": [],
    "haproxy/addresslists": [],
    recipes: { ok: true, recipes: RECIPES },
    "wizard/publish": { ok: true, actions: [], warnings: [], public: "", target: "", preview: "" },
  };
  return { ok: true, status: 200, json: async () => bodies[path] ?? {}, text: async () => "" };
};

const { openWizard, WIZ_SECTIONS, ADV_FIELDS, ADV_SECTIONS, advancedInUse } = await import(REPO + "/static/js/pages/services.js");

let fail = 0;
const ok = (c, m) => { console.log((c ? "  PASS  " : "  FAIL  ") + m); if (!c) fail++; };
const $ = (sel) => document.querySelector(sel);
const hidden = (el) => {
  for (let n = el; n && n.id !== "dlgbody"; n = n.parentNode) if (n.style && n.style.display === "none") return true;
  return false;
};
const rowHidden = (k) => { const el = $("#f_" + k); return el ? hidden(el) : null; };
const headHidden = (title) => hidden([...document.querySelectorAll(".fsec")].find(h => h.textContent === title));
const findButton = (label) => [...document.querySelectorAll("#dlgfoot button")].find(b => b.textContent === label);
const tick = () => new Promise(r => globalThis.Promise.resolve().then(r));

/* ---- a new service, nothing remembered: the switch is off ---- */
openWizard();
await tick(); await tick();
const sw = $("#f_advanced");
ok(sw !== null && sw.type === "checkbox", "the form has an Advanced switch");
ok(!sw.checked, "off for a new service when nothing is remembered");
ok(rowHidden("url") === false && rowHidden("target") === false && rowHidden("health") === false,
   "the public URLs, the servers and the check type stay");
ok(rowHidden("proxy_protocol") && rowHidden("sni") && rowHidden("server_extra") && rowHidden("hsts") && rowHidden("health_interval"),
   "the rows it stands for are hidden");
ok(headHidden("Balancing and timeouts") && headHidden("Rate limiting") && headHidden("Rules") && rowHidden("balance") && rowHidden("rate_enabled"),
   "and so are whole sections, heading and all");
ok(!headHidden("Allowed networks") && !headHidden("Sign-in") && rowHidden("allow_enabled") === false,
   "the optional sections that are a single tick stay");
$("#f_url").value = "https://new.example.com"; $("#f_target").value = "http://10.0.0.5:80";
sent = null; await findButton("Publish").onclick();
/* text and checkbox fields: linkedom's <select> has no value without a
   selected option, so JSON leaves the select fields out here, not in a browser */
ok(sent && "hsts" in sent && sent.hsts === false && "timeout_server" in sent && "server_extra" in sent && "sni" in sent,
   "what is hidden is still sent, as it stands: " + (sent ? JSON.stringify({ hsts: sent.hsts, timeout_server: sent.timeout_server, sni: sent.sni })
                                                        : "nothing sent -- " + ($("#dlgfoot .err") || {}).textContent));

/* ---- turning it on shows everything and is remembered ---- */
openWizard();
await tick(); await tick();
const sw2 = $("#f_advanced");
sw2.checked = true; sw2.dispatchEvent(new window.Event("change"));
ok(rowHidden("proxy_protocol") === false && rowHidden("balance") === false && !headHidden("Rate limiting"),
   "ticked, the rows and sections appear");
ok(store.ham_wizard_advanced === "1", "and the choice is remembered in this browser");
ok(rowHidden("hsts") === false && rowHidden("timeout_check") === false, "HSTS and the check timeout appear too");
sw2.checked = false; sw2.dispatchEvent(new window.Event("change"));
ok(rowHidden("balance") && store.ham_wizard_advanced === "0", "unticked, they go again, and that is remembered");

/* ---- a service that uses an advanced setting opens with the switch on ---- */
ok(advancedInUse({ url: "https://x", balance: "roundrobin", proxy_protocol: "", hsts: false, rules: [] }) === false,
   "defaults do not count as in use");
ok(advancedInUse({ sni: "api.internal" }) && advancedInUse({ balance: "leastconn" }) && advancedInUse({ rules: ["r1"] }) && advancedInUse({ hsts: true }),
   "a name for TLS, another balancing, a rule or HSTS do");
openWizard({ service_id: "s1", url: "https://e.example.com", target: "10.0.0.9:443", sni: "api.internal.example", ssl_verify: true });
await tick(); await tick();
ok($("#f_advanced").checked && rowHidden("sni") === false && $("#f_sni").value === "api.internal.example",
   "editing a service with a TLS name opens with the switch on, the name in view");
openWizard({ service_id: "s2", url: "https://f.example.com", target: "10.0.0.9:80" });
await tick(); await tick();
ok(!$("#f_advanced").checked, "editing one without any opens with it off");

/* ---- a recipe that sets what the switch hides turns it on ---- */
openWizard();
await tick(); await tick();
const rsel = $("#f_recipe");
[...rsel.options].forEach(o => { o.selected = o.value === "tuned"; });
rsel.dispatchEvent(new window.Event("change"));
await tick();
ok($("#f_advanced").checked && rowHidden("timeout_server") === false && $("#f_timeout_server").value === "90s",
   "a recipe with its own timeout shows the switch on and the setting in view");

/* ---- the hidden set is a real subset ---- */
const all = new Set(WIZ_SECTIONS.flatMap(s => s.fields.map(f => f.k)));
ok([...ADV_FIELDS].every(k => all.has(k)) && [...ADV_SECTIONS].every(t => WIZ_SECTIONS.some(s => s.title === t)),
   "every hidden field and section exists");
ok(!ADV_FIELDS.has("url") && !ADV_FIELDS.has("target") && !ADV_FIELDS.has("health_enabled") && !ADV_FIELDS.has("cert_mode"),
   "and the essentials are never hidden");

console.log(fail ? "\n" + fail + " FAILED" : "\nthe form is short until asked to be long");
process.exit(fail ? 1 : 0);
