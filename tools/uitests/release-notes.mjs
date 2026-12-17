// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
/* The release notes, from the Updates page.

   Whoever is offered a version should be able to read what it brings before
   taking it. The published version carries a link to that release's own
   page: the one the server names, opened beside this page and not in place
   of it, and only where there is a version to have notes. */
let parseHTML;
for (const where of ["linkedom", process.env.LINKEDOM]) {
  if (!where) continue;
  try { ({ parseHTML } = await import(where)); break; } catch { /* try the next */ }
}
if (!parseHTML) {
  console.log("  skipped: no DOM available (npm i linkedom, or set LINKEDOM)");
  process.exit(0);
}
const { document, window } = parseHTML(`<!doctype html><html><body>
<div id="ovl"><div id="dlg"><div class="hd"><h3 id="dlgtitle"></h3>
<button id="dlgclose"></button></div><div class="bd" id="dlgbody"></div>
<div class="ft" id="dlgfoot"></div></div></div>
<aside id="nav"><div class="foot" id="whofoot"></div></aside>
<div id="content"></div></body></html>`);
globalThis.document = document; globalThis.window = window;
globalThis.location = { hash: "#/p:updates" };
globalThis.MutationObserver = class { observe(){} };
globalThis.localStorage = { getItem: () => null, setItem(){}, removeItem(){} };

let version = {};
globalThis.fetch = async (u) => {
  const path = String(u).replace(/^\/api\//, "").split("?")[0];
  const bodies = { version, "update/log": { ok: true, log: "", running: false } };
  return { ok: true, status: 200, json: async () => bodies[path] || {}, text: async () => "" };
};
const { renderUpdates } = await import("../../static/js/pages/updates.js");
const { setDictionary } = await import("../../static/js/i18n.js");

let fail = 0;
const ok = (c, m) => { console.log((c ? "  PASS  " : "  FAIL  ") + m); if (!c) fail++; };
const tile = name => [...document.querySelectorAll("#content .stat")]
  .find(s => s.querySelector(".k").textContent === name);
const links = () => [...document.querySelectorAll("#content a")];
const NOTES = "https://github.com/avandeputte/haproxy-manager/releases/tag/v";

const base = { version: "2.6.2", this_is_beta: false, latest: "2.7.0", latest_ref: "main", latest_is_beta: false,
               latest_notes: NOTES + "2.7.0", available: true, checked: "", repo: "avandeputte/haproxy-manager",
               ref: "main", beta: false, beta_ref: "beta", can_update: true, cannot_update_reason: "",
               updating: false, peers: 0 };

// -- an update on offer -------------------------------------------------------
version = { ...base };
await renderUpdates();
let a = tile("Published").querySelector("a");
ok(!!a && a.textContent === "Release notes", "the published version carries a link to its release notes");
ok(!!a && a.getAttribute("href") === NOTES + "2.7.0", "to the page the server names for that version");
ok(!!a && a.getAttribute("target") === "_blank" && /\bnoopener\b/.test(a.getAttribute("rel") || ""),
   "opened beside this page, which stays where it is, and given no handle on it");
ok(links().length === 1 && !tile("Installed").querySelector("a"), "and it is the only link: the installed version has none");
ok(/^2\.7\.0/.test(tile("Published").querySelector(".v").textContent), "the version itself still reads as before");

// -- a beta on offer: its own notes, not the release's -------------------------
version = { ...base, beta: true, latest: "2.7.0-beta.2", latest_ref: "beta", latest_is_beta: true,
            latest_notes: NOTES + "2.7.0-beta.2" };
await renderUpdates();
a = tile("Published").querySelector("a");
ok(!!a && a.getAttribute("href") === NOTES + "2.7.0-beta.2", "a beta on offer links to the beta's notes");
ok(!!tile("Published").querySelector(".pill") && links().length === 1, "beside the beta mark, once");

// -- nothing to update to: the notes of what is running -------------------------
version = { ...base, version: "2.7.0", available: false };
await renderUpdates();
a = tile("Published").querySelector("a");
ok(!!a && a.getAttribute("href") === NOTES + "2.7.0", "an up-to-date node still links to what the published version brought");

// -- no version, no link ------------------------------------------------------
version = { ...base, latest: "", latest_notes: "", available: false };
await renderUpdates();
ok(links().length === 0 && /—/.test(tile("Published").textContent), "a node that has not checked yet has nothing to link to");
version = { ...base, latest: "", latest_notes: NOTES + "2.7.0", available: false };
await renderUpdates();
ok(links().length === 0, "nor one whose offer was withdrawn, whatever address is left over");
version = { ...base }; delete version.latest_notes;
await renderUpdates();
ok(links().length === 0 && !/undefined/.test(document.querySelector("#content").innerHTML),
   "an answer without the address draws no link, and no 'undefined'");

// -- the address is data: it cannot leave its attribute -------------------------
version = { ...base, latest_notes: NOTES + '2.7.0"><img src=x onerror=1>' };
await renderUpdates();
ok(document.querySelectorAll("#content img").length === 0 && links().length === 1,
   "markup in the address stays inside the link's address");

// -- in another language ------------------------------------------------------
version = { ...base };
setDictionary("nl", (await import("../../static/js/i18n/nl.js")).default);
await renderUpdates();
a = tile("Gepubliceerd") && tile("Gepubliceerd").querySelector("a");
ok(!!a && a.textContent === "Releaseopmerkingen" && a.getAttribute("href") === NOTES + "2.7.0",
   "the link is worded in the page's language, to the same address");

console.log(fail ? `\n${fail} failed` : "\nthe published version says where its notes are");
process.exit(fail ? 1 : 0);
