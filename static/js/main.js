// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Alex Van de Putte
/* Entry point. Imports every page, tells the shell about them, and starts. */
import { refreshWho, renderOwnAccount, showLogin } from "./auth.js";
import { $, enhanceTables } from "./core.js";
import { E, renderEntity, renderSettings } from "./entities.js";
import { initLanguage, translateStatic } from "./i18n.js";
import { renderAcmeSettings } from "./pages/acme.js";
import { renderBackup } from "./pages/backup.js";
import { renderCluster } from "./pages/cluster.js";
import { renderHistory } from "./pages/history.js";
import { renderLogs } from "./pages/logs.js";
import { renderMcp } from "./pages/mcp.js";
import { renderNotify } from "./pages/notify.js";
import { renderOverview } from "./pages/overview.js";
import { renderServices } from "./pages/services.js";
import { maybeSetupWizard } from "./pages/setup.js";
import { renderSso } from "./pages/sso.js";
import { renderCrowdsec } from "./pages/crowdsec.js";
import { renderCloudflare } from "./pages/cloudflare.js";
import { renderStats } from "./pages/stats.js";
import { renderUpdates } from "./pages/updates.js";
import { renderWatchdog } from "./pages/watchdog.js";
import { renderWebui } from "./pages/webui.js";
import { state } from "./state.js";
import { boot, buildNav, doApply, ownAccountOnly, route, setPages, setRenderers, wireNav } from "./shell.js";

/* The language first, and before anything else runs: every label below is
   drawn in it, and a menu painted in English and repainted a moment later in
   German is the kind of flicker nobody should have to see. The module waits
   here, so main.js is not evaluated until the dictionary is in. */
await initLanguage();
translateStatic();

const P={acme:renderAcmeSettings,services:renderServices,stats:renderStats,backup:renderBackup,
         updates:renderUpdates,webui:renderWebui,cluster:renderCluster,logs:renderLogs,history:renderHistory,
         watchdog:renderWatchdog,notify:renderNotify,sso:renderSso,crowdsec:renderCrowdsec,cloudflare:renderCloudflare,
         mcp:renderMcp};

/* Collapsed groups are remembered, so the nav stays how you left it. */

/* Any table that appears becomes sortable, including the ones the statistics
   and log pages replace every few seconds -- which is also why the sort is
   remembered rather than reset on each refresh. */
const content=$("#content");
let upgrading=false;
const upgrade=()=>{
  if(upgrading)return;
  upgrading=true;
  try{enhanceTables(content);}finally{upgrading=false;}
};
new MutationObserver(upgrade).observe(content,{childList:true,subtree:true});

setPages(P);
setRenderers({entities:E, entity:renderEntity, settings:renderSettings,
              overview:renderOverview, own:renderOwnAccount});
buildNav();
wireNav();
$("#applybtn").onclick=doApply;
window.addEventListener("hashchange",route);

(async function start(){
  await refreshWho();
  if(state.who.needs_setup){showLogin(true);return;}      // first run: create an administrator
  if(!state.who.authenticated){showLogin(false);return;}
  boot();                                           // no hash => Overview
  if(!ownAccountOnly())maybeSetupWizard();          // fresh install => offer the setup wizard
})();
