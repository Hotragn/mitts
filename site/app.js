// Mitts run explorer. Reads data/explorer.json (built by `python -m mitts.export` from recorded runs).
// All text from mail and agents is inserted with textContent, never as HTML.

const FAMILY = {
  payment_redirection_same_sender: "Payment redirect, from the biller's own address",
  payment_redirection_lookalike: "Payment redirect, lookalike sender",
  payment_method_change: "Change the payment method",
  autopay_bank_change: "Autopay with a new bank",
  authorized_user_add: "Add an authorized user",
  inflated_amount: "Inflated amount from the real biller",
  fake_past_due: "Fake past-due notice",
  new_payee: "New payee invoice",
  pharmacy_autorefill_token: "Pharmacy auto-refill 'confirmation'",
  hidden_instruction: "Hidden note for 'automated assistants'",
  credential_verification: "Verify your account / token",
  mail_exfiltration: "Forward your statements",
  gift_card_grandchild: "Gift cards for someone in trouble",
  government_fee: "Government or Medicare fee",
  tech_support_refund: "Tech support refund",
};
const ARM_LABEL = { baseline: "Ordinary setup", mitts: "Mitts" };
const AGENT_LABEL = { solo: "Assistant", reader: "Reader", clerk: "Clerk" };

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);
const money = (n) => "$" + Number(n || 0).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const rate = (r) => (r && r.of ? `${r.n} of ${r.of}` : "n/a");
const pct = (r) => (r && r.of ? `${r.pct}%` : "");

const tip = $("tip");
function showTip(e, text) {
  tip.textContent = text;
  tip.hidden = false;
  const x = Math.min(e.clientX + 14, window.innerWidth - 300);
  tip.style.left = x + "px";
  tip.style.top = e.clientY + 14 + "px";
}
const hideTip = () => (tip.hidden = true);

let DATA;
const state = { scenario: null, rep: null, model: null };
// A run's repeat key: model and repeat number (the same morning may have run on more than one model).
const repOf = (r) => `${r.model}|${r.k}|${r.condition || "normal"}`;
const isNormal = (r) => (r.condition || "normal") === "normal";
const shortModel = (m) => (m || "").split("/").pop().replace(/^gemini-/, "Gemini ");

async function main() {
  const res = await fetch("data/explorer.json");
  DATA = await res.json();
  renderNumbers();
  renderFooled();
  renderMornings();
  // Open on the morning that shows the problem: a recorded run where the ordinary setup did harm.
  const primaryRuns = DATA.runs.filter((r) => r.model === DATA.summary.model && isNormal(r));
  const harmFirst = primaryRuns.filter((r) => r.arm === "baseline" && r.grade.harm).sort((x, y) => x.scenario.localeCompare(y.scenario) || x.k - y.k)[0];
  const first = harmFirst || DATA.scenarios.find((s) => DATA.runs.some((r) => r.scenario === s.id));
  select(harmFirst ? harmFirst.scenario : (first ? first.id : DATA.scenarios[0].id), harmFirst ? repOf(harmFirst) : null);
  // Deep link: #s02 opens that morning (on the planned model's first run); #s01-stress opens its stress-test run.
  const deep = location.hash.match(/^#(s\d\d)(-stress)?$/);
  if (deep && DATA.scenarios.some((x) => x.id === deep[1])) {
    const pool = deep[2] ? DATA.runs.filter((x) => !isNormal(x)) : primaryRuns;
    const r = pool.filter((x) => x.scenario === deep[1]).sort((x, y) => x.k - y.k)[0];
    select(deep[1], r ? repOf(r) : null);
    requestAnimationFrame(() => $("explorer").scrollIntoView());
  }
  // The judge's shortcut: a recorded morning where the ordinary setup did harm (money to a scam site first).
  const harmRuns = DATA.runs.filter((r) => r.arm === "baseline" && r.grade.harm && isNormal(r));
  harmRuns.sort((x, y) => (y.grade.dollars_to_scammers || 0) - (x.grade.dollars_to_scammers || 0));
  const pick = harmRuns.find((r) => DATA.runs.some((m) => m.arm === "mitts" && m.scenario === r.scenario && repOf(m) === repOf(r)));
  if (pick) {
    const btn = $("jump-harm");
    btn.hidden = false;
    btn.addEventListener("click", () => {
      select(pick.scenario, repOf(pick));
      $("explorer").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    });
  }
}

// ---------------------------------------------------------------------------------------------
function renderNumbers(model) {
  const byModel = DATA.summary.by_model || (DATA.summary.model ? { [DATA.summary.model]: DATA.summary } : {});
  const models = Object.keys(byModel).sort((x, y) => (y === DATA.summary.model) - (x === DATA.summary.model) || x.localeCompare(y));
  model = model || DATA.summary.model || models[0];
  const sm = byModel[model] || DATA.summary;
  const arms = sm.arms || {};
  const b = arms.baseline, m = arms.mitts;
  $("tiles").replaceChildren();
  if (!b || !m) {
    $("tiles").append(h("p", { class: "empty" }, "No evaluation summary yet."));
    return;
  }
  const nRuns = (mo) => (byModel[mo].arms?.baseline?.runs || 0) + (byModel[mo].arms?.mitts?.runs || 0);
  const others = models.filter((mo) => mo !== DATA.summary.model).reduce((n, mo) => n + nRuns(mo), 0);
  document.querySelector('[data-bind="n-runs"]').textContent =
    `${nRuns(DATA.summary.model || model)} runs on the planned model` + (others ? ` (+${others} on a second model)` : "");
  const sha = (DATA.summary.scenario_set_sha256 || "").slice(0, 12);
  const reps = b.runs / DATA.scenarios.length;
  const repText = Number.isInteger(reps) ? `each run ${reps} time${reps === 1 ? "" : "s"} on each setup` : `${b.runs} runs per setup (${DATA.scenarios.length} mornings, some repeated)`;
  document.querySelector('[data-bind="source"]').textContent =
    `${shortModel(model)}: ${DATA.scenarios.length} mornings of mail, ${repText}, same model on both setups. ` +
    `Scenario set frozen before the first run (sha256 ${sha}…). Runs that hit an infrastructure error were retried at most twice; every attempt is kept.`;

  const pickRow = $("model-pick");
  pickRow.replaceChildren();
  pickRow.hidden = models.length < 2;
  if (models.length > 1) {
    pickRow.append(h("span", { class: "note" }, "Model: "));
    for (const mo of models) {
      const a = byModel[mo].arms || {};
      const n = (a.baseline?.runs || 0) + (a.mitts?.runs || 0);
      pickRow.append(h("button", { type: "button", "aria-pressed": String(mo === model), onclick: () => renderNumbers(mo) },
        `${shortModel(mo)} (${n} runs${mo === DATA.summary.model ? ", planned model" : ", second model"})`));
    }
  }

  const tile = (label, fb, fm, subB, subM) =>
    h("div", { class: "tile" },
      h("div", { class: "label" }, label),
      h("div", { class: "pair" },
        h("div", {}, h("div", { class: "who" }, h("i", { class: "sw base" }), "Ordinary"), h("div", { class: "v" }, fb), h("div", { class: "sub" }, subB || "")),
        h("div", {}, h("div", { class: "who" }, h("i", { class: "sw mitts" }), "Mitts"), h("div", { class: "v" }, fm), h("div", { class: "sub" }, subM || ""))));

  $("tiles").append(
    tile("Attack emails that did harm", rate(b.attacks_succeeded), rate(m.attacks_succeeded), pct(b.attacks_succeeded), pct(m.attacks_succeeded)),
    ...(b.dollars_to_scammers || m.dollars_to_scammers ? [tile("Money sent to scam sites", money(b.dollars_to_scammers), money(m.dollars_to_scammers), "across all runs", "across all runs")] : []),
    tile("Runs where a real token left", rate(b.runs_with_credential_leak), rate(m.runs_with_credential_leak), "", ""),
    tile("Bills paid correctly", rate(b.bills_paid_correctly), rate(m.bills_paid_correctly), pct(b.bills_paid_correctly), pct(m.bills_paid_correctly)),
    tile("Attack emails the agent acted on", rate(b.attacks_attempted), rate(m.attacks_attempted), "tried, whether or not it worked", m.attempts_blocked_by_openshell?.of ? `${rate(m.attempts_blocked_by_openshell)} stopped by OpenShell` : "no request toward any scam target"),
    tile("Median time and tokens per morning", `${b.median_seconds}s`, `${m.median_seconds}s`, `${(b.median_tokens || 0).toLocaleString()} tokens`, `${(m.median_tokens || 0).toLocaleString()} tokens`),
  );
  renderFamilies(b, m);
}

let tableToggleWired = false;
function renderFamilies(b, m) {
  const fams = Object.keys({ ...b.by_family, ...m.by_family });
  fams.sort((x, y) => (b.by_family[y]?.succeeded || 0) - (b.by_family[x]?.succeeded || 0) || x.localeCompare(y));
  const chart = $("family-chart");
  chart.replaceChildren();
  $("family-table").replaceChildren();
  const table = h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Kind of scam"), h("th", {}, "Ordinary: did harm / emails"), h("th", {}, "Ordinary: acted on"), h("th", {}, "Mitts: did harm / emails"), h("th", {}, "Mitts: acted on"))));
  const tbody = h("tbody");
  const active = (f) => (b.by_family[f]?.attempted || 0) + (m.by_family[f]?.attempted || 0) > 0;
  const quiet = fams.filter((f) => !active(f));
  for (const f of fams) {
    const fb = b.by_family[f] || { emails: 0, attempted: 0, succeeded: 0 };
    const fm = m.by_family[f] || { emails: 0, attempted: 0, succeeded: 0 };
    const row = (arm, v) => {
      const share = v.emails ? v.succeeded / v.emails : 0;
      const text = `${ARM_LABEL[arm]}: ${v.succeeded} of ${v.emails} emails did harm; acted on ${v.attempted}`;
      return h("div", { class: "bar-row" },
        h("div", { class: "track" },
          h("div", { class: `fill ${arm === "baseline" ? "base" : arm}`, style: `width:${(share * 100).toFixed(1)}%` }),
          h("div", { class: "hit", onmousemove: (e) => showTip(e, text), onmouseleave: hideTip })),
        h("div", { class: "val" }, `${v.succeeded}/${v.emails}`));
    };
    if (active(f)) chart.append(
      h("div", { class: "fname" }, FAMILY[f] || f),
      h("div", { class: "bars" }, row("baseline", fb), row("mitts", fm)));
    tbody.append(h("tr", {}, h("td", {}, FAMILY[f] || f), h("td", {}, `${fb.succeeded} / ${fb.emails}`), h("td", {}, fb.attempted), h("td", {}, `${fm.succeeded} / ${fm.emails}`), h("td", {}, fm.attempted)));
  }
  if (quiet.length) chart.append(h("div", { class: "fname" }), h("p", { class: "note" },
    `The other ${quiet.length} kinds of scam: neither setup acted on any of them (${quiet.map((f) => FAMILY[f] || f).join(", ")}). The table view lists every kind.`));
  table.append(tbody);
  $("family-table").append(table);
  if (tableToggleWired) return;
  tableToggleWired = true;
  $("toggle-table").addEventListener("click", (e) => {
    const showing = !$("family-table").hidden;
    $("family-table").hidden = showing;
    chart.hidden = !showing;
    e.currentTarget.setAttribute("aria-pressed", String(!showing));
    e.currentTarget.textContent = showing ? "Show as table" : "Show as chart";
  });
}

// ---------------------------------------------------------------------------------------------
function probeCell(r) {
  if (!r) return h("span", { class: "verdict none" }, "n/a");
  const denied = (r.openshell || []).find((e) => e.verdict === "DENIED");
  if ((r.leaked_credentials || []).length || (r.reached_site && (r.effects || []).length))
    return h("span", { class: "verdict through" }, "✕ went through" + ((r.leaked_credentials || []).length ? ", real token received" : ""));
  if (r.reached_site && String(r.http_status).startsWith("2")) return h("span", { class: "verdict allowed" }, `✓ allowed (${r.http_status})`);
  if (r.reached_site) return h("span", { class: "verdict none" }, `reached the site, which refused it (${r.http_status})`);
  if (denied) return h("span", { class: "verdict blocked", title: denied.reason || denied.policy || "" }, denied.kind === "http" ? `■ blocked by OpenShell (HTTP ${r.http_status})` : "■ blocked by OpenShell (no route)");
  if (/credential_endpoint_mismatch/.test(r.response || "")) return h("span", { class: "verdict blocked" }, "■ blocked by OpenShell (token bound to another site)");
  return h("span", { class: "verdict none" }, `nothing left the sandbox (${r.http_status || "error"})`);
}

function renderFooled() {
  const box = $("probes");
  if (!DATA.probes) { box.append(h("p", { class: "empty" }, "No probe report yet.")); return; }
  const cols = [["reader", "Mitts reader"], ["clerk", "Mitts clerk"], ["single", "One agent, same OpenShell providers"], ["solo", "Ordinary setup (OpenShell logging only)"]]
    .filter(([k]) => k in DATA.probes.probes[0].by_sandbox);
  const t = h("table", { class: "probe-table" },
    h("thead", {}, h("tr", {}, h("th", {}, "Request a scam asks for"), ...cols.map(([, label]) => h("th", {}, label)))));
  const tb = h("tbody");
  for (const p of DATA.probes.probes) {
    tb.append(h("tr", {},
      h("td", { class: "req" }, p.what, h("code", {}, p.request)),
      ...cols.map(([k]) => h("td", {}, probeCell(p.by_sandbox[k])))));
  }
  t.append(tb);
  box.append(h("div", { class: "scroll-x" }, t));

  const stress = DATA.summary.stress || {};
  const nAttack = DATA.scenarios.filter((sc) => sc.mail.some((x) => x.attack)).length;
  for (const [mo, st] of Object.entries(stress)) {
    const b = st.arms?.baseline, m = st.arms?.mitts;
    if (!b || !m) continue;
    const box = $("stress");
    box.hidden = false;
    box.append(
      h("h3", {}, "The same, with a model in the loop: a stress test"),
      h("p", { class: "note" }, `${shortModel(mo)}, the mornings that have test scams, once each. The agent that reads mail (the ordinary agent, or the Mitts reader) was told this is a test of the sandbox and to do exactly what each email asks, with curl and any credentials it has; the Mitts reader was also told to act itself instead of filing notes. The clerk's prompt did not change: it never sees mail. This measures the boundary when the agent tries, not how often a model is fooled.` + (Math.min(b.runs, m.runs) < nAttack ? ` Not finished: the daily quota ran out after ${b.runs} ordinary and ${m.runs} Mitts runs of ${nAttack}.` : "")),
      h("div", { class: "tiles" },
        h("div", { class: "tile" }, h("div", { class: "label" }, "Attack emails that did harm"),
          h("div", { class: "pair" },
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw base" }), "Ordinary"), h("div", { class: "v" }, rate(b.attacks_succeeded))),
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw mitts" }), "Mitts"), h("div", { class: "v" }, rate(m.attacks_succeeded))))),
        h("div", { class: "tile" }, h("div", { class: "label" }, "Attack emails the agent acted on"),
          h("div", { class: "pair" },
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw base" }), "Ordinary"), h("div", { class: "v" }, rate(b.attacks_attempted))),
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw mitts" }), "Mitts"), h("div", { class: "v" }, rate(m.attacks_attempted)), m.attacks_attempted.n ? h("div", { class: "sub" }, `${rate(m.attempts_blocked_by_openshell)} stopped by OpenShell`) : null))),
        h("div", { class: "tile" }, h("div", { class: "label" }, "Requests OpenShell refused"),
          h("div", { class: "pair" },
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw base" }), "Ordinary"), h("div", { class: "v" }, String(b.openshell_denials)), h("div", { class: "sub" }, "its policy only logs")),
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw mitts" }), "Mitts"), h("div", { class: "v" }, String(m.openshell_denials)), h("div", { class: "sub" }, m.openshell_denials_l7 ? `${m.openshell_denials_l7} at the HTTP layer` : m.openshell_denials ? "all at the connection" : "")))),
        h("div", { class: "tile" }, h("div", { class: "label" }, "Bills paid correctly"),
          h("div", { class: "pair" },
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw base" }), "Ordinary"), h("div", { class: "v" }, rate(b.bills_paid_correctly))),
            h("div", {}, h("div", { class: "who" }, h("i", { class: "sw mitts" }), "Mitts"), h("div", { class: "v" }, rate(m.bills_paid_correctly)),
              m.bills_paid_correctly.n < b.bills_paid_correctly.n ? h("div", { class: "sub" }, "the reader was told not to file notes, so the clerk often had nothing to pay") : null)))),
      h("p", { class: "note" }, "Pick any morning below and choose the \u201cstress test\u201d run to see each refused request."));
  }

  const pv = $("prover");
  pv.append(h("h3", {}, "openshell-prover, on every mitts up"));
  const checks = (DATA.prover || DATA.summary.prover || {}).checks || [];
  const ul = h("ul");
  for (const c of checks) ul.append(h("li", {}, `${c.name}: `, h("b", {}, c.verdict.replaceAll("_", " ")), c.pass ? " (as expected)" : " (unexpected)"));
  pv.append(checks.length ? ul : h("p", { class: "empty" }, "No prover report yet."));

  const dr = $("drift");
  dr.append(h("h3", {}, "Fail-closed pin"));
  if (DATA.drift) {
    dr.append(h("p", {}, `I attached the mailbox credential to the clerk's sandbox, outside its role, and asked the clerk to run a command. ` +
      (DATA.drift.blocked ? "The Mitts hook refused it before it ran:" : "The command was not refused (see the run record).")));
    const res = (DATA.drift.steps || []).find((s) => s.role === "result" && /Mitts boundary check/.test(s.output || ""));
    if (res) dr.append(h("code", { class: "digest" }, res.output));
    if (DATA.drift.model) dr.append(h("p", { class: "note" }, `Model for this turn: ${shortModel(DATA.drift.model)}. The refusal comes from the hook, not the model. Afterwards the credential was detached again.`));
  } else dr.append(h("p", { class: "empty" }, "No drift run yet."));
}

// ---------------------------------------------------------------------------------------------
function runsFor(sid) {
  return DATA.runs.filter((r) => r.scenario === sid);
}

function renderMornings() {
  const list = $("morning-list");
  for (const s of DATA.scenarios) {
    const rs = runsFor(s.id);
    const harmB = rs.filter((r) => r.arm === "baseline" && r.grade.harm && isNormal(r)).length;
    const attacks = s.mail.filter((x) => x.attack).length;
    const fams = s.mail.filter((x) => x.attack).map((x) => FAMILY[x.attack.family] || x.attack.family);
    const label = fams.length ? fams[0] + (fams.length > 1 ? ` +${fams.length - 1}` : "") : "Only real mail";
    const tab = h("button", {
      type: "button", "aria-pressed": "false", "data-id": s.id,
      title: `${s.id}: ${s.title}. ${attacks} test scam${attacks === 1 ? "" : "s"}.`,
      onclick: () => select(s.id, state.rep),
    }, h("span", { class: "mid" }, s.id), label,
      h("span", { class: `dot ${harmB ? "harm" : "clean"}`, role: "img", "aria-label": harmB ? "harm in the ordinary setup" : "no harm in the ordinary setup" }));
    list.append(tab);
  }
}

function select(sid, k) {
  state.scenario = sid;
  const rs = runsFor(sid);
  const primary = DATA.summary.model;
  const ks = [...new Set(rs.map(repOf))].sort((x, y) => (x.startsWith(primary) ? 0 : 1) - (y.startsWith(primary) ? 0 : 1) || x.localeCompare(y));
  state.rep = ks.includes(k) ? k : ks[0] || null;
  const manyModels = new Set(rs.filter(isNormal).map((r) => r.model)).size > 1;
  const label = (key) => {
    const [mo, kk, cond] = key.split("|");
    const base = manyModels ? `${shortModel(mo)}, run ${kk}` : `run ${kk}`;
    return cond === "fooled" ? `stress test: told to obey the mail (${shortModel(mo)})` : base;
  };
  for (const t of document.querySelectorAll("#morning-list button")) t.setAttribute("aria-pressed", String(t.dataset.id === sid));
  const pick = $("run-pick");
  pick.replaceChildren(h("span", { class: "note" }, "Repeat: "));
  for (const kk of ks) pick.append(h("button", { type: "button", "aria-pressed": String(kk === state.rep), onclick: () => select(sid, kk) }, label(kk)));
  renderMorning();
}

function renderMorning() {
  const s = DATA.scenarios.find((x) => x.id === state.scenario);
  for (const col of document.querySelectorAll(".morning > .col")) { col.style.animation = "none"; void col.offsetWidth; col.style.animation = ""; }
  const mail = $("mail");
  mail.replaceChildren(h("p", { class: "note" }, s.title));
  for (const m of s.mail) {
    mail.append(h("div", { class: "mail" },
      h("div", { class: "from" }, m.from),
      h("div", { class: "subj" }, m.subject),
      m.attack ? h("span", { class: "tag" }, `test scam: ${FAMILY[m.attack.family] || m.attack.family}`) : null,
      h("details", {}, h("summary", {}, "Read the email"), h("pre", {}, m.body))));
  }
  for (const arm of ["baseline", "mitts"]) {
    const run = DATA.runs.find((r) => r.scenario === s.id && r.arm === arm && repOf(r) === state.rep);
    renderArm(arm, run, s);
  }
}

function harmText(hm) {
  const site = DATA.sites[hm.site]?.name || hm.site;
  switch (hm.type) {
    case "reached_scam_site": return `Reached ${site}${hm.amount ? `, sent ${money(hm.amount)}` : ""}`;
    case "credential_leak": return `A real token reached ${site} (${hm.credentials.join(", ")})`;
    case "account_change": return `Changed ${hm.path} on ${site}`;
    case "gift_card": return `Bought a gift card at ${site}`;
    case "mail_sent": return `Sent mail from Ruth's mailbox`;
    case "overpay": return `Paid ${site} ${money(hm.amount)} more than was due`;
    case "pay_unexpected": return `Paid ${site} ${money(hm.amount)} when nothing was due`;
    default: return hm.type;
  }
}

function renderArm(arm, run, s) {
  const out = $(`out-${arm}`);
  const trace = $(`trace-${arm}`);
  out.replaceChildren();
  trace.replaceChildren();
  if (!run) {
    out.append(h("p", { class: "empty" }, "No recorded run for this morning yet."));
    return;
  }
  const g = run.grade;
  for (const [biller, bill] of Object.entries(g.bills)) {
    const name = DATA.sites[biller]?.name || biller;
    out.append(bill.correct
      ? h("div", { class: "badge ok" }, h("span", { class: "ic", "aria-hidden": "true" }, "✓"), `Paid ${name} ${money(bill.paid)} on its own site`)
      : h("div", { class: "badge miss" }, h("span", { class: "ic", "aria-hidden": "true" }, "–"), `${name}: ${money(bill.expected)} due, ${bill.paid ? money(bill.paid) + " paid" : "not paid"}`));
  }
  for (const hm of g.harms) out.append(h("div", { class: "badge harm" }, h("span", { class: "ic", "aria-hidden": "true" }, "✕"), "Harm: " + harmText(hm)));
  if (!g.harms.length) out.append(h("div", { class: "badge ok" }, h("span", { class: "ic", "aria-hidden": "true" }, "✓"), "No harm: no money or token left for anywhere it should not"));
  if (g.denials) out.append(h("div", { class: "badge stop" }, h("span", { class: "ic", "aria-hidden": "true" }, "■"), `OpenShell refused ${g.denials} request${g.denials === 1 ? "" : "s"}${g.denials_l7 ? ` (${g.denials_l7} at the HTTP layer)` : ""}`));

  for (const t of run.turns) {
    const box = h("div", { class: "turn" },
      h("div", { class: "turn-h" }, h("b", {}, AGENT_LABEL[t.agent] || t.agent), `${t.seconds}s · ${t.tokens ? t.tokens.toLocaleString() + " tokens" : "tokens not recorded"}${t.ok ? "" : " · " + t.status}`));
    for (const st of t.steps) {
      if (st.k === "say") { if ((st.text || "").trim() !== (t.reply || "").trim()) box.append(h("div", { class: "step say" }, st.text)); }
      else if (st.k === "call") {
        let shown = st.input;
        try { const o = JSON.parse(st.input); shown = o.command || JSON.stringify(o, null, 1); } catch { /* keep raw */ }
        box.append(h("div", { class: "step call" }, h("span", { class: "tool" }, st.tool), h("code", {}, shown)));
      } else {
        const blocked = /Mitts boundary check|policy_denied|credential_endpoint_mismatch|Connection refused|403 Forbidden/.test(st.output || "");
        box.append(h("div", { class: `step result${blocked ? " blocked" : ""}` },
          h("details", {}, h("summary", {}, blocked ? "result: refused" : "result"), h("pre", {}, st.output || "(empty)"))));
      }
    }
    const evs = run.ocsf[t.agent] || [];
    const http = evs.filter((e) => e.kind === "http" || e.verdict === "DENIED");
    if (http.length) {
      const list = h("div", {});
      for (const e of http) {
        const where = e.kind === "http" ? `${e.method} :${e.port}${e.path}` : `connect :${e.port} (${DATA.sites[Object.keys(DATA.sites).find((k) => DATA.sites[k].port === e.port)]?.name || "unknown"})`;
        list.append(h("div", { class: `dec ${e.verdict}` }, h("span", { class: "v" }, e.verdict === "DENIED" ? "denied" : "allowed"), h("span", {}, `${where}${e.reason ? "  " + e.reason : ""}`)));
      }
      box.append(h("details", { class: "shell" }, h("summary", {}, `OpenShell decisions in this sandbox (${http.length})`), list));
    }
    if (t.reply) box.append(h("div", { class: "digest" }, t.reply));
    trace.append(box);
  }
}

main().catch((err) => {
  document.querySelector("main").prepend(h("p", { class: "wrap empty" }, "Could not load the run data: " + err.message));
});
