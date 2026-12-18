"use strict";
const $ = id => document.getElementById(id);
let state = null, token = "", selected = "sql", view = "overview", running = false;
const el = (name, cls, txt) => {
  const n = document.createElement(name);
  if (cls) n.className = cls;
  if (txt !== undefined) n.textContent = txt;
  return n;
};
const clear = node => node.replaceChildren();
const pill = (txt, tone) => el("span", "pill " + tone, txt);
const button = (txt, cls, fn) => {
  const b = el("button", cls, txt); b.type = "button"; b.addEventListener("click", fn);
  b.disabled = running; return b;
};
const info = key => state.scenarios.find(x => x.id === key);
const records = () => Object.values(state.results);
function counts() {
  const r = records();
  return {done:r.length, baseline:r.filter(v => v.vulnerable).length,
          pass:r.filter(v => v.verified).length, unresolved:r.filter(v => !v.verified).length};
}
function notice(msg="", error=false) {
  $("notice").hidden = !msg; $("notice").textContent = msg;
  $("notice").classList.toggle("error",error);
}
function show(name) {
  view = name;
  document.querySelectorAll(".view").forEach(n => n.hidden = n.id !== name);
  document.querySelectorAll(".tabs button").forEach(b => {
    b.classList.toggle("active",b.dataset.view === name);
    b.setAttribute("aria-selected", String(b.dataset.view === name));
  });
  if (state && name === "scenarios") renderDetail();
  if (state && name === "events") renderEvents();
  if (state && name === "report") renderReport();
}
function openScenario(key) {
  selected = key; show("scenarios"); renderMenu(); renderDetail();
}
function tableRow(target, values) {
  const row = el("tr");
  for(const value of values) {
    const td = el("td");
    if(value instanceof Node) td.append(value); else td.textContent = value;
    row.append(td);
  }
  target.append(row);
}
function renderOverview() {
  const c = counts();
  const cov = $("coverage"); cov.replaceChildren(document.createTextNode(String(c.done)),el("small", "", "/6"));
  $("findings").textContent = c.done ? c.baseline : "—";
  $("verified").textContent = c.done ? c.pass : "—";
  $("pass-rate").textContent = c.done ? Math.round(100*c.pass/c.done)+"%" : "—";
  $("before-count").textContent = c.done ? c.baseline+" / "+c.done : "—";
  $("after-count").textContent = c.done ? c.unresolved+" / "+c.done : "—";
  $("before-bar").max = c.done || 6; $("before-bar").value = c.baseline;
  $("after-bar").max = c.done || 6; $("after-bar").value = c.unresolved;
  const axis = document.querySelector(".scale"); clear(axis);
  for(let i=0;i<=(c.done||6);i++) axis.append(el("span","",String(i)));
  $("posture-note").textContent = c.done
    ? c.pass+" of "+c.done+" completed controls passed the fixed retests. This does not establish zero residual risk."
    : "Run the audit to compare the baseline and protected behavior.";
  const status = $("run-status");
  status.textContent = !c.done?"Awaiting audit":c.done===6?"Audit completed":c.done+" of 6 completed";
  status.className = "pill "+(c.done===6 && c.pass===6 ? "success":"neutral");
  const reg = $("register"); clear(reg);
  for(const s of state.scenarios){
    const r = state.results[s.id];
    tableRow(reg, [s.title, s.cwe, pill(s.severity+" · "+s.score,s.severity==="High"?"danger":"medium"),
      r?pill(r.vulnerable?"Reproduced":"Not reproduced",r.vulnerable?"danger":"neutral"):pill("Not run","neutral"),
      r?pill(r.verified?"Verified":"Failed",r.verified?"success":"danger"):pill("Not run","neutral"),
      button("View evidence →","link-button",()=>openScenario(s.id))]);
  }
}
function renderMenu(){
  const menu = $("scenario-menu"); clear(menu);
  for(const s of state.scenarios){
    const b = button("", "scenario-item"+(s.id===selected?" active":""),()=>openScenario(s.id));
    b.append(el("strong","",s.title),el("small","",s.cwe+" · "+s.severity+" risk"));
    const r = state.results[s.id];
    if(r)b.append(pill(r.verified?"Control verified":"Retest failed",r.verified?"success":"danger"));
    menu.append(b);
  }
}
function evidenceCard(title,tone,values,label){
  const card=el("div","evidence-card "+tone);
  const h=el("div","evidence-title");
  h.append(el("h3","",title),pill(label,values?(tone==="before"?"danger":"success"):"neutral"));
  if(label==="Not reproduced" || label==="FAILED")h.lastChild.className="pill "+(label==="FAILED"?"danger":"neutral");
  card.append(h);
  if(!values){card.append(el("p","empty","Run this scenario to collect evidence."));return card;}
  const dl=el("dl");for(const entry of values)dl.append(el("dt","",entry.label),el("dd","",entry.value));
  card.append(dl);return card;
}
function sectionCode(title,code){
  const b=el("div");b.append(el("h3","",title),el("pre","",code));return b;
}
function renderDetail(){
  renderMenu();
  const root=$("scenario-detail");clear(root);
  const s=info(selected),r=state.results[selected];
  const header=el("div","panel-header"),head=el("div");
  const tags=el("div","detail-meta");
  tags.append(pill(s.cwe,"neutral"),pill(s.severity+" · "+s.score+"/25",s.severity==="High"?"danger":"medium"),pill(s.area,"neutral"));
  head.append(tags,el("h2","detail-title",s.title),el("div","sub-control","Control: "+s.control));
  header.append(head,button("▶ Run this test","primary",()=>run("run/"+selected)));
  root.append(header,el("p","detail-description",s.method),el("div","criteria","PASS criteria: "+s.criteria));
  const grid=el("div","evidence-grid");
  grid.append(evidenceCard("Before · Weak baseline","before",r?.before,r?(r.vulnerable?"REPRODUCED":"Not reproduced"):"NOT RUN"),
              evidenceCard("After · Protected behavior","after",r?.after,r?(r.verified?"VERIFIED":"FAILED"):"NOT RUN"));
  root.append(grid);
  if(r){
    root.append(el("div","observation",r.observation+"  ·  Test runtime: "+r.duration_ms+" ms"));
  }
  const code=el("div","code-grid");
  code.append(sectionCode("Baseline implementation (excerpt)",s.before_code),sectionCode("Mitigation (excerpt)",s.after_code));
  root.append(code);
}
function eventTone(outcome){
  if(outcome==="PASS")return "success";
  if(["WEAKNESS","FAIL","ERROR"].includes(outcome))return "danger";
  if(["401","403","429"].includes(outcome))return "medium";
  return "neutral";
}
function renderEvents(){
  const events=state.audit;
  $("event-count").textContent=events.length+" events";
  const stat=$("event-stats");clear(stat);
  for(const [label,val] of [["Baseline checks",events.filter(e=>e.event==="BASELINE_CHECK").length],["Retests passed",events.filter(e=>e.outcome==="PASS").length],["Security events",events.filter(e=>["AUTH_FAILURE","ACCESS_DENIED","LOGIN_THROTTLED"].includes(e.event)).length]]){
    const t=el("div","event-tile");t.append(el("strong","",String(val)),el("span","",label));stat.append(t);
  }
  const body=$("event-table");clear(body);
  if(!events.length){const row=el("tr"),cell=el("td","empty","No events recorded. Run the full audit first.");cell.colSpan=5;row.append(cell);body.append(row);}
  for(const e of [...events].reverse()){
    tableRow(body,[e.time.replace("T"," ").replace("+00:00",""),e.event,info(e.scenario)?.title||e.scenario,pill(e.outcome,eventTone(e.outcome)),e.detail]);
  }
}
function renderReport(){
  const root=$("report-content");clear(root);
  const c=counts();
  root.append(el("h3","report-heading","Executive summary"));
  root.append(el("p","",c.done+" of 6 scenarios completed. "+c.baseline+" baseline weaknesses reproduced; "+c.pass+" protected retests passed; "+c.unresolved+" retests failed."));
  const scroll=el("div","table-wrap"), table=el("table"),thead=el("thead"),hr=el("tr");
  for(const h of ["Finding","Risk (L × I)","Recommended control","Baseline","Retest"])hr.append(el("th","",h));
  thead.append(hr);table.append(thead);
  const body=el("tbody");
  for(const s of state.scenarios){
    const r=state.results[s.id];
    tableRow(body,[s.title,s.likelihood+" × "+s.impact+" = "+s.score,s.control,
                    r?(r.vulnerable?"Reproduced":"Not reproduced"):"Not run",r?pill(r.verified?"Verified":"Failed",r.verified?"success":"danger"):pill("Not run","neutral")]);
  }
  table.append(body);scroll.append(table);root.append(scroll);
  root.append(el("p","callout","Risk classification: High = 15–25; Medium = 6–14; Low = 1–5. Scores are educational judgments, not standardized CVSS ratings."));
}
function render(){
  renderOverview();renderDetail();renderEvents();renderReport();
  $("run-all").disabled=running;$("reset").disabled=running;
  $("run-all").textContent=running?"Running tests…":"▶  Run full audit";
}
async function run(action){
  if(running)return;
  running=true;notice(action==="reset"?"Resetting laboratory…":"Running fixed local tests…");render();
  try {
    const response=await fetch("/api/"+action,{method:"POST",headers:{"X-Lab-Token":token}});
    const data=await response.json();
    if(!response.ok)throw new Error(data.error||"Error");
    state=data;
    const c=counts();
    notice(action==="reset"?"Laboratory reset.":"Test completed. "+c.pass+" of "+c.done+" completed controls verified.");
  }catch(err){notice("Request failed: "+err.message,true);}
  finally{running=false;render();}
}
document.querySelectorAll(".tabs button").forEach(b=>b.addEventListener("click",()=>show(b.dataset.view)));
$("run-all").addEventListener("click",()=>run("run/all"));
$("reset").addEventListener("click",()=>run("reset"));
(async function init(){
  try{
    const r=await fetch("/api/state");if(!r.ok)throw new Error("Local server unavailable");
    state=await r.json();token=state.token;render();
  }catch(e){notice("Could not connect to the Python server. Start the lab using START_LAB.bat.",true);$("run-all").disabled=true;$("reset").disabled=true;}
})();
