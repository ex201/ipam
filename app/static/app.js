"use strict";
const filter = document.getElementById("filter");
if (filter) {
  const rows = [...document.querySelectorAll("#hosts tbody tr:not(.group)")];
  const groups = [...document.querySelectorAll("#hosts tr.group")];
  const apply = () => {
    const words = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
    let hits = 0;
    for (const row of rows) {
      const text = row.textContent.toLowerCase();
      row.hidden = !words.every(w => text.includes(w));
      if (!row.hidden) hits++;
    }
    for (const group of groups) group.hidden = words.length > 0; // Trennzeilen nur in der vollen Liste
    document.getElementById("nohit").hidden = hits > 0;
  };
  filter.addEventListener("input", apply);
  apply();
}
for (const form of document.querySelectorAll("form[data-confirm]")) {
  form.addEventListener("submit", e => { if (!confirm(form.dataset.confirm)) e.preventDefault(); });
}
const scan = document.getElementById("scan");
if (scan) {
  setInterval(async () => {
    try {
      const r = await fetch(scan.dataset.url);
      if (r.redirected) return location.reload();
      const s = await r.json();
      if (s.status !== "running") return location.reload();
      document.getElementById("scantext").textContent = s.detail;
    } catch { /* kurz nicht erreichbar: beim nächsten Mal erneut versuchen */ }
  }, 2000);
}
const readout = document.getElementById("address");
if (readout) {
  const map = readout.closest(".map");
  const show = e => {
    const cell = e.target.closest("rect") || e.target.querySelector?.("rect");
    readout.textContent = cell ? cell.querySelector("title").textContent : readout.dataset.empty;
  };
  for (const type of ["pointerover", "focusin", "click"]) map.querySelector("svg").addEventListener(type, show);
}
