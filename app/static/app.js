"use strict";
const filter = document.getElementById("filter");
if (filter) {
  const rows = [...document.querySelectorAll("#hosts tbody tr")];
  const apply = () => {
    const words = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
    let hits = 0;
    for (const row of rows) {
      const text = row.textContent.toLowerCase();
      row.hidden = !words.every(w => text.includes(w));
      if (!row.hidden) hits++;
    }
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
