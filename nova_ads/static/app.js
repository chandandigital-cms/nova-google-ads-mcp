// Progressive enhancement only: every page works without this file (server-side search, per-row checkboxes).
// Loaded as a same-site file because the Content-Security-Policy forbids inline scripts.
(function () {
  "use strict";

  function visibleBoxes(form, name) {
    return Array.prototype.filter.call(form.querySelectorAll('input[type="checkbox"][name="' + name + '"]'), function (box) {
      var row = box.closest("tr");
      return row === null || !row.hidden;
    });
  }

  function refresh(form, name) {
    var all = form.querySelector("[data-select-all]");
    var boxes = visibleBoxes(form, name);
    var checked = form.querySelectorAll('input[type="checkbox"][name="' + name + '"]:checked').length;
    var counter = form.querySelector("[data-selected]");
    if (counter) counter.textContent = checked + " selected";
    form.querySelectorAll("[data-needs-selection]").forEach(function (b) { b.disabled = checked === 0; });
    var hint = form.querySelector("[data-hint]");
    if (hint) hint.hidden = checked > 0;
    if (all) {
      var shownChecked = boxes.filter(function (b) { return b.checked; }).length;
      all.checked = boxes.length > 0 && shownChecked === boxes.length;
      all.indeterminate = shownChecked > 0 && shownChecked < boxes.length;
    }
  }

  document.querySelectorAll("[data-select-all]").forEach(function (all) {
    var form = all.form;
    var name = all.getAttribute("data-select-all");
    all.addEventListener("change", function () {
      visibleBoxes(form, name).forEach(function (box) { box.checked = all.checked; });
      refresh(form, name);
    });
    form.addEventListener("change", function (e) {
      if (e.target.name === name) refresh(form, name);
    });
    refresh(form, name);
  });

  // Live filtering of rows that carry data-search, as the user types in a search box with data-filter.
  document.querySelectorAll("input[data-filter]").forEach(function (input) {
    var body = document.querySelector(input.getAttribute("data-filter"));
    if (!body) return;
    var counter = document.querySelector("[data-count]");
    var suffix = counter ? counter.textContent.replace(/^\d+/, "") : "";
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase().replace(/-/g, "");
      var shown = 0;
      body.querySelectorAll("tr[data-search]").forEach(function (row) {
        var match = !q || row.getAttribute("data-search").replace(/-/g, "").indexOf(q) !== -1;
        row.hidden = !match;
        if (match) shown++;
      });
      if (counter) counter.textContent = shown + suffix;
      var form = body.closest("form");
      var all = form && form.querySelector("[data-select-all]");
      if (all) refresh(form, all.getAttribute("data-select-all"));
    });
  });
})();
