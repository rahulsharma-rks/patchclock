// The table is replaced every 30 seconds. Remember which card is selected
// and which CVE lists are open, and put them back afterwards.
var filter = "all";
var opened = new Set();
// Unscanned containers are folded into one line until asked for.
var showUnknown = false;

function applyView() {
  document.querySelectorAll("[data-filter]").forEach(function (button) {
    button.setAttribute("aria-pressed", String(button.dataset.filter === filter));
  });
  var unfolded = showUnknown || filter === "unknown";
  var shown = 0;
  document.querySelectorAll("tr.row").forEach(function (row) {
    var match = filter === "all" || row.classList.contains(filter);
    row.hidden = !match || (row.classList.contains("unknown") && !unfolded);
    if (!row.hidden) shown++;
  });
  var group = document.querySelector("tr.group");
  if (group) {
    group.hidden = filter !== "all" && filter !== "unknown";
    if (!group.hidden) shown++;
    document.getElementById("unknown-toggle").setAttribute("aria-expanded", String(unfolded));
  }
  var none = document.getElementById("no-match");
  if (none) none.hidden = shown > 0;
  document.querySelectorAll("details[data-key]").forEach(function (el) {
    el.open = opened.has(el.dataset.key);
  });
}

document.addEventListener("click", function (event) {
  var button = event.target.closest("[data-filter]");
  if (button) {
    // Pressing the selected card again clears the filter.
    filter = button.dataset.filter === filter ? "all" : button.dataset.filter;
    applyView();
    return;
  }
  if (event.target.closest("#unknown-toggle")) {
    // With the Unknown filter on, folding the group also clears the filter.
    showUnknown = !(showUnknown || filter === "unknown");
    if (!showUnknown) filter = "all";
    applyView();
    return;
  }
  var summary = event.target.closest("details[data-key] > summary");
  if (summary) {
    var el = summary.parentElement;
    // The click arrives before the list opens or closes.
    if (el.open) opened.delete(el.dataset.key);
    else opened.add(el.dataset.key);
  }
});

document.addEventListener("htmx:afterSettle", applyView);
applyView();
