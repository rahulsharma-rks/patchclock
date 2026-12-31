// The table is replaced every 30 seconds. Remember which card is selected
// and which CVE lists are open, and put them back afterwards.
var filter = "all";
var opened = new Set();

function applyView() {
  document.querySelectorAll(".card").forEach(function (card) {
    card.setAttribute("aria-pressed", String(card.dataset.filter === filter));
  });
  document.querySelectorAll("tr.row").forEach(function (row) {
    row.hidden = filter !== "all" && !row.classList.contains(filter);
  });
  document.querySelectorAll("details[data-key]").forEach(function (el) {
    el.open = opened.has(el.dataset.key);
  });
}

document.addEventListener("click", function (event) {
  var card = event.target.closest(".card");
  if (card) {
    filter = card.dataset.filter;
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
