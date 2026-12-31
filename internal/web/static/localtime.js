// The server runs in UTC, especially in a container. Show times in the
// reader's own zone instead. Without JavaScript the UTC text stays.
function showLocalTimes() {
  document.querySelectorAll("time[datetime]").forEach(function (el) {
    el.textContent = new Date(el.dateTime).toLocaleString("en-IN", {
      day: "2-digit", month: "short", year: "numeric",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
      hour12: false, timeZoneName: "short",
    });
  });
}
showLocalTimes();
document.addEventListener("htmx:afterSettle", showLocalTimes);
