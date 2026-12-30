// The server cannot report that it is down, so the browser has to.
document.addEventListener("htmx:afterRequest", function (event) {
  document.getElementById("offline").hidden = event.detail.successful === true;
});
