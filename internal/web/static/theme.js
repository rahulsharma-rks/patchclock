// Light unless the reader has chosen dark. The choice is kept in this browser.
(function () {
  var theme = "light";
  try {
    if (localStorage.getItem("theme") === "dark") theme = "dark";
  } catch (e) {} // storage can be blocked

  function apply() {
    document.documentElement.dataset.theme = theme;
    var button = document.getElementById("theme");
    // The icon and label are for the theme you would switch to.
    if (button) {
      var label = "Switch to " + (theme === "dark" ? "light" : "dark") + " theme";
      button.setAttribute("aria-label", label);
      button.title = label;
    }
  }

  apply();
  document.addEventListener("DOMContentLoaded", function () {
    apply();
    document.getElementById("theme").addEventListener("click", function () {
      theme = theme === "dark" ? "light" : "dark";
      try {
        localStorage.setItem("theme", theme);
      } catch (e) {}
      apply();
    });
  });
})();
