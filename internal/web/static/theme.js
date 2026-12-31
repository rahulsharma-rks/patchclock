// Light unless the reader has chosen dark. The choice is kept in this browser.
(function () {
  var theme = "light";
  try {
    if (localStorage.getItem("theme") === "dark") theme = "dark";
  } catch (e) {} // storage can be blocked

  function apply() {
    document.documentElement.dataset.theme = theme;
    var button = document.getElementById("theme");
    // The button names the theme you would switch to.
    if (button) button.textContent = theme === "dark" ? "Light" : "Dark";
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
