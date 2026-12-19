// MediMind's only JavaScript. It changes how the page looks and asks before deleting.
// Nothing here is security: the server checks everything again.

// 1. Dark / light mode. Only colours change; nothing is sent to the server.
//    The choice is remembered in the browser (localStorage) as "dark" or "light".
(function () {
  var saved = localStorage.getItem("theme");
  var systemDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = saved || (systemDark ? "dark" : "light");
})();

document.addEventListener("DOMContentLoaded", function () {
  var button = document.getElementById("theme-toggle");
  if (button) {
    button.addEventListener("click", function () {
      var next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      localStorage.setItem("theme", next);
    });
  }

  // 2. "Are you sure?" before any form that has a data-confirm text (delete buttons)
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm)) {
        event.preventDefault();        // the user clicked Cancel: do not send the form
      }
    });
  });
});
