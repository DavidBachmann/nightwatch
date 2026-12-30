// The Activity column of the public demo. On a wide screen it is a column
// that the visitor can hide; the choice holds for the visit. On a narrow
// screen it is a strip with the latest entry that opens into a panel. The
// list starts at its newest entry, at the bottom.
(function () {
  "use strict";
  var aside = document.getElementById("activity");
  var button = document.getElementById("activity-toggle");
  if (!aside || !button) {
    return;
  }
  var body = document.getElementById("activity-body");
  var label = button.querySelector(".visually-hidden");
  var narrow = window.matchMedia("(max-width: 1100px)");
  var key = "nightwatch-demo-activity";

  function stored() {
    try {
      return window.sessionStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }

  function store(value) {
    try {
      window.sessionStorage.setItem(key, value);
    } catch (e) {
      // A browser without storage keeps the choice for this page only.
    }
  }

  function isOpen() {
    var panel = aside.getAttribute("data-panel");
    return panel === "open" || (panel === "auto" && !narrow.matches);
  }

  function newest() {
    body.scrollTop = body.scrollHeight;
  }

  function sync() {
    var open = isOpen();
    button.setAttribute("aria-expanded", open ? "true" : "false");
    label.textContent = open ? "Hide activity" : "Show activity";
  }

  // reset follows the screen width again, except that a wide column
  // stays hidden once the visitor hid it.
  function reset() {
    aside.setAttribute("data-panel", !narrow.matches && stored() === "closed" ? "closed" : "auto");
    sync();
    newest();
  }

  button.addEventListener("click", function () {
    var open = !isOpen();
    aside.setAttribute("data-panel", open ? "open" : "closed");
    if (!narrow.matches) {
      store(open ? "open" : "closed");
    }
    sync();
    if (open) {
      newest();
    }
  });

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && narrow.matches && isOpen()) {
      aside.setAttribute("data-panel", "closed");
      sync();
      button.focus();
    }
  });

  narrow.addEventListener("change", reset);
  if (!narrow.matches && stored() === "closed") {
    aside.setAttribute("data-panel", "closed");
  }
  sync();
  newest();
})();
