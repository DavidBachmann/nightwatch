// Small behaviors of the pages. A copy button copies its data-copy value
// and says so in its label for 1.5 seconds. Its data-copied attribute
// holds the outcome, so assistive tools and test scripts can wait for it.
"use strict";

(function () {
  document.addEventListener("click", function (e) {
    var button = e.target.closest("button[data-copy]");
    if (!button) return;
    var label = button.getAttribute("aria-label");
    function done(state, text) {
      button.setAttribute("data-copied", state);
      button.setAttribute("aria-label", text);
      setTimeout(function () {
        button.removeAttribute("data-copied");
        button.setAttribute("aria-label", label);
      }, 1500);
    }
    if (!navigator.clipboard) {
      done("failed", "The browser does not allow copying here");
      return;
    }
    navigator.clipboard.writeText(button.getAttribute("data-copy")).then(
      function () { done("true", "Copied"); },
      function () { done("failed", "The browser did not allow copying"); });
  });
})();
