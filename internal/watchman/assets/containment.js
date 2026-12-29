// nwContainment fills the containment card from a containment view, on the
// case page and on the live view. Each value goes in with textContent, so
// no value becomes markup. data-containment and data-proposed-by on
// #containment, and data-effect on #containment-outcome, carry the states
// for assistive tools and test scripts.
"use strict";

var nwContainment = (function () {
  function byId(id) { return document.getElementById(id); }
  function setText(id, s) {
    var n = byId(id);
    s = s == null ? "" : String(s);
    if (n && n.textContent !== s) n.textContent = s;
  }
  function show(id, on) {
    var n = byId(id);
    if (n) n.hidden = !on;
  }
  function attr(n, name, value) {
    if (n && n.getAttribute(name) !== value) n.setAttribute(name, value);
  }

  // render draws c, or hides the card when c is null. caseID, when set,
  // points the forms at that case, as the live view needs.
  function render(c, caseID) {
    var root = byId("containment");
    if (!root) return;
    attr(root, "data-containment", c ? c.state : "none");
    attr(root, "data-proposed-by", c ? c.proposed_by : "");
    root.hidden = !c;
    document.body.classList.toggle("has-containment", !!c);
    if (!c) return;
    setText("containment-title", c.title);
    setText("containment-source", c.proposed_text);
    setText("containment-action", c.action_text);
    setText("containment-app", c.application);
    setText("containment-affects", c.affects);
    setText("containment-others", c.other_keys);
    setText("containment-reversal", c.reversal);
    setText("containment-status", c.status_text);
    show("containment-status", !!c.status_text);
    attr(byId("containment-outcome"), "data-effect", c.effect.state);
    setText("containment-outcome", c.effect.text);
    show("containment-outcome", !!c.effect.text);
    var target = byId("containment-target");
    if (target && target.value !== c.credential_ref) target.value = c.credential_ref;
    if (caseID) {
      var base = "/cases/" + encodeURIComponent(caseID) + "/containment/";
      attr(byId("containment-approve-form"), "action", base + "approval");
      attr(byId("containment-cancel-form"), "action", base + "cancellation");
    }
    show("containment-approve-form", c.can_approve);
    show("containment-cancel-form", c.can_cancel);
  }

  return { render: render };
})();
