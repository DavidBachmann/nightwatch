// nwContainment fills the containment card from a containment view, on the
// case page and on the live view. Each value goes in with textContent, so
// no value becomes markup. data-containment, data-proposed-by and
// data-action on #containment, and data-effect on #containment-outcome,
// carry the states for assistive tools and test scripts. data-action also
// shows the session facts of an action that ends a session, or every
// session of an account, and the note that the password still works after
// an action that ends one session. With data-containment done, that note
// becomes a line of its own.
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
  function make(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = String(text);
    return n;
  }
  // icon returns a symbol of the page's icon set, or for working the
  // turning ring that marks work that runs now.
  function icon(name) {
    if (name === "working") {
      var ring = make("span", "spin");
      ring.setAttribute("aria-hidden", "true");
      return ring;
    }
    var ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), use = document.createElementNS(ns, "use");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }

  // steps lists the steps of an approved action in order: the approval,
  // the application's answer, the detector's own check of the target and of
  // the other clients. It rebuilds the list only when the steps change.
  var drawnSteps = null;
  function steps(list) {
    var list_ = byId("containment-steps");
    if (!list_) return;
    list = list || [];
    list_.hidden = !list.length;
    var key = JSON.stringify(list);
    if (key === drawnSteps) return;
    drawnSteps = key;
    while (list_.firstChild) list_.removeChild(list_.firstChild);
    list.forEach(function (s) {
      var li = make("li", "cstep");
      li.id = "containment-step-" + s.name;
      li.setAttribute("data-step", s.name);
      li.setAttribute("data-state", s.state);
      li.appendChild(icon(s.icon));
      li.appendChild(make("span", "cstep-label", s.label));
      if (s.at) {
        var t = make("time", "cstep-at", new Date(s.at).toISOString().slice(11, 19));
        t.setAttribute("datetime", s.at);
        li.appendChild(t);
      }
      li.appendChild(make("span", "cstep-text", s.text));
      list_.appendChild(li);
    });
  }

  // render draws c, or hides the card when c is null. caseID, when set,
  // points the forms at that case, as the live view needs.
  function render(c, caseID) {
    var root = byId("containment");
    if (!root) return;
    attr(root, "data-containment", c ? c.state : "none");
    attr(root, "data-proposed-by", c ? c.proposed_by : "");
    attr(root, "data-action", c ? c.action : "");
    root.hidden = !c;
    document.body.classList.toggle("has-containment", !!c);
    if (!c) return;
    setText("containment-title", c.title);
    setText("containment-source", c.proposed_text);
    setText("containment-action", c.action_text);
    setText("containment-session", c.session_ref);
    setText("containment-account", c.account_ref);
    setText("containment-operation", c.operation);
    setText("containment-app", c.application);
    setText("containment-affects", c.affects);
    setText("containment-others-label", c.others_label);
    setText("containment-others", c.other_keys);
    setText("containment-reversal", c.reversal);
    setText("containment-approve-label", c.approve_text);
    setText("containment-status", c.status_text);
    show("containment-status", !!c.status_text);
    steps(c.steps);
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

  return { render: render, reset: function () { drawnSteps = null; } };
})();
