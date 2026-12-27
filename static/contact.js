"use strict";
(function () {
  var modal = document.querySelector(".contact-modal");
  var form = document.querySelector(".contact-form");
  if (!modal || !form) return;
  var status = form.querySelector(".contact-status");
  var button = form.querySelector(".contact-submit");
  var lastOpener = null;

  function open(opener) {
    lastOpener = opener || null;
    modal.hidden = false;
    document.body.classList.add("contact-modal-open");
    var first = form.elements.name;
    if (first) first.focus();
  }

  function close() {
    modal.hidden = true;
    document.body.classList.remove("contact-modal-open");
    if (window.location.hash === "#contact") {
      history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    if (lastOpener) lastOpener.focus();
  }

  document.querySelectorAll("[data-contact-open]").forEach(function (el) {
    el.addEventListener("click", function (event) {
      event.preventDefault();
      open(el);
    });
  });
  modal.querySelectorAll("[data-contact-close]").forEach(function (el) {
    el.addEventListener("click", close);
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !modal.hidden) close();
  });
  if (window.location.hash === "#contact") open(null);

  function show(message, ok) {
    status.textContent = message;
    status.hidden = false;
    status.className = "contact-status " + (ok ? "ok" : "bad");
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var name = form.elements.name.value.trim();
    var email = form.elements.email.value.trim();
    var message = form.elements.message.value.trim();
    if (!name) {
      show("Please write your name.", false);
      form.elements.name.focus();
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      show("Please write a correct email address.", false);
      form.elements.email.focus();
      return;
    }
    if (!message) {
      show("Please write your message.", false);
      form.elements.message.focus();
      return;
    }
    var endpoint = form.getAttribute("data-endpoint") || "";
    if (!endpoint) {
      show("The form is not connected yet. Please use the WhatsApp or email icons in the footer.", false);
      return;
    }
    button.disabled = true;
    button.textContent = "Sending";
    fetch(endpoint, {
      method: "POST",
      body: new FormData(form),
      headers: { "Accept": "application/json" }
    }).then(function (response) {
      if (!response.ok) throw new Error("send failed");
      form.reset();
      show("Thank you. Your message has been sent. We will reply by email.", true);
    }).catch(function () {
      show("Your message could not be sent. Please try again, or use the WhatsApp or email icons in the footer.", false);
    }).then(function () {
      button.disabled = false;
      button.textContent = "Send message";
    });
  });
})();
