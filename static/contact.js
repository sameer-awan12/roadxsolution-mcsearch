"use strict";
(function () {
  var form = document.querySelector(".contact-form");
  if (!form) return;
  var status = form.querySelector(".contact-status");
  var button = form.querySelector(".contact-submit");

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
