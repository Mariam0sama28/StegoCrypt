"use strict";
document.addEventListener("DOMContentLoaded", function () {
  var MAX_BYTES = 8 * 1024 * 1024;

  // Mode switch: show the image-password field only for Maximum Protection.
  var modeOnly = document.querySelectorAll("[data-mode-only]");
  function syncMode() {
    var checked = document.querySelector('input[name="mode"]:checked');
    var mode = checked ? checked.value : "stealth";
    modeOnly.forEach(function (box) {
      var on = box.getAttribute("data-mode-only") === mode;
      box.hidden = !on;
      box.querySelectorAll("input").forEach(function (i) { i.disabled = !on; i.required = on; });
    });
  }
  document.querySelectorAll('input[name="mode"]').forEach(function (r) { r.addEventListener("change", syncMode); });
  syncMode();

  // File info and client-side checks (the server validates again).
  function bindFile(input, info) {
    if (!input || !info) return;
    input.addEventListener("change", function () {
      var f = input.files[0];
      input.setCustomValidity("");
      info.textContent = "";
      if (!f) return;
      var kb = (f.size / 1024).toFixed(1) + " KB";
      if (f.size > MAX_BYTES) { input.setCustomValidity("File is larger than 8 MB."); info.textContent = "Too large: " + kb; return; }
      if (input.getAttribute("data-kind") === "png" && !/\.png$/i.test(f.name)) {
        input.setCustomValidity("Please choose a PNG image.");
        info.textContent = "This is not a PNG file. Convert it to PNG first.";
        return;
      }
      info.textContent = f.name + " (" + kb + ")";
    });
  }
  bindFile(document.getElementById("cover"), document.getElementById("cover-info"));
  bindFile(document.getElementById("file"), document.getElementById("file-info"));

  // Show / hide password buttons.
  document.querySelectorAll(".reveal").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.getAttribute("data-target"));
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  // Busy state: prevent double submits while the server works.
  document.querySelectorAll('form[data-form="busy"]').forEach(function (form) {
    form.addEventListener("submit", function () {
      var btn = document.getElementById("submit-btn");
      var busy = document.getElementById("busy");
      if (form.checkValidity()) {
        btn.disabled = true;
        btn.textContent = "Working…";
        if (busy) busy.hidden = false;
      }
    });
  });

  // Copy recovered message.
  var copy = document.getElementById("copy-btn");
  if (copy) {
    copy.addEventListener("click", function () {
      var text = document.getElementById("recovered").textContent;
      var done = function () { copy.textContent = "Copied"; };
      if (navigator.clipboard) { navigator.clipboard.writeText(text).then(done, function () { copy.textContent = "Copy failed"; }); }
      else { copy.textContent = "Select the text and copy manually"; }
    });
  }
});
