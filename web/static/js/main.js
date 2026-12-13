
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

      box.querySelectorAll("input").forEach(function (i) {
        i.disabled = !on;
        i.required = on;
      });
    });
  }

  document.querySelectorAll('input[name="mode"]').forEach(function (r) {
    r.addEventListener("change", syncMode);
  });

  syncMode();

  // File info and client-side checks.
  function bindFile(input, info) {
    if (!input || !info) return;

    input.addEventListener("change", function () {
      var f = input.files[0];

      input.setCustomValidity("");
      info.textContent = "";

      if (!f) return;

      var kb = (f.size / 1024).toFixed(1) + " KB";

      if (f.size > MAX_BYTES) {
        input.setCustomValidity("File is larger than 8 MB.");
        info.textContent = "Too large: " + kb;
        return;
      }

      if (
        input.getAttribute("data-kind") === "png" &&
        !/\.png$/i.test(f.name)
      ) {
        input.setCustomValidity("Please choose a PNG image.");
        info.textContent = "This is not a PNG file. Convert it to PNG first.";
        return;
      }

      info.textContent = f.name + " (" + kb + ")";
    });
  }

  bindFile(
    document.getElementById("cover"),
    document.getElementById("cover-info")
  );

  bindFile(
    document.getElementById("file"),
    document.getElementById("file-info")
  );

  // Show / hide password buttons.
  document.querySelectorAll(".reveal").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(
        btn.getAttribute("data-target")
      );

      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  // Submit encryption form and show a download button.
  var encryptForm = document.getElementById("encrypt-form");

  if (encryptForm) {
    encryptForm.addEventListener("submit", async function (event) {
      event.preventDefault();

      if (!encryptForm.checkValidity()) {
        encryptForm.reportValidity();
        return;
      }

      var btn = document.getElementById("submit-btn");
      var busy = document.getElementById("busy");

      btn.disabled = true;
      btn.textContent = "Working…";
      busy.hidden = false;
      busy.textContent = "Encrypting your message. Please wait…";

      try {
        var response = await fetch(encryptForm.action, {
          method: "POST",
          body: new FormData(encryptForm),
          credentials: "same-origin"
        });

        if (!response.ok) {
          var html = await response.text();
          var parsed = new DOMParser().parseFromString(
            html,
            "text/html"
          );

          var error = parsed.querySelector(".alert");

          if (error) {
            var oldError =
              encryptForm.parentElement.querySelector(".alert");

            if (oldError) oldError.remove();

            encryptForm.parentElement.insertBefore(
              error,
              encryptForm
            );

            error.scrollIntoView({ behavior: "smooth" });
          } else {
            busy.textContent =
              "The operation failed. Please try again.";
          }

          return;
        }

        var blob = await response.blob();

        var mode = encryptForm.querySelector(
          'input[name="mode"]:checked'
        ).value;

        var extension = mode === "stealth" ? ".png" : ".enc";

        var disposition =
          response.headers.get("Content-Disposition") || "";

        var match = disposition.match(/filename="?([^";]+)"?/);

        var filename = match
          ? match[1]
          : "stegocrypt-output" + extension;

        // Prepare the file without downloading it automatically.
        var url = URL.createObjectURL(blob);

        var oldResult =
          encryptForm.querySelector(".download-result");

        if (oldResult) {
          URL.revokeObjectURL(oldResult.dataset.url);
          oldResult.remove();
        }

        var result = document.createElement("div");
        result.className = "download-result";
        result.dataset.url = url;

        var message = document.createElement("p");
        message.textContent = "Your file is ready!";

        var link = document.createElement("a");
        link.href = url;
        link.download = filename;
        link.className = "btn";
        link.textContent = "Download file";

        result.appendChild(message);
        result.appendChild(link);
        encryptForm.appendChild(result);

        busy.textContent = "Encryption completed successfully.";

      } catch (error) {
        busy.textContent = "Connection error. Please try again.";
      } finally {
        btn.disabled = false;
        btn.textContent = "Encrypt & hide";
      }
    });
  }

  // Copy recovered message.
  var copy = document.getElementById("copy-btn");

  if (copy) {
    copy.addEventListener("click", function () {
      var text = document.getElementById("recovered").textContent;

      var done = function () {
        copy.textContent = "Copied";
      };

      if (navigator.clipboard) {
        navigator.clipboard.writeText(text).then(
          done,
          function () {
            copy.textContent = "Copy failed";
          }
        );
      } else {
        copy.textContent = "Select the text and copy manually";
      }
    });
  }
});
