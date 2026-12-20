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

      box.querySelectorAll("input").forEach(function (input) {
        input.disabled = !on;
        input.required = on;
      });
    });
  }

  document.querySelectorAll('input[name="mode"]').forEach(function (radio) {
    radio.addEventListener("change", syncMode);
  });

  syncMode();

  // File information and client-side validation.
  function bindFile(input, info) {
    if (!input || !info) return;

    input.addEventListener("change", function () {
      var file = input.files[0];

      input.setCustomValidity("");
      info.textContent = "";

      if (!file) return;

      var size = (file.size / 1024).toFixed(1) + " KB";

      if (file.size > MAX_BYTES) {
        input.setCustomValidity("File is larger than 8 MB.");
        info.textContent = "Too large: " + size;
        return;
      }

      if (
        input.getAttribute("data-kind") === "png" &&
        !/\.png$/i.test(file.name)
      ) {
        input.setCustomValidity("Please choose a PNG image.");
        info.textContent = "This is not a PNG file. Convert it to PNG first.";
        return;
      }

      info.textContent = file.name + " (" + size + ")";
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

  // Show and hide password fields.
  document.querySelectorAll(".reveal").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = document.getElementById(
        button.getAttribute("data-target")
      );

      if (!input) return;

      var show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
    });
  });

  // Submit the encryption form and display a download button.
  var encryptForm = document.getElementById("encrypt-form");

  if (encryptForm) {
    encryptForm.addEventListener("submit", async function (event) {
      event.preventDefault();

      if (!encryptForm.checkValidity()) {
        encryptForm.reportValidity();
        return;
      }

      var button = document.getElementById("submit-btn");
      var busy = document.getElementById("busy");

      if (button) {
        button.disabled = true;
        button.textContent = "Working…";
      }

      if (busy) {
        busy.hidden = false;
        busy.textContent = "Encrypting your message. Please wait…";
      }

      try {
        var response = await fetch(encryptForm.action, {
          method: "POST",
          body: new FormData(encryptForm),
          credentials: "same-origin"
        });

        if (!response.ok) {
          var html = await response.text();
          var parsed = new DOMParser().parseFromString(html, "text/html");
          var error = parsed.querySelector(".alert");

          if (error) {
            var oldError = encryptForm.parentElement.querySelector(".alert");

            if (oldError) oldError.remove();

            encryptForm.parentElement.insertBefore(error, encryptForm);
            error.scrollIntoView({ behavior: "smooth" });
          } else if (busy) {
            busy.textContent = "The operation failed. Please try again.";
          }

          return;
        }

        var blob = await response.blob();
        var selectedMode = encryptForm.querySelector(
          'input[name="mode"]:checked'
        );
        var mode = selectedMode ? selectedMode.value : "stealth";
        var extension = mode === "stealth" ? ".png" : ".enc";
        var disposition = response.headers.get("Content-Disposition") || "";
        var match = disposition.match(/filename="?([^";]+)"?/);
        var filename = match
          ? match[1]
          : "stegocrypt-output" + extension;

        // Prepare the file without downloading it automatically.
        var url = URL.createObjectURL(blob);
        var oldResult = encryptForm.querySelector(".download-result");

        if (oldResult) {
          if (oldResult.dataset.url) {
            URL.revokeObjectURL(oldResult.dataset.url);
          }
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

        if (busy) {
          busy.textContent = "Encryption completed successfully.";
        }
      } catch (error) {
        if (busy) {
          busy.textContent = "Connection error. Please try again.";
        }
      } finally {
        if (button) {
          button.disabled = false;
          button.textContent = "Encrypt & hide";
        }
      }
    });
  }

  // Copy the recovered message.
  var copyButton = document.getElementById("copy-btn");

  if (copyButton) {
    copyButton.addEventListener("click", function () {
      var recovered = document.getElementById("recovered");
      var text = recovered ? recovered.textContent : "";

      function showCopied() {
        copyButton.textContent = "Copied";
      }

      if (navigator.clipboard) {
        navigator.clipboard.writeText(text).then(
          showCopied,
          function () {
            copyButton.textContent = "Copy failed";
          }
        );
      } else {
        copyButton.textContent = "Select the text and copy manually";
      }
    });
  }
});

// Real execution visualization.
document.addEventListener("DOMContentLoaded", function () {
  var form = document.getElementById("visualization-form");

  // This code runs only on the Visualization page.
  if (!form) return;

  var submitButton = document.getElementById("visualization-submit-btn");
  var busy = document.getElementById("visualization-busy");
  var timeline = document.getElementById("execution-timeline");
  var byteExplorer = document.getElementById("byte-explorer");
  var pixelExplorer = document.getElementById("pixel-explorer");
  var verification = document.getElementById("verification-panel");

  function clearPanel(panel) {
    if (panel) panel.replaceChildren();
  }

  function addText(parent, tag, value, className) {
    var element = document.createElement(tag);
    element.textContent = value;

    if (className) {
      element.className = className;
    }

    parent.appendChild(element);
    return element;
  }

  function showError(message) {
    clearPanel(verification);
    addText(verification, "p", message, "alert");
  }

  function getEvents(trace) {
    if (Array.isArray(trace)) return trace;
    if (trace && Array.isArray(trace.events)) return trace.events;
    return [];
  }

  function renderTimeline(events) {
    clearPanel(timeline);

    if (!events.length) {
      addText(timeline, "p", "No trace events were returned.", "hint");
      return;
    }

    events.forEach(function (event) {
      var item = document.createElement("div");
      item.className = "trace-event";

      var heading = document.createElement("h3");
      heading.textContent =
        (event.sequence != null ? event.sequence + ". " : "") +
        (event.stage || "Unknown stage") +
        " — " +
        (event.event || "Event");
      item.appendChild(heading);

      if (event.elapsed_ns != null) {
        addText(
          item,
          "p",
          "Elapsed time: " + (event.elapsed_ns / 1000000).toFixed(3) + " ms"
        );
      }

      if (event.details) {
        var details = document.createElement("pre");
        details.textContent = JSON.stringify(event.details, null, 2);
        item.appendChild(details);
      }

      timeline.appendChild(item);
    });
  }

  function renderBytes(events, outputSize) {    clearPanel(byteExplorer);

    addText(
      byteExplorer,
      "p",
      "Generated protected file size: " + outputSize + " bytes."
    );

    var relevant = events.filter(function (event) {
      return [
        "message_encryption",
        "key_derivation",
        "aes_gcm",
        "steganography",
        "image_encryption"
      ].indexOf(event.stage) !== -1;
    });

    if (!relevant.length) {
      addText(byteExplorer, "p", "No byte metadata was returned.", "hint");
      return;
    }

    relevant.forEach(function (event) {
      var section = document.createElement("div");
      addText(
        section,
        "h3",
        (event.stage || "Stage") + " — " + (event.event || "")
      );

      if (event.details) {
        var details = document.createElement("pre");
        details.textContent = JSON.stringify(event.details, null, 2);
        section.appendChild(details);
      }

      byteExplorer.appendChild(section);
    });
  }

  function collectPixelSamples(value, samples) {
    if (!value || typeof value !== "object") return;

    if (
      !Array.isArray(value) &&
      value.x != null &&
      value.y != null &&
      value.channel != null
    ) {
      samples.push(value);
      return;
    }

    if (Array.isArray(value)) {
      value.forEach(function (item) {
        collectPixelSamples(item, samples);
      });
      return;
    }

    Object.keys(value).forEach(function (key) {
      collectPixelSamples(value[key], samples);
    });
  }

  // Three.js visualization state.
  var pixelScene = null;
  var pixelCamera = null;
  var pixelRenderer = null;
  var pixelGroup = null;
  var pixelMeshes = [];
  var selectedPixelIndex = 0;
  var pixelRaycaster = null;
  var pixelMouse = null;
  var pixelCanvas = null;
  var pixelDragging = false;
  var pixelLastX = 0;
  var pixelLastY = 0;
  var pixelAnimationFrame = null;
  var pixelResizeObserver = null;
  var pixelGeometry = null;

  function channelInfo(channel) {
    var value = String(channel).toLowerCase();

    if (value === "0" || value === "r" || value === "red") {
      return { name: "Red", color: 0xff4545 };
    }

    if (value === "1" || value === "g" || value === "green") {
      return { name: "Green", color: 0x36c879 };
    }

    return { name: "Blue", color: 0x438cff };
  }

  function showSelectedPixel(index) {
    if (!pixelMeshes.length) return;

    selectedPixelIndex =
      (index + pixelMeshes.length) % pixelMeshes.length;

    var selected = pixelMeshes[selectedPixelIndex];

    pixelMeshes.forEach(function (mesh, meshIndex) {
      mesh.material.emissive.setHex(
        meshIndex === selectedPixelIndex ? 0x555555 : 0x000000
      );
    });

    var sample = selected.userData.sample;
    var channel = channelInfo(sample.channel);
    var details = document.getElementById("selected-pixel-details");
    var counter = document.getElementById("pixel-counter");

    if (counter) {
      counter.textContent =
        "Sample " + (selectedPixelIndex + 1) + " of " + pixelMeshes.length;
    }

    if (details) {
      clearPanel(details);
      addText(details, "h3", "Selected RGB Channel: " + channel.name);
      addText(
        details,
        "p",
        "Pixel coordinates: (" + sample.x + ", " + sample.y + ")"
      );
      addText(details, "p", "Channel: " + channel.name);
      addText(
        details,
        "p",
        "Original value: " +
          (sample.original_value == null ? "Not recorded" : sample.original_value)
      );
      addText(
        details,
        "p",
        "Modified value: " +
          (sample.modified_value == null ? "Not recorded" : sample.modified_value)
      );
      addText(
        details,
        "p",
        "Embedded bit: " +
          (sample.bit_value == null ? "Not recorded" : sample.bit_value)
      );
      addText(
        details,
        "p",
        "Bit index: " +
          (sample.bit_index == null ? "Not recorded" : sample.bit_index)
      );
    }

    if (pixelCamera && pixelGroup) {
      var position = selected.position.clone();
      position.applyMatrix4(pixelGroup.matrixWorld);
      pixelCamera.lookAt(position);
    }
  }

  function disposePixelScene(container) {
    if (pixelAnimationFrame !== null) {
      cancelAnimationFrame(pixelAnimationFrame);
      pixelAnimationFrame = null;
    }

    if (pixelResizeObserver) {
      pixelResizeObserver.disconnect();
      pixelResizeObserver = null;
    }

    if (pixelRenderer) {
      pixelRenderer.dispose();
      pixelRenderer = null;
    }

    if (pixelGeometry) {
      pixelGeometry.dispose();
      pixelGeometry = null;
    }

    pixelMeshes.forEach(function (mesh) {
      if (mesh.material) mesh.material.dispose();
    });

    pixelMeshes = [];
    pixelScene = null;
    pixelCamera = null;
    pixelGroup = null;
    pixelCanvas = null;
    pixelRaycaster = null;
    pixelMouse = null;
    pixelDragging = false;

    if (container) container.replaceChildren();
  }

  function render3DPixels(samples) {
    var container = document.getElementById("pixel-3d-view");
    if (!container) return;

    if (typeof THREE === "undefined") {
      container.textContent = "Three.js could not be loaded.";
      return;
    }

    // Keep only samples that contain the values needed for comparison.
    var actualSamples = samples.filter(function (sample) {
      return (
        sample.x != null &&
        sample.y != null &&
        sample.channel != null &&
        sample.original_value != null &&
        sample.modified_value != null
      );
    });

    if (!actualSamples.length) {
      disposePixelScene(container);
      container.textContent =
        "No complete pixel modification samples are available.";
      return;
    }

    // Clean up the previous experiment before creating another scene.
    disposePixelScene(container);

    var width = container.clientWidth;
    var height = container.clientHeight;

    if (!width || !height) {
      container.textContent = "The 3D view has no available display size.";
      return;
    }

    pixelMeshes = [];
    selectedPixelIndex = 0;

    // Create the 3D scene and camera.
    pixelScene = new THREE.Scene();
    pixelScene.background = new THREE.Color(0x101923);

    pixelCamera = new THREE.PerspectiveCamera(45, width / height, 0.1, 1000);
    pixelCamera.position.set(8, 8, 10);

    pixelRenderer = new THREE.WebGLRenderer({ antialias: true });
    pixelRenderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    pixelRenderer.setSize(width, height);

    container.replaceChildren(pixelRenderer.domElement);

    pixelRenderer.domElement.style.width = "100%";
    pixelRenderer.domElement.style.height = "100%";
    pixelRenderer.domElement.style.display = "block";
    pixelCanvas = pixelRenderer.domElement;

    pixelRaycaster = new THREE.Raycaster();
    pixelMouse = new THREE.Vector2();

    // Lighting.
    pixelScene.add(new THREE.AmbientLight(0xffffff, 1.4));

    var light = new THREE.DirectionalLight(0xffffff, 2);
    light.position.set(5, 10, 7);
    pixelScene.add(light);

    // Pixel group and reference grid.
    pixelGroup = new THREE.Group();
    pixelScene.add(pixelGroup);
    pixelScene.add(new THREE.GridHelper(12, 12, 0x526477, 0x293b4d));

    // Find the coordinate range of the recorded image pixels.
    var xValues = actualSamples.map(function (sample) {
      return Number(sample.x);
    });
    var yValues = actualSamples.map(function (sample) {
      return Number(sample.y);
    });
    var minX = Math.min.apply(null, xValues);
    var maxX = Math.max.apply(null, xValues);
    var minY = Math.min.apply(null, yValues);
    var maxY = Math.max.apply(null, yValues);
    var rangeX = Math.max(1, maxX - minX);
    var rangeY = Math.max(1, maxY - minY);

    // Each recorded RGB channel sample is represented by one cube.
    pixelGeometry = new THREE.BoxGeometry(0.18, 0.18, 0.18);

    actualSamples.forEach(function (sample) {
      var channel = channelInfo(sample.channel);
      var original = Number(sample.original_value);
      var modified = Number(sample.modified_value);
      var changed = original !== modified;

      var material = new THREE.MeshStandardMaterial({
        color: channel.color,
        roughness: 0.35,
        metalness: 0.1,
        emissive: changed ? channel.color : 0x000000,
        emissiveIntensity: changed ? 0.22 : 0
      });

      var cube = new THREE.Mesh(pixelGeometry, material);
      var x = ((Number(sample.x) - minX) / rangeX) * 10 - 5;
      var z = ((Number(sample.y) - minY) / rangeY) * 10 - 5;
      var channelOffset =
        channel.name === "Red" ? 0 :
        channel.name === "Green" ? 0.12 :
        0.24;

      cube.position.set(x, 0.12 + channelOffset, z);
      cube.userData.sample = sample;
      cube.userData.changed = changed;

      pixelGroup.add(cube);
      pixelMeshes.push(cube);
    });

    pixelCamera.lookAt(0, 0, 0);    // Select a pixel by clicking its cube.
    pixelCanvas.addEventListener("click", function (event) {
      var rect = pixelCanvas.getBoundingClientRect();

      pixelMouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      pixelMouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
      pixelRaycaster.setFromCamera(pixelMouse, pixelCamera);

      var hits = pixelRaycaster.intersectObjects(pixelMeshes);

      if (hits.length) {
        showSelectedPixel(pixelMeshes.indexOf(hits[0].object));
      }
    });

    // Rotate the model by dragging.
    pixelCanvas.addEventListener("pointerdown", function (event) {
      pixelDragging = true;
      pixelLastX = event.clientX;
      pixelLastY = event.clientY;
      pixelCanvas.setPointerCapture(event.pointerId);
    });

    pixelCanvas.addEventListener("pointermove", function (event) {
      if (!pixelDragging) return;

      var deltaX = event.clientX - pixelLastX;
      var deltaY = event.clientY - pixelLastY;

      pixelGroup.rotation.y += deltaX * 0.008;
      pixelGroup.rotation.x += deltaY * 0.008;
      pixelLastX = event.clientX;
      pixelLastY = event.clientY;
    });

    pixelCanvas.addEventListener("pointerup", function () {
      pixelDragging = false;
    });

    pixelCanvas.addEventListener("pointercancel", function () {
      pixelDragging = false;
    });

    // Zoom with the mouse wheel.
    pixelCanvas.addEventListener(
      "wheel",
      function (event) {
        event.preventDefault();
        pixelCamera.position.multiplyScalar(event.deltaY > 0 ? 1.1 : 0.9);
        pixelCamera.position.clampLength(5, 25);
      },
      { passive: false }
    );

    // Keep rendering until this scene is replaced.
    function animate() {
      if (!pixelRenderer || !pixelScene || !pixelCamera) return;
      pixelAnimationFrame = requestAnimationFrame(animate);
      pixelRenderer.render(pixelScene, pixelCamera);
    }

    animate();

    // Resize the 3D scene when its container changes size.
    if (window.ResizeObserver) {
      pixelResizeObserver = new ResizeObserver(function () {
        if (!pixelRenderer || !pixelCamera) return;

        var newWidth = container.clientWidth;
        var newHeight = container.clientHeight;
        if (!newWidth || !newHeight) return;

        pixelCamera.aspect = newWidth / newHeight;
        pixelCamera.updateProjectionMatrix();
        pixelRenderer.setSize(newWidth, newHeight);
      });

      pixelResizeObserver.observe(container);
    }

    // Previous and next sample controls.
    var previousButton = document.getElementById("pixel-prev");
    var nextButton = document.getElementById("pixel-next");

    if (previousButton) {
      previousButton.onclick = function () {
        showSelectedPixel(selectedPixelIndex - 1);
      };
    }

    if (nextButton) {
      nextButton.onclick = function () {
        showSelectedPixel(selectedPixelIndex + 1);
      };
    }

    showSelectedPixel(0);
  }

  function renderPixels(events) {
    clearPanel(pixelExplorer);

    var samples = [];

    events.forEach(function (event) {
      if (
        event.stage === "steganography" ||
        event.stage === "extraction"
      ) {
        collectPixelSamples(event.details, samples);
      }
    });

    if (!samples.length) {
      addText(
        pixelExplorer,
        "p",
        "No individual pixel samples were found in the trace. " +
          "Check the trace event details.",
        "hint"
      );
      render3DPixels([]);
      return;
    }

    addText(
      pixelExplorer,
      "p",
      "Showing " + samples.length + " recorded pixel samples."
    );

    var table = document.createElement("table");
    var header = document.createElement("tr");

    [
      "Bit",
      "X",
      "Y",
      "Channel",
      "Bit value",
      "Original",
      "Modified"
    ].forEach(function (label) {
      addText(header, "th", label);
    });

    table.appendChild(header);

    samples.forEach(function (sample) {
      var row = document.createElement("tr");

      [
        sample.bit_index,
        sample.x,
        sample.y,
        sample.channel,
        sample.bit_value,
        sample.original_value,
        sample.modified_value
      ].forEach(function (value) {
        addText(row, "td", value == null ? "—" : String(value));
      });

      table.appendChild(row);
    });

    pixelExplorer.appendChild(table);
    render3DPixels(samples);
  }

  function renderVerification(data) {
    clearPanel(verification);

    var heading = document.createElement("h3");
    heading.textContent = data.verified
      ? "Verification successful"
      : "Verification failed";
    verification.appendChild(heading);

    addText(
      verification,
      "p",
      data.verified
        ? "The recovered message matches the original message."
        : "The recovered message does not match the original message."
    );

    addText(verification, "p", "Protection mode: " + data.mode);
  }

  form.addEventListener("submit", async function (event) {
    event.preventDefault();

    if (!form.checkValidity()) {
      form.reportValidity();
      return;
    }

    if (submitButton) {
      submitButton.disabled = true;
      submitButton.textContent = "Running experiment…";
    }

    if (busy) {
      busy.hidden = false;
      busy.textContent = "Executing encryption and verification...";
    }

    clearPanel(timeline);
    clearPanel(byteExplorer);
    clearPanel(pixelExplorer);
    clearPanel(verification);

    try {
      var response = await fetch(form.action, {
        method: "POST",
        body: new FormData(form),
        credentials: "same-origin"
      });

      var data = await response.json();

      if (!response.ok || !data.success) {
        var errors = data.errors || ["The experiment failed."];
        throw new Error(errors.join(" "));
      }

      var events = getEvents(data.trace);
      renderTimeline(events);
      renderBytes(events, data.output_size);
      renderPixels(events);
      renderVerification(data);

      if (busy) {
        busy.textContent = "Experiment completed successfully.";
      }
    } catch (error) {
      if (busy) {
        busy.textContent = "Experiment could not be completed.";
      }
      showError(error.message || "Connection error. Please try again.");
    } finally {
      if (submitButton) {
        submitButton.disabled = false;
        submitButton.textContent = "Run Experiment";
      }
    }
  });
});