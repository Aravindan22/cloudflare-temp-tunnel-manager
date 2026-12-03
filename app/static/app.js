(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      return meta.content;
    }
    var input = document.querySelector('input[name="csrf_token"]');
    return input ? input.value : "";
  }

  async function apiFetch(url, options) {
    var opts = Object.assign({ headers: {} }, options || {});
    var method = (opts.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      opts.headers["X-CSRF-Token"] = getCsrfToken();
    }
    var resp = await fetch(url, opts);
    return resp;
  }

  async function extractErrorMessage(resp) {
    try {
      var data = await resp.json();
      if (data && data.detail) {
        if (typeof data.detail === "string") {
          return data.detail;
        }
        return JSON.stringify(data.detail);
      }
    } catch (_) {
      // ignore JSON parse error
    }
    return "Request failed with status " + resp.status;
  }

  function initCopyButtons() {
    document.querySelectorAll(".js-copy-btn").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var text = btn.getAttribute("data-copy") || "";
        if (!text) return;
        try {
          await navigator.clipboard.writeText(text);
          var orig = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () {
            btn.textContent = orig;
          }, 1500);
        } catch (_) {
          // fallback
        }
      });
    });
  }

  function formatDuration(ms) {
    if (ms <= 0) return "Expired";
    var totalSec = Math.floor(ms / 1000);
    var hours = Math.floor(totalSec / 3600);
    var mins = Math.floor((totalSec % 3600) / 60);
    var secs = totalSec % 60;
    if (hours > 0) {
      return hours + "h " + mins + "m";
    }
    if (mins > 0) {
      return mins + "m " + secs + "s";
    }
    return secs + "s";
  }

  function updateCountdowns() {
    var now = Date.now();
    document.querySelectorAll(".js-countdown").forEach(function (el) {
      var raw = el.getAttribute("data-expires-at");
      if (!raw) return;
      var ts = Date.parse(raw);
      if (Number.isNaN(ts)) return;
      el.textContent = formatDuration(ts - now);
    });
  }

  function initTunnelActions() {
    document.querySelectorAll(".js-start-btn").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var id = btn.getAttribute("data-id");
        btn.disabled = true;
        try {
          var resp = await apiFetch("/api/tunnels/" + encodeURIComponent(id) + "/start", {
            method: "POST",
          });
          if (!resp.ok) {
            alert(await extractErrorMessage(resp));
            btn.disabled = false;
            return;
          }
          window.location.reload();
        } catch (err) {
          alert("Failed to start tunnel: " + err.message);
          btn.disabled = false;
        }
      });
    });

    document.querySelectorAll(".js-stop-btn").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var id = btn.getAttribute("data-id");
        btn.disabled = true;
        try {
          var resp = await apiFetch("/api/tunnels/" + encodeURIComponent(id) + "/stop", {
            method: "POST",
          });
          if (!resp.ok) {
            alert(await extractErrorMessage(resp));
            btn.disabled = false;
            return;
          }
          window.location.reload();
        } catch (err) {
          alert("Failed to stop tunnel: " + err.message);
          btn.disabled = false;
        }
      });
    });

    document.querySelectorAll(".js-delete-btn").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var id = btn.getAttribute("data-id");
        var name = btn.getAttribute("data-name") || id;
        if (!window.confirm("Delete tunnel '" + name + "'? This will stop it if running.")) {
          return;
        }
        btn.disabled = true;
        try {
          var resp = await apiFetch("/api/tunnels/" + encodeURIComponent(id), {
            method: "DELETE",
          });
          if (!resp.ok) {
            alert(await extractErrorMessage(resp));
            btn.disabled = false;
            return;
          }
          window.location.href = "/";
        } catch (err) {
          alert("Failed to delete tunnel: " + err.message);
          btn.disabled = false;
        }
      });
    });
  }

  function initNewTunnelForm() {
    var form = document.getElementById("new-tunnel-form");
    if (!form) return;
    var errorBox = document.getElementById("form-error");
    var submitBtn = form.querySelector('button[type="submit"]');

    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      if (errorBox) {
        errorBox.textContent = "";
        errorBox.classList.add("hidden");
      }
      if (submitBtn) submitBtn.disabled = true;

      var formData = new FormData(form);
      var payload = {
        name: (formData.get("name") || "").toString().trim(),
        target_url: (formData.get("target_url") || "").toString().trim(),
        ttl_seconds: parseInt(formData.get("ttl_seconds"), 10),
        notes: (formData.get("notes") || "").toString().trim() || null,
      };

      try {
        var resp = await apiFetch("/api/tunnels", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!resp.ok) {
          var msg = await extractErrorMessage(resp);
          if (errorBox) {
            errorBox.textContent = msg;
            errorBox.classList.remove("hidden");
          } else {
            alert(msg);
          }
          if (submitBtn) submitBtn.disabled = false;
          return;
        }
        var data = await resp.json();
        window.location.href = "/tunnels/" + encodeURIComponent(data.id);
      } catch (err) {
        if (errorBox) {
          errorBox.textContent = err.message;
          errorBox.classList.remove("hidden");
        }
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  function initDetailPage() {
    var extendBtn = document.getElementById("extend-1h-btn");
    if (extendBtn) {
      extendBtn.addEventListener("click", async function () {
        var id = extendBtn.getAttribute("data-id");
        var currentRaw = extendBtn.getAttribute("data-expires-at");
        var baseTs = Date.parse(currentRaw || "");
        if (Number.isNaN(baseTs) || baseTs < Date.now()) {
          baseTs = Date.now();
        }
        var nextIso = new Date(baseTs + 3600 * 1000).toISOString();
        extendBtn.disabled = true;
        try {
          var resp = await apiFetch("/api/tunnels/" + encodeURIComponent(id), {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ expires_at: nextIso }),
          });
          if (!resp.ok) {
            alert(await extractErrorMessage(resp));
            extendBtn.disabled = false;
            return;
          }
          window.location.reload();
        } catch (err) {
          alert("Failed to extend TTL: " + err.message);
          extendBtn.disabled = false;
        }
      });
    }

    var editForm = document.getElementById("edit-tunnel-form");
    if (editForm) {
      var targetInput = document.getElementById("edit-target-url");
      var retargetWarn = document.getElementById("retarget-warning");
      if (targetInput && retargetWarn) {
        var origTarget = targetInput.getAttribute("data-original") || "";
        targetInput.addEventListener("input", function () {
          if (targetInput.value.trim() !== origTarget) {
            retargetWarn.classList.remove("hidden");
          } else {
            retargetWarn.classList.add("hidden");
          }
        });
      }

      var editError = document.getElementById("edit-error");
      editForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        if (editError) {
          editError.textContent = "";
          editError.classList.add("hidden");
        }
        var id = editForm.getAttribute("data-id");
        var formData = new FormData(editForm);
        var payload = {
          name: (formData.get("name") || "").toString().trim(),
          target_url: (formData.get("target_url") || "").toString().trim(),
          expires_at: (formData.get("expires_at") || "").toString().trim(),
          notes: (formData.get("notes") || "").toString().trim() || null,
        };
        try {
          var resp = await apiFetch("/api/tunnels/" + encodeURIComponent(id), {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          if (!resp.ok) {
            var msg = await extractErrorMessage(resp);
            if (editError) {
              editError.textContent = msg;
              editError.classList.remove("hidden");
            } else {
              alert(msg);
            }
            return;
          }
          window.location.reload();
        } catch (err) {
          if (editError) {
            editError.textContent = err.message;
            editError.classList.remove("hidden");
          }
        }
      });
    }

    var logPane = document.getElementById("log-tail-pane");
    if (logPane) {
      var tunnelId = logPane.getAttribute("data-tunnel-id");
      async function refreshLogs() {
        try {
          var resp = await fetch("/api/tunnels/" + encodeURIComponent(tunnelId) + "/logs?tail=200");
          if (resp.ok) {
            var text = await resp.text();
            var atBottom = logPane.scrollTop + logPane.clientHeight >= logPane.scrollHeight - 20;
            logPane.textContent = text || "(no logs yet)";
            if (atBottom) {
              logPane.scrollTop = logPane.scrollHeight;
            }
          }
        } catch (_) {
          // ignore transient network errors during poll
        }
      }
      refreshLogs();
      setInterval(refreshLogs, 2000);
    }
  }

  function initOsProcesses() {
    var btn = document.getElementById("fetch-os-btn");
    var container = document.getElementById("os-processes-body");
    if (!btn || !container) return;

    function renderProcesses(processes) {
      container.innerHTML = "";
      if (!processes || processes.length === 0) {
        var empty = document.createElement("p");
        empty.className = "text-muted";
        empty.textContent = "No running cloudflared tunnel processes found on OS.";
        container.appendChild(empty);
        return;
      }

      var wrap = document.createElement("div");
      wrap.className = "table-wrap";
      var table = document.createElement("table");
      var thead = document.createElement("thead");
      var headRow = document.createElement("tr");
      ["PID", "Target URL", "Command", "Status"].forEach(function (label) {
        var th = document.createElement("th");
        th.textContent = label;
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      var tbody = document.createElement("tbody");
      processes.forEach(function (proc) {
        var tr = document.createElement("tr");

        var pidTd = document.createElement("td");
        pidTd.className = "mono";
        pidTd.textContent = String(proc.pid);
        tr.appendChild(pidTd);

        var targetTd = document.createElement("td");
        targetTd.className = "mono";
        targetTd.textContent = proc.target_url || "—";
        tr.appendChild(targetTd);

        var cmdTd = document.createElement("td");
        cmdTd.className = "mono";
        cmdTd.textContent = proc.cmdline || "";
        tr.appendChild(cmdTd);

        var statusTd = document.createElement("td");
        if (proc.tracked && proc.tunnel_id) {
          var badge = document.createElement("span");
          badge.className = "badge badge-running";
          badge.textContent = "Tracked: ";
          var link = document.createElement("a");
          link.href = "/tunnels/" + encodeURIComponent(proc.tunnel_id);
          link.textContent = proc.tunnel_name || proc.tunnel_id;
          statusTd.appendChild(badge);
          statusTd.appendChild(document.createTextNode(" "));
          statusTd.appendChild(link);
        } else {
          var untracked = document.createElement("span");
          untracked.className = "badge badge-stopped";
          untracked.textContent = "Untracked";
          statusTd.appendChild(untracked);
        }
        tr.appendChild(statusTd);

        tbody.appendChild(tr);
      });

      table.appendChild(tbody);
      wrap.appendChild(table);
      container.appendChild(wrap);
    }

    async function fetchOsProcesses() {
      btn.disabled = true;
      try {
        var resp = await fetch("/api/os-processes");
        if (!resp.ok) {
          container.textContent = await extractErrorMessage(resp);
          return;
        }
        var data = await resp.json();
        renderProcesses(data.processes || []);
      } catch (err) {
        container.textContent = "Failed to fetch OS processes: " + err.message;
      } finally {
        btn.disabled = false;
      }
    }

    btn.addEventListener("click", fetchOsProcesses);
    fetchOsProcesses();
  }

  document.addEventListener("DOMContentLoaded", function () {
    initCopyButtons();
    updateCountdowns();
    setInterval(updateCountdowns, 1000);
    initTunnelActions();
    initNewTunnelForm();
    initDetailPage();
    initOsProcesses();
  });
})();
