const statusElement = document.getElementById("openrouter-status");

function setOpenRouterStatus(state, text) {
  if (!statusElement) return;
  statusElement.classList.remove("online", "offline", "checking", "missing");
  statusElement.classList.add(state);
  statusElement.querySelector("span:last-child").textContent = `OpenRouter Status: ${text}`;
}

async function refreshOpenRouterStatus() {
  setOpenRouterStatus("checking", "Checking...");
  try {
    const response = await fetch("/api/openrouter/status");
    const data = await response.json();
    if (data.online) {
      const latency = data.latency_ms !== null ? ` (${data.latency_ms} ms)` : "";
      setOpenRouterStatus("online", `Online${latency}`);
      return;
    }
    if ((data.message || "").toLowerCase().includes("missing")) {
      setOpenRouterStatus("missing", "Missing API Key");
      return;
    }
    setOpenRouterStatus("offline", data.message || "Offline");
  } catch (error) {
    setOpenRouterStatus("offline", "Error");
  }
}

function badgeClass(value) {
  const normalized = String(value || "").toLowerCase();
  if (normalized === "passed" || normalized === "called") return "badge passed";
  if (normalized === "failed") return "badge failed";
  if (normalized === "not_run" || normalized === "not_called") return "badge neutral";
  return "badge neutral";
}

function labelValue(value) {
  return String(value || "not_run")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function updateReport(report) {
  const reportPanel = document.getElementById("safety-report");
  if (!reportPanel || !report) return;

  const fields = [
    ["report-input-validation", report.input_validation],
    ["report-guardrails-input", report.guardrails_input_filter],
    ["report-openrouter", report.openrouter],
    ["report-guardrails-output", report.guardrails_output_filter],
  ];

  fields.forEach(([id, value]) => {
    const element = document.getElementById(id);
    if (!element) return;
    element.className = badgeClass(value);
    element.textContent = labelValue(value);
  });

  const reason = document.getElementById("report-reason");
  if (reason) {
    reason.textContent = report.reason || "";
  }
  reportPanel.hidden = false;
}

function setResponse(text, blocked = false, muted = false) {
  const responseBox = document.getElementById("response-box");
  if (!responseBox) return;
  responseBox.classList.toggle("blocked", blocked);
  responseBox.classList.toggle("muted", muted);
  responseBox.textContent = text;
}

function setupChatForm() {
  const form = document.getElementById("chat-form");
  if (!form) return;

  const textarea = document.getElementById("message");
  const sendButton = document.getElementById("send-button");
  const clearButton = document.getElementById("clear-button");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = textarea.value;
    sendButton.disabled = true;
    setResponse("Running validation and safety filters...", false, true);

    try {
      const response = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message }),
      });
      const data = await response.json();
      setResponse(data.response || "No response returned.", Boolean(data.blocked), false);
      updateReport(data.safety_report);
    } catch (error) {
      setResponse("Request failed. Check that the Flask app is running.", true, false);
    } finally {
      sendButton.disabled = false;
      textarea.focus();
    }
  });

  clearButton.addEventListener("click", () => {
    textarea.value = "";
    setResponse("The chatbot response will appear here.", false, true);
    const reportPanel = document.getElementById("safety-report");
    if (reportPanel) reportPanel.hidden = true;
    textarea.focus();
  });

  document.querySelectorAll("[data-prompt]").forEach((button) => {
    button.addEventListener("click", () => {
      textarea.value = button.dataset.prompt || "";
      textarea.focus();
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  refreshOpenRouterStatus();
  setInterval(refreshOpenRouterStatus, 30000);
  setupChatForm();
});
