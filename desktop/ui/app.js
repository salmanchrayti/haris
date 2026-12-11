const titles = {
  overview: ["Dashboard", "Good to see you.", "Your control center for safer AI-assisted development."],
  activity: ["Activity log", "Protection activity", "The audit viewer will be connected in a later phase."],
  policies: ["Policies", "Policy manager", "Validate an existing policy file from the dashboard."],
  approvals: ["Approvals", "Approval center", "Human approval handling is planned for a later phase."],
  snapshots: ["Snapshots", "Workspace snapshots", "Snapshot and recovery controls are planned for a later phase."]
};

const invoke = window.__TAURI__?.core?.invoke;
const policyPath = document.getElementById("policy-path");
const workspacePath = document.getElementById("workspace-path");
const policyResult = document.getElementById("policy-result");
const workspaceResult = document.getElementById("workspace-result");

function showResult(element, message, success = false) {
  element.textContent = message;
  element.classList.toggle("success", success);
  element.classList.toggle("error", !success);
}

function selectView(view) {
  const selected = titles[view] ? view : "overview";
  document.querySelectorAll(".nav-item[data-view]").forEach((item) => {
    item.classList.toggle("active", item.dataset.view === selected);
  });
  document.getElementById("current-section").textContent = titles[selected][0];
  document.getElementById("page-title").textContent = titles[selected][1];
  document.getElementById("page-subtitle").textContent = titles[selected][2];
}

document.querySelectorAll("[data-view]").forEach((item) => {
  item.addEventListener("click", () => selectView(item.dataset.view));
});

document.getElementById("validate-policy").addEventListener("click", async () => {
  const path = policyPath.value.trim();
  if (!path) {
    showResult(policyResult, "Enter the full path to a policy YAML file.");
    return;
  }
  if (!invoke) {
    showResult(policyResult, "The Rust bridge is available only inside the Haris desktop application.");
    return;
  }

  const button = document.getElementById("validate-policy");
  button.disabled = true;
  button.textContent = "Validating…";
  try {
    const summary = await invoke("validate_policy", { path });
    showResult(
      policyResult,
      `Valid policy v${summary.version}: ${summary.rules} rules · Allow ${summary.allow} · Ask ${summary.ask} · Deny ${summary.deny}`,
      true
    );
    document.getElementById("policy-state").textContent = "Validated";
    document.getElementById("policy-state").className = "state-pill good";
    document.getElementById("policy-count").textContent = `${summary.rules} rules`;
    document.getElementById("policy-foot").textContent = summary.path;
  } catch (error) {
    showResult(policyResult, String(error));
    document.getElementById("policy-state").textContent = "Invalid";
    document.getElementById("policy-state").className = "state-pill neutral";
    document.getElementById("policy-count").textContent = "—";
    document.getElementById("policy-foot").textContent = "Policy validation failed";
  } finally {
    button.disabled = false;
    button.innerHTML = 'Validate policy <span>→</span>';
  }
});

document.getElementById("validate-workspace").addEventListener("click", async () => {
  const path = workspacePath.value.trim();
  if (!path) {
    showResult(workspaceResult, "Enter the full path to a workspace folder.");
    return;
  }
  if (!invoke) {
    showResult(workspaceResult, "The Rust bridge is available only inside the Haris desktop application.");
    return;
  }

  const button = document.getElementById("validate-workspace");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const summary = await invoke("validate_workspace", { path });
    showResult(workspaceResult, `Workspace opened: ${summary.path}`, true);
    document.getElementById("workspace-state").textContent = "Connected";
    document.getElementById("workspace-state").className = "state-pill good";
    document.getElementById("workspace-count").textContent = "Ready";
    document.getElementById("workspace-foot").textContent = summary.path;
    document.getElementById("sidebar-workspace-name").textContent = summary.path.split(/[\\/]/).filter(Boolean).pop() || summary.path;
    document.getElementById("sidebar-workspace-status").textContent = "Validated locally";
  } catch (error) {
    showResult(workspaceResult, String(error));
    document.getElementById("workspace-state").textContent = "Unavailable";
    document.getElementById("workspace-state").className = "state-pill neutral";
    document.getElementById("workspace-count").textContent = "—";
    document.getElementById("workspace-foot").textContent = "Workspace validation failed";
    document.getElementById("sidebar-workspace-name").textContent = "No workspace";
    document.getElementById("sidebar-workspace-status").textContent = "Not selected";
  } finally {
    button.disabled = false;
    button.innerHTML = 'Connect workspace <span>→</span>';
  }
});
