const titles = {
  overview: ["Dashboard", "Good to see you.", "Your control center for safer AI-assisted development."],
  activity: ["Activity log", "Protection activity", "A clear record of guarded operations will appear here."],
  policies: ["Policies", "Policy manager", "Review and manage the rules that govern AI-assisted actions."],
  approvals: ["Approvals", "Approval center", "Human decisions for operations that require your permission."],
  snapshots: ["Snapshots", "Workspace snapshots", "Recovery points for restoring a workspace safely."]
};

function selectView(view) {
  const selected = titles[view] ? view : "overview";
  document.querySelectorAll("[data-view]").forEach((item) => {
    item.classList.toggle("active", item.dataset.view === selected && item.classList.contains("nav-item"));
  });
  document.getElementById("current-section").textContent = titles[selected][0];
  document.getElementById("page-title").textContent = titles[selected][1];
  document.getElementById("page-subtitle").textContent = titles[selected][2];
}

document.querySelectorAll("[data-view]").forEach((item) => {
  item.addEventListener("click", () => selectView(item.dataset.view));
});
