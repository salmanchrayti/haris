// The desktop shell deliberately exposes no privileged commands yet.
// Future commands must delegate authorization and operations to the shared
// Haris library rather than implementing policy checks in the frontend.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Haris desktop application");
}
