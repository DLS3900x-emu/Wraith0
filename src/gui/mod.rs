//! gui layer (placeholder until implemented).

/// Whether a window can be opened on this system.
pub fn available() -> bool {
    false
}

/// Open the window and run until it is closed. Returns the exit code.
pub fn run() -> i32 {
    eprintln!("wraith: the graphical interface is not available in this build");
    3
}
