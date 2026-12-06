//! The Wraith desktop binary: the command line, or the GUI when it is
//! started without arguments and a display is available.

// Release builds on Windows are a GUI program, so starting Wraith from the
// desktop or the Start menu does not open a console window. Debug builds
// keep the console.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

/// Re-attach to the console that started the program.
///
/// A GUI program has no console of its own, so command-line output would go
/// nowhere. Windows lets a process attach to its parent's console; the
/// standard handles then point at it and printing works as usual. When
/// there is no console to attach to (a launcher, a scheduled task) the
/// output simply goes nowhere, as it does for any GUI program.
#[cfg(windows)]
fn attach_parent_console() {
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
    }
    // SAFETY: `AttachConsole` takes no pointers and only changes which
    // console this process is attached to. Its result is deliberately
    // ignored.
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if !args.is_empty() {
        attach_parent_console();
    }
    let code = if !args.is_empty() {
        wraith::cli::run(&args)
    } else if wraith::gui::available() {
        wraith::gui::run()
    } else {
        eprintln!("wraith: no display is available for the desktop window; showing the command-line help instead.");
        wraith::cli::run(&args)
    };
    std::process::exit(code);
}
