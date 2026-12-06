//! The Wraith desktop binary: the command line, or the GUI when it is
//! started without arguments and a display is available.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
