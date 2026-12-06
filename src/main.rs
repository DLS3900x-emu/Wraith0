//! The Wraith desktop binary: the command line, or the GUI when it is
//! started without arguments and a display is available.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = if args.is_empty() && wraith::gui::available() {
        wraith::gui::run()
    } else {
        wraith::cli::run(&args)
    };
    std::process::exit(code);
}
