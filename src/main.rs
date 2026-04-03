use std::env;
use std::process;

use tbarmajit::config::{CompileOptions, TargetFormat, OptLevel};

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        print_usage(&args[0]);
        process::exit(1);
    }

    let mut source_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut opts = CompileOptions::default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--target" | "-t" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --target requires an argument (elf, pe)");
                    process::exit(1);
                }
                opts.target = TargetFormat::from_str(&args[i]).unwrap_or_else(|| {
                    eprintln!("error: unknown target '{}'. Use 'elf' or 'pe'.", args[i]);
                    process::exit(1);
                });
            }
            "-O0" => opts.opt_level = OptLevel::O0,
            "-O1" => opts.opt_level = OptLevel::O1,
            "-O2" => opts.opt_level = OptLevel::O2,
            "-g" => opts.emit_debug = true,
            "-s" => opts.strip_symbols = true,
            "-o" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: -o requires an argument");
                    process::exit(1);
                }
                output_path = Some(args[i].clone());
            }
            "--help" | "-h" => {
                print_usage(&args[0]);
                process::exit(0);
            }
            "--version" | "-V" => {
                eprintln!("tbarmajit {}", tbarmajit::config::VERSION);
                process::exit(0);
            }
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option '{}'", arg);
                process::exit(1);
            }
            _ => {
                if source_path.is_none() {
                    source_path = Some(args[i].clone());
                } else if output_path.is_none() {
                    output_path = Some(args[i].clone());
                }
            }
        }
        i += 1;
    }

    let source_path = source_path.unwrap_or_else(|| {
        eprintln!("error: no source file specified");
        process::exit(1);
    });

    let output_path = output_path.unwrap_or_else(|| {
        let base = source_path
            .trim_end_matches(".tmaz")
            .trim_end_matches(".tbrm")
            .to_string();
        format!("{}{}", base, opts.target.file_extension())
    });

    let source = match std::fs::read_to_string(&source_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot read '{}': {}", source_path, e);
            process::exit(1);
        }
    };

    match tbarmajit::compile(&source, &output_path, &opts) {
        Ok(()) => {
            eprintln!("compiled: {} [{}]", output_path, opts.target);
        }
        Err(e) => {
            eprintln!("{}", e);
            process::exit(1);
        }
    }
}

fn print_usage(prog: &str) {
    eprintln!("Tbarmajit v{} — Tifinagh-native compiled language", tbarmajit::config::VERSION);
    eprintln!();
    eprintln!("Usage: {} [options] <source.tmaz> [output]", prog);
    eprintln!();
    eprintln!("Options:");
    eprintln!("  -t, --target <elf|pe>  Target format (default: elf)");
    eprintln!("  -o <path>              Output file path");
    eprintln!("  -O0 / -O1 / -O2       Optimisation level");
    eprintln!("  -g                     Emit debug information");
    eprintln!("  -s                     Strip symbols");
    eprintln!("  -h, --help             Show this help");
    eprintln!("  -V, --version          Print version");
    eprintln!();
    eprintln!("Keywords:");
    for (kw, desc) in tbarmajit::keyword_guide() {
        eprintln!("  {:<22} {}", kw, desc);
    }
}
