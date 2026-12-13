use crate::{
    Result, Role,
    config::{Config, Level, Profiles},
    logging::error_code,
};
use std::{fs::File, io::Write, process::ExitCode};

pub fn config_command(role: Role, args: &[String]) -> Result<()> {
    let (action, options) = args
        .split_first()
        .ok_or("expected check, list, show or export")?;
    let (target, options) = if action == "export" {
        let (file, options) = options.split_first().ok_or("expected a new export path")?;
        if file.starts_with("--") {
            return Err("expected a new export path".into());
        }
        (Some(file), options)
    } else {
        (None, options)
    };
    let (profiles, config) = Profiles::from_args(role, options)?;
    match (action.as_str(), target) {
        ("check", _) => println!("OK profile={} version=1", config.profile()),
        ("list", _) => {
            for name in profiles.names() {
                println!("{name}");
            }
        }
        ("show", _) => print!("{}", config.render(role)?),
        ("export", Some(path)) => {
            let contents = config.render(role)?;
            let mut file = File::create_new(path)?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            println!("EXPORTED profile={}", config.profile());
        }
        _ => return Err("expected check, list, show or export".into()),
    }
    Ok(())
}

#[derive(Debug)]
struct Reported;
impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer error reported")
    }
}
impl std::error::Error for Reported {}

pub fn run_peer(
    role: Role,
    args: &[String],
    run: impl FnOnce(&Config) -> Result<()>,
) -> Result<()> {
    let (_, config) = Profiles::from_args(role, args)?;
    match run(&config) {
        Err(err) if config.json => {
            config.event(
                role,
                Level::Error,
                "failed",
                0,
                &[],
                Some(error_code(err.as_ref())),
            );
            Err(Reported.into())
        }
        result => result,
    }
}
pub fn exit(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.is::<Reported>() {
                eprintln!("Error: {err:?}");
            }
            ExitCode::FAILURE
        }
    }
}
