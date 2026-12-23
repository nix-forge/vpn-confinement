//! usage: vpn-confinement-config-file render|resolve SETTINGS

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::{env, fs};

use vpn_confinement_config_file::render::Files;
use vpn_confinement_config_file::resolve;
use vpn_confinement_config_file::settings::Settings;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args().skip(1).collect();
    let [command, settings] = &*arguments else {
        return Err("usage: vpn-confinement-config-file render|resolve SETTINGS".into());
    };
    let settings: Settings = serde_json::from_str(&fs::read_to_string(settings)?)?;
    match &**command {
        "render" => {
            // systemd reads the file and hands it over as a credential.
            let directory = env::var_os("CREDENTIALS_DIRECTORY").ok_or("no credentials")?;
            let path = PathBuf::from(directory).join("config");
            let text = fs::read_to_string(path)
                .map_err(|error| format!("wireguard.configFile: {error}"))?;
            let files = text
                .parse()
                .and_then(|config| Files::new(&config, &settings))
                .map_err(|error| format!("wireguard.configFile: {error}"))?;
            for note in &files.notes {
                println!("wireguard.configFile: {note}");
            }
            Ok(files.write(&settings.outputs)?)
        }
        "resolve" => resolve::serve(&settings),
        _ => Err(format!("unknown command {command}").into()),
    }
}
