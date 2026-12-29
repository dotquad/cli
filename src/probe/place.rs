//! Where this probe runs, so help says the command or the log that's there: in Docker, inside
//! Dotquad Net, or started with `dotquad probe run`.

use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Docker,
    Net,
    Plain,
}

pub fn here() -> Place {
    if super::net_app::inside() {
        Place::Net
    } else if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        Place::Docker
    } else {
        Place::Plain
    }
}

impl Place {
    /// As the settings API names it, for Dotquad Net.
    pub fn name(self) -> &'static str {
        match self {
            Place::Docker => "docker",
            Place::Net => "net",
            Place::Plain => "plain",
        }
    }

    /// `dotquad probe …`, as it's typed on the probe's machine.
    pub fn command(self, args: &str) -> String {
        match self {
            Place::Docker => format!("docker exec dotquad-probe dotquad probe {args}"),
            Place::Net | Place::Plain => format!("dotquad probe {args}"),
        }
    }

    /// Where the first pairing code is, as HTML.
    pub fn first_code(self) -> &'static str {
        match self {
            Place::Docker => {
                "enter the pairing code from the probe's log: in Portainer, <b>Containers › dotquad-probe › Logs</b>, or <code>docker logs dotquad-probe</code>. Or enter its token, <code>DOTQUAD_PROBE_TOKEN</code> in the container's settings."
            }
            Place::Net => {
                "open Dotquad Net on the computer this probe runs on, and add your other devices from <b>Lab › People › Invite Someone</b>."
            }
            Place::Plain => {
                "enter the pairing code from the window where the probe runs, or make one there with <code>dotquad probe pair</code>. Or enter the <code>token</code> in <code>probe.yaml</code>."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_names_docker_only_in_docker() {
        assert_eq!(Place::Docker.command("pair"), "docker exec dotquad-probe dotquad probe pair");
        assert_eq!(Place::Plain.command("pair"), "dotquad probe pair");
        assert!(Place::Docker.first_code().contains("Portainer"));
        assert!(!Place::Plain.first_code().contains("ocker"));
        assert!(!Place::Net.first_code().contains("ocker"));
    }
}
