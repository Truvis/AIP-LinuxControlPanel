// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Containers (Docker, Podman) and virtual machines (libvirt): what exists, whether it runs,
//! and starting, stopping and restarting them; a container's restart policy, its logs and its
//! settings (environment values hidden).
//!
//! | What | Read with | Change with | Reference |
//! |---|---|---|---|
//! | Docker containers | `docker ps -a --format '{{json .}}'`, `docker inspect` | `docker start/stop/restart`, `docker update --restart`, `docker rm` | docker container(1) |
//! | Podman containers | `podman ps -a --format json` | `podman start/stop/restart`, `podman rm` | podman-ps(1) |
//! | libvirt VMs | `virsh list --all` | `virsh start/shutdown/reboot` | virsh(1) |
//!
//! Rootful engines only: the panel runs as root and asks root's engine.

use crate::engine::{Plan, Step};
use std::time::Duration;

use crate::util::{CMD_TIMEOUT, run, run_timeout, sanitize, which};
use serde_json::Value;

/// One container or VM.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Item {
    /// docker, podman or libvirt.
    pub engine: String,
    /// The engine's own ID, whole (64 hex digits for Docker and Podman); "" for a VM.
    pub id: String,
    /// Its name (what the commands take).
    pub name: String,
    /// Image (containers) or "virtual machine".
    pub image: String,
    /// running, exited, paused, shut off...
    pub state: String,
    /// The engine's own words ("Up 3 hours", "Exited (0) 2 days ago").
    pub status: String,
    /// Published ports.
    pub ports: String,
    /// Restart policy (Docker: no, always, unless-stopped, on-failure or, with a limit, on-failure:3).
    pub restart: String,
}

impl Item {
    /// Running now.
    pub fn running(&self) -> bool {
        self.state == "running"
    }
}

/// A name the engines accept: letters, digits, _ . - (and not starting with - or .).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && !n.starts_with(['-', '.']) && n.len() <= 128 && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// Docker's `ps --format '{{json .}}'`: one object per line.
pub fn parse_docker_ps(out: &str) -> Vec<Item> {
    out.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).map(sanitize).unwrap_or_default();
            Item { engine: "docker".into(), id: s("ID"), name: s("Names"), image: s("Image"), state: s("State"), status: s("Status"), ports: s("Ports"), restart: String::new() }
        })
        .collect()
}

/// Podman's `ps -a --format json`: one array.
pub fn parse_podman_ps(out: &str) -> Vec<Item> {
    let v: Value = serde_json::from_str(out.trim()).unwrap_or(Value::Null);
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|c| {
                    let s = |k: &str| c.get(k).and_then(Value::as_str).map(sanitize).unwrap_or_default();
                    let name = c.get("Names").and_then(Value::as_array).and_then(|n| n.first()).and_then(Value::as_str).map(sanitize).unwrap_or_default();
                    let ports = c
                        .get("Ports")
                        .and_then(Value::as_array)
                        .map(|p| p.iter().map(|x| format!("{}->{}", x.get("host_port").and_then(Value::as_u64).unwrap_or(0), x.get("container_port").and_then(Value::as_u64).unwrap_or(0))).collect::<Vec<_>>().join(", "))
                        .unwrap_or_default();
                    Item { engine: "podman".into(), id: s("Id"), name, image: s("Image"), state: s("State").to_lowercase(), status: s("Status"), ports, restart: String::new() }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `virsh list --all`: " Id   Name   State" then a rule, then a row per VM.
pub fn parse_virsh(out: &str) -> Vec<Item> {
    out.lines()
        .skip_while(|l| !l.trim_start().starts_with('-'))
        .skip(1)
        .filter_map(|l| {
            let rest = l.trim_start().split_once(char::is_whitespace)?.1.trim();
            // the state after the gap between the columns: a name can have spaces ("web old"), and
            // cut at the first one it would be another VM's. Older virsh leaves one space after a
            // name longer than its column
            let (name, state) = rest.rsplit_once("  ").or_else(|| ["shut off", "in shutdown", "no state"].iter().find_map(|s| Some((rest.strip_suffix(s)?, *s)))).or_else(|| rest.rsplit_once(' '))?;
            let (name, state) = (name.trim(), state.trim().to_string());
            Some(Item { engine: "libvirt".into(), name: sanitize(name), image: "virtual machine".into(), state: if state == "running" { "running".into() } else { state.clone() }, status: state, ..Default::default() })
        })
        .collect()
}

/// The containers of one engine (docker or podman), waiting `limit` at most; the reason when it
/// didn't answer.
pub fn list(engine: &str, limit: Duration) -> Result<Vec<Item>, String> {
    let docker = engine == "docker";
    // an engine that hangs never answers: whatever becomes of this program, its question ends (timeout(1))
    let secs = (limit.as_secs() + 1).to_string();
    let mut argv = if which("timeout") { vec!["timeout", "-s", "KILL", &secs] } else { vec![] };
    argv.extend(if docker { ["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"].as_slice() } else { &["podman", "ps", "-a", "--format", "json"] });
    let o = run_timeout(&argv, limit);
    if !o.ok() {
        return Err(o.reason());
    }
    Ok(if docker { parse_docker_ps(&o.out) } else { parse_podman_ps(&o.out) })
}

/// Everything the engines here know about, with Docker's restart policies.
pub fn all() -> (Vec<Item>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    if which("docker") {
        match list("docker", CMD_TIMEOUT) {
            Ok(mut v) => {
                let names: Vec<String> = v.iter().map(|c| c.name.clone()).filter(|n| valid_name(n)).collect();
                if !names.is_empty() {
                    let mut argv = vec!["docker", "inspect", "--format", "{{.Name}}\t{{.HostConfig.RestartPolicy.Name}}{{with .HostConfig.RestartPolicy.MaximumRetryCount}}:{{.}}{{end}}"];
                    argv.extend(names.iter().map(String::as_str));
                    for l in run(&argv).out.lines() {
                        if let Some((n, p)) = l.split_once('\t')
                            && let Some(c) = v.iter_mut().find(|c| c.name == n.trim_start_matches('/'))
                        {
                            c.restart = if p.is_empty() { "no".into() } else { sanitize(p) };
                        }
                    }
                }
                out.extend(v);
            }
            Err(e) => notes.push(format!("docker: {e}")),
        }
    }
    if which("podman") {
        match list("podman", CMD_TIMEOUT) {
            Ok(v) => out.extend(v),
            Err(e) => notes.push(format!("podman: {e}")),
        }
    }
    if which("virsh") {
        let o = run(&["virsh", "-c", "qemu:///system", "list", "--all"]);
        if o.ok() {
            out.extend(parse_virsh(&o.out));
        } else {
            notes.push(format!("virsh: {}", o.reason()));
        }
    }
    if out.is_empty() && notes.is_empty() && !which("docker") && !which("podman") && !which("virsh") {
        notes.push("no container engine or libvirt found (docker, podman, virsh)".into());
    }
    (out, notes)
}

/// The command prefix for an item's engine.
fn base(i: &Item) -> Vec<String> {
    match i.engine.as_str() {
        "libvirt" => vec!["virsh".into(), "-c".into(), "qemu:///system".into()],
        e => vec![e.to_string()],
    }
}

/// The plan for `verb` (start, stop, restart) on `i`. Starting is undone by stopping and the
/// other way round; a restart can't be undone.
pub fn action_plan(i: &Item, verb: &str) -> Result<Plan, String> {
    if !valid_name(&i.name) {
        return Err(format!("{:?} isn't a name the panel passes to {}", i.name, i.engine));
    }
    let vm = i.engine == "libvirt";
    // virsh says shutdown (ACPI, the guest shuts itself down) where the engines say stop
    let word = |v: &str| if vm && v == "stop" { "shutdown".to_string() } else { v.to_string() };
    let cmd = |v: &str| {
        let mut a = base(i);
        a.push(word(v));
        a.push(i.name.clone());
        a
    };
    let step = match verb {
        "start" => Step::Run { argv: cmd("start"), undo: Some(cmd("stop")) },
        "stop" => Step::Run { argv: cmd("stop"), undo: Some(cmd("start")) },
        "restart" if vm => Step::Run { argv: cmd("reboot"), undo: None },
        "restart" => Step::Run { argv: cmd("restart"), undo: None },
        _ => return Err(format!("unknown action {verb}")),
    };
    let mut p = Plan::new(format!("{} {} {}", capitalize(verb), if vm { "VM" } else { "container" }, i.name), "containers").step(step);
    if vm && verb == "stop" {
        p.notes.push("asks the guest to shut down (ACPI): a guest that ignores it keeps running".into());
    }
    if verb != "start" && !vm && (i.ports.contains(":22->") || i.ports.contains("->22/")) {
        p.notes.push("it publishes port 22: if you are connected through it, the session drops".into());
    }
    if verb == "stop" && !vm && matches!(i.restart.as_str(), "always") {
        p.notes.push("its restart policy is always: Docker starts it again when the daemon restarts".into());
    }
    Ok(p)
}

/// The plan that sets a Docker container's restart policy (`docker update --restart`), undone by
/// the old one.
pub fn restart_policy_plan(i: &Item, policy: &str) -> Result<Plan, String> {
    if i.engine != "docker" {
        return Err("restart policies are set here for Docker; for Podman, set Restart= in its quadlet or unit".into());
    }
    let tries = |p: &str| p.strip_prefix("on-failure:").is_some_and(|n| n.parse::<u32>().is_ok_and(|n| n > 0));
    if !["no", "always", "unless-stopped", "on-failure"].contains(&policy) && !tries(policy) {
        return Err("a policy: no, always, unless-stopped, on-failure or on-failure:N (at most N times)".into());
    }
    if !valid_name(&i.name) {
        return Err("unexpected container name".into());
    }
    let old = if i.restart.is_empty() { "no" } else { i.restart.as_str() };
    let mut p = Plan::new(format!("Restart policy of {}: {policy}", i.name), "containers").step(Step::run_undo(&["docker", "update", &format!("--restart={policy}"), &i.name], &["docker", "update", &format!("--restart={old}"), &i.name]));
    p.notes.push(match policy {
        "no" => "it won't start again by itself, at boot included".to_string(),
        "always" => "started again whenever it stops, and when the daemon starts (at boot)".to_string(),
        "unless-stopped" => "like always, except after you stop it yourself".to_string(),
        _ => "started again when it exits with an error".to_string(),
    });
    Ok(p)
}

/// The plan that deletes a stopped container: one-way (its writable layer goes with it).
pub fn remove_plan(i: &Item) -> Result<Plan, String> {
    if i.engine == "libvirt" {
        return Err("VMs aren't deleted here: virsh undefine, and its disks, are yours to decide".into());
    }
    if i.running() {
        return Err(format!("{} is running: stop it first", i.name));
    }
    if !valid_name(&i.name) {
        return Err("unexpected container name".into());
    }
    let mut a = base(i);
    a.extend(["rm".to_string(), i.name.clone()]);
    let mut p = Plan::new(format!("Delete container {}", i.name), "containers").step(Step::Run { argv: a, undo: None });
    p.notes.push("anything written inside it (not in a volume) is lost; the image stays".into());
    Ok(p)
}

/// The newest log lines of a container, or a VM's state.
pub fn logs(i: &Item) -> Vec<String> {
    if i.engine == "libvirt" || !valid_name(&i.name) {
        return vec![format!("{}: {}", i.name, i.status)];
    }
    let mut a: Vec<String> = base(i);
    a.extend(["logs".into(), "--tail".into(), "300".into(), "--timestamps".into(), i.name.clone()]);
    let refs: Vec<&str> = a.iter().map(String::as_str).collect();
    let o = run(&refs);
    // a container logs to stdout and stderr alike
    let mut v: Vec<String> = o.out.lines().chain(o.err.lines()).map(sanitize).collect();
    v.sort();
    if v.is_empty() {
        v.push("no log lines".into());
    }
    v
}

/// A container's settings, from inspect: (name, value), environment variables by name only.
pub fn inspect(i: &Item) -> Vec<(String, String)> {
    if i.engine == "libvirt" {
        return run(&["virsh", "-c", "qemu:///system", "dominfo", &i.name]).out.lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), sanitize(v.trim()))).collect();
    }
    let o = run(&[&i.engine, "inspect", &i.name]);
    let v: Value = serde_json::from_str(&o.out).unwrap_or(Value::Null);
    let c = v.get(0).cloned().unwrap_or(Value::Null);
    let at = |path: &[&str]| {
        let mut x = &c;
        for p in path {
            x = x.get(*p).unwrap_or(&Value::Null);
        }
        match x {
            Value::String(s) => sanitize(s),
            Value::Null => String::new(),
            other => sanitize(&other.to_string()),
        }
    };
    let env: Vec<String> = c.pointer("/Config/Env").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(|e| e.split('=').next().unwrap_or("").to_string()).collect()).unwrap_or_default();
    vec![
        ("Image".into(), at(&["Config", "Image"])),
        ("Command".into(), at(&["Config", "Cmd"])),
        ("Created".into(), at(&["Created"])),
        ("Started".into(), at(&["State", "StartedAt"])),
        ("PID".into(), at(&["State", "Pid"])),
        ("Restart policy".into(), at(&["HostConfig", "RestartPolicy", "Name"])),
        ("Privileged".into(), at(&["HostConfig", "Privileged"])),
        ("Network mode".into(), at(&["HostConfig", "NetworkMode"])),
        ("Ports".into(), at(&["NetworkSettings", "Ports"])),
        ("Mounts".into(), at(&["Mounts"])),
        ("User".into(), at(&["Config", "User"])),
        ("Environment".into(), if env.is_empty() { String::new() } else { format!("{} (values hidden)", env.join(", ")) }),
    ]
    .into_iter()
    .filter(|(_, v)| !v.is_empty())
    .collect()
}

/// The word with a capital first letter.
fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The engines' listings.
    #[test]
    fn parses() {
        // a real `docker ps -a --format '{{json .}}'` line (Docker 29)
        let d = r#"{"Command":"\"/bin/sleep 100000\"","CreatedAt":"2026-12-08 16:56:07 +0000 UTC","ID":"a976c8962ff4","Image":"demo/sleeper:1","Names":"worker-demo","Ports":"","State":"exited","Status":"Exited (137) 23 seconds ago"}"#;
        let v = parse_docker_ps(d);
        assert_eq!((v[0].name.as_str(), v[0].state.as_str(), v[0].running(), v[0].id.as_str()), ("worker-demo", "exited", false, "a976c8962ff4"));
        let p = parse_podman_ps(r#"[{"Id":"3f2a91c04b7e","Names":["db"],"Image":"docker.io/library/postgres:16","State":"running","Status":"Up 2 hours","Ports":[{"host_port":5432,"container_port":5432}]}]"#);
        assert_eq!((p[0].name.as_str(), p[0].ports.as_str(), p[0].running(), p[0].id.as_str()), ("db", "5432->5432", true, "3f2a91c04b7e"));
        let vms = parse_virsh(" Id   Name     State\n------------------------\n 1    web      running\n -    backup   shut off\n");
        assert_eq!(vms.len(), 2);
        assert_eq!((vms[1].name.as_str(), vms[1].state.as_str()), ("backup", "shut off"));
        // a name with a space isn't the VM named by its first word; and a name wider than an older
        // virsh's column
        let vms = parse_virsh(" Id   Name      State\n-------------------------\n 1    web       running\n -    web old   shut off\n -    a-name-longer-than-thirty-letters shut off\n");
        let got: Vec<(&str, &str)> = vms.iter().map(|v| (v.name.as_str(), v.state.as_str())).collect();
        assert_eq!(got, [("web", "running"), ("web old", "shut off"), ("a-name-longer-than-thirty-letters", "shut off")]);
        assert!(action_plan(&vms[1], "start").is_err(), "not `virsh start web`");
    }

    /// Start is undone by stop; VMs shut down; refusals.
    #[test]
    fn plans() {
        let c = Item { engine: "docker".into(), name: "web".into(), state: "running".into(), restart: "always".into(), ports: "0.0.0.0:2222->22/tcp".into(), ..Default::default() };
        let p = action_plan(&c, "stop").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "docker stop web" && u.join(" ") == "docker start web"));
        assert!(p.notes.iter().any(|n| n.contains("always")) && p.notes.iter().any(|n| n.contains("port 22")));
        let vm = Item { engine: "libvirt".into(), name: "db1".into(), state: "running".into(), ..Default::default() };
        assert!(matches!(&action_plan(&vm, "stop").unwrap().steps[0], Step::Run { argv, .. } if argv.join(" ") == "virsh -c qemu:///system shutdown db1"));
        let r = restart_policy_plan(&c, "unless-stopped").unwrap();
        assert!(matches!(&r.steps[0], Step::Run { undo: Some(u), .. } if u.join(" ") == "docker update --restart=always web"));
        // a limit on the tries comes back with it: without, the container restarted for ever
        let r = restart_policy_plan(&Item { restart: "on-failure:3".into(), ..c.clone() }, "always").unwrap();
        assert!(matches!(&r.steps[0], Step::Run { undo: Some(u), .. } if u.join(" ") == "docker update --restart=on-failure:3 web"));
        assert!(restart_policy_plan(&c, "on-failure:5").is_ok() && ["on-failure:", "on-failure:0", "on-failure:x", "always:3"].iter().all(|p| restart_policy_plan(&c, p).is_err()));
        assert!(remove_plan(&c).is_err());
        assert!(action_plan(&Item { name: "-rf".into(), ..c.clone() }, "stop").is_err());
    }
}
