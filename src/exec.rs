use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;
use wait_timeout::ChildExt;

#[derive(Debug, Clone)]
pub struct Output {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.status == Some(0)
    }
}

#[derive(Debug)]
pub enum ExecError {
    Spawn(std::io::Error),
    Timeout,
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Spawn(e) => write!(f, "failed to start: {e}"),
            ExecError::Timeout => f.write_str("timed out"),
        }
    }
}

impl std::error::Error for ExecError {}

pub const SCAN_TIMEOUT: Duration = Duration::from_secs(30);

fn command(program: &str, args: &[&str]) -> Command {
    let resolved = if cfg!(windows) && !program.contains(['/', '\\']) { crate::platform::find_in_path(program) } else { None };
    let mut cmd = match resolved {
        Some(p) => Command::new(p),
        None => Command::new(program),
    };
    cmd.args(args);
    cmd.env("LC_ALL", "C");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, ExecError> {
    let mut child =
        command(program, args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(ExecError::Spawn)?;
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.read_to_end(&mut buf);
        buf
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err.read_to_end(&mut buf);
        buf
    });
    let status = match child.wait_timeout(timeout).map_err(ExecError::Spawn)? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ExecError::Timeout);
        }
    };
    Ok(Output {
        status: status.code(),
        stdout: String::from_utf8_lossy(&out_reader.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).into_owned(),
    })
}

pub fn stdout(program: &str, args: &[&str]) -> Option<String> {
    run(program, args, SCAN_TIMEOUT).ok().filter(Output::ok).map(|o| o.stdout)
}

pub fn run_interactive(program: &str, args: &[String], timeout: Duration) -> Result<ExitStatus, ExecError> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
    let mut child = cmd.spawn().map_err(ExecError::Spawn)?;
    match child.wait_timeout(timeout).map_err(ExecError::Spawn)? {
        Some(s) => Ok(s),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err(ExecError::Timeout)
        }
    }
}
