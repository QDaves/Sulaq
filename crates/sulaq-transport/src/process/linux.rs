use std::fs;

const LISTENING: &str = "0A";
const ESTABLISHED: &str = "01";

pub fn is_sulaq_process(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    if let Ok(image) = fs::read_link(format!("/proc/{pid}/exe")) {
        return super::carries_our_name(&image.to_string_lossy());
    }
    fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|name| super::carries_our_name(name.trim()))
}

pub fn listener_owner(port: u16) -> Option<u32> {
    holder_of(socket_inode(port, LISTENING)?)
}

pub fn established_owner(port: u16) -> Option<u32> {
    holder_of(socket_inode(port, ESTABLISHED)?)
}

fn holder_of(inode: u64) -> Option<u32> {
    let wanted = format!("socket:[{inode}]");
    fs::read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
        let descriptors = fs::read_dir(entry.path().join("fd")).ok()?;
        descriptors
            .flatten()
            .any(|descriptor| fs::read_link(descriptor.path()).is_ok_and(|target| target.to_string_lossy() == wanted))
            .then_some(pid)
    })
}

fn socket_inode(port: u16, state: &str) -> Option<u64> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|table| fs::read_to_string(table).ok())
        .find_map(|table| table.lines().skip(1).find_map(|line| inode_of_socket(line, port, state)))
}

fn inode_of_socket(line: &str, port: u16, wanted_state: &str) -> Option<u64> {
    let mut fields = line.split_whitespace();
    let local = fields.nth(1)?;
    let state = fields.nth(1)?;
    let inode = fields.nth(5)?;
    let (_, local_port) = local.rsplit_once(':')?;
    (state == wanted_state && u16::from_str_radix(local_port, 16).ok()? == port).then(|| inode.parse().ok()).flatten()
}
