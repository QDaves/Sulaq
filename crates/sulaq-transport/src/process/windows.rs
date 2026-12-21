pub fn listener_owner(port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut size = 0u32;
    unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_LISTENER, 0) };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u32; (size as usize).div_ceil(4) + 256];
    let mut capacity = (buffer.len() * 4) as u32;
    let status = unsafe {
        GetExtendedTcpTable(buffer.as_mut_ptr().cast(), &mut capacity, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_LISTENER, 0)
    };
    if status != 0 {
        return None;
    }
    let offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let fits = (buffer.len() * 4).saturating_sub(offset) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let count = (buffer[0] as usize).min(fits);
    let rows = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>().add(offset).cast::<MIB_TCPROW_OWNER_PID>(), count)
    };
    let wanted = u32::from(port.to_be());
    rows.iter().find(|row| (row.dwLocalPort & 0xffff) == wanted).map(|row| row.dwOwningPid)
}

pub fn is_sulaq_process(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    if pid == std::process::id() {
        return true;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code = 0u32;
    let running = unsafe { GetExitCodeProcess(handle, &mut code) } != 0 && code == STILL_ACTIVE as u32;
    let mut image = [0u16; 1024];
    let mut length = image.len() as u32;
    let named = unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, image.as_mut_ptr(), &mut length) } != 0;
    unsafe { CloseHandle(handle) };
    if !running || !named {
        return false;
    }
    let path = String::from_utf16_lossy(&image[..length as usize]);
    super::carries_our_name(&path)
}
