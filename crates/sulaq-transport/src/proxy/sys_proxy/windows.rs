use crate::TransportError;

const INTERNET_SETTINGS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const BACKUP_SUBKEY: &str = r"Software\Sulaq";
const PAC_VALUE: &str = "AutoConfigURL";
const BACKUP_VALUE: &str = "PreviousAutoConfigURL";

pub fn active_pac() -> Option<String> {
    read_value(INTERNET_SETTINGS_SUBKEY, PAC_VALUE).filter(|value| !value.is_empty())
}

pub fn snapshot() -> Option<String> {
    active_pac()
}

pub fn apply(pac_url: &str) -> Result<(), TransportError> {
    write_value(INTERNET_SETTINGS_SUBKEY, PAC_VALUE, pac_url)?;
    notify_wininet_refresh();
    Ok(())
}

pub fn restore(previous: Option<&str>) {
    let _ = match previous {
        Some(previous) => write_value(INTERNET_SETTINGS_SUBKEY, PAC_VALUE, previous),
        None => delete_value(INTERNET_SETTINGS_SUBKEY, PAC_VALUE),
    };
    notify_wininet_refresh();
}

pub fn saved_backup() -> Option<Option<String>> {
    read_value(BACKUP_SUBKEY, BACKUP_VALUE).map(|value| (!value.is_empty()).then_some(value))
}

pub fn save_backup(previous: Option<&str>) -> Result<(), TransportError> {
    write_value(BACKUP_SUBKEY, BACKUP_VALUE, previous.unwrap_or_default())
}

pub fn drop_backup() {
    let _ = delete_value(BACKUP_SUBKEY, BACKUP_VALUE);
}

fn encode_wide_nul(text: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    wide
}

fn decode_wide_trimmed(units: &[u16]) -> String {
    let end = units.iter().position(|&unit| unit == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

struct RegistryKey(windows_sys::Win32::System::Registry::HKEY);

impl RegistryKey {
    fn open(subkey: &str, access: u32) -> Option<Self> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegOpenKeyExW};

        let subkey = encode_wide_nul(subkey);
        let mut handle = std::ptr::null_mut();
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut handle) };
        (status == ERROR_SUCCESS).then_some(Self(handle))
    }

    fn create(subkey: &str) -> Result<Self, TransportError> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, RegCreateKeyExW};

        let wide = encode_wide_nul(subkey);
        let mut handle = std::ptr::null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut handle,
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_SUCCESS {
            Ok(Self(handle))
        } else {
            Err(TransportError::SystemProxy(format!("open registry key {subkey} failed ({status})")))
        }
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

fn read_value(subkey: &str, value_name: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, REG_EXPAND_SZ, REG_SZ, RegQueryValueExW};

    let key = RegistryKey::open(subkey, KEY_QUERY_VALUE)?;
    let name = encode_wide_nul(value_name);
    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(key.0, name.as_ptr(), std::ptr::null(), &mut value_type, std::ptr::null_mut(), &mut byte_len)
    };
    if status != ERROR_SUCCESS || (value_type != REG_SZ && value_type != REG_EXPAND_SZ) {
        return None;
    }
    let mut wide = vec![0u16; (byte_len as usize).div_ceil(2).max(1)];
    let mut actual_len = (wide.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(key.0, name.as_ptr(), std::ptr::null(), &mut value_type, wide.as_mut_ptr().cast(), &mut actual_len)
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let unit_count = ((actual_len as usize) / 2).min(wide.len());
    Some(decode_wide_trimmed(&wide[..unit_count]))
}

fn write_value(subkey: &str, value_name: &str, value: &str) -> Result<(), TransportError> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{REG_SZ, RegSetValueExW};

    let key = RegistryKey::create(subkey)?;
    let name = encode_wide_nul(value_name);
    let data = encode_wide_nul(value);
    let status = unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(TransportError::SystemProxy(format!("set registry value {value_name} failed ({status})")))
    }
}

fn delete_value(subkey: &str, value_name: &str) -> Result<(), TransportError> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{KEY_SET_VALUE, RegDeleteValueW};

    let Some(key) = RegistryKey::open(subkey, KEY_SET_VALUE) else {
        return Ok(());
    };
    let name = encode_wide_nul(value_name);
    let status = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(TransportError::SystemProxy(format!("delete registry value {value_name} failed ({status})")))
    }
}

fn notify_wininet_refresh() {
    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut core::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut core::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}
