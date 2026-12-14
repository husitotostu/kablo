use crate::security::{current_user_sid, last_error, wide_string, SecurityDescriptor};
use crate::service_sddl_for_sid;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_NOT_ACTIVE,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatusEx, SetServiceObjectSecurity, StartServiceW,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS,
    SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
};

const SERVICE_NAME: &str = "KabloService";
const SERVICE_DISPLAY_NAME: &str = "Kablo Service";

struct ServiceHandle(*mut c_void);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: handle was returned by OpenSCManagerW, OpenServiceW, or CreateServiceW.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

pub fn install_service(executable: &Path) -> io::Result<()> {
    if !executable.is_absolute() || !executable.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service executable must be an existing absolute path",
        ));
    }
    let service_sddl = service_sddl_for_sid(&current_user_sid()?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid current-user SID"))?;
    let descriptor = SecurityDescriptor::from_sddl(&service_sddl)?;
    // SAFETY: opens local SCM with create-service access.
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let service_name = wide_string(SERVICE_NAME);
    let display_name = wide_string(SERVICE_DISPLAY_NAME);
    let binary_path = wide_string(&format!("\"{}\"", executable.display()));
    // SAFETY: all strings are NUL-terminated; Manual start with LocalSystem account.
    let service = unsafe {
        CreateServiceW(
            manager.0,
            service_name.as_ptr(),
            display_name.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            binary_path.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    };
    if service.is_null() {
        return Err(last_error());
    }
    let service = ServiceHandle(service);
    // SAFETY: descriptor is valid and service handle has SERVICE_ALL_ACCESS.
    let result =
        unsafe { SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, descriptor.0) };
    if result == 0 {
        let error = last_error();
        // SAFETY: newly created service is deleted if ACL application fails.
        if unsafe { DeleteService(service.0) } == 0 {
            return Err(io::Error::other(format!(
                "failed to apply service ACL ({error}) and failed to remove the new service ({})",
                last_error()
            )));
        }
        return Err(error);
    }
    Ok(())
}

pub fn start_service() -> io::Result<u32> {
    let service = open_service(SERVICE_START | SERVICE_QUERY_STATUS)?;
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while query_service_state(service.0)? == SERVICE_STOP_PENDING && Instant::now() < wait_deadline
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    // SAFETY: service handle holds SERVICE_START and passes no arguments.
    if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
        let error = last_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL as i32) {
            while query_service_state(service.0)? == SERVICE_STOP_PENDING
                && Instant::now() < wait_deadline
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            if unsafe { StartServiceW(service.0, 0, null()) } == 0 {
                let retry_err = last_error();
                if retry_err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                    return Err(retry_err);
                }
            }
        } else if error.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(error);
        }
    }
    query_service_state(service.0)
}

pub fn stop_service() -> io::Result<u32> {
    let service = open_service(SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    let mut status = unsafe { zeroed::<SERVICE_STATUS>() };
    // SAFETY: service handle holds SERVICE_STOP and status is writable.
    if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        let error = last_error();
        if error.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
            return Err(error);
        }
    }
    query_service_state(service.0)
}

pub fn is_service_stopped() -> bool {
    open_service(SERVICE_QUERY_STATUS)
        .and_then(|service| query_service_state(service.0))
        .is_ok_and(|state| state == SERVICE_STOPPED)
}

fn open_service(access: u32) -> io::Result<ServiceHandle> {
    // SAFETY: opens local SCM with SC_MANAGER_CONNECT.
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(last_error());
    }
    let manager = ServiceHandle(manager);
    let name = wide_string(SERVICE_NAME);
    // SAFETY: manager is valid and service name is NUL-terminated.
    let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), access) };
    if service.is_null() {
        return Err(last_error());
    }
    Ok(ServiceHandle(service))
}

fn query_service_state(service: *mut c_void) -> io::Result<u32> {
    let mut status = unsafe { zeroed::<SERVICE_STATUS_PROCESS>() };
    let mut needed = 0;
    // SAFETY: status is writable with exact buffer size supplied.
    let result = unsafe {
        QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if result == 0 {
        return Err(last_error());
    }
    Ok(status.dwCurrentState)
}
