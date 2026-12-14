use crate::{is_valid_tun_address, is_valid_tun_mtu, TUN_NETWORK, TUN_PREFIX_LENGTH};
use std::io;
use std::mem::zeroed;
use std::net::Ipv4Addr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    IpPrefixOriginManual, IpSuffixOriginManual, NlroManual, AF_INET, IN_ADDR, IN_ADDR_0,
    IN_ADDR_0_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
};

pub fn configure_adapter(luid: NET_LUID_LH, address: Ipv4Addr, mtu: u32) -> io::Result<()> {
    if !is_valid_tun_address(address) || !is_valid_tun_mtu(mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN address or MTU is outside the permitted range",
        ));
    }
    set_ipv4_mtu(luid, mtu)?;
    add_tun_address(luid, address)?;
    add_tun_route(luid)
}

fn ip_error(op: &str, code: u32) -> io::Error {
    io::Error::other(format!(
        "{op} failed: {}",
        io::Error::from_raw_os_error(code as i32)
    ))
}

fn set_ipv4_mtu(luid: NET_LUID_LH, mtu: u32) -> io::Result<()> {
    // SAFETY: preserves existing forwarding, router discovery, and DNS settings on the interface.
    let mut row = unsafe { zeroed::<MIB_IPINTERFACE_ROW>() };
    let mut result = ERROR_NOT_FOUND;
    for attempt in 0..20u8 {
        row = unsafe { zeroed::<MIB_IPINTERFACE_ROW>() };
        row.Family = AF_INET;
        row.InterfaceLuid = luid;
        result = unsafe { GetIpInterfaceEntry(&mut row) };
        if result == 0 || result != ERROR_NOT_FOUND || attempt == 19 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if result != 0 {
        return Err(ip_error("GetIpInterfaceEntry", result));
    }
    row.NlMtu = mtu;
    // Windows requires SitePrefixLength = 0 on IPv4 interfaces for SetIpInterfaceEntry.
    row.SitePrefixLength = 0;
    let result = unsafe { SetIpInterfaceEntry(&mut row) };
    if result != 0 {
        return Err(ip_error("SetIpInterfaceEntry", result));
    }
    Ok(())
}

fn add_tun_address(luid: NET_LUID_LH, address: Ipv4Addr) -> io::Result<()> {
    let mut row = unsafe { zeroed::<MIB_UNICASTIPADDRESS_ROW>() };
    // SAFETY: zeroed row is initialized via InitializeUnicastIpAddressEntry.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    row.InterfaceLuid = luid;
    row.Address = sockaddr_inet(address);
    row.OnLinkPrefixLength = TUN_PREFIX_LENGTH;
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    let result = unsafe { CreateUnicastIpAddressEntry(&row) };
    if result != 0 && result != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(ip_error("CreateUnicastIpAddressEntry", result));
    }
    Ok(())
}

fn add_tun_route(luid: NET_LUID_LH) -> io::Result<()> {
    let mut row = unsafe { zeroed::<MIB_IPFORWARD_ROW2>() };
    // SAFETY: zeroed row is initialized via InitializeIpForwardEntry.
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceLuid = luid;
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr_inet(TUN_NETWORK),
        PrefixLength: TUN_PREFIX_LENGTH,
    };
    row.NextHop = sockaddr_inet(Ipv4Addr::UNSPECIFIED);
    // SitePrefixLength is IPv6-only and must be 0 for IPv4 routes.
    row.SitePrefixLength = 0;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    // SAFETY: pinned strictly to the adapter LUID and fixed 10.99.0.0/16 host-only prefix.
    let result = unsafe { CreateIpForwardEntry2(&row) };
    if result != 0 && result != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(ip_error("CreateIpForwardEntry2", result));
    }
    Ok(())
}

fn sockaddr_inet(address: Ipv4Addr) -> SOCKADDR_INET {
    let [s_b1, s_b2, s_b3, s_b4] = address.octets();
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_un_b: IN_ADDR_0_0 {
                        s_b1,
                        s_b2,
                        s_b3,
                        s_b4,
                    },
                },
            },
            sin_zero: [0; 8],
        },
    }
}
