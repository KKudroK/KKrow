use crate::processes::is_kvaddr;
use kkrow_core::linux::LinuxKernel;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct HostInterface {
    pub netns_inum: u32,
    pub name: String,
    pub kernel_address: u64,
    pub addresses: Vec<(IpAddr, u64)>,
}

const MAX_DEVICES: usize = 4096;
const MAX_ADDRESSES: usize = 1024;

// An unseen link beyond the cap proves at least one omission. A list ending
// exactly at the cap (including a cycle back to a visited link) does not.
fn visit_link(
    link: u64,
    head: u64,
    seen: &mut HashSet<u64>,
    limit: usize,
    omitted: &mut usize,
) -> bool {
    if link == head || !is_kvaddr(link) || !seen.insert(link) {
        return false;
    }
    if seen.len() > limit {
        *omitted += 1;
        return false;
    }
    true
}

/// Recover devices registered in the node's initial network namespace, with
/// any IPv4 and IPv6 addresses saved on the devices themselves. The count
/// is a lower bound on entries omitted by device and address traversal caps.
pub fn host_interfaces(kernel: &LinuxKernel) -> (Vec<HostInterface>, usize) {
    let Some((net, namespace_offset, devices_offset, list_offset, name_offset, device_net_offset)) =
        (|| {
            let isf = &kernel.isf;
            Some((
                kernel.symbol_va("init_net")?,
                isf.nested_offset("net", "ns.inum")?,
                isf.field_offset("net", "dev_base_head")?,
                isf.field_offset("net_device", "dev_list")?,
                isf.field_offset("net_device", "name")?,
                isf.nested_offset("net_device", "nd_net.net")?,
            ))
        })()
    else {
        return (Vec::new(), 0);
    };
    let Ok(netns_inum) = kernel.layer.read_u32(net + namespace_offset) else {
        return (Vec::new(), 0);
    };
    if netns_inum == 0 {
        return (Vec::new(), 0);
    }
    let head = net + devices_offset;
    let mut seen = HashSet::new();
    let mut current = kernel.layer.read_u64(head).unwrap_or(0);
    let mut interfaces = Vec::new();
    let mut omitted = 0;
    while visit_link(current, head, &mut seen, MAX_DEVICES, &mut omitted) {
        let Some(device) = current.checked_sub(list_offset) else {
            break;
        };
        current = kernel.layer.read_u64(current).unwrap_or(0);
        if kernel.layer.read_u64(device + device_net_offset).ok() != Some(net) {
            continue;
        }
        let Ok(name) = kernel.layer.read_cstring(device + name_offset, 16) else {
            continue;
        };
        if name.is_empty() || name.chars().any(char::is_control) {
            continue;
        }
        let addresses = ipv4_addresses(kernel, device, &mut omitted)
            .into_iter()
            .chain(ipv6_addresses(kernel, device, &mut omitted))
            .filter(|(ip, _)| !ip.is_unspecified() && !ip.is_multicast())
            .collect();
        interfaces.push(HostInterface {
            netns_inum,
            name,
            kernel_address: device,
            addresses,
        });
    }
    (interfaces, omitted)
}

fn ipv4_addresses(kernel: &LinuxKernel, device: u64, omitted: &mut usize) -> Vec<(IpAddr, u64)> {
    let Some((ip_ptr, address_list, device_offset, local, next, owner)) = (|| {
        let isf = &kernel.isf;
        Some((
            isf.field_offset("net_device", "ip_ptr")?,
            isf.field_offset("in_device", "ifa_list")?,
            isf.field_offset("in_device", "dev")?,
            isf.field_offset("in_ifaddr", "ifa_local")?,
            isf.field_offset("in_ifaddr", "ifa_next")?,
            isf.field_offset("in_ifaddr", "ifa_dev")?,
        ))
    })() else {
        return Vec::new();
    };
    let network_device = kernel.layer.read_u64(device + ip_ptr).unwrap_or(0);
    if !is_kvaddr(network_device)
        || kernel.layer.read_u64(network_device + device_offset).ok() != Some(device)
    {
        return Vec::new();
    }
    let mut current = kernel
        .layer
        .read_u64(network_device + address_list)
        .unwrap_or(0);
    let mut seen = HashSet::new();
    let mut addresses = Vec::new();
    while visit_link(current, 0, &mut seen, MAX_ADDRESSES, omitted) {
        if kernel.layer.read_u64(current + owner).ok() == Some(network_device) {
            if let Ok(raw) = kernel.layer.read_u32(current + local) {
                addresses.push((Ipv4Addr::from(u32::from_be(raw)).into(), current));
            }
        }
        current = kernel.layer.read_u64(current + next).unwrap_or(0);
    }
    addresses
}

fn ipv6_addresses(kernel: &LinuxKernel, device: u64, omitted: &mut usize) -> Vec<(IpAddr, u64)> {
    const DAD_FAILED_OR_TENTATIVE: u32 = 0x08 | 0x40;
    let Some((ip_ptr, address_list, device_offset, list_offset, local, owner, flags)) = (|| {
        let isf = &kernel.isf;
        Some((
            isf.field_offset("net_device", "ip6_ptr")?,
            isf.field_offset("inet6_dev", "addr_list")?,
            isf.field_offset("inet6_dev", "dev")?,
            isf.field_offset("inet6_ifaddr", "if_list")?,
            isf.field_offset("inet6_ifaddr", "addr")?,
            isf.field_offset("inet6_ifaddr", "idev")?,
            isf.field_offset("inet6_ifaddr", "flags")?,
        ))
    })() else {
        return Vec::new();
    };
    let network_device = kernel.layer.read_u64(device + ip_ptr).unwrap_or(0);
    if !is_kvaddr(network_device)
        || kernel.layer.read_u64(network_device + device_offset).ok() != Some(device)
    {
        return Vec::new();
    }
    let head = network_device + address_list;
    let mut seen = HashSet::new();
    let mut current = kernel.layer.read_u64(head).unwrap_or(0);
    let mut addresses = Vec::new();
    while visit_link(current, head, &mut seen, MAX_ADDRESSES, omitted) {
        let Some(address) = current.checked_sub(list_offset) else {
            break;
        };
        current = kernel.layer.read_u64(current).unwrap_or(0);
        if kernel.layer.read_u64(address + owner).ok() != Some(network_device)
            || !kernel
                .layer
                .read_u32(address + flags)
                .is_ok_and(|flags| flags & DAD_FAILED_OR_TENTATIVE == 0)
        {
            continue;
        }
        if let Ok(octets) = kernel.layer.read(address + local, 16) {
            if let Ok(octets) = <[u8; 16]>::try_from(octets.as_slice()) {
                addresses.push((Ipv6Addr::from(octets).into(), address));
            }
        }
    }
    addresses
}
