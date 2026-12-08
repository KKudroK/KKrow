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

#[derive(Default)]
struct Traversal {
    omitted: usize,
    incomplete: bool,
}

impl Traversal {
    fn observe<T>(&mut self, value: Option<T>) -> Option<T> {
        self.incomplete |= value.is_none();
        value
    }

    fn pointer(&mut self, kernel: &LinuxKernel, address: u64) -> u64 {
        self.observe(kernel.layer.read_u64(address).ok())
            .unwrap_or(0)
    }
}

// An unseen link beyond the cap proves at least one omission. A list ending
// exactly at the cap (including a cycle back to a visited link) does not.
fn visit_link(
    link: u64,
    head: u64,
    seen: &mut HashSet<u64>,
    limit: usize,
    traversal: &mut Traversal,
) -> bool {
    if link == head {
        return false;
    }
    if !is_kvaddr(link) || !seen.insert(link) {
        traversal.incomplete = true;
        return false;
    }
    if seen.len() > limit {
        traversal.omitted += 1;
        traversal.incomplete = true;
        return false;
    }
    true
}

/// Recover devices registered in the node's initial network namespace, with
/// any IPv4 and IPv6 addresses saved on the devices themselves. The count
/// is a lower bound on entries omitted by device and address traversal caps.
pub fn host_interfaces(kernel: &LinuxKernel) -> (Vec<HostInterface>, usize) {
    let Some(net) = kernel.symbol_va("init_net") else {
        return (Vec::new(), 0);
    };
    let (interfaces, traversal) = namespace_interfaces(kernel, net);
    (interfaces, traversal.omitted)
}

pub fn task_net_namespace(kernel: &LinuxKernel, task: u64) -> Option<(u64, u32)> {
    let nsproxy_offset = kernel.isf.field_offset("task_struct", "nsproxy")?;
    let net_offset = kernel.isf.field_offset("nsproxy", "net_ns")?;
    let inum_offset = kernel.isf.nested_offset("net", "ns.inum")?;
    let nsproxy = kernel
        .layer
        .read_u64(task.checked_add(nsproxy_offset)?)
        .ok()?;
    if !is_kvaddr(nsproxy) {
        return None;
    }
    let net = kernel
        .layer
        .read_u64(nsproxy.checked_add(net_offset)?)
        .ok()?;
    if !is_kvaddr(net) {
        return None;
    }
    let inum = kernel.layer.read_u32(net.checked_add(inum_offset)?).ok()?;
    (inum != 0).then_some((net, inum))
}

/// A single unambiguous address in a completely observed, non-host network namespace.
pub fn namespace_interface_ip(kernel: &LinuxKernel, net: u64) -> Option<IpAddr> {
    let init_net = kernel.symbol_va("init_net")?;
    let inum_offset = kernel.isf.nested_offset("net", "ns.inum")?;
    let init_inum = kernel.layer.read_u32(init_net + inum_offset).ok()?;
    if net == init_net || kernel.layer.read_u32(net + inum_offset).ok()? == init_inum {
        return None;
    }
    let (interfaces, traversal) = namespace_interfaces(kernel, net);
    if traversal.incomplete {
        return None;
    }
    let addresses: HashSet<IpAddr> = interfaces
        .into_iter()
        .flat_map(|device| device.addresses)
        .map(|(ip, _)| ip.to_canonical())
        .filter(|ip| {
            !ip.is_loopback()
                && match ip {
                    IpAddr::V4(ip) => !ip.is_link_local(),
                    IpAddr::V6(ip) => !ip.is_unicast_link_local(),
                }
        })
        .collect();
    if addresses.len() != 1 {
        return None;
    }
    addresses.into_iter().next()
}

fn namespace_interfaces(kernel: &LinuxKernel, net: u64) -> (Vec<HostInterface>, Traversal) {
    let mut traversal = Traversal::default();
    let Some((namespace_offset, devices_offset, list_offset, name_offset, device_net_offset)) =
        (|| {
            let isf = &kernel.isf;
            Some((
                isf.nested_offset("net", "ns.inum")?,
                isf.field_offset("net", "dev_base_head")?,
                isf.field_offset("net_device", "dev_list")?,
                isf.field_offset("net_device", "name")?,
                isf.nested_offset("net_device", "nd_net.net")?,
            ))
        })()
    else {
        traversal.incomplete = true;
        return (Vec::new(), traversal);
    };
    let Ok(netns_inum) = kernel.layer.read_u32(net + namespace_offset) else {
        traversal.incomplete = true;
        return (Vec::new(), traversal);
    };
    if netns_inum == 0 {
        traversal.incomplete = true;
        return (Vec::new(), traversal);
    }
    let head = net + devices_offset;
    let mut seen = HashSet::new();
    let mut current = traversal.pointer(kernel, head);
    let mut previous = head;
    let mut interfaces = Vec::new();
    while visit_link(current, head, &mut seen, MAX_DEVICES, &mut traversal) {
        let Some(device) = current.checked_sub(list_offset) else {
            traversal.incomplete = true;
            break;
        };
        let backlink = traversal.pointer(kernel, current + 8);
        traversal.incomplete |= backlink != previous;
        previous = current;
        current = traversal.pointer(kernel, current);
        if traversal.pointer(kernel, device + device_net_offset) != net {
            traversal.incomplete = true;
            continue;
        }
        let Some(name) =
            traversal.observe(kernel.layer.read_cstring(device + name_offset, 16).ok())
        else {
            continue;
        };
        if name.is_empty() || name.chars().any(char::is_control) {
            traversal.incomplete = true;
            continue;
        }
        let addresses = ipv4_addresses(kernel, device, &mut traversal)
            .into_iter()
            .chain(ipv6_addresses(kernel, device, &mut traversal))
            .filter(|(ip, _)| !ip.is_unspecified() && !ip.is_multicast())
            .collect();
        interfaces.push(HostInterface {
            netns_inum,
            name,
            kernel_address: device,
            addresses,
        });
    }
    if current == head {
        let tail = traversal.pointer(kernel, head + 8);
        traversal.incomplete |= tail != previous;
    }
    (interfaces, traversal)
}

fn ipv4_addresses(
    kernel: &LinuxKernel,
    device: u64,
    traversal: &mut Traversal,
) -> Vec<(IpAddr, u64)> {
    let Some(ip_ptr) = traversal.observe(kernel.isf.field_offset("net_device", "ip_ptr")) else {
        return Vec::new();
    };
    let network_device = traversal.pointer(kernel, device + ip_ptr);
    if network_device == 0 {
        return Vec::new();
    }
    let Some((address_list, device_offset, local, next, owner)) = traversal.observe((|| {
        let isf = &kernel.isf;
        Some((
            isf.field_offset("in_device", "ifa_list")?,
            isf.field_offset("in_device", "dev")?,
            isf.field_offset("in_ifaddr", "ifa_local")?,
            isf.field_offset("in_ifaddr", "ifa_next")?,
            isf.field_offset("in_ifaddr", "ifa_dev")?,
        ))
    })()) else {
        return Vec::new();
    };
    if !is_kvaddr(network_device)
        || traversal.pointer(kernel, network_device + device_offset) != device
    {
        traversal.incomplete = true;
        return Vec::new();
    }
    let mut current = traversal.pointer(kernel, network_device + address_list);
    let mut seen = HashSet::new();
    let mut addresses = Vec::new();
    while visit_link(current, 0, &mut seen, MAX_ADDRESSES, traversal) {
        if traversal.pointer(kernel, current + owner) == network_device {
            if let Some(raw) = traversal.observe(kernel.layer.read_u32(current + local).ok()) {
                addresses.push((Ipv4Addr::from(u32::from_be(raw)).into(), current));
            }
        } else {
            traversal.incomplete = true;
        }
        current = traversal.pointer(kernel, current + next);
    }
    addresses
}

fn ipv6_addresses(
    kernel: &LinuxKernel,
    device: u64,
    traversal: &mut Traversal,
) -> Vec<(IpAddr, u64)> {
    const DAD_FAILED_OR_TENTATIVE: u32 = 0x08 | 0x40;
    let Some(ip_ptr) = traversal.observe(kernel.isf.field_offset("net_device", "ip6_ptr")) else {
        return Vec::new();
    };
    let network_device = traversal.pointer(kernel, device + ip_ptr);
    if network_device == 0 {
        return Vec::new();
    }
    let Some((address_list, device_offset, list_offset, local, owner, flags)) =
        traversal.observe((|| {
            let isf = &kernel.isf;
            Some((
                isf.field_offset("inet6_dev", "addr_list")?,
                isf.field_offset("inet6_dev", "dev")?,
                isf.field_offset("inet6_ifaddr", "if_list")?,
                isf.field_offset("inet6_ifaddr", "addr")?,
                isf.field_offset("inet6_ifaddr", "idev")?,
                isf.field_offset("inet6_ifaddr", "flags")?,
            ))
        })())
    else {
        return Vec::new();
    };
    if !is_kvaddr(network_device)
        || traversal.pointer(kernel, network_device + device_offset) != device
    {
        traversal.incomplete = true;
        return Vec::new();
    }
    let head = network_device + address_list;
    let mut seen = HashSet::new();
    let mut current = traversal.pointer(kernel, head);
    let mut previous = head;
    let mut addresses = Vec::new();
    while visit_link(current, head, &mut seen, MAX_ADDRESSES, traversal) {
        let Some(address) = current.checked_sub(list_offset) else {
            traversal.incomplete = true;
            break;
        };
        let backlink = traversal.pointer(kernel, current + 8);
        traversal.incomplete |= backlink != previous;
        previous = current;
        current = traversal.pointer(kernel, current);
        if traversal.pointer(kernel, address + owner) != network_device {
            traversal.incomplete = true;
            continue;
        }
        if !traversal
            .observe(kernel.layer.read_u32(address + flags).ok())
            .is_some_and(|flags| flags & DAD_FAILED_OR_TENTATIVE == 0)
        {
            continue;
        }
        let octets = kernel
            .layer
            .read(address + local, 16)
            .ok()
            .and_then(|octets| <[u8; 16]>::try_from(octets.as_slice()).ok());
        if let Some(octets) = traversal.observe(octets) {
            addresses.push((Ipv6Addr::from(octets).into(), address));
        }
    }
    if current == head {
        let tail = traversal.pointer(kernel, head + 8);
        traversal.incomplete |= tail != previous;
    }
    addresses
}
