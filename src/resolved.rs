// SPDX-License-Identifier: Apache-2.0

//! Client for systemd-resolved's `io.systemd.Resolve` Varlink interface.
//!
//! Only the three lookup methods are covered: `ResolveHostname`,
//! `ResolveAddress` and `ResolveRecord`. Every call carries an optional
//! `ifindex`, which restricts the lookup to the DNS servers of that
//! interface (this is how per-interface (VRF) scoping is achieved).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use varlink::{Connection, MethodCall};

/// Well-known socket path of systemd-resolved's Varlink API.
pub const VARLINK_PATH: &str = "/run/systemd/resolve/io.systemd.Resolve";

#[cfg(test)]
thread_local! {
    static TEST_PATH: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
}

#[cfg(test)]
pub fn set_test_path(path: Option<String>) {
    TEST_PATH.with(|p| *p.borrow_mut() = path);
}

fn socket_path() -> String {
    #[cfg(test)]
    if let Some(path) = TEST_PATH.with(|p| p.borrow().clone()) {
        return path;
    }
    VARLINK_PATH.to_string()
}

#[derive(Serialize)]
pub struct HostnameRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    pub name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u64>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct ResolvedAddress {
    #[serde(default)]
    pub ifindex: Option<u32>,
    pub family: i32,
    /// Address bytes (systemd's JSON encodes byte arrays as integer arrays).
    pub address: Vec<u8>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct HostnameReply {
    pub addresses: Vec<ResolvedAddress>,
    pub name: String,
    #[serde(default)]
    pub flags: u64,
}

#[derive(Serialize)]
pub struct AddressRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    pub family: i32,
    pub address: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u64>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct ResolvedName {
    #[serde(default)]
    pub ifindex: Option<u32>,
    pub name: String,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct AddressReply {
    pub names: Vec<ResolvedName>,
    #[serde(default)]
    pub flags: u64,
}

#[derive(Serialize)]
pub struct RecordRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    pub name: &'a str,
    pub class: u16,
    #[serde(rename = "type")]
    pub record_type: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u64>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct ResolvedRecord {
    #[serde(default)]
    pub ifindex: Option<u32>,
    /// Base64-encoded wire format of the resource record.
    pub raw: String,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct RecordReply {
    pub rrs: Vec<ResolvedRecord>,
    #[serde(default)]
    pub flags: u64,
}

fn call<Req, Resp>(method: &'static str, request: Req) -> Result<Resp, varlink::Error>
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let connection = Connection::with_address(&format!("unix:{}", socket_path()))?;
    MethodCall::<Req, Resp, varlink::Error>::new(connection, method, request).call()
}

pub fn resolve_hostname(
    ifindex: Option<u32>,
    name: &str,
    family: i32,
) -> Result<HostnameReply, varlink::Error> {
    call(
        "io.systemd.Resolve.ResolveHostname",
        HostnameRequest {
            ifindex,
            name,
            family: Some(family),
            flags: None,
        },
    )
}

pub fn resolve_address(
    ifindex: Option<u32>,
    family: i32,
    address: Vec<u8>,
) -> Result<AddressReply, varlink::Error> {
    call(
        "io.systemd.Resolve.ResolveAddress",
        AddressRequest {
            ifindex,
            family,
            address,
            flags: None,
        },
    )
}

pub fn resolve_record(
    ifindex: Option<u32>,
    name: &str,
    class: u16,
    record_type: u16,
) -> Result<RecordReply, varlink::Error> {
    call(
        "io.systemd.Resolve.ResolveRecord",
        RecordRequest {
            ifindex,
            name,
            class,
            record_type,
            flags: None,
        },
    )
}
