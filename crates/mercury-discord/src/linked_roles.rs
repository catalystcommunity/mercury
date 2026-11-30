//! Discord Linked Roles. A person opens the verification URL from Discord,
//! signs in to Mercury with LinkKeys, and authorizes Mercury on Discord
//! with the `role_connections.write` scope. Mercury then sets the role
//! connection of that person: a server can require it for a role.

use serde_json::{json, Value};

/// The OAuth scope that lets Mercury set the role connection.
pub const SCOPE: &str = "role_connections.write";

/// The metadata key that a role requirement can use.
pub const VERIFIED_KEY: &str = "linkkeys_verified";

/// Metadata type 7: BOOLEAN_EQUAL.
const BOOLEAN_EQUAL: u64 = 7;

/// The metadata schema, for
/// `PUT /applications/{id}/role-connections/metadata`.
pub fn metadata() -> Value {
    json!([{
        "type": BOOLEAN_EQUAL,
        "key": VERIFIED_KEY,
        "name": "Verified LinkKeys identity",
        "description": "Signed in to Mercury with LinkKeys, with a handle, a display name, and an email address that the home domain verified"
    }])
}

/// The role connection body, for
/// `PUT /users/@me/applications/{id}/role-connection` (user token).
pub fn connection(platform_username: &str) -> Value {
    json!({
        "platform_name": "LinkKeys",
        "platform_username": crate::cut(platform_username, 100),
        "metadata": { VERIFIED_KEY: "1" }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies() {
        assert_eq!(metadata()[0]["key"], VERIFIED_KEY);
        assert_eq!(metadata()[0]["type"], 7);
        let c = connection("AliceSmith@example.org");
        assert_eq!(c["platform_username"], "AliceSmith@example.org");
        assert_eq!(c["metadata"][VERIFIED_KEY], "1");
    }
}
