//! Whitebox: software HSM-like service.
//! - Session over TCP with ECC (ECDH + auth from compile-time keyin).
//! - Keys stored encrypted by root key (derived from deviceid, userid, hardcode, version).
//! - APIs: create/delete keys (no read), encrypt, decrypt, sign, verify.

pub mod auth;
pub mod c_client;
pub mod client;
pub mod key_store;
pub mod protocol;
pub mod root_key;
pub mod session;
pub mod server;
pub mod sync_client;
