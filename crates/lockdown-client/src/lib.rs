//! T15: `Client::connect()` opens `ipc::WINDOWS_PIPE` or `ipc::LINUX_SOCKET`, sends `Hello`, then
//! `Client::call(Request) -> Result<Response, ClientError>`.
