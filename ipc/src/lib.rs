//! The desktop agent's local socket, shared by the agent, its native-messaging
//! host, and the app's core: a Unix socket in the user's own cache folder
//! (mode 0700) on macOS and Linux, and on Windows a named pipe that only the
//! signed-in user (and SYSTEM) can open, created with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` so another program can't claim the name
//! first. Each client checks it reached the agent installed next to it.
//!
//! Frames are what the browser uses on the host's stdin and stdout: a 4-byte
//! native-endian length, then that many bytes of JSON, 1 MB at most (as
//! upstream's `desktop_native/core/src/ipc`).

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// The largest frame either side accepts, as the browser's native messaging.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Reads one frame. `Ok(None)` at a clean end of stream.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match reader.read_exact(&mut length) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a {length}-byte frame is over the limit"),
        ));
    }
    let mut frame = vec![0u8; length];
    reader.read_exact(&mut frame)?;
    Ok(Some(frame))
}

pub fn write_frame(writer: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame over the limit",
        ));
    }
    writer.write_all(&(frame.len() as u32).to_ne_bytes())?;
    writer.write_all(frame)?;
    writer.flush()
}

/// Where the agent listens, per user: a hash of the home folder, as upstream
/// names its pipe, so two people on one computer never share one. `name` and
/// `domain` are the brand's (brand/brand.json).
pub fn address(name: &str, domain: &str) -> PathBuf {
    // End-to-end tests give the agent, and the host the browser starts, a
    // private address. Test builds only.
    #[cfg(feature = "test-home")]
    if let Some(home) = std::env::var_os("PASSBUNDLE_AGENT_TEST_HOME") {
        return address_for(&home, name, domain);
    }
    let home =
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
    address_for(&home, name, domain)
}

/// The address for a given home folder.
pub fn address_for(home: &std::ffi::OsStr, name: &str, domain: &str) -> PathBuf {
    #[cfg(windows)]
    {
        // A Unix socket's folder uses the domain; Windows names the pipe after the brand.
        let _ = domain;
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use sha2::{Digest, Sha256};
        let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(home.as_encoded_bytes()));
        PathBuf::from(format!(r"\\.\pipe\{}-agent.{hash}", name.to_lowercase()))
    }
    #[cfg(not(windows))]
    {
        // Windows names the pipe after the brand; a Unix socket's folder uses its domain.
        let _ = name;
        let base = PathBuf::from(home);
        #[cfg(target_os = "macos")]
        let dir = base
            .join("Library/Caches")
            .join(reverse_domain(domain) + ".agent");
        #[cfg(not(target_os = "macos"))]
        let dir = base.join(".cache").join(reverse_domain(domain) + ".agent");
        dir.join("agent.sock")
    }
}

#[cfg(unix)]
pub use unix::{connect, ClientStream, Listener, ServerStream};
#[cfg(windows)]
pub use windows::{connect, ClientStream, Listener, ServerStream};

/// `www.example.com` as `com.example.www`.
#[cfg(not(windows))]
fn reverse_domain(domain: &str) -> String {
    let mut labels: Vec<&str> = domain.split('.').collect();
    labels.reverse();
    labels.join(".")
}

/// The agent installed with a program: `passbundle-agent` next to it, or, for
/// the Mac app's own program, in the app's helper,
/// `<App>.app/Contents/Helpers/<name> Agent.app`. The agent is an app of its
/// own on macOS: inside the app's own folder of programs, macOS would take it
/// for the app, and bring it forward when someone opens the app.
pub fn agent_next_to(program: &Path, name: &str) -> PathBuf {
    let sibling =
        program.with_file_name(format!("passbundle-agent{}", std::env::consts::EXE_SUFFIX));
    #[cfg(target_os = "macos")]
    if !sibling.exists() {
        if let Some(contents) = program.parent().and_then(Path::parent) {
            let helper = contents
                .join("Helpers")
                .join(format!("{name} Agent.app"))
                .join("Contents/MacOS/passbundle-agent");
            if helper.exists() {
                return helper;
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = name;
    sibling
}

/// Whether the program at the other end of `stream` is `expected` (the agent
/// installed next to the client). A program running as the same person could
/// make the pipe or socket first while the agent isn't running, and would
/// then be handed the user key when someone turns on unlock with Windows
/// Hello or Touch ID; so each client asks the operating system who it reached.
pub fn reached(stream: &ClientStream, expected: &Path) -> bool {
    let Some(peer) = peer_program(stream) else {
        return false;
    };
    match (std::fs::canonicalize(expected), std::fs::canonicalize(peer)) {
        (Ok(expected), Ok(peer)) => expected == peer,
        _ => false,
    }
}

/// Whether `peer` is a program installed with the agent at `agent`: one
/// whose agent, as `agent_next_to` finds it, is that one. So the native-
/// messaging host beside it, and the app it's in (the Mac) or beside
/// (Windows), each of which finds the agent the same way. The agent asks this
/// of each program that connects to it ([`client_program`]).
pub fn installed_with(agent: &Path, peer: &Path, name: &str) -> bool {
    match (real(agent), real(&agent_next_to(peer, name))) {
        (Some(agent), Some(peer_agent)) => agent == peer_agent,
        _ => false,
    }
}

/// A path with every link and `..` in it resolved, the last part too when
/// it's there; a file that isn't there yet, by its folder's.
fn real(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok().or_else(|| {
        Some(
            std::fs::canonicalize(path.parent()?)
                .ok()?
                .join(path.file_name()?),
        )
    })
}

#[cfg(unix)]
pub use unix::peer_program;
#[cfg(windows)]
pub use windows::peer_program;

/// The program at the other end of a connection the agent accepted: its
/// process, as the operating system says, and that process's executable.
#[cfg(unix)]
pub fn client_program(stream: &ServerStream) -> Option<PathBuf> {
    unix::peer_program(stream)
}
#[cfg(windows)]
pub use windows::client_program;

#[cfg(unix)]
mod unix {
    use std::{
        fs, io,
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::Path,
    };

    pub type ServerStream = UnixStream;
    pub type ClientStream = UnixStream;

    pub struct Listener(UnixListener);

    impl Listener {
        /// Binds the agent's socket. Only one agent per user runs (see
        /// `instance`), so a socket file already there is a stale one.
        pub fn bind(address: &Path) -> io::Result<Self> {
            let dir = address.parent().expect("socket in a folder");
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            let _ = fs::remove_file(address);
            Ok(Self(UnixListener::bind(address)?))
        }

        pub fn accept(&self) -> io::Result<ServerStream> {
            Ok(self.0.accept()?.0)
        }
    }

    pub fn connect(address: &Path) -> io::Result<ClientStream> {
        UnixStream::connect(address)
    }

    /// The program at the other end of a socket: its process, from the
    /// socket, and that process's executable.
    #[cfg(target_os = "macos")]
    pub fn peer_program(stream: &UnixStream) -> Option<std::path::PathBuf> {
        use std::os::{fd::AsRawFd, unix::ffi::OsStringExt};
        let mut pid: libc::pid_t = 0;
        let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut length,
            )
        };
        if ok != 0 || pid <= 0 {
            return None;
        }
        let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let written =
            unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if written <= 0 {
            return None;
        }
        path.truncate(written as usize);
        Some(std::ffi::OsString::from_vec(path).into())
    }

    /// Phones have no agent, and iOS doesn't say which program a process
    /// runs, so the other end is never known there: `reached` refuses.
    #[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
    pub fn peer_program(_stream: &UnixStream) -> Option<std::path::PathBuf> {
        None
    }

    #[cfg(not(target_vendor = "apple"))]
    pub fn peer_program(stream: &UnixStream) -> Option<std::path::PathBuf> {
        use std::os::fd::AsRawFd;
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if ok != 0 || credentials.pid <= 0 {
            return None;
        }
        fs::read_link(format!("/proc/{}/exe", credentials.pid)).ok()
    }
}

#[cfg(windows)]
mod windows {
    use std::{
        cell::Cell,
        ffi::OsStr,
        fs::File,
        io,
        os::windows::{ffi::OsStrExt, io::FromRawHandle},
        path::Path,
        ptr,
        sync::Mutex,
        time::Duration,
    };

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, DuplicateHandle, GetLastError, LocalFree, DUPLICATE_SAME_ACCESS,
            ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY,
            ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
            WAIT_TIMEOUT,
        },
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
            TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
            OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        },
        System::{
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
                GetNamedPipeServerProcessId, WaitNamedPipeW, PIPE_READMODE_BYTE,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
            },
            Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken},
            IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
        },
    };

    use super::MAX_FRAME;

    /// The agent's end: one thread per connection reads a request and writes
    /// its reply, one at a time, so ordinary blocking I/O is right.
    pub type ServerStream = File;

    pub struct Listener {
        name: Vec<u16>,
        security: SecurityDescriptor,
        /// A pipe instance waiting for the next client. One always exists
        /// while the agent runs: a pipe name only exists while an instance
        /// does, so without it a client arriving between connections would
        /// find nothing.
        next: Mutex<HANDLE>,
    }

    // The handles and the descriptor are only used under the lock or read.
    unsafe impl Send for Listener {}
    unsafe impl Sync for Listener {}

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    fn create_instance(
        name: &[u16],
        security: &SecurityDescriptor,
        first: bool,
    ) -> io::Result<HANDLE> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security.0,
            bInheritHandle: 0,
        };
        // The first instance must be the first pipe of this name on the
        // computer: if another program made it, refuse to serve on it.
        let first = if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                (MAX_FRAME + 4) as u32,
                (MAX_FRAME + 4) as u32,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }

    impl Listener {
        pub fn bind(address: &Path) -> io::Result<Self> {
            let name = wide(address.as_os_str());
            let security = SecurityDescriptor::current_user_only()?;
            let first = create_instance(&name, &security, true)?;
            Ok(Self {
                name,
                security,
                next: Mutex::new(first),
            })
        }

        /// Waits for a client on the waiting instance, makes the next one,
        /// and returns the connected one.
        pub fn accept(&self) -> io::Result<ServerStream> {
            let mut next = self.next.lock().unwrap();
            loop {
                let handle = *next;
                let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                let error = (!connected).then(io::Error::last_os_error);
                *next = create_instance(&self.name, &self.security, false)?;
                let Some(error) = error else {
                    return Ok(unsafe { File::from_raw_handle(handle as _) });
                };
                unsafe { CloseHandle(handle) };
                // A client opened this instance and closed it again before
                // the agent waited on it, as a check that the agent is
                // running does (the app's as it opens, and tests'). There's
                // nobody to serve, and the listener is fine: wait on the next.
                if error.raw_os_error() != Some(ERROR_NO_DATA as i32) {
                    return Err(error);
                }
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            unsafe { CloseHandle(*self.next.lock().unwrap()) };
        }
    }

    pub fn connect(address: &Path) -> io::Result<ClientStream> {
        let name = wide(address.as_os_str());
        // Every instance can be busy for a moment, while the agent makes the
        // next one; wait for one then. No pipe at all means no agent.
        for _ in 0..20 {
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                return Ok(ClientStream {
                    handle,
                    read_timeout: Cell::new(INFINITE),
                });
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(error);
            }
            unsafe { WaitNamedPipeW(name.as_ptr(), 250) };
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "the agent is busy"))
    }

    /// The program at the other end of the pipe: the process that made it,
    /// and that process's executable.
    pub fn peer_program(stream: &ClientStream) -> Option<std::path::PathBuf> {
        program_of(stream.server_process_id()?)
    }

    /// The program at the other end of a pipe the agent accepted: the
    /// process that opened it, and that process's executable.
    pub fn client_program(stream: &ServerStream) -> Option<std::path::PathBuf> {
        use std::os::windows::io::AsRawHandle;
        let mut pid = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(stream.as_raw_handle() as HANDLE, &mut pid) };
        if ok == 0 {
            return None;
        }
        program_of(pid)
    }

    fn program_of(pid: u32) -> Option<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return None;
        }
        let mut path = vec![0u16; 32_768];
        let mut length = path.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) };
        unsafe { CloseHandle(process) };
        if ok == 0 {
            return None;
        }
        path.truncate(length as usize);
        Some(std::ffi::OsString::from_wide(&path).into())
    }

    /// The host's end. The host waits on the agent and the browser at once,
    /// from two threads, and Windows runs blocking I/O on one pipe handle one
    /// operation at a time, so a pending read would hold up every write. With
    /// overlapped I/O each thread has its own operation.
    pub struct ClientStream {
        handle: HANDLE,
        /// How long a read waits, in milliseconds (`set_read_timeout`).
        read_timeout: Cell<u32>,
    }

    /// Windows' "wait forever".
    const INFINITE: u32 = u32::MAX;

    unsafe impl Send for ClientStream {}

    impl ClientStream {
        /// The agent's process, which the host checks and lets bring prompts
        /// to the front.
        pub fn server_process_id(&self) -> Option<u32> {
            let mut pid = 0u32;
            (unsafe { GetNamedPipeServerProcessId(self.handle, &mut pid) } != 0).then_some(pid)
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            let process = unsafe { GetCurrentProcess() };
            let mut copy: HANDLE = ptr::null_mut();
            let ok = unsafe {
                DuplicateHandle(
                    process,
                    self.handle,
                    process,
                    &mut copy,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                handle: copy,
                read_timeout: Cell::new(self.read_timeout.get()),
            })
        }

        /// How long a read waits before it fails with `TimedOut`, as
        /// `UnixStream::set_read_timeout`; None waits as long as it takes.
        pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            let ms = match timeout {
                None => INFINITE,
                Some(t) if t.is_zero() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a zero timeout",
                    ))
                }
                Some(t) => u32::try_from(t.as_millis()).unwrap_or(INFINITE - 1).max(1),
            };
            self.read_timeout.set(ms);
            Ok(())
        }

        /// Starts one overlapped operation and waits for it on its own event,
        /// up to `limit` milliseconds. One that takes longer is cancelled,
        /// and waited for until Windows lets go of its buffer.
        fn wait(
            &self,
            limit: u32,
            start: impl FnOnce(*mut OVERLAPPED) -> i32,
        ) -> io::Result<usize> {
            let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event;
            let started =
                start(&mut overlapped) != 0 || unsafe { GetLastError() } == ERROR_IO_PENDING;
            let result = if !started {
                Err(io::Error::last_os_error())
            } else {
                let mut done = 0u32;
                if unsafe { GetOverlappedResultEx(self.handle, &overlapped, &mut done, limit, 0) }
                    != 0
                {
                    Ok(done as usize)
                } else if unsafe { GetLastError() } == WAIT_TIMEOUT {
                    unsafe { CancelIoEx(self.handle, &overlapped) };
                    // It may have finished just before the cancel: keep what it did.
                    if unsafe { GetOverlappedResult(self.handle, &overlapped, &mut done, 1) } != 0 {
                        Ok(done as usize)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the other end didn't answer in time",
                        ))
                    }
                } else {
                    Err(io::Error::last_os_error())
                }
            };
            unsafe { CloseHandle(event) };
            result
        }
    }

    impl io::Read for ClientStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let length = buffer.len().min(u32::MAX as usize) as u32;
            let result = self.wait(self.read_timeout.get(), |overlapped| unsafe {
                ReadFile(
                    self.handle,
                    buffer.as_mut_ptr(),
                    length,
                    ptr::null_mut(),
                    overlapped,
                )
            });
            match result {
                // The agent closed its end: the end of the stream.
                Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
                other => other,
            }
        }
    }

    impl io::Write for ClientStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            let length = buffer.len().min(u32::MAX as usize) as u32;
            self.wait(INFINITE, |overlapped| unsafe {
                WriteFile(
                    self.handle,
                    buffer.as_ptr(),
                    length,
                    ptr::null_mut(),
                    overlapped,
                )
            })
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for ClientStream {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.handle) };
        }
    }

    /// A security descriptor that lets only the current user and SYSTEM in.
    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl SecurityDescriptor {
        fn current_user_only() -> io::Result<Self> {
            let sid = current_user_sid()?;
            // Protected DACL: full access for the user and SYSTEM, nobody else.
            let sddl = wide(OsStr::new(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)")));
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(descriptor))
        }
    }

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    fn current_user_sid() -> io::Result<String> {
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; 256];
        let mut needed = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as _,
                buffer.len() as u32,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        let mut string: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut string) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = (0..)
            .take_while(|&i| unsafe { *string.add(i) } != 0)
            .count();
        let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string, length) });
        unsafe { LocalFree(string as _) };
        Ok(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_socket_another_program_made_isnt_the_agent() {
        let dir = std::env::temp_dir().join(format!("passbundle-ipc-{}", std::process::id()));
        let address = dir.join("agent.sock");
        let listener = Listener::bind(&address).unwrap();
        let client = connect(&address).unwrap();
        let server = listener.accept().unwrap();
        // And the agent's end names the program that connected: this one.
        assert_eq!(
            std::fs::canonicalize(client_program(&server).unwrap()).unwrap(),
            std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
        // The other end is this test program, which the OS names.
        let peer = std::fs::canonicalize(unix::peer_program(&client).unwrap()).unwrap();
        assert_eq!(
            peer,
            std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
        let this = std::env::current_exe().unwrap();
        assert!(!reached(&client, &agent_next_to(&this, "PassBundle")));
        // It is the program it is.
        assert!(reached(&client, &this));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_agent_takes_only_what_is_installed_with_it() {
        let dir = std::env::temp_dir().join(format!("pb-ipc-with-{}", std::process::id()));
        let exe = std::env::consts::EXE_SUFFIX;
        let flat = dir.join("flat");
        std::fs::create_dir_all(&flat).unwrap();
        let agent = flat.join(format!("passbundle-agent{exe}"));
        std::fs::write(&agent, b"").unwrap();
        // The host beside it, and the app beside it (Windows), or one that
        // isn't there any more.
        for beside in ["passbundle-agent-host", "passbundle", "gone"] {
            let program = flat.join(format!("{beside}{exe}"));
            assert!(installed_with(&agent, &program, "PassBundle"), "{beside}");
        }
        // Anything anywhere else, the same name included.
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        for program in [
            elsewhere.join(format!("passbundle-agent-host{exe}")),
            dir.join(format!("passbundle{exe}")),
            flat.join("..").join(format!("passbundle{exe}")),
        ] {
            assert!(
                !installed_with(&agent, &program, "PassBundle"),
                "{program:?}"
            );
        }
        // The same folder, reached through a link to it.
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&flat, &link).unwrap();
            assert!(installed_with(
                &agent,
                &link.join("passbundle-agent-host"),
                "PassBundle"
            ));
        }
        // The Mac app: the agent in its helper takes the host beside it, as
        // anywhere (named as each OS names programs), and the app's own
        // program, only on the Mac.
        let app = dir.join("PassBundle.app/Contents");
        let helper = app.join("Helpers/PassBundle Agent.app/Contents/MacOS");
        std::fs::create_dir_all(app.join("MacOS")).unwrap();
        std::fs::create_dir_all(&helper).unwrap();
        let in_helper = helper.join(format!("passbundle-agent{exe}"));
        std::fs::write(&in_helper, b"").unwrap();
        assert!(installed_with(
            &in_helper,
            &helper.join(format!("passbundle-agent-host{exe}")),
            "PassBundle"
        ));
        assert_eq!(
            installed_with(
                &in_helper,
                &app.join(format!("MacOS/passbundle{exe}")),
                "PassBundle"
            ),
            cfg!(target_os = "macos")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_agent_is_next_to_its_program_or_in_the_mac_apps_helper() {
        let dir = std::env::temp_dir().join(format!("pb-ipc-layout-{}", std::process::id()));
        let exe = std::env::consts::EXE_SUFFIX;
        // The installs that put the agent next to the app (Windows) or the host.
        let flat = dir.join("flat");
        std::fs::create_dir_all(&flat).unwrap();
        assert_eq!(
            agent_next_to(&flat.join(format!("passbundle{exe}")), "PassBundle"),
            flat.join(format!("passbundle-agent{exe}"))
        );
        // The Mac app: from the app's own program, the agent's helper app inside it.
        let app = dir.join("PassBundle.app/Contents");
        let helper = app.join("Helpers/PassBundle Agent.app/Contents/MacOS");
        std::fs::create_dir_all(app.join("MacOS")).unwrap();
        std::fs::create_dir_all(&helper).unwrap();
        std::fs::write(helper.join("passbundle-agent"), b"").unwrap();
        let found = agent_next_to(&app.join("MacOS/passbundle"), "PassBundle");
        if cfg!(target_os = "macos") {
            assert_eq!(found, helper.join("passbundle-agent"));
        } else {
            assert_eq!(found, app.join(format!("MacOS/passbundle-agent{exe}")));
        }
        // The host, inside the helper: the agent next to it.
        assert_eq!(
            agent_next_to(&helper.join("passbundle-agent-host"), "PassBundle"),
            helper.join(format!("passbundle-agent{exe}"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn frames_round_trip_and_oversized_ones_are_refused() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, b"{\"command\":\"connected\"}").unwrap();
        write_frame(&mut buffer, b"").unwrap();
        let mut reader = io::Cursor::new(buffer);
        assert_eq!(
            read_frame(&mut reader).unwrap().unwrap(),
            b"{\"command\":\"connected\"}"
        );
        assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"");
        assert!(read_frame(&mut reader).unwrap().is_none());

        let mut huge = ((MAX_FRAME + 1) as u32).to_ne_bytes().to_vec();
        huge.extend([0u8; 16]);
        assert!(read_frame(&mut io::Cursor::new(huge)).is_err());
        assert!(write_frame(&mut Vec::new(), &vec![0u8; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn each_user_gets_their_own_address() {
        let a = address_for(
            std::ffi::OsStr::new("/Users/ana"),
            "PassBundle",
            "passbundle.com",
        );
        let b = address_for(
            std::ffi::OsStr::new("/Users/ben"),
            "PassBundle",
            "passbundle.com",
        );
        assert_ne!(a, b);
        #[cfg(target_os = "macos")]
        assert_eq!(
            a,
            PathBuf::from("/Users/ana/Library/Caches/com.passbundle.agent/agent.sock")
        );
    }

    #[test]
    fn the_host_and_the_agent_talk_over_the_socket() {
        // A short folder: Unix socket paths are limited to about 100 bytes, and
        // macOS's temporary folder is long.
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-ipc-{}", std::process::id()));
        let address = address_for(home.as_os_str(), "PassBundle", "passbundle.com");
        let listener = Listener::bind(&address).unwrap();
        let server = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap();
            let frame = read_frame(&mut stream).unwrap().unwrap();
            write_frame(&mut stream, &[b"echo: ".as_slice(), &frame].concat()).unwrap();
        });
        let mut client = connect(&address).unwrap();
        write_frame(&mut client, b"hello").unwrap();
        assert_eq!(read_frame(&mut client).unwrap().unwrap(), b"echo: hello");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(home);
    }

    /// A program that connects and leaves before the agent waits for it, as
    /// a check that the agent is running does, doesn't stop the agent
    /// listening: the next one is served. On Windows the agent was told "the
    /// pipe is being closed" for it, and stopped listening for everyone.
    #[test]
    fn one_that_leaves_before_the_agent_waits_for_it_doesnt_stop_it_listening() {
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-ipc-left-{}", std::process::id()));
        let address = address_for(home.as_os_str(), "PassBundle", "passbundle.com");
        let listener = Listener::bind(&address).unwrap();
        // Gone before anything accepts.
        drop(connect(&address).unwrap());
        let server = std::thread::spawn(move || loop {
            let mut stream = listener.accept().unwrap();
            // Nothing to read from one that left.
            if let Some(frame) = read_frame(&mut stream).unwrap() {
                write_frame(&mut stream, &[b"echo: ".as_slice(), &frame].concat()).unwrap();
                return;
            }
        });
        let mut client = connect(&address).unwrap();
        write_frame(&mut client, b"hello").unwrap();
        assert_eq!(read_frame(&mut client).unwrap().unwrap(), b"echo: hello");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn a_client_stops_waiting_for_an_agent_that_says_nothing() {
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let home = base.join(format!("pb-ipc-quiet-{}", std::process::id()));
        let address = address_for(home.as_os_str(), "PassBundle", "passbundle.com");
        let listener = Listener::bind(&address).unwrap();
        let (done, finished) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            // Reads the frame, answers nothing, and keeps the connection open.
            let mut stream = listener.accept().unwrap();
            read_frame(&mut stream).unwrap().unwrap();
            let _ = finished.recv_timeout(std::time::Duration::from_secs(20));
            write_frame(&mut stream, b"late").unwrap();
        });
        let mut client = connect(&address).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(300)))
            .unwrap();
        write_frame(&mut client, b"hello").unwrap();
        let started = std::time::Instant::now();
        let error = read_frame(&mut client).unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{error:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // Without a limit it waits, and gets what comes.
        client.set_read_timeout(None).unwrap();
        done.send(()).unwrap();
        assert_eq!(read_frame(&mut client).unwrap().unwrap(), b"late");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(home);
    }
}
